import base64
import copy
import hashlib
from typing import List

from subio_v2.adapters.base import BaseEmitter
from subio_v2.adapters.surge.codecs import DEFAULT_SURGE_TARGET, SurgeCodecSpec
from subio_v2.adapters.surge.codecs._fields import SurgeEmissionError, emit_common_surge_options
from subio_v2.adapters.surge.resources import (
    SurgeKeystoreEntry,
    SurgeNamedSection,
    SurgeNodeAttachments,
    peek_surge_node_attachments,
)
from subio_v2.adapters.surge.syntax import (
    SurgeParameter,
    SurgeParameters,
    SurgeProxyRecord,
    serialize_parameter_list,
    serialize_proxy_line,
)
from subio_v2.core.nodes import Node, SSHNode, WireguardNode
from subio_v2.core.results import EmissionResult, IssueSeverity


def legacy_policy_names(names: list[str]) -> str:
    return f"PROXY = select, {', '.join(names)}"


class SurgeEmitter(BaseEmitter):
    platform = "surge"

    def __init__(self, target_version: str = DEFAULT_SURGE_TARGET):
        super().__init__()
        if target_version != DEFAULT_SURGE_TARGET:
            raise ValueError("Only the latest Surge target is currently supported")
        self.target_version = target_version

    @staticmethod
    def _section_name(node: Node) -> str:
        source_name = node.source_extensions.get("surge", {}).get("section_name")
        name = source_name or node.name
        if name != name.strip() or name.splitlines() != [name] or "[" in name or "]" in name:
            raise SurgeEmissionError(
                "Surge section name cannot contain brackets, line breaks or surrounding whitespace",
                field="source_extensions.surge.section_name" if source_name else "name",
                code="conversion.invalid-value",
            )
        return name

    def emit_result(self, nodes: List[Node]) -> EmissionResult[str]:
        issues = []
        candidates: list[tuple[Node, str, SurgeNodeAttachments]] = []
        for node in nodes:
            encoded = self.encode_node(node)
            issues.extend(encoded.issues)
            if encoded.supported_node is not None:
                line, attachments = encoded.content
                candidates.append((node, line, attachments))

        lines: list[str] = []
        emitted_nodes: list[Node] = []
        emitted_attachments = SurgeNodeAttachments()
        eligible = list(range(len(candidates)))
        while eligible:
            retained, relation_issues = self.retain_dialer_indices(nodes, [candidates[i][0] for i in eligible])
            issues.extend(relation_issues)
            eligible = [i for pos, i in enumerate(eligible) if pos in retained]
            selected: list[int] = []
            policy_names: set[str] = set()
            attachments = SurgeNodeAttachments()
            conflict_issues = []
            for idx in eligible:
                node, _, node_att = candidates[idx]
                if node.name in policy_names:
                    conflict_issues.append(self.issue_for_node(
                        node, IssueSeverity.ERROR, f"Duplicate Surge policy name '{node.name}'",
                        field="name", code="conversion.resource-conflict",
                    ))
                    continue
                try:
                    merged = attachments.clone()
                    merged.merge(node_att)
                except ValueError as exc:
                    conflict_issues.append(self.issue_for_node(
                        node, IssueSeverity.ERROR, str(exc),
                        field="source_extensions.surge.attachments", code="conversion.attachment-conflict",
                    ))
                    continue
                selected.append(idx)
                policy_names.add(node.name)
                attachments = merged

            retained, relation_issues = self.retain_dialer_indices(nodes, [candidates[i][0] for i in selected])
            if len(retained) == len(selected):
                issues.extend(conflict_issues)
                lines = [candidates[i][1] for i in selected]
                emitted_nodes = [candidates[i][0] for i in selected]
                emitted_attachments = attachments
                break
            issues.extend(relation_issues)
            removed = {i for pos, i in enumerate(selected) if pos not in retained}
            eligible = [i for i in eligible if i not in removed]

        if emitted_attachments.keystore:
            lines.extend(["", "[Keystore]"])
            for key_id in sorted(emitted_attachments.keystore):
                entry = emitted_attachments.keystore[key_id]
                lines.append(f"{key_id} = {serialize_parameter_list(entry.tokens, spaced_equals=True)}")

        for section in sorted(
            emitted_attachments.named_sections.values(),
            key=lambda s: (s.order, s.kind.lower(), s.name),
        ):
            lines.extend(["", f"[{section.kind} {section.name}]", *section.lines])

        return EmissionResult(content="\n".join(lines), supported_nodes=emitted_nodes, issues=issues)

    def _encode_protocol(self, node: Node, codec: SurgeCodecSpec) -> tuple[str, SurgeNodeAttachments]:
        keystore_map: dict[int, str] = {}
        attachments = self._attachments_for_node(node, codec, keystore_map)
        return self._emit_node(node, keystore_map, codec), attachments

    def _attachments_for_node(self, node: Node, codec: SurgeCodecSpec, keystore_map: dict[int, str]) -> SurgeNodeAttachments:
        source = peek_surge_node_attachments(node)
        result = SurgeNodeAttachments()

        def require_keystore(key_id: str, field: str) -> None:
            entry = source.keystore.get(key_id) if source else None
            if entry is None:
                raise SurgeEmissionError(
                    f"Referenced Surge Keystore entry '{key_id}' is missing",
                    field=field, code="conversion.missing-resource",
                )
            result.keystore[key_id] = copy.deepcopy(entry)

        if isinstance(node, SSHNode):
            if node.keystore_id:
                require_keystore(node.keystore_id, "keystore_id")
            elif node.private_key:
                key_id = hashlib.sha256(f"{node.name}:{node.private_key}".encode("utf-8")).hexdigest()[:8]
                values = {
                    "type": "openssh-private-key",
                    "base64": base64.b64encode(node.private_key.encode("utf-8")).decode("utf-8"),
                }
                result.keystore[key_id] = SurgeKeystoreEntry(
                    values=values, tokens=SurgeParameters(SurgeParameter(k, v) for k, v in values.items()),
                )
                keystore_map[id(node)] = key_id

        if isinstance(node, WireguardNode):
            wg_ks = node.source_extensions.get("surge", {}).get("wireguard", {}).get("private_key_keystore_name")
            if wg_ks:
                entry = source.keystore.get(wg_ks) if source else None
                if entry is None or entry.values.get("base64") == node.private_key:
                    require_keystore(wg_ks, "source_extensions.surge.wireguard.private_key_keystore_name")

        if (tls := getattr(node, "tls", None)) and tls.client_cert_ref:
            require_keystore(tls.client_cert_ref, "tls.client_cert_ref")

        if (sec := codec.section_codec) is not None:
            extension = node.source_extensions.get("surge", {})
            section_name = self._section_name(node)
            key = (sec.kind, section_name)
            existing = source.named_sections.get(key) if source else None
            if extension.get("section_name") and existing is None:
                raise SurgeEmissionError(
                    f"Referenced Surge {sec.default_header} section '{section_name}' is missing",
                    field="source_extensions.surge.section_name", code="conversion.missing-resource",
                )
            result.named_sections[key] = SurgeNamedSection(
                kind=existing.kind if existing else sec.default_header,
                name=section_name,
                lines=sec.emit_lines(node, existing),
                order=existing.order if existing else int(extension.get("order", 0)),
            )
        return result

    @staticmethod
    def _emit_node(node: Node, keystore_map: dict[int, str], codec: SurgeCodecSpec) -> str:
        proxy_type, positional, proto_params = codec.emit_parts(node, keystore_map)
        preserved = [
            SurgeParameter(k, v) for k, v in node.source_extensions.get("surge", {}).get("parameters", [])
        ]
        common_params = emit_common_surge_options(node)
        return serialize_proxy_line(SurgeProxyRecord(
            name=node.name,
            type=proxy_type,
            positional=positional,
            parameters=SurgeParameters([*preserved, *proto_params, *common_params]),
        ))
