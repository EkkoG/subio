import base64
import copy
import hashlib
from typing import Any, List

from subio_v2.adapters.base import BaseEmitter
from subio_v2.adapters.surge.codecs import DEFAULT_SURGE_TARGET
from subio_v2.adapters.surge.codecs._shared import _client_id_bytes, _server_str, _SurgeEmissionError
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
    serialize_comma_separated,
    serialize_parameter_list,
    serialize_proxy_line,
)
from subio_v2.adapters.surge.validation import emit_surge_ip_version
from subio_v2.core.nodes import (
    MasqueNode,
    Node,
    ShadowsocksNode,
    Socks5Node,
    SSHNode,
    TailscaleNode,
    TrustTunnelNode,
    VlessNode,
    VmessNode,
    WireguardNode,
)
from subio_v2.core.results import EmissionResult, IssueSeverity

_TS_KNOWN_KEYS = {
    "auth-key", "interactive-login", "control-url", "hostname", "derp-only",
    "auto-add-magic-dns-rule", "exit-node", "idle-keepalive", "prefer-ipv6", "dns-server", "mtu",
}
_WG_KNOWN_KEYS = {"private-key", "self-ip", "self-ip-v6", "dns-server", "prefer-ipv6", "mtu", "peer"}
_WG_PEER_ORDER = ("public-key", "allowed-ips", "endpoint", "preshared-key", "keepalive", "client-id")


def legacy_policy_names(names: list[str]) -> str:
    return f"PROXY = select, {', '.join(names)}"


def _append_unknown_section_lines(lines: list[str], existing: SurgeNamedSection | None, known_keys: set[str]) -> tuple[str, ...]:
    for raw_line in existing.lines if existing else ():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "//")) or "=" not in stripped:
            lines.append(raw_line)
        elif stripped.split("=", 1)[0].strip().lower() not in known_keys:
            lines.append(raw_line)
    return tuple(lines)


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
            raise _SurgeEmissionError(
                "Surge section name cannot contain brackets, line breaks or surrounding whitespace",
                field="source_extensions.surge.section_name" if source_name else "name",
                code="conversion.invalid-value",
            )
        return name

    @staticmethod
    def _section_scalar(value: str, field: str) -> str:
        if value != value.strip() or value.splitlines() != [value]:
            raise _SurgeEmissionError(
                "Surge section scalar cannot contain line breaks or surrounding whitespace",
                field=field, code="conversion.invalid-value",
            )
        return value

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

    def _encode_protocol(self, node: Node, protocol_emitter=None) -> tuple[str, SurgeNodeAttachments]:
        keystore_map: dict[int, str] = {}
        attachments = self._attachments_for_node(node, keystore_map)
        line = self._emit_node(node, keystore_map, protocol_emitter)
        if line is None:
            raise _SurgeEmissionError("No Surge emitter is registered for this protocol", field="type")
        return line, attachments

    def _attachments_for_node(self, node: Node, keystore_map: dict[int, str]) -> SurgeNodeAttachments:
        source = peek_surge_node_attachments(node)
        result = SurgeNodeAttachments()

        def require_keystore(key_id: str, field: str) -> None:
            entry = source.keystore.get(key_id) if source else None
            if entry is None:
                raise _SurgeEmissionError(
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

        if (tls := getattr(node, "tls", None)) and tls.client_cert_ref:
            require_keystore(tls.client_cert_ref, "tls.client_cert_ref")

        extension = node.source_extensions.get("surge", {})
        if isinstance(node, (WireguardNode, TailscaleNode)):
            kind, default_kind, build_lines = (
                ("wireguard", "WireGuard", self._wireguard_section_lines)
                if isinstance(node, WireguardNode)
                else ("tailscale", "Tailscale", self._tailscale_section_lines)
            )
            section_name = self._section_name(node)
            key = (kind, section_name)
            existing = source.named_sections.get(key) if source else None
            if extension.get("section_name") and existing is None:
                raise _SurgeEmissionError(
                    f"Referenced Surge {default_kind} section '{section_name}' is missing",
                    field="source_extensions.surge.section_name", code="conversion.missing-resource",
                )
            result.named_sections[key] = SurgeNamedSection(
                kind=existing.kind if existing else default_kind,
                name=section_name,
                lines=build_lines(node, existing),
                order=existing.order if existing else int(extension.get("order", 0)),
            )
        return result

    def _emit_node(self, node: Node, keystore_map: dict[int, str] | None = None, protocol_emitter=None) -> str | None:
        if protocol_emitter is None:
            return None
        config_parts = [*protocol_emitter(node, keystore_map or {}), *self._common_opts(node)]
        proxy_type, *raw_parts = config_parts
        positional: list[str] = []
        parameters = [
            SurgeParameter(k, v) for k, v in node.source_extensions.get("surge", {}).get("parameters", [])
        ]
        for part in raw_parts:
            if "=" not in part:
                positional.append(part)
            else:
                k, v = part.split("=", 1)
                parameters.append(SurgeParameter(k, v))
        return serialize_proxy_line(SurgeProxyRecord(
            name=node.name, type=proxy_type, positional=tuple(positional), parameters=SurgeParameters(parameters),
        ))

    @staticmethod
    def _tailscale_section_lines(node: TailscaleNode, existing: SurgeNamedSection | None) -> tuple[str, ...]:
        lines: list[str] = []
        if node.auth_key:
            lines.append("auth-key = " + SurgeEmitter._section_scalar(node.auth_key, "auth_key"))
        elif node.interactive_login:
            lines.append("interactive-login = true")
        for key, attr in (("control-url", "control_url"), ("hostname", "hostname"), ("exit-node", "exit_node")):
            if value := getattr(node, attr):
                lines.append(f"{key} = {SurgeEmitter._section_scalar(value, attr)}")
        if node.derp_only:
            lines.append("derp-only = true")
        if node.auto_add_magic_dns_rule is not None:
            lines.append(f"auto-add-magic-dns-rule = {str(node.auto_add_magic_dns_rule).lower()}")
        if node.idle_keepalive is not None:
            lines.append(f"idle-keepalive = {node.idle_keepalive}")
        if node.prefer_ipv6:
            lines.append("prefer-ipv6 = true")
        if node.dns_servers:
            lines.append("dns-server = " + serialize_comma_separated(node.dns_servers))
        if node.mtu is not None:
            lines.append(f"mtu = {node.mtu}")
        return _append_unknown_section_lines(lines, existing, _TS_KNOWN_KEYS)

    @staticmethod
    def _wireguard_peer_parameters(node: WireguardNode) -> list[SurgeParameters]:
        surge_ext = node.source_extensions.get("surge", {})
        extension_peers = surge_ext.get("wireguard", {}).get("peers", [])
        heterogeneous_ka = "wireguard.peers.keepalive" in surge_ext.get("semantic_fields", [])
        peer_models: list[dict[str, Any]] = (
            [
                {
                    "server": p.server, "port": p.port, "public_key": p.public_key,
                    "preshared_key": p.preshared_key, "allowed_ips": p.allowed_ips,
                    "reserved": p.reserved, "keepalive": node.persistent_keepalive,
                }
                for p in node.peers
            ]
            if node.peers
            else [{
                "server": _server_str(node), "port": node.port, "public_key": node.public_key,
                "preshared_key": node.preshared_key, "allowed_ips": node.allowed_ips,
                "reserved": node.reserved, "keepalive": node.persistent_keepalive,
            }]
        )

        peers: list[SurgeParameters] = []
        for idx, model in enumerate(peer_models):
            values = dict(extension_peers[idx]) if idx < len(extension_peers) else {}
            server, port = model["server"], model["port"]
            if not server or not port:
                raise ValueError("WireGuard peer server and port are required")
            if not model["public_key"]:
                raise ValueError("WireGuard peer public-key is required")
            allowed_ips = model["allowed_ips"] or ["0.0.0.0/0", "::/0"]
            values["public-key"] = str(model["public_key"])
            values["allowed-ips"] = (
                serialize_comma_separated(str(v) for v in allowed_ips)
                if isinstance(allowed_ips, list)
                else str(allowed_ips)
            )
            endpoint_server = str(server)
            if endpoint_server.startswith("[") or (":" not in endpoint_server and endpoint_server != endpoint_server.lstrip()):
                raise _SurgeEmissionError(
                    "Surge WireGuard server cannot be represented faithfully as an endpoint",
                    field=f"peers[{idx}].server" if node.peers else "server", code="conversion.invalid-value",
                )
            values["endpoint"] = f"[{endpoint_server}]:{port}" if ":" in endpoint_server else f"{endpoint_server}:{port}"
            if model["preshared_key"]:
                values["preshared-key"] = str(model["preshared_key"])
            else:
                values.pop("preshared-key", None)

            reserved = model["reserved"]
            orig_cid = values.pop("client-id", None)
            if reserved is None and orig_cid and _client_id_bytes(orig_cid) is None:
                values["client-id"] = orig_cid
            if reserved:
                if isinstance(reserved, list) and any("/" in str(v) for v in reserved):
                    raise _SurgeEmissionError(
                        "Surge client-id elements cannot contain slashes",
                        field=f"peers[{idx}].reserved" if node.peers else "reserved", code="conversion.invalid-value",
                    )
                values["client-id"] = "/".join(str(v) for v in reserved) if isinstance(reserved, list) else str(reserved)

            keepalive = model["keepalive"]
            if not node.peers or not heterogeneous_ka or keepalive is not None:
                values.pop("keepalive", None)
            if keepalive is not None:
                values["keepalive"] = str(keepalive)

            params = [SurgeParameter(k, values.pop(k)) for k in _WG_PEER_ORDER if values.get(k) is not None]
            params.extend(SurgeParameter(str(k), str(v)) for k, v in values.items())
            peers.append(SurgeParameters(params))
        return peers

    def _wireguard_section_lines(self, node: WireguardNode, existing: SurgeNamedSection | None) -> tuple[str, ...]:
        lines = ["private-key = " + self._section_scalar(node.private_key, "private_key")]
        if node.interface_ip:
            lines.append("self-ip = " + self._section_scalar(node.interface_ip, "interface_ip"))
        if node.interface_ipv6:
            lines.append("self-ip-v6 = " + self._section_scalar(node.interface_ipv6, "interface_ipv6"))
        if node.dns_servers:
            lines.append("dns-server = " + serialize_comma_separated(node.dns_servers))
        if (prefer_ipv6 := node.source_extensions.get("surge", {}).get("wireguard", {}).get("prefer_ipv6")) is not None:
            lines.append("prefer-ipv6 = " + self._section_scalar(prefer_ipv6, "source_extensions.surge.wireguard.prefer_ipv6"))
        if node.mtu is not None:
            lines.append(f"mtu = {node.mtu}")
        lines.extend(
            f"peer = ({serialize_parameter_list(peer, spaced_equals=True)})"
            for peer in self._wireguard_peer_parameters(node)
        )
        return _append_unknown_section_lines(lines, existing, _WG_KNOWN_KEYS)

    def _common_opts(self, node: Node) -> list[str]:
        parts: list[str] = []
        if (tls := getattr(node, "tls", None)) and tls.enabled:
            if isinstance(node, (VmessNode, VlessNode)):
                parts.append("tls=true")
            if tls.skip_cert_verify:
                parts.append("skip-cert-verify=true")
            if tls.sni_disabled:
                parts.append("sni=off")
            elif tls.server_name:
                if tls.server_name == "off":
                    raise _SurgeEmissionError(
                        "Surge cannot represent a literal SNI equal to its disable instruction",
                        field="tls.server_name", code="conversion.invalid-value",
                    )
                parts.append(f"sni={tls.server_name}")
            if tls.verify_name:
                parts.append(f"server-cert-verify-name={tls.verify_name}")
            if tls.certificate_sha256:
                parts.append(f"server-cert-fingerprint-sha256={tls.certificate_sha256}")
            if tls.alpn:
                if isinstance(tls.alpn, list) and (
                    tls.alpn == [""]
                    or any("," in v for v in tls.alpn)
                    or ((len(tls.alpn) > 1 or isinstance(node, (MasqueNode, TrustTunnelNode)))
                        and any(v != v.strip() for v in tls.alpn))
                ):
                    raise _SurgeEmissionError(
                        "Surge cannot preserve these ALPN list elements",
                        field="tls.alpn", code="conversion.invalid-value",
                    )
                parts.append("alpn=" + (",".join(tls.alpn) if isinstance(tls.alpn, list) else str(tls.alpn)))
            if tls.client_cert_ref:
                parts.append(f"client-cert={tls.client_cert_ref}")

        if node.shadow_tls.enabled:
            parts.append(f"shadow-tls-password={node.shadow_tls.password}")
            if node.shadow_tls.server_name:
                parts.append(f"shadow-tls-sni={node.shadow_tls.server_name}")
            if node.shadow_tls.version != 2:
                parts.append(f"shadow-tls-version={node.shadow_tls.version}")

        if node.udp and isinstance(node, (ShadowsocksNode, Socks5Node)):
            parts.append("udp-relay=true")
        if getattr(node, "tfo", False):
            parts.append("tfo=true")
        if (ip_ver := getattr(node, "ip_version", None)) and ip_ver != "dual":
            parts.append(f"ip-version={emit_surge_ip_version(ip_ver)}")
        if getattr(node, "dialer_proxy", None):
            parts.append(f"underlying-proxy={node.dialer_proxy}")
        if getattr(node, "interface_name", None):
            parts.append(f"interface={node.interface_name}")

        opts = node.surge_options
        for key, value in (
            ("allow-other-interface", opts.allow_other_interface),
            ("dns-follow-interface", opts.dns_follow_interface),
            ("no-error-alert", opts.no_error_alert),
        ):
            if value is not None:
                parts.append(f"{key}={str(value).lower()}")
        for key, value in (
            ("hybrid", opts.hybrid), ("tos", opts.tos), ("ecn", opts.ecn),
            ("block-quic", opts.block_quic), ("test-url", opts.test_url),
            ("test-timeout", opts.test_timeout), ("test-udp", opts.test_udp),
        ):
            if value is not None:
                parts.append(f"{key}={value}")
        return parts
