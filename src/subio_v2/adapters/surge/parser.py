import base64
import binascii
import copy
import re
from typing import Any

from subio_v2.adapters.source_credentials import restrict_source_credentials
from subio_v2.adapters.surge.codecs import (
    DEFAULT_SURGE_TARGET,
    SURGE_CODEC_SPECS,
    SurgeCodecSpec,
    SurgeUdpBehavior,
    get_surge_codec,
)
from subio_v2.adapters.surge.codecs._fields import (
    SurgeParseError,
    validate_common_raw_parameters,
)
from subio_v2.adapters.surge.codecs.vless import validate_surge_node
from subio_v2.adapters.surge.resources import (
    SurgeKeystoreEntry,
    SurgeNamedSection,
    get_surge_node_attachments,
)
from subio_v2.adapters.surge.syntax import (
    SurgeProxyRecord,
    parse_parameter_list,
    parse_proxy_line,
)
from subio_v2.adapters.surge.validation import (
    SURGE_RESERVED_POLICY_NAMES,
    SURGE_SHADOW_TLS_PROTOCOLS,
    is_valid_wireguard_key,
    validate_surge_common,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, SSHNode, VlessNode, WireguardNode
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult

_NAMED_SECTION_KINDS = frozenset(
    spec.section_codec.kind for spec in SURGE_CODEC_SPECS if spec.section_codec is not None
)
_NAMED_SECTION_RE = re.compile(r"^\[([^\]\s]+)\s+([^\]]+)\]$")
_SOURCE_KINDS = {"unknown", "local", "remote"}
_REALITY_IGNORED_CERT_KEYS = (
    ("skip-cert-verify", "tls.skip_cert_verify"),
    ("server-cert-fingerprint-sha256", "tls.certificate_sha256"),
    ("server-cert-verify-name", "tls.verify_name"),
)


class SurgeParser:
    def __init__(self, *, source_kind: str = "unknown", target_version: str = DEFAULT_SURGE_TARGET):
        if source_kind not in _SOURCE_KINDS:
            raise ValueError(f"Invalid Surge source kind: {source_kind}")
        if target_version != DEFAULT_SURGE_TARGET:
            raise ValueError("Only the latest Surge target is currently supported")
        self.source_kind = source_kind
        self.target_version = target_version

    def parse_result(self, content: Any) -> ParseResult:
        if not isinstance(content, str):
            raise ValueError("Invalid content type for SurgeParser")

        named_sections, keystore, keystore_errors, proxy_lines = self._scan_sections(content.splitlines())
        nodes: list[Node] = []
        issues: list[ConversionIssue] = []

        for index, line in proxy_lines:
            def add_issue(
                message: str, code: str, *, node_name: str | None = None, proto: str | None = None,
                severity: IssueSeverity = IssueSeverity.ERROR, field: str | None = None,
            ) -> None:
                issues.append(ConversionIssue(
                    severity=severity, node=node_name, protocol=proto, source=None, target=None,
                    field=field or f"lines[{index}]", message=message, stage="parse", code=code,
                ))

            try:
                record = parse_proxy_line(line)
            except (TypeError, ValueError) as exc:
                name, protocol = self._line_identity(line)
                add_issue(f"Failed to parse Surge proxy syntax: {exc}", "parse.syntax", node_name=name, proto=protocol)
                continue

            name, protocol = record.name, record.type.lower()
            if name.upper() in SURGE_RESERVED_POLICY_NAMES:
                if name.upper() == "DIRECT":
                    add_issue("Surge ignores attempts to redefine DIRECT", "parse.ignored-built-in-redefinition",
                              node_name=name, proto=protocol, severity=IssueSeverity.INFO)
                else:
                    add_issue(f"Surge built-in policy name '{name}' cannot be redefined",
                              "parse.invalid-built-in-redefinition", node_name=name, proto=protocol)
                continue

            codec = get_surge_codec(protocol)
            if codec is None:
                add_issue(f"Unsupported Surge proxy protocol '{protocol}'", "parse.unsupported-protocol",
                          node_name=name, proto=protocol)
                continue

            if record.parameters.get("udp-relay") is not None and codec.udp_behavior != SurgeUdpBehavior.EXPLICIT:
                msg = (
                    f"Surge {protocol} does not support udp-relay"
                    if codec.udp_behavior == SurgeUdpBehavior.UNSUPPORTED
                    else f"Surge {protocol} uses implicit UDP behavior and does not accept udp-relay"
                )
                add_issue(msg, "parse.protocol-parameter", node_name=name, proto=protocol)
                continue

            if record.parameters.get("shadow-tls-password") and codec.protocol not in SURGE_SHADOW_TLS_PROTOCOLS:
                add_issue(f"Invalid Surge policy parameter: Shadow TLS is not supported for Surge {protocol}",
                          "parse.protocol-parameter", node_name=name, proto=protocol)
                continue

            try:
                validate_common_raw_parameters(record.parameters.last_values, protocol)
                node = codec.parse_node(record, named_sections)
            except SurgeParseError as exc:
                msg = str(exc) if exc.raw_message else f"Invalid Surge policy parameter: {exc}"
                add_issue(msg, exc.code, node_name=name, proto=protocol, field=exc.field)
                continue
            except (TypeError, ValueError) as exc:
                add_issue(f"Invalid Surge policy parameter: {exc}", "parse.protocol-parameter",
                          node_name=name, proto=protocol)
                continue

            if not self._validate_parsed_node(node, codec, record, name, protocol, add_issue):
                continue

            try:
                self._bind_referenced_keystore(node, keystore, keystore_errors)
            except (TypeError, ValueError) as exc:
                code = "parse.protocol" if codec.parse_error_code == "parse.protocol" else "parse.resource"
                prefix = (
                    f"Failed to parse Surge {protocol} node"
                    if codec.parse_error_code == "parse.protocol"
                    else "Failed to bind Surge node resources"
                )
                add_issue(f"{prefix}: {exc}", code, node_name=name, proto=protocol)
                continue

            node.source_extensions.setdefault("surge", {})["order"] = index
            node.source_context = DialectContext("surge", "text")
            nodes.append(node)

        return restrict_source_credentials(ParseResult(nodes=nodes, issues=issues), self.source_kind)

    @staticmethod
    def _validate_parsed_node(
        node: Node, codec: SurgeCodecSpec, record: SurgeProxyRecord, name: str, protocol: str, add_issue
    ) -> bool:
        if isinstance(node, VlessNode):
            node_issues = validate_surge_node(node)
            if node.tls.reality_opts is not None:
                for key, field in _REALITY_IGNORED_CERT_KEYS:
                    if record.parameters.get(key) is not None:
                        add_issue(
                            "Surge ignores this certificate setting with REALITY; it was omitted",
                            "parse.normalized-inapplicable-field",
                            node_name=name, proto=protocol, severity=IssueSeverity.WARNING, field=field,
                        )
            for issue in node_issues:
                add_issue(issue.message, "parse.protocol-parameter",
                          node_name=name, proto=protocol, severity=issue.severity, field=issue.field)
            return not any(issue.severity == IssueSeverity.ERROR for issue in node_issues)

        node_issues = validate_surge_common(node) + codec.precheck(node)
        if codec.run_target_check_on_parse:
            node_issues.extend(codec.check(node, codec.target_constraints))
        if errors := [issue for issue in node_issues if issue.severity == IssueSeverity.ERROR]:
            add_issue(f"Invalid Surge policy parameter: {errors[0].message}", "parse.protocol-parameter",
                      node_name=name, proto=protocol)
            return False
        return True

    @staticmethod
    def _scan_sections(
        lines: list[str],
    ) -> tuple[dict[tuple[str, str], SurgeNamedSection], dict[str, SurgeKeystoreEntry], dict[str, str], list[tuple[int, str]]]:
        """Single pass over Surge config collecting [Keystore], named sections, and [Proxy] lines."""
        sections: dict[tuple[str, str], SurgeNamedSection] = {}
        keystore: dict[str, SurgeKeystoreEntry] = {}
        keystore_errors: dict[str, str] = {}
        proxy_lines: list[tuple[int, str]] = []
        has_sections = any(line.strip().startswith("[") and line.strip().endswith("]") for line in lines)

        mode = "bare" if not has_sections else "other"
        current_named: SurgeNamedSection | None = None
        named_body: list[str] = []

        def finish_named() -> None:
            nonlocal current_named, named_body
            if current_named is None:
                return
            while named_body and not named_body[0].strip():
                named_body.pop(0)
            while named_body and not named_body[-1].strip():
                named_body.pop()
            current_named.lines = tuple(named_body)
            sections[current_named.key] = current_named
            current_named = None
            named_body = []

        for index, raw_line in enumerate(lines):
            line = raw_line.strip()
            if line.startswith("[") and line.endswith("]"):
                finish_named()
                lower = line.lower()
                if lower == "[proxy]":
                    mode = "proxy"
                elif lower.startswith("[keystore]"):
                    mode = "keystore"
                else:
                    mode = "other"
                    match = _NAMED_SECTION_RE.match(line)
                    if match and match.group(1).lower() in _NAMED_SECTION_KINDS:
                        current_named = SurgeNamedSection(kind=match.group(1), name=match.group(2).strip(), order=index)
                continue
            if current_named is not None:
                named_body.append(raw_line)
                continue
            if not line or line.startswith(("#", "//")):
                continue
            if mode == "keystore" and "=" in line:
                key_id, key_config = line.split("=", 1)
                key_id = key_id.strip()
                try:
                    params = parse_parameter_list(key_config)
                    keystore[key_id] = SurgeKeystoreEntry(values=params.last_values, tokens=params)
                    keystore_errors.pop(key_id, None)
                except (TypeError, ValueError) as exc:
                    keystore_errors[key_id] = f"line {index}: {exc}"
            elif mode == "proxy" or (mode == "bare" and "=" in line):
                proxy_lines.append((index, line))
        finish_named()
        return sections, keystore, keystore_errors, proxy_lines

    @staticmethod
    def _bind_referenced_keystore(
        node: Node, keystore: dict[str, SurgeKeystoreEntry], keystore_errors: dict[str, str],
    ) -> None:
        refs = []
        if isinstance(node, SSHNode) and node.keystore_id:
            refs.append(node.keystore_id)
        wg_ks = (
            node.source_extensions.get("surge", {}).get("wireguard", {}).get("private_key_keystore_name")
            if isinstance(node, WireguardNode)
            else None
        )
        if wg_ks:
            refs.append(wg_ks)
        if (tls := getattr(node, "tls", None)) and tls.client_cert_ref:
            refs.append(tls.client_cert_ref)

        attachments = None
        for key_id in dict.fromkeys(refs):
            if key_id in keystore_errors:
                raise ValueError(f"referenced Surge Keystore entry '{key_id}' is invalid")
            if (entry := keystore.get(key_id)) is None:
                raise ValueError(f"referenced Surge Keystore entry '{key_id}' is missing")
            attachments = attachments or get_surge_node_attachments(node)
            attachments.keystore[key_id] = copy.deepcopy(entry)
            if (
                isinstance(node, SSHNode)
                and node.keystore_id == key_id
                and entry.values.get("type") == "openssh-private-key"
                and entry.values.get("base64")
            ):
                try:
                    node.private_key = base64.b64decode(entry.values["base64"], validate=True).decode("utf-8")
                except (binascii.Error, UnicodeDecodeError) as exc:
                    raise ValueError(f"Surge Keystore entry '{key_id}' has invalid OpenSSH key data") from exc
            if isinstance(node, WireguardNode) and wg_ks == key_id:
                raw_wg_key = entry.values.get("base64", "")
                if entry.values.get("type") != "wireguard-private-key" or not is_valid_wireguard_key(raw_wg_key):
                    raise ValueError(f"Surge Keystore entry '{key_id}' has invalid WireGuard private key data")
                node.private_key = raw_wg_key

    @staticmethod
    def _line_identity(line: str) -> tuple[str | None, str | None]:
        try:
            record = parse_proxy_line(line)
            return record.name, record.type.lower()
        except (TypeError, ValueError):
            if "=" not in line:
                return None, None
            name, config = line.split("=", 1)
            return name.strip() or None, config.split(",", 1)[0].strip().lower() or None
