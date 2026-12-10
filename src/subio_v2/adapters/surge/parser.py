import base64
import binascii
import copy
import re
from typing import Any

from subio_v2.adapters.source_credentials import restrict_source_credentials
from subio_v2.adapters.surge.codecs import (
    DEFAULT_SURGE_TARGET,
    SURGE_BUILTIN_ALIAS_TYPES,
    SURGE_COMMON_PARAMETERS,
    SURGE_MULTI_VALUE_PARAMETERS,
    SURGE_PROTOCOL_PARAMETERS,
    SurgeUdpBehavior,
    get_surge_codec,
)
from subio_v2.adapters.surge.codecs._shared import (
    SurgeProtocolParseContext,
    _client_id_bytes,
    _parameter_bool,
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
    split_comma_separated,
)
from subio_v2.adapters.surge.validation import (
    SURGE_POLICY_BOOL_OPTIONS,
    SURGE_POLICY_SCALAR_OPTIONS,
    SURGE_RESERVED_POLICY_NAMES,
    SURGE_SHADOW_TLS_PROTOCOLS,
    SURGE_TS_SECTION_KEYS,
    SURGE_WG_PEER_KEYS,
    SURGE_WG_SECTION_KEYS,
    parse_surge_ip_version,
    validate_surge_common,
    validate_surge_parameters,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import (
    Node,
    Protocol,
    ShadowTLSSettings,
    SSHNode,
    SurgePolicyOptions,
    TailscaleNode,
    VlessNode,
    WireguardNode,
    WireguardPeer,
)
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult

_NAMED_SECTION_KINDS = {"wireguard", "tailscale"}
_NAMED_SECTION_RE = re.compile(r"^\[([^\]\s]+)\s+([^\]]+)\]$")
_SOURCE_KINDS = {"unknown", "local", "remote"}
_WG_SECTION_KEYS = SURGE_WG_SECTION_KEYS
_WG_PEER_KEYS = SURGE_WG_PEER_KEYS
_TS_SECTION_KEYS = SURGE_TS_SECTION_KEYS
_COMMON_SEMANTIC_KEYS = (
    "allow-other-interface", "dns-follow-interface", "no-error-alert", "hybrid", "tos", "ecn",
    "block-quic", "test-url", "test-timeout", "test-udp", "server-cert-verify-name",
    "server-cert-fingerprint-sha256", "client-cert", "shadow-tls-password",
)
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

        lines = content.splitlines()
        named_sections, keystore, keystore_errors, proxy_lines = self._scan_sections(lines)
        nodes: list[Node] = []
        issues: list[ConversionIssue] = []

        def retain_node(node: Node, order: int) -> None:
            self._bind_referenced_keystore(node, keystore, keystore_errors)
            node.source_extensions.setdefault("surge", {})["order"] = order
            node.source_context = DialectContext("surge", "text")
            nodes.append(node)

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
            if codec is None and protocol not in SURGE_BUILTIN_ALIAS_TYPES:
                add_issue(f"Unsupported Surge proxy protocol '{protocol}'", "parse.unsupported-protocol", node_name=name, proto=protocol)
                continue

            if codec and record.parameters.get("udp-relay") is not None and codec.udp_behavior != SurgeUdpBehavior.EXPLICIT:
                msg = (
                    f"Surge {protocol} does not support udp-relay"
                    if codec.udp_behavior == SurgeUdpBehavior.UNSUPPORTED
                    else f"Surge {protocol} uses implicit UDP behavior and does not accept udp-relay"
                )
                add_issue(msg, "parse.protocol-parameter", node_name=name, proto=protocol)
                continue

            if record.parameters.get("shadow-tls-password") and (codec is None or codec.protocol not in SURGE_SHADOW_TLS_PROTOCOLS):
                add_issue(f"Invalid Surge policy parameter: Shadow TLS is not supported for Surge {protocol}",
                          "parse.protocol-parameter", node_name=name, proto=protocol)
                continue

            try:
                validate_surge_parameters(record.parameters.last_values, protocol)
            except (TypeError, ValueError) as exc:
                add_issue(f"Invalid Surge policy parameter: {exc}", "parse.protocol-parameter",
                          node_name=name, proto=protocol, field=getattr(exc, "field", f"lines[{index}]"))
                continue

            try:
                if protocol == "wireguard":
                    node: Node | None = self._parse_wireguard(record, named_sections)
                elif protocol == "tailscale":
                    node = self._parse_tailscale(record, named_sections)
                elif protocol in {"masque", "trust-tunnel"}:
                    node = self._apply_common_options(codec.parser(record), record, protocol)
                elif protocol in SURGE_BUILTIN_ALIAS_TYPES:
                    node = self._parse_builtin_alias(record)
                else:
                    node = self._parse_record(record)
                    if not node:
                        add_issue("Failed to parse Surge proxy line", "parse.line", node_name=name, proto=protocol)
                        continue
                if not self._validate_parsed_node(node, codec, record, name, protocol, add_issue):
                    continue
                retain_node(node, index)
            except (TypeError, ValueError) as exc:
                code = {
                    "masque": "parse.protocol", "trust-tunnel": "parse.protocol",
                }.get(protocol, "parse.line" if protocol in SURGE_BUILTIN_ALIAS_TYPES else "parse.resource")
                prefix = {
                    "wireguard": "Failed to parse Surge WireGuard resource",
                    "tailscale": "Failed to parse Surge Tailscale resource",
                    "masque": f"Failed to parse Surge {protocol} node",
                    "trust-tunnel": f"Failed to parse Surge {protocol} node",
                }.get(protocol, "Failed to parse Surge alias" if protocol in SURGE_BUILTIN_ALIAS_TYPES else "Failed to bind Surge node resources")
                add_issue(f"{prefix}: {exc}", code, node_name=name, proto=protocol)

        return restrict_source_credentials(ParseResult(nodes=nodes, issues=issues), self.source_kind)

    @staticmethod
    def _validate_parsed_node(node: Node, codec, record: SurgeProxyRecord, name: str, protocol: str, add_issue) -> bool:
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

        node_issues = validate_surge_common(node)
        if codec is not None:
            node_issues.extend(codec.precheck(node))
            if protocol == "snell":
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

    @staticmethod
    def _section_values(section: SurgeNamedSection) -> dict[str, list[str]]:
        values: dict[str, list[str]] = {}
        for raw_line in section.lines:
            line = raw_line.strip()
            if not line or line.startswith(("#", "//")) or "=" not in line:
                continue
            key, value = line.split("=", 1)
            values.setdefault(key.strip().lower(), []).append(value.strip())
        return values

    @staticmethod
    def _require_section(
        record: SurgeProxyRecord, named_sections: dict[tuple[str, str], SurgeNamedSection], kind: str, label: str,
    ) -> tuple[str, tuple[str, str], SurgeNamedSection, dict[str, list[str]]]:
        section_name = record.parameters.get("section-name")
        if not section_name:
            raise ValueError("section-name is required")
        section_key = (kind, section_name)
        section = named_sections.get(section_key)
        if section is None:
            raise ValueError(f"referenced {label} section '{section_name}' is missing")
        return section_name, section_key, section, SurgeParser._section_values(section)

    @staticmethod
    def _parse_endpoint(endpoint: str) -> tuple[str, int]:
        endpoint = endpoint.strip()
        if endpoint.startswith("["):
            closing = endpoint.rfind("]:")
            if closing < 0:
                raise ValueError("WireGuard peer endpoint must include a port")
            server, port_value = endpoint[1:closing], endpoint[closing + 2:]
        else:
            if ":" not in endpoint:
                raise ValueError("WireGuard peer endpoint must include a port")
            server, port_value = endpoint.rsplit(":", 1)
        port = int(port_value)
        if not server or not 1 <= port <= 65535:
            raise ValueError("WireGuard peer endpoint is invalid")
        return server, port

    def _parse_wireguard(
        self, record: SurgeProxyRecord, named_sections: dict[tuple[str, str], SurgeNamedSection],
    ) -> WireguardNode:
        section_name, section_key, section, values = self._require_section(record, named_sections, "wireguard", "WireGuard")
        private_key = values.get("private-key", [""])[-1]
        self_ip = values.get("self-ip", [None])[-1]
        self_ipv6 = values.get("self-ip-v6", [None])[-1]
        if not private_key:
            raise ValueError("private-key is required")
        if not self_ip and not self_ipv6:
            raise ValueError("self-ip or self-ip-v6 is required")

        surge_peers: list[dict[str, str]] = []
        wireguard_peers: list[WireguardPeer] = []
        for peer_line in values.get("peer", []):
            for raw_peer in split_comma_separated(peer_line):
                peer = raw_peer.strip()
                if not (peer.startswith("(") and peer.endswith(")")):
                    raise ValueError("peer entries must be parenthesized")
                pv = parse_parameter_list(peer[1:-1]).last_values
                missing = [k for k in ("public-key", "allowed-ips", "endpoint") if not pv.get(k)]
                if missing:
                    raise ValueError("WireGuard peer is missing " + ", ".join(missing))
                server, port = self._parse_endpoint(pv["endpoint"])
                surge_peers.append(pv)
                wireguard_peers.append(WireguardPeer(
                    server=server, port=port, public_key=pv["public-key"],
                    preshared_key=pv.get("preshared-key"),
                    allowed_ips=list(split_comma_separated(pv["allowed-ips"])),
                    reserved=_client_id_bytes(pv["client-id"]) if pv.get("client-id") else None,
                ))
        if not wireguard_peers:
            raise ValueError("at least one peer is required")

        first = wireguard_peers[0]
        single = len(wireguard_peers) == 1
        dns_servers = [s for line in values.get("dns-server", []) for s in split_comma_separated(line)]
        keepalives = [int(p["keepalive"]) if p.get("keepalive") else None for p in surge_peers]
        node = WireguardNode(
            name=record.name, type=Protocol.WIREGUARD, server=first.server, port=first.port,
            private_key=private_key, public_key=first.public_key if single else "",
            preshared_key=first.preshared_key if single else None,
            interface_ip=self_ip, interface_ipv6=self_ipv6,
            allowed_ips=first.allowed_ips if single else None,
            reserved=first.reserved if single else None,
            mtu=int(values["mtu"][-1]) if values.get("mtu") else None,
            persistent_keepalive=keepalives[0] if len(set(keepalives)) == 1 else None,
            peers=None if single else wireguard_peers,
            remote_dns_resolve=bool(dns_servers), dns_servers=dns_servers or None, udp=True,
        )
        node.source_extensions["surge"] = {
            "section_name": section_name,
            "wireguard": {"prefer_ipv6": values.get("prefer-ipv6", [None])[-1], "peers": surge_peers},
        }
        semantic_fields = [f"wireguard.{k}" for k in sorted(set(values) - _WG_SECTION_KEYS)]
        for idx, (sp, wp) in enumerate(zip(surge_peers, wireguard_peers)):
            semantic_fields.extend(f"wireguard.peers[{idx}].{k}" for k in sorted(set(sp) - _WG_PEER_KEYS))
            if sp.get("client-id") and wp.reserved is None:
                semantic_fields.append(f"wireguard.peers[{idx}].client-id")
        if "prefer-ipv6" in values:
            semantic_fields.append("wireguard.prefer-ipv6")
        if len(set(keepalives)) > 1:
            semantic_fields.append("wireguard.peers.keepalive")
        if semantic_fields:
            node.source_extensions["surge"]["semantic_fields"] = semantic_fields
        get_surge_node_attachments(node).named_sections[section_key] = copy.deepcopy(section)
        return self._apply_common_options(node, record, "wireguard")

    def _parse_tailscale(
        self, record: SurgeProxyRecord, named_sections: dict[tuple[str, str], SurgeNamedSection],
    ) -> TailscaleNode:
        section_name, section_key, section, values = self._require_section(record, named_sections, "tailscale", "Tailscale")
        last = {k: v[-1] for k, v in values.items()}
        auth_key = last.get("auth-key") or None
        interactive_login = _parameter_bool(last, "interactive-login", default=False)
        if bool(auth_key) == interactive_login:
            raise ValueError("exactly one of auth-key and interactive-login=true is required")
        mtu = int(last["mtu"]) if last.get("mtu") else None
        if mtu is not None and not 576 <= mtu <= 1420:
            raise ValueError("mtu must be between 576 and 1420")
        dns_servers = [v for entry in values.get("dns-server", []) for v in split_comma_separated(entry)]
        node = TailscaleNode(
            name=record.name, type=Protocol.TAILSCALE, server=None, port=None, udp=True,
            hostname=last.get("hostname"), auth_key=auth_key, interactive_login=interactive_login,
            control_url=last.get("control-url"), exit_node=last.get("exit-node"),
            derp_only=_parameter_bool(last, "derp-only"),
            auto_add_magic_dns_rule=_parameter_bool(last, "auto-add-magic-dns-rule") if "auto-add-magic-dns-rule" in last else None,
            idle_keepalive=int(last["idle-keepalive"]) if last.get("idle-keepalive") else None,
            prefer_ipv6=_parameter_bool(last, "prefer-ipv6"),
            dns_servers=dns_servers or None, mtu=mtu,
        )
        ext = node.source_extensions.setdefault("surge", {})
        ext.update({"section_name": section_name, "interactive_state_reference": interactive_login})
        if unknown := sorted(set(values) - _TS_SECTION_KEYS):
            ext["semantic_fields"] = unknown
        get_surge_node_attachments(node).named_sections[section_key] = copy.deepcopy(section)
        return self._apply_common_options(node, record, "tailscale")

    @staticmethod
    def _build_surge_options(values: dict[str, str]) -> SurgePolicyOptions:
        def opt_bool(k: str) -> bool | None:
            return values[k] == "true" if values.get(k) in {"true", "false"} else None
        try:
            test_timeout = int(values["test-timeout"]) if "test-timeout" in values else None
        except ValueError:
            test_timeout = None
        kwargs = {attr: opt_bool(key) for key, attr in SURGE_POLICY_BOOL_OPTIONS}
        kwargs.update({attr: values.get(key) for key, attr in SURGE_POLICY_SCALAR_OPTIONS if attr != "test_timeout"})
        kwargs["test_timeout"] = test_timeout
        return SurgePolicyOptions(**kwargs)

    def _parse_record(self, record: SurgeProxyRecord) -> Node | None:
        keyword = record.type.lower()
        codec = get_surge_codec(keyword)
        if codec is None or codec.parser is None or len(record.positional) < 2:
            return None
        try:
            ctx = SurgeProtocolParseContext(record=record, server=record.positional[0], port=int(record.positional[1]))
            node = codec.parser(ctx)
            return self._apply_common_options(node, record, keyword) if node is not None else None
        except Exception:
            return None

    def _parse_builtin_alias(self, record: SurgeProxyRecord) -> Node:
        protocol = record.type.lower()
        if record.positional:
            raise ValueError(f"Surge {protocol} does not accept positional arguments")
        return self._apply_common_options(get_surge_codec(protocol).parser(record), record, protocol)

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

    @classmethod
    def _apply_common_options(cls, node: Node, record: SurgeProxyRecord, p_type: str) -> Node:
        """Apply shared options after parse_result validates Surge parameters."""
        kv = record.parameters.last_values
        node.dialer_proxy = kv.get("underlying-proxy")
        node.tfo = kv.get("tfo") == "true"
        node.ip_version = parse_surge_ip_version(kv.get("ip-version"))
        node.interface_name = kv.get("interface")
        node.surge_options = cls._build_surge_options(kv)
        st_ver = kv.get("shadow-tls-version")
        node.shadow_tls = ShadowTLSSettings(
            password=kv.get("shadow-tls-password"), server_name=kv.get("shadow-tls-sni"),
            version=int(st_ver) if st_ver is not None else 2,
        )

        consumed = SURGE_COMMON_PARAMETERS | SURGE_PROTOCOL_PARAMETERS.get(p_type, frozenset())
        multi = SURGE_MULTI_VALUE_PARAMETERS.get(p_type, frozenset())
        preserved = [(p.key, p.value) for p in record.parameters if p.key not in multi and p.key not in consumed]
        semantic = [k for k in _COMMON_SEMANTIC_KEYS if k in kv]
        if p_type == "anytls" and kv.get("reuse") == "false":
            semantic.append("reuse")
        if preserved or semantic:
            ext = node.source_extensions.setdefault("surge", {})
            ext.update({
                "parameters": preserved,
                "semantic_fields": list(dict.fromkeys([*ext.get("semantic_fields", []), *semantic])),
            })
        return node
