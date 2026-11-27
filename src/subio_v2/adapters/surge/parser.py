import base64
import binascii
import copy
import re
from typing import Any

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
    SURGE_RESERVED_POLICY_NAMES,
    parse_surge_ip_version,
    validate_surge_parameters,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import (
    Node,
    Protocol,
    ShadowTLSSettings,
    SourcePassthroughNode,
    SSHNode,
    SurgePolicyOptions,
    TailscaleNode,
    VlessNode,
    WireguardNode,
    WireguardPeer,
)
from subio_v2.core.records import NodeRecord
from subio_v2.adapters.source_credentials import restrict_source_credentials
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult

_PREDEFINED_BUILTIN_NAMES = SURGE_RESERVED_POLICY_NAMES
_NAMED_SECTION_KINDS = {"wireguard", "tailscale"}
_NAMED_SECTION_RE = re.compile(r"^\[([^\]\s]+)\s+([^\]]+)\]$")
_SOURCE_KINDS = {"unknown", "local", "remote"}


class SurgeParser:
    def __init__(
        self,
        *,
        source_kind: str = "unknown",
        allow_unsafe_external: bool = False,
        target_version: str = DEFAULT_SURGE_TARGET,
    ):
        if source_kind not in _SOURCE_KINDS:
            raise ValueError(f"Invalid Surge source kind: {source_kind}")
        if not isinstance(allow_unsafe_external, bool):
            raise TypeError("allow_unsafe_external must be a boolean")
        if target_version != DEFAULT_SURGE_TARGET:
            raise ValueError("Only the latest Surge target is currently supported")
        self.source_kind = source_kind
        self.allow_unsafe_external = allow_unsafe_external
        self.target_version = target_version

    def parse_result(self, content: Any) -> ParseResult:
        if not isinstance(content, str):
            raise ValueError("Invalid content type for SurgeParser")

        lines = content.splitlines()
        named_sections = self._collect_named_sections(lines)
        keystore: dict[str, SurgeKeystoreEntry] = {}
        keystore_errors: dict[str, str] = {}
        nodes: list[Node] = []
        issues: list[ConversionIssue] = []
        in_proxy_section = False

        def retain_node(node: Node, order: int) -> None:
            self._bind_referenced_keystore(node, keystore, keystore_errors)
            self._set_policy_order(node, order)
            node.source_context = DialectContext("surge", "text")
            nodes.append(node)

        # Bare proxy lists are supported, but entries inside any named section must
        # only be interpreted according to that section.
        has_sections = any(
            line.strip().startswith("[") and line.strip().endswith("]")
            for line in lines
        )

        # First pass: collect Keystore entries
        in_keystore = False
        for index, raw_line in enumerate(lines):
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            if line.lower().startswith("[keystore]"):
                in_keystore = True
                continue
            elif line.startswith("[") and line.endswith("]"):
                in_keystore = False
                continue
            elif in_keystore and "=" in line:
                # Parse Keystore entries: key_id = type = openssh-private-key, base64 = ...
                key_id, key_config = line.split("=", 1)
                key_id = key_id.strip()
                try:
                    parameters = parse_parameter_list(key_config)
                    keystore[key_id] = SurgeKeystoreEntry(
                        values=parameters.last_values,
                        tokens=parameters,
                    )
                    keystore_errors.pop(key_id, None)
                except (TypeError, ValueError) as exc:
                    keystore_errors[key_id] = f"line {index}: {exc}"

        # Second pass: parse proxy nodes
        for index, raw_line in enumerate(lines):
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue

            if line.lower() == "[proxy]":
                in_proxy_section = True
                continue
            elif line.startswith("[") and line.endswith("]"):
                in_proxy_section = False
                continue

            # If we are in proxy section or if the file has no sections (just a list of nodes), parse.
            if in_proxy_section or (not has_sections and "=" in line):
                def add_issue(
                    message: str,
                    code: str,
                    *,
                    node_name: str | None = None,
                    proto: str | None = None,
                    severity: IssueSeverity = IssueSeverity.ERROR,
                    field: str | None = None,
                    stage: str = "parse",
                ) -> None:
                    issues.append(
                        ConversionIssue(
                            severity=severity,
                            node=node_name,
                            protocol=proto,
                            source=None,
                            target=None,
                            field=field or f"lines[{index}]",
                            message=message,
                            stage=stage,
                            code=code,
                        )
                    )

                try:
                    record = parse_proxy_line(line)
                except (TypeError, ValueError) as exc:
                    name, protocol = self._line_identity(line)
                    add_issue(
                        f"Failed to parse Surge proxy syntax: {exc}",
                        "parse.syntax",
                        node_name=name,
                        proto=protocol,
                    )
                    continue
                name, protocol = record.name, record.type.lower()
                if name.upper() in _PREDEFINED_BUILTIN_NAMES:
                    if name.upper() == "DIRECT":
                        add_issue(
                            "Surge ignores attempts to redefine DIRECT",
                            "parse.ignored-built-in-redefinition",
                            node_name=name,
                            proto=protocol,
                            severity=IssueSeverity.INFO,
                        )
                    else:
                        add_issue(
                            f"Surge built-in policy name '{name}' cannot be redefined",
                            "parse.invalid-built-in-redefinition",
                            node_name=name,
                            proto=protocol,
                        )
                    continue
                codec = get_surge_codec(protocol)
                if (
                    codec
                    and record.parameters.get("udp-relay") is not None
                    and codec.udp_behavior != SurgeUdpBehavior.EXPLICIT
                ):
                    message = (
                        f"Surge {protocol} does not support udp-relay"
                        if codec.udp_behavior == SurgeUdpBehavior.UNSUPPORTED
                        else f"Surge {protocol} uses implicit UDP behavior and does not accept udp-relay"
                    )
                    add_issue(message, "parse.protocol-parameter", node_name=name, proto=protocol)
                    continue
                if protocol != "external":
                    try:
                        validate_surge_parameters(record.parameters.last_values, protocol)
                    except (TypeError, ValueError) as exc:
                        add_issue(
                            f"Invalid Surge policy parameter: {exc}",
                            "parse.protocol-parameter",
                            node_name=name,
                            proto=protocol,
                            field=getattr(exc, "field", f"lines[{index}]"),
                        )
                        continue
                if protocol == "wireguard":
                    try:
                        retain_node(self._parse_wireguard(record, named_sections), index)
                    except (TypeError, ValueError) as exc:
                        add_issue(
                            f"Failed to parse Surge WireGuard resource: {exc}",
                            "parse.resource",
                            node_name=name,
                            proto=protocol,
                        )
                    continue
                if protocol == "tailscale":
                    try:
                        retain_node(self._parse_tailscale(record, named_sections), index)
                    except (TypeError, ValueError) as exc:
                        add_issue(
                            f"Failed to parse Surge Tailscale resource: {exc}",
                            "parse.resource",
                            node_name=name,
                            proto=protocol,
                        )
                    continue
                if protocol in {"masque", "trust-tunnel"}:
                    try:
                        node = self._apply_common_options(codec.parser(record), record, protocol)
                        retain_node(node, index)
                    except (TypeError, ValueError) as exc:
                        add_issue(
                            f"Failed to parse Surge {protocol} node: {exc}",
                            "parse.protocol",
                            node_name=name,
                            proto=protocol,
                        )
                    continue
                if protocol == "external":
                    allowed = self.source_kind == "local" or (
                        self.source_kind == "remote" and self.allow_unsafe_external
                    )
                    if not allowed:
                        message = (
                            "Remote External policy was ignored because allow_unsafe_external is disabled"
                            if self.source_kind == "remote"
                            else f"External policy was ignored because source kind '{self.source_kind}' is not trusted"
                        )
                        add_issue(
                            message,
                            "security.remote-external-blocked",
                            node_name=name,
                            proto=protocol,
                            severity=IssueSeverity.WARNING,
                            stage="security",
                        )
                        continue
                    try:
                        validate_surge_parameters(record.parameters.last_values, protocol)
                    except (TypeError, ValueError) as exc:
                        add_issue(
                            f"Invalid Surge policy parameter: {exc}",
                            "parse.protocol-parameter",
                            node_name=name,
                            proto=protocol,
                        )
                        continue
                    retain_node(self._parse_external(record), index)
                    continue
                if protocol in SURGE_BUILTIN_ALIAS_TYPES:
                    try:
                        retain_node(self._parse_builtin_alias(record), index)
                    except (TypeError, ValueError) as exc:
                        add_issue(
                            f"Failed to parse Surge alias: {exc}",
                            "parse.line",
                            node_name=name,
                            proto=protocol,
                        )
                    continue
                try:
                    node = self._parse_record(record)
                    if node:
                        if isinstance(node, VlessNode):
                            node_issues = validate_surge_node(node)
                            if node.tls.reality_opts is not None:
                                for key, field in (
                                    ("skip-cert-verify", "tls.skip_cert_verify"),
                                    ("server-cert-fingerprint-sha256", "tls.certificate_sha256"),
                                    ("server-cert-verify-name", "tls.verify_name"),
                                ):
                                    if record.parameters.get(key) is not None:
                                        add_issue(
                                            "Surge ignores this certificate setting with REALITY; it was omitted",
                                            "parse.normalized-inapplicable-field",
                                            node_name=name,
                                            proto=protocol,
                                            severity=IssueSeverity.WARNING,
                                            field=field,
                                        )
                            for issue in node_issues:
                                add_issue(
                                    issue.message,
                                    "parse.protocol-parameter",
                                    node_name=name,
                                    proto=protocol,
                                    severity=issue.severity,
                                    field=issue.field,
                                )
                            if any(issue.severity == IssueSeverity.ERROR for issue in node_issues):
                                continue
                        retain_node(node, index)
                        continue
                except (TypeError, ValueError) as exc:
                    add_issue(
                        f"Failed to bind Surge node resources: {exc}",
                        "parse.resource",
                        node_name=name,
                        proto=protocol,
                    )
                    continue
                add_issue("Failed to parse Surge proxy line", "parse.line", node_name=name, proto=protocol)

        return restrict_source_credentials(ParseResult(nodes=nodes, issues=issues), self.source_kind)

    @staticmethod
    def _collect_named_sections(
        lines: list[str],
    ) -> dict[tuple[str, str], SurgeNamedSection]:
        sections: dict[tuple[str, str], SurgeNamedSection] = {}
        current: SurgeNamedSection | None = None
        body: list[str] = []

        def finish() -> None:
            nonlocal current, body
            if current is None:
                return
            while body and not body[0].strip():
                body.pop(0)
            while body and not body[-1].strip():
                body.pop()
            current.lines = tuple(body)
            sections[current.key] = current
            current = None
            body = []

        for index, raw_line in enumerate(lines):
            line = raw_line.strip()
            if line.startswith("[") and line.endswith("]"):
                finish()
                match = _NAMED_SECTION_RE.match(line)
                if match and match.group(1).lower() in _NAMED_SECTION_KINDS:
                    current = SurgeNamedSection(
                        kind=match.group(1),
                        name=match.group(2).strip(),
                        order=index,
                    )
                continue
            if current is not None:
                body.append(raw_line)
        finish()
        return sections

    @staticmethod
    def _set_policy_order(node: Node, order: int) -> None:
        node.source_extensions.setdefault("surge", {})["order"] = order

    @staticmethod
    def _bind_referenced_keystore(
        node: Node,
        keystore: dict[str, SurgeKeystoreEntry],
        keystore_errors: dict[str, str],
    ) -> None:
        references: list[str] = []
        if isinstance(node, SSHNode) and node.keystore_id:
            references.append(node.keystore_id)
        tls = getattr(node, "tls", None)
        if tls and tls.client_cert_ref:
            references.append(tls.client_cert_ref)

        attachments = None
        for key_id in dict.fromkeys(references):
            if key_id in keystore_errors:
                raise ValueError(
                    f"referenced Surge Keystore entry '{key_id}' is invalid"
                )
            entry = keystore.get(key_id)
            if entry is None:
                raise ValueError(
                    f"referenced Surge Keystore entry '{key_id}' is missing"
                )
            if attachments is None:
                attachments = get_surge_node_attachments(node)
            attachments.keystore[key_id] = copy.deepcopy(entry)

            if (
                isinstance(node, SSHNode)
                and node.keystore_id == key_id
                and entry.values.get("type") == "openssh-private-key"
                and entry.values.get("base64")
            ):
                try:
                    node.private_key = base64.b64decode(
                        entry.values["base64"], validate=True
                    ).decode("utf-8")
                except (binascii.Error, UnicodeDecodeError) as exc:
                    raise ValueError(
                        f"Surge Keystore entry '{key_id}' has invalid OpenSSH key data"
                    ) from exc

    @staticmethod
    def _section_values(section: SurgeNamedSection) -> dict[str, list[str]]:
        values: dict[str, list[str]] = {}
        for raw_line in section.lines:
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("//"):
                continue
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            values.setdefault(key.strip().lower(), []).append(value.strip())
        return values

    @staticmethod
    def _parse_endpoint(endpoint: str) -> tuple[str, int]:
        endpoint = endpoint.strip()
        if endpoint.startswith("["):
            closing = endpoint.rfind("]:")
            if closing < 0:
                raise ValueError("WireGuard peer endpoint must include a port")
            server = endpoint[1:closing]
            port_value = endpoint[closing + 2 :]
        else:
            if ":" not in endpoint:
                raise ValueError("WireGuard peer endpoint must include a port")
            server, port_value = endpoint.rsplit(":", 1)
        port = int(port_value)
        if not server or not 1 <= port <= 65535:
            raise ValueError("WireGuard peer endpoint is invalid")
        return server, port

    def _parse_wireguard(
        self,
        record: SurgeProxyRecord,
        named_sections: dict[tuple[str, str], SurgeNamedSection],
    ) -> WireguardNode:
        section_name = record.parameters.get("section-name")
        if not section_name:
            raise ValueError("section-name is required")
        section_key = ("wireguard", section_name)
        section = named_sections.get(section_key)
        if section is None:
            raise ValueError(
                f"referenced WireGuard section '{section_name}' is missing"
            )

        values = self._section_values(section)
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
                peer_values = parse_parameter_list(peer[1:-1]).last_values
                missing = [
                    key
                    for key in ("public-key", "allowed-ips", "endpoint")
                    if not peer_values.get(key)
                ]
                if missing:
                    raise ValueError("WireGuard peer is missing " + ", ".join(missing))
                server, port = self._parse_endpoint(peer_values["endpoint"])
                allowed_ips = list(split_comma_separated(peer_values["allowed-ips"]))
                reserved = None
                client_id = peer_values.get("client-id")
                if client_id:
                    reserved = _client_id_bytes(client_id)
                surge_peers.append(peer_values)
                wireguard_peers.append(
                    WireguardPeer(
                        server=server,
                        port=port,
                        public_key=peer_values["public-key"],
                        preshared_key=peer_values.get("preshared-key"),
                        allowed_ips=allowed_ips,
                        reserved=reserved,
                    )
                )

        if not wireguard_peers:
            raise ValueError("at least one peer is required")

        first = wireguard_peers[0]
        dns_servers = [
            server
            for dns_line in values.get("dns-server", [])
            for server in split_comma_separated(dns_line)
        ]
        keepalives = [int(peer["keepalive"]) if peer.get("keepalive") else None for peer in surge_peers]
        keepalive = keepalives[0] if all(value == keepalives[0] for value in keepalives) else None
        node = WireguardNode(
            name=record.name,
            type=Protocol.WIREGUARD,
            server=first.server,
            port=first.port,
            private_key=private_key,
            public_key=(first.public_key if len(wireguard_peers) == 1 else ""),
            preshared_key=(
                first.preshared_key if len(wireguard_peers) == 1 else None
            ),
            interface_ip=self_ip,
            interface_ipv6=self_ipv6,
            allowed_ips=(first.allowed_ips if len(wireguard_peers) == 1 else None),
            reserved=(first.reserved if len(wireguard_peers) == 1 else None),
            mtu=(int(values["mtu"][-1]) if values.get("mtu") else None),
            persistent_keepalive=keepalive,
            peers=(wireguard_peers if len(wireguard_peers) > 1 else None),
            remote_dns_resolve=bool(dns_servers),
            dns_servers=dns_servers or None,
            udp=True,
        )
        node.source_extensions["surge"] = {
            "section_name": section_name,
            "wireguard": {
                "prefer_ipv6": values.get("prefer-ipv6", [None])[-1],
                "peers": surge_peers,
            },
        }
        known_section_keys = {
            "private-key",
            "self-ip",
            "self-ip-v6",
            "dns-server",
            "prefer-ipv6",
            "mtu",
            "peer",
        }
        semantic_fields = [
            f"wireguard.{key}" for key in sorted(set(values) - known_section_keys)
        ]
        known_peer_keys = {
            "public-key", "preshared-key", "allowed-ips", "endpoint", "client-id", "keepalive",
        }
        for index, (source_peer, peer) in enumerate(zip(surge_peers, wireguard_peers)):
            semantic_fields.extend(
                f"wireguard.peers[{index}].{key}"
                for key in sorted(set(source_peer) - known_peer_keys)
            )
            if source_peer.get("client-id") and peer.reserved is None:
                semantic_fields.append(f"wireguard.peers[{index}].client-id")
        if "prefer-ipv6" in values:
            semantic_fields.append("wireguard.prefer-ipv6")
        if len(set(keepalives)) > 1:
            semantic_fields.append("wireguard.peers.keepalive")
        if semantic_fields:
            node.source_extensions["surge"]["semantic_fields"] = semantic_fields
        get_surge_node_attachments(node).named_sections[section_key] = copy.deepcopy(
            section
        )
        return self._apply_common_options(node, record, "wireguard")


    def _parse_tailscale(
        self,
        record: SurgeProxyRecord,
        named_sections: dict[tuple[str, str], SurgeNamedSection],
    ) -> TailscaleNode:
        section_name = record.parameters.get("section-name")
        if not section_name:
            raise ValueError("section-name is required")
        section_key = ("tailscale", section_name)
        section = named_sections.get(section_key)
        if section is None:
            raise ValueError(
                f"referenced Tailscale section '{section_name}' is missing"
            )
        values = self._section_values(section)
        last_values = {key: entries[-1] for key, entries in values.items()}
        auth_key = last_values.get("auth-key") or None
        interactive_login = _parameter_bool(
            last_values, "interactive-login", default=False
        )
        if bool(auth_key) == interactive_login:
            raise ValueError(
                "exactly one of auth-key and interactive-login=true is required"
            )

        mtu = int(last_values["mtu"]) if last_values.get("mtu") else None
        if mtu is not None and not 576 <= mtu <= 1420:
            raise ValueError("mtu must be between 576 and 1420")
        idle_keepalive = (
            int(last_values["idle-keepalive"])
            if last_values.get("idle-keepalive")
            else None
        )
        dns_servers = [
            value
            for entry in values.get("dns-server", [])
            for value in split_comma_separated(entry)
        ]
        node = TailscaleNode(
            name=record.name,
            type=Protocol.TAILSCALE,
            server=None,
            port=None,
            udp=True,
            hostname=last_values.get("hostname"),
            auth_key=auth_key,
            interactive_login=interactive_login,
            control_url=last_values.get("control-url"),
            exit_node=last_values.get("exit-node"),
            derp_only=_parameter_bool(last_values, "derp-only"),
            auto_add_magic_dns_rule=(
                _parameter_bool(last_values, "auto-add-magic-dns-rule")
                if "auto-add-magic-dns-rule" in last_values
                else None
            ),
            idle_keepalive=idle_keepalive,
            prefer_ipv6=_parameter_bool(last_values, "prefer-ipv6"),
            dns_servers=dns_servers or None,
            mtu=mtu,
        )
        extension = node.source_extensions.setdefault("surge", {})
        extension.update(
            {
                "section_name": section_name,
                "interactive_state_reference": interactive_login,
            }
        )
        known_section_keys = {
            "auth-key",
            "interactive-login",
            "control-url",
            "hostname",
            "derp-only",
            "auto-add-magic-dns-rule",
            "exit-node",
            "idle-keepalive",
            "prefer-ipv6",
            "dns-server",
            "mtu",
        }
        unknown_section_keys = sorted(set(values) - known_section_keys)
        if unknown_section_keys:
            extension["semantic_fields"] = unknown_section_keys
        get_surge_node_attachments(node).named_sections[section_key] = copy.deepcopy(
            section
        )
        return self._apply_common_options(node, record, "tailscale")


    @staticmethod
    def _build_surge_options(values: dict[str, str]) -> SurgePolicyOptions:
        def optional_bool(key: str) -> bool | None:
            value = values.get(key)
            return value == "true" if value in {"true", "false"} else None

        def optional_int(key: str) -> int | None:
            value = values.get(key)
            if value is None:
                return None
            try:
                return int(value)
            except ValueError:
                return None

        return SurgePolicyOptions(
            allow_other_interface=optional_bool("allow-other-interface"),
            dns_follow_interface=optional_bool("dns-follow-interface"),
            no_error_alert=optional_bool("no-error-alert"),
            hybrid=values.get("hybrid"),
            tos=values.get("tos"),
            ecn=values.get("ecn"),
            block_quic=values.get("block-quic"),
            test_url=values.get("test-url"),
            test_timeout=optional_int("test-timeout"),
            test_udp=values.get("test-udp"),
        )

    def _parse_external(self, record: SurgeProxyRecord) -> SourcePassthroughNode:
        values = record.parameters.last_values
        return SourcePassthroughNode(
            name=record.name,
            record=NodeRecord(opaque_type="external", opaque_raw=copy.deepcopy(record)),
            server=None,
            port=None,
            udp=values.get("udp-relay") == "true",
            tfo=values.get("tfo") == "true",
            ip_version=parse_surge_ip_version(values.get("ip-version")),
            dialer_proxy=values.get("underlying-proxy"),
            interface_name=values.get("interface"),
            surge_options=self._build_surge_options(values),
        )

    def _parse_record(self, record: SurgeProxyRecord) -> Node | None:
        keyword = record.type.lower()
        codec = get_surge_codec(keyword)
        parser = codec.parser if codec is not None else None
        if parser is None or len(record.positional) < 2:
            return None

        try:
            context = SurgeProtocolParseContext(
                record=record,
                server=record.positional[0],
                port=int(record.positional[1]),
            )
            node = parser(context)
            return (
                self._apply_common_options(node, record, keyword)
                if node is not None
                else None
            )
        except Exception:
            return None

    def _parse_builtin_alias(self, record: SurgeProxyRecord) -> Node:
        if record.positional:
            raise ValueError(
                f"Surge {record.type.lower()} does not accept positional arguments"
            )
        protocol = record.type.lower()
        codec = get_surge_codec(protocol)
        return self._apply_common_options(codec.parser(record), record, protocol)

    @staticmethod
    def _line_identity(line: str) -> tuple[str | None, str | None]:
        try:
            record = parse_proxy_line(line)
        except (TypeError, ValueError):
            if "=" not in line:
                return None, None
            name, config = line.split("=", 1)
            protocol = config.split(",", 1)[0].strip().lower() or None
            return name.strip() or None, protocol
        return record.name, record.type.lower()

    @classmethod
    def _apply_common_options(
        cls, node: Node, record: SurgeProxyRecord, p_type: str
    ) -> Node:
        """Apply shared options after parse_result validates Surge parameters."""
        kv_args = record.parameters.last_values
        node.dialer_proxy = kv_args.get("underlying-proxy")
        node.tfo = kv_args.get("tfo") == "true"
        node.ip_version = parse_surge_ip_version(kv_args.get("ip-version"))
        node.interface_name = kv_args.get("interface")
        node.surge_options = cls._build_surge_options(kv_args)
        shadow_tls_version = kv_args.get("shadow-tls-version")
        node.shadow_tls = ShadowTLSSettings(
            password=kv_args.get("shadow-tls-password"),
            server_name=kv_args.get("shadow-tls-sni"),
            version=(int(shadow_tls_version) if shadow_tls_version is not None else None) or 2,
        )

        consumed = SURGE_COMMON_PARAMETERS | SURGE_PROTOCOL_PARAMETERS.get(
            p_type, frozenset()
        )
        preserved = [
            (parameter.key, parameter.value)
            for parameter in record.parameters
            if parameter.key
            not in SURGE_MULTI_VALUE_PARAMETERS.get(p_type, frozenset())
            and parameter.key not in consumed
        ]
        semantic_fields = [
            key
            for key in (
                "allow-other-interface",
                "dns-follow-interface",
                "no-error-alert",
                "hybrid",
                "tos",
                "ecn",
                "block-quic",
                "test-url",
                "test-timeout",
                "test-udp",
                "server-cert-verify-name",
                "server-cert-fingerprint-sha256",
                "client-cert",
                "shadow-tls-password",
            )
            if key in kv_args
        ]
        if p_type == "anytls" and kv_args.get("reuse") == "false":
            semantic_fields.append("reuse")
        if preserved or semantic_fields:
            extension = node.source_extensions.setdefault("surge", {})
            semantic_fields = list(
                dict.fromkeys([*extension.get("semantic_fields", []), *semantic_fields])
            )
            extension.update(
                {
                    "parameters": preserved,
                    "semantic_fields": semantic_fields,
                }
            )
        return node
