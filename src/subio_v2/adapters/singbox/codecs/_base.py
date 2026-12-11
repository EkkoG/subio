from __future__ import annotations

from collections.abc import Callable
from typing import Any

from subio_v2.adapters.checks import FieldProjection, TlsMode, UdpMode, project_node_fields
from subio_v2.adapters.singbox.codecs._fields import (
    _COMMON_KEYS,
    _ENDPOINT_COMMON_NODE_FIELDS,
    _LIFECYCLE_FIELDS,
    SingBoxCodecError,
    _check_multiplex,
    _check_tls,
    _check_v2ray_transport,
    _common_kwargs,
    _emit_common,
    _emit_multiplex,
    _emit_v2ray_transport,
    _is_uint32,
    _optional_int,
    _optional_string,
    _parse_multiplex,
    _parse_network,
    _parse_v2ray_transport,
)
from subio_v2.core.nodes import BaseNode, Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.core.validation import validate_node
from subio_v2.protocols import get_definition

_ENDPOINT_KEYS = frozenset({"server", "server_port"})
_COMMON_NODE_FIELDS = _ENDPOINT_COMMON_NODE_FIELDS | frozenset({"server", "port"})
_MINIMAL_NODE_FIELDS = frozenset({"name", "type"}) | _LIFECYCLE_FIELDS
_SINGBOX_TLS_FIELDS = frozenset({
    "server_name", "alpn", "skip_cert_verify", "sni_disabled",
    "ech_opts", "certificate", "private_key",
})
_SINGBOX_TRANSPORT_FIELDS = frozenset({
    "path", "host", "headers", "method", "grpc_service_name",
    "max_early_data", "early_data_header_name",
})
_COMMON_POLICY_FIELDS = frozenset({"tfo", "mptcp", "dialer_proxy"})


class _SingBoxCodecBase:
    singbox_type: str
    protocol: Protocol
    node_class: type[BaseNode]
    allowed_keys: frozenset[str]
    allowed_node_fields: frozenset[str]
    projection: FieldProjection
    _issue_target: str = "sing-box"

    @staticmethod
    def _check_common_option_types(node: BaseNode) -> list[str]:
        if node.routing_mark is not None and not _is_uint32(node.routing_mark):
            return ["routing_mark"]
        return []

    def _build_issues(self, unsupported: list[str]) -> list[IssueDraft]:
        return [
            IssueDraft(
                IssueSeverity.ERROR,
                f"Node field cannot be represented by {self._issue_target}: {field}",
                field,
                code="conversion.unsupported-platform-field",
            )
            for field in sorted(set(unsupported))
        ]

    def _require_valid_node(self, node: Node) -> dict[str, Any]:
        if errors := validate_node(node, definition=get_definition(self.protocol)):
            err = errors[0]
            raise SingBoxCodecError(err.field, err.message, "conversion.invalid-value")
        if issues := self.check(node):
            issue = issues[0]
            raise SingBoxCodecError(issue.field or "node", issue.message, issue.code)
        return {"type": self.singbox_type, "tag": node.name}

    def check(self, node: Node) -> list[IssueDraft]:
        raise NotImplementedError


class SingBoxOutboundCodec(_SingBoxCodecBase):
    def __init__(
        self,
        singbox_type: str,
        protocol: Protocol,
        node_class: type[BaseNode],
        protocol_keys: frozenset[str],
        allowed_node_fields: frozenset[str],
        *,
        parse_fields: Callable[[dict[str, Any]], dict[str, Any]],
        emit_fields: Callable[[dict[str, Any], Node], None],
        check_fields: Callable[[Node], list[str]] = lambda node: [],
        endpoint: bool = True,
        network: bool = False,
        tcp_only: bool = False,
        force_tls: bool = False,
        utls_supported: bool = False,
        reality_supported: bool = False,
        supports_transport: bool = False,
        supports_multiplex: bool = False,
        common_options: bool = True,
    ):
        self.parse_fields = parse_fields
        self.emit_fields = emit_fields
        self.check_fields = check_fields
        self.singbox_type = singbox_type
        self.protocol = protocol
        self.node_class = node_class
        self.endpoint = endpoint
        self.network = network
        self.tcp_only = tcp_only
        self.force_tls = force_tls
        self.utls_supported = utls_supported
        self.reality_supported = reality_supported
        self.supports_transport = supports_transport
        self.supports_multiplex = supports_multiplex
        self.common_options = common_options
        extra_keys = (
            (frozenset({"transport"}) if supports_transport else frozenset())
            | (frozenset({"multiplex"}) if supports_multiplex else frozenset())
        )
        extra_node_fields = (
            (frozenset({"transport"}) if supports_transport else frozenset())
            | (frozenset({"smux"}) if supports_multiplex else frozenset())
        )
        base_keys = _COMMON_KEYS if common_options else frozenset({"type", "tag"})
        self.allowed_keys = base_keys | protocol_keys | extra_keys | (_ENDPOINT_KEYS if endpoint else frozenset())
        base_fields = _COMMON_NODE_FIELDS if common_options else _MINIMAL_NODE_FIELDS
        self.allowed_node_fields = base_fields | allowed_node_fields | extra_node_fields
        self.has_tls = "tls" in self.allowed_node_fields
        tls_fields = _SINGBOX_TLS_FIELDS
        if utls_supported:
            tls_fields = tls_fields | frozenset({"client_fingerprint"})
        if reality_supported:
            tls_fields = tls_fields | frozenset({"reality_opts"})
        self.projection = FieldProjection(
            supported_fields=self.allowed_node_fields - {"tls", "transport", "smux", "udp"},
            common_policy_fields=_COMMON_POLICY_FIELDS if common_options else frozenset(),
            udp_mode=UdpMode.FALSE_ONLY if tcp_only else (UdpMode.BOTH if network else UdpMode.TRUE_ONLY),
            tls_mode=(TlsMode.REQUIRED if force_tls else TlsMode.OPTIONAL) if self.has_tls else TlsMode.NONE,
            supported_tls_fields=tls_fields if self.has_tls else frozenset(),
            supports_transport=supports_transport,
            supported_transport_fields=_SINGBOX_TRANSPORT_FIELDS if supports_transport else frozenset(),
            smux_mode="supported" if supports_multiplex else "error",
        )

    def parse(self, data: dict[str, Any]) -> Node:
        udp = False if self.tcp_only else (_parse_network(data) if self.network else True)
        kwargs = _common_kwargs(data, udp=udp, kind="outbound")
        kwargs["type"] = self.protocol
        if self.endpoint:
            kwargs["server"] = _optional_string(data, "server")
            kwargs["port"] = _optional_int(data, "server_port")
        kwargs.update(self.parse_fields(data))
        if self.supports_transport:
            tls_obj = kwargs.get("tls")
            kwargs["transport"] = _parse_v2ray_transport(
                data.get("transport"), tls_enabled=bool(tls_obj and tls_obj.enabled),
            )
        if self.supports_multiplex:
            kwargs["smux"] = _parse_multiplex(data.get("multiplex"))
        return self.node_class(**kwargs)

    def check(self, node: Node) -> list[IssueDraft]:
        issues = project_node_fields(node, self.projection, self._issue_target)
        extra = list(self.check_fields(node))
        if self.has_tls:
            extra.extend(_check_tls(
                node.tls, utls_supported=self.utls_supported, reality_supported=self.reality_supported,
            ))
        if self.supports_transport:
            extra.extend(_check_v2ray_transport(node))
        if self.supports_multiplex:
            extra.extend(_check_multiplex(node.smux))
        if self.common_options:
            extra.extend(self._check_common_option_types(node))
        seen = {issue.field for issue in issues}
        issues.extend(i for i in self._build_issues(extra) if i.field not in seen)
        return issues

    def encode(self, node: Node) -> dict[str, Any]:
        out = self._require_valid_node(node)
        if self.endpoint:
            out["server"], out["server_port"] = node.server, node.port
        if self.common_options:
            _emit_common(out, node)
        if self.network and not node.udp:
            out["network"] = "tcp"
        self.emit_fields(out, node)
        if self.supports_transport:
            _emit_v2ray_transport(out, node.transport)
        if self.supports_multiplex:
            _emit_multiplex(out, node.smux)
        return out


class SingBoxEndpointCodec(_SingBoxCodecBase):
    expected_udp: bool
    _issue_target = "sing-box endpoint"

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        cls.projection = FieldProjection(
            supported_fields=cls.allowed_node_fields - {"udp"},
            common_policy_fields=_COMMON_POLICY_FIELDS,
            udp_mode=UdpMode.TRUE_ONLY if cls.expected_udp else UdpMode.FALSE_ONLY,
        )

    def check(self, node: Node) -> list[IssueDraft]:
        issues = project_node_fields(node, self.projection, self._issue_target)
        extra = [*self._check_common_option_types(node), *self._check_protocol(node)]
        seen = {issue.field for issue in issues}
        issues.extend(i for i in self._build_issues(extra) if i.field not in seen)
        return issues

    def _check_protocol(self, node: Node) -> list[str]:
        return []

    def encode(self, node: Node) -> dict[str, Any]:
        out = self._require_valid_node(node)
        _emit_common(out, node)
        self._emit_protocol(out, node)
        return out

    def _emit_protocol(self, out: dict[str, Any], node: Node) -> None:
        raise NotImplementedError
