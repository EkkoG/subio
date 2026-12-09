from __future__ import annotations

from collections.abc import Callable
from dataclasses import fields, replace
from typing import Any

from subio_v2.adapters.singbox.codecs._fields import (
    _COMMON_KEYS,
    _ROUTING_MARK_MAX,
    SingBoxCodecError,
    _common_kwargs,
    _emit_common,
    _optional_int,
    _optional_string,
    _parse_network,
)
from subio_v2.core.nodes import (
    BaseNode,
    Node,
    Protocol,
    TLSSettings,
    TransportSettings,
)
from subio_v2.core.results import IssueDraft, IssueSeverity

_LIFECYCLE_FIELDS = frozenset(
    {
        "original_name",
        "extra",
        "source_extensions",
        "source_provider",
        "source_context",
    }
)
_ENDPOINT_KEYS = frozenset({"server", "server_port"})
_COMMON_NODE_FIELDS = frozenset(
    {
        "name",
        "type",
        "server",
        "port",
        "udp",
        "tfo",
        "mptcp",
        "dialer_proxy",
        "interface_name",
        "routing_mark",
    }
) | _LIFECYCLE_FIELDS
_MINIMAL_NODE_FIELDS = frozenset({"name", "type"}) | _LIFECYCLE_FIELDS
_ADVANCED_TLS_ATTRS = (
    "client_fingerprint",
    "reality_opts",
    "ech_opts",
    "certificate",
    "private_key",
    "verify_name",
    "certificate_sha256",
    "client_cert_ref",
)


class _SingBoxCodecBase:
    singbox_type: str
    protocol: Protocol
    node_class: type[BaseNode]
    allowed_keys: frozenset[str]
    allowed_node_fields: frozenset[str]
    _issue_target: str = "sing-box"

    @property
    def target_constraints(self) -> dict[str, object]:
        return {}

    def _unsupported_non_default_fields(
        self, node: BaseNode, *, normalize_tcp_method: bool = False
    ) -> list[str]:
        default = self.node_class(name="__singbox_default__")
        unsupported = []
        for item in fields(node):
            if item.name in self.allowed_node_fields:
                continue
            value = getattr(node, item.name)
            if (
                normalize_tcp_method
                and isinstance(value, TransportSettings)
                and value.network_value == "tcp"
                and value.method is None
            ):
                value = replace(value, method="GET")
            if value != getattr(default, item.name):
                unsupported.append(item.name)
        return unsupported

    @staticmethod
    def _check_common_option_types(node: BaseNode, *, include_udp: bool) -> list[str]:
        unsupported: list[str] = []
        if node.routing_mark is not None and (
            type(node.routing_mark) is not int or not 0 <= node.routing_mark <= _ROUTING_MARK_MAX
        ):
            unsupported.append("routing_mark")
        for attr in ("dialer_proxy", "interface_name"):
            value = getattr(node, attr)
            if value is not None and not isinstance(value, str):
                unsupported.append(attr)
        bool_attrs = ("udp", "tfo", "mptcp") if include_udp else ("tfo", "mptcp")
        for attr in bool_attrs:
            if type(getattr(node, attr)) is not bool:
                unsupported.append(attr)
        return unsupported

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
        issues = self.check(node)
        if issues:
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
        self.common_options = common_options
        base_keys = _COMMON_KEYS if common_options else frozenset({"type", "tag"})
        self.allowed_keys = base_keys | protocol_keys
        if endpoint:
            self.allowed_keys |= _ENDPOINT_KEYS
        base_node_fields = _COMMON_NODE_FIELDS if common_options else _MINIMAL_NODE_FIELDS
        self.allowed_node_fields = base_node_fields | allowed_node_fields

    def parse(self, data: dict[str, Any]) -> Node:
        udp = False if self.tcp_only else (_parse_network(data) if self.network else True)
        kwargs = _common_kwargs(data, udp=udp, kind="outbound")
        kwargs["type"] = self.protocol
        if self.endpoint:
            kwargs["server"] = _optional_string(data, "server")
            kwargs["port"] = _optional_int(data, "server_port")
        kwargs.update(self.parse_fields(data))
        return self.node_class(**kwargs)

    def check(self, node: Node) -> list[IssueDraft]:
        if not isinstance(node, self.node_class):
            return [
                IssueDraft(
                    IssueSeverity.ERROR,
                    f"Expected {self.node_class.__name__}, got {type(node).__name__}",
                    "type",
                )
            ]
        unsupported = self._unsupported_non_default_fields(node, normalize_tcp_method=True)
        if self.tcp_only and node.udp:
            unsupported.append("udp")
        if not self.tcp_only and not self.network and not node.udp:
            unsupported.append("udp")
        tls = getattr(node, "tls", None)
        if isinstance(tls, TLSSettings):
            unsupported.extend(f"tls.{name}" for name in _ADVANCED_TLS_ATTRS if getattr(tls, name))
            if self.force_tls and not tls.enabled:
                unsupported.append("tls.enabled")
        if self.common_options:
            unsupported.extend(self._check_common_option_types(node, include_udp=True))
        unsupported.extend(self.check_fields(node))
        return self._build_issues(unsupported)

    def encode(self, node: Node) -> dict[str, Any]:
        out = self._require_valid_node(node)
        if self.endpoint:
            out["server"] = node.server
            out["server_port"] = node.port
        if self.common_options:
            _emit_common(out, node)
        if self.network and not node.udp:
            out["network"] = "tcp"
        self.emit_fields(out, node)
        return out


class SingBoxEndpointCodec(_SingBoxCodecBase):
    expected_udp: bool
    _issue_target = "sing-box endpoint"

    def check(self, node: Node) -> list[IssueDraft]:
        if not isinstance(node, self.node_class):
            return [
                IssueDraft(
                    IssueSeverity.ERROR,
                    f"Expected {self.node_class.__name__}, got {type(node).__name__}",
                    "type",
                )
            ]
        unsupported = self._unsupported_non_default_fields(node)
        if not isinstance(node.name, str) or not node.name:
            unsupported.append("name")
        unsupported.extend(self._check_common_option_types(node, include_udp=False))
        if node.udp is not self.expected_udp:
            unsupported.append("udp")
        unsupported.extend(self._check_protocol(node))
        return self._build_issues(unsupported)

    def _check_protocol(self, node: Node) -> list[str]:
        return []

    def encode(self, node: Node) -> dict[str, Any]:
        out = self._require_valid_node(node)
        _emit_common(out, node)
        self._emit_protocol(out, node)
        return out

    def _emit_protocol(self, out: dict[str, Any], node: Node) -> None:
        raise NotImplementedError
