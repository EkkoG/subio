from __future__ import annotations

from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxEndpointCodec
from subio_v2.adapters.singbox.codecs._fields import (
    _COMMON_KEYS,
    _ENDPOINT_COMMON_NODE_FIELDS,
    _ROUTING_MARK_MAX,
    SingBoxCodecError,
    _common_kwargs,
    _optional_enum_string,
    _optional_string,
    _optional_uint32,
    _required_string,
)
from subio_v2.core.nodes import Node, OpenConnectNode, Protocol
from subio_v2.protocols.validators import is_valid_openconnect_server

_OPENCONNECT_FIELDS = frozenset({"server", "flavor", "username", "password", "auth_group", "cookie", "mtu"})
_OPENCONNECT_FLAVORS = frozenset({"anyconnect", "gp", "fortinet", "f5", "pulse", "nc"})


class SingBoxOpenConnectEndpointCodec(SingBoxEndpointCodec):
    singbox_type = "openconnect"
    protocol = Protocol.OPENCONNECT
    node_class = OpenConnectNode
    allowed_keys = _COMMON_KEYS | _OPENCONNECT_FIELDS
    allowed_node_fields = _ENDPOINT_COMMON_NODE_FIELDS | _OPENCONNECT_FIELDS
    expected_udp = True

    def parse(self, data: dict[str, Any]) -> OpenConnectNode:
        server = _required_string(data, "server")
        if not is_valid_openconnect_server(server):
            raise SingBoxCodecError(
                "server",
                "Sing-box OpenConnect server must be an HTTPS URL without user information, query, fragment, or whitespace",
                "parse.singbox.invalid-field",
            )
        return OpenConnectNode(
            **_common_kwargs(data, udp=True, server=server),
            flavor=_optional_enum_string(data, "flavor", _OPENCONNECT_FLAVORS),
            username=_optional_string(data, "username"),
            password=_optional_string(data, "password"),
            auth_group=_optional_string(data, "auth_group"),
            cookie=_optional_string(data, "cookie"),
            mtu=_optional_uint32(data, "mtu", "Sing-box OpenConnect mtu"),
        )

    def _check_protocol(self, node: Node) -> list[str]:
        assert isinstance(node, OpenConnectNode)
        unsupported = []
        if not is_valid_openconnect_server(node.server):
            unsupported.append("server")
        if node.flavor is not None and (not isinstance(node.flavor, str) or node.flavor not in _OPENCONNECT_FLAVORS):
            unsupported.append("flavor")
        for field in ("username", "password", "auth_group", "cookie"):
            if (val := getattr(node, field)) is not None and not isinstance(val, str):
                unsupported.append(field)
        if node.mtu is not None and (type(node.mtu) is not int or not 0 <= node.mtu <= _ROUTING_MARK_MAX):
            unsupported.append("mtu")
        return unsupported

    def _emit_protocol(self, out: dict[str, Any], node: Node) -> None:
        assert isinstance(node, OpenConnectNode)
        out["server"] = node.server
        for field in ("flavor", "username", "password", "auth_group", "cookie", "mtu"):
            if (val := getattr(node, field)) is not None:
                out[field] = val


CODEC = SingBoxOpenConnectEndpointCodec()
