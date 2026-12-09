from __future__ import annotations

from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxOutboundCodec
from subio_v2.adapters.singbox.codecs._fields import (
    _emit_optional_tls,
    _emit_user_pass,
    _keys,
    _optional_string,
    _parse_tls,
)
from subio_v2.core.nodes import HttpNode, HttpVariant, Node, Protocol


def _parse_http(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "username": _optional_string(data, "username"),
        "password": _optional_string(data, "password"),
        "tls": _parse_tls(data.get("tls"), force_enabled=False),
    }


def _emit_http(out: dict[str, Any], node: Node) -> None:
    _emit_user_pass(out, node)
    _emit_optional_tls(out, node.tls)


CODEC = SingBoxOutboundCodec(
    "http", Protocol.HTTP, HttpNode,
    _keys("username", "password", "tls"), _keys("username", "password", "tls", "variant"),
    parse_fields=_parse_http, emit_fields=_emit_http,
    check_fields=lambda node: ["variant"] if node.variant == HttpVariant.H2_CONNECT else [],
    tcp_only=True,
)
