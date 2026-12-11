from __future__ import annotations

from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxOutboundCodec
from subio_v2.adapters.singbox.codecs._fields import (
    SingBoxCodecError,
    _emit_optional_tls,
    _emit_user_pass,
    _keys,
    _optional_string,
    _parse_http_headers,
    _parse_tls,
)
from subio_v2.core.nodes import HttpNode, HttpVariant, Node, Protocol


def _parse_http(data: dict[str, Any]) -> dict[str, Any]:
    raw_headers = _parse_http_headers(data.get("headers"), "headers")
    headers: dict[str, str] | None = None
    if raw_headers is not None:
        headers = {}
        for k, v in raw_headers.items():
            if isinstance(v, list):
                raise SingBoxCodecError(
                    f"headers.{k}",
                    "Sing-box HTTP multi-value headers cannot be represented",
                    "parse.singbox.unsupported-field",
                )
            headers[k] = v
    return {
        "username": _optional_string(data, "username"),
        "password": _optional_string(data, "password"),
        "headers": headers,
        "tls": _parse_tls(data.get("tls"), force_enabled=False, utls_supported=True),
    }


def _emit_http(out: dict[str, Any], node: Node) -> None:
    _emit_user_pass(out, node)
    if node.headers:
        out["headers"] = dict(node.headers)
    _emit_optional_tls(out, node.tls)


CODEC = SingBoxOutboundCodec(
    "http", Protocol.HTTP, HttpNode,
    _keys("username", "password", "headers", "tls"),
    _keys("username", "password", "headers", "tls", "variant"),
    parse_fields=_parse_http, emit_fields=_emit_http,
    check_fields=lambda node: ["variant"] if node.variant == HttpVariant.H2_CONNECT else [],
    tcp_only=True, utls_supported=True,
)
