from __future__ import annotations

from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxOutboundCodec
from subio_v2.adapters.singbox.codecs._fields import (
    _emit_tls,
    _emit_user_pass,
    _is_uint32,
    _keys,
    _optional_bool,
    _optional_string,
    _optional_uint32,
    _parse_tls,
)
from subio_v2.core.nodes import NaiveNode, Node, Protocol


def _parse_naive(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "username": _optional_string(data, "username"),
        "password": _optional_string(data, "password"),
        "quic": _optional_bool(data, "quic", False),
        "insecure_concurrency": _optional_uint32(data, "insecure_concurrency", "Sing-box Naive insecure_concurrency"),
        "tls": _parse_tls(data.get("tls"), force_enabled=True),
    }


def _emit_naive(out: dict[str, Any], node: Node) -> None:
    assert isinstance(node, NaiveNode)
    _emit_user_pass(out, node)
    if node.quic:
        out["quic"] = True
    if node.insecure_concurrency:
        out["insecure_concurrency"] = node.insecure_concurrency
    out["tls"] = _emit_tls(node.tls)


def _check_naive(node: Node) -> list[str]:
    assert isinstance(node, NaiveNode)
    if node.insecure_concurrency is not None and not _is_uint32(node.insecure_concurrency):
        return ["insecure_concurrency"]
    return []


CODEC = SingBoxOutboundCodec(
    "naive", Protocol.NAIVE, NaiveNode,
    _keys("username", "password", "quic", "insecure_concurrency", "tls"),
    _keys("username", "password", "quic", "insecure_concurrency", "tls"),
    parse_fields=_parse_naive, emit_fields=_emit_naive, check_fields=_check_naive,
    tcp_only=True, force_tls=True,
)
