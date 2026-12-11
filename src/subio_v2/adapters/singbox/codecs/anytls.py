from __future__ import annotations

from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxOutboundCodec
from subio_v2.adapters.singbox.codecs._fields import (
    _emit_password_tls,
    _is_uint32,
    _keys,
    _optional_uint32,
    _parse_duration_seconds,
    _parse_password_tls,
)
from subio_v2.core.nodes import AnyTLSNode, Node, Protocol


def _parse_anytls(data: dict[str, Any]) -> dict[str, Any]:
    return {
        **_parse_password_tls(data, force_tls=True, utls_supported=True),
        "idle_session_check_interval": _parse_duration_seconds(data, "idle_session_check_interval", allow_zero=True),
        "idle_session_timeout": _parse_duration_seconds(data, "idle_session_timeout", allow_zero=True),
        "min_idle_session": _optional_uint32(data, "min_idle_session", "Sing-box AnyTLS min_idle_session"),
    }


def _emit_anytls(out: dict[str, Any], node: Node) -> None:
    assert isinstance(node, AnyTLSNode)
    _emit_password_tls(out, node)
    if node.idle_session_check_interval is not None:
        out["idle_session_check_interval"] = f"{node.idle_session_check_interval}s"
    if node.idle_session_timeout is not None:
        out["idle_session_timeout"] = f"{node.idle_session_timeout}s"
    if node.min_idle_session is not None:
        out["min_idle_session"] = node.min_idle_session


def _check_anytls(node: Node) -> list[str]:
    assert isinstance(node, AnyTLSNode)
    bad = []
    for attr in ("idle_session_check_interval", "idle_session_timeout", "min_idle_session"):
        val = getattr(node, attr)
        if val is not None and not _is_uint32(val):
            bad.append(attr)
    return bad


CODEC = SingBoxOutboundCodec(
    "anytls", Protocol.ANYTLS, AnyTLSNode,
    _keys("password", "idle_session_check_interval", "idle_session_timeout", "min_idle_session", "tls"),
    _keys("password", "idle_session_check_interval", "idle_session_timeout", "min_idle_session", "tls"),
    parse_fields=_parse_anytls, emit_fields=_emit_anytls, check_fields=_check_anytls,
    force_tls=True, utls_supported=True,
)
