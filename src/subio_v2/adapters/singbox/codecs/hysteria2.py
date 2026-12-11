from __future__ import annotations

import re
from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxOutboundCodec
from subio_v2.adapters.singbox.codecs._fields import (
    SingBoxCodecError,
    _emit_password_tls,
    _encode_server_ports,
    _is_uint32,
    _keys,
    _optional_enum_string,
    _optional_int,
    _optional_string,
    _parse_duration_seconds,
    _parse_password_tls,
    _parse_server_ports,
    _prefix_codec_errors,
    _reject_unknown_keys,
)
from subio_v2.core.nodes import Hysteria2Node, Node, Protocol

_HY2_OBFS_TYPES = frozenset({"salamander", "gecko"})
_MBPS_RE = re.compile(r"^\s*([0-9]+)\s*(?:Mbps)?\s*$", re.IGNORECASE)


def _extract_mbps(raw: str | None) -> int | None:
    if raw is None:
        return None
    match = _MBPS_RE.fullmatch(raw)
    if match is None:
        return None
    val = int(match[1])
    return val if 0 < val <= 4_294_967_295 else None


def _parse_hy2(data: dict[str, Any]) -> dict[str, Any]:
    obfs_type: str | None = None
    obfs_pw: str | None = None
    if (obfs := data.get("obfs")) is not None:
        if not isinstance(obfs, dict):
            raise SingBoxCodecError("obfs", "Sing-box Hysteria2 obfs must be an object", "parse.singbox.invalid-field")
        _reject_unknown_keys(obfs, frozenset({"type", "password"}), prefix="obfs", label="Sing-box Hysteria2 obfs")
        with _prefix_codec_errors("obfs"):
            obfs_type = _optional_enum_string(obfs, "type", _HY2_OBFS_TYPES)
            obfs_pw = _optional_string(obfs, "password")
        if obfs_type and not obfs_pw:
            raise SingBoxCodecError("obfs.password", "Sing-box Hysteria2 obfs requires password", "parse.singbox.invalid-field")
    up_mbps = _optional_int(data, "up_mbps")
    down_mbps = _optional_int(data, "down_mbps")
    if up_mbps is not None and (up_mbps <= 0 or not _is_uint32(up_mbps)):
        raise SingBoxCodecError("up_mbps", "Sing-box Hysteria2 up_mbps must be a positive integer", "parse.singbox.invalid-field")
    if down_mbps is not None and (down_mbps <= 0 or not _is_uint32(down_mbps)):
        raise SingBoxCodecError("down_mbps", "Sing-box Hysteria2 down_mbps must be a positive integer", "parse.singbox.invalid-field")
    return {
        **_parse_password_tls(data, force_tls=True),
        "obfs": obfs_type,
        "obfs_password": obfs_pw,
        "up": f"{up_mbps} Mbps" if up_mbps is not None else None,
        "down": f"{down_mbps} Mbps" if down_mbps is not None else None,
        "ports": _parse_server_ports(data),
        "hop_interval": _parse_duration_seconds(data, "hop_interval"),
    }


def _check_hy2(node: Node) -> list[str]:
    assert isinstance(node, Hysteria2Node)
    bad = []
    if node.obfs is not None and node.obfs not in _HY2_OBFS_TYPES:
        bad.append("obfs")
    if node.obfs_password and not node.obfs:
        bad.append("obfs_password")
    if node.up is not None and _extract_mbps(node.up) is None:
        bad.append("up")
    if node.down is not None and _extract_mbps(node.down) is None:
        bad.append("down")
    if node.ports is not None and _encode_server_ports(node.ports) is None:
        bad.append("ports")
    if node.hop_interval is not None and (node.hop_interval <= 0 or not _is_uint32(node.hop_interval)):
        bad.append("hop_interval")
    return bad


def _emit_hy2(out: dict[str, Any], node: Node) -> None:
    assert isinstance(node, Hysteria2Node)
    _emit_password_tls(out, node)
    if node.ports is not None:
        encoded_ports = _encode_server_ports(node.ports)
        if encoded_ports:
            out["server_ports"] = encoded_ports
    if node.hop_interval is not None:
        out["hop_interval"] = f"{node.hop_interval}s"
    if (up_mbps := _extract_mbps(node.up)) is not None:
        out["up_mbps"] = up_mbps
    if (down_mbps := _extract_mbps(node.down)) is not None:
        out["down_mbps"] = down_mbps
    if node.obfs and node.obfs_password:
        out["obfs"] = {"type": node.obfs, "password": node.obfs_password}


CODEC = SingBoxOutboundCodec(
    "hysteria2", Protocol.HYSTERIA2, Hysteria2Node,
    _keys("password", "server_ports", "hop_interval", "up_mbps", "down_mbps", "obfs", "network", "tls"),
    _keys("password", "ports", "hop_interval", "up", "down", "obfs", "obfs_password", "tls"),
    parse_fields=_parse_hy2, emit_fields=_emit_hy2, check_fields=_check_hy2,
    network=True, force_tls=True,
)
