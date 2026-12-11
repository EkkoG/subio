from __future__ import annotations

import re
from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxOutboundCodec
from subio_v2.adapters.singbox.codecs._fields import (
    SingBoxCodecError,
    _emit_tls,
    _encode_server_ports,
    _is_uint32,
    _keys,
    _optional_int,
    _optional_string,
    _parse_duration_seconds,
    _parse_server_ports,
    _parse_tls,
)
from subio_v2.core.nodes import HysteriaNode, Node, Protocol


def _valid_bandwidth(value: object) -> bool:
    if not isinstance(value, str):
        return False
    match = re.fullmatch(r"([0-9]+)\s*(bps|Bps|Kbps|KBps|Mbps|MBps|Gbps|GBps|Tbps|TBps)", value)
    return match is not None and any(digit != "0" for digit in match[1])


def _check_hysteria(node: Node) -> list[str]:
    assert isinstance(node, HysteriaNode)
    unsupported = []
    for attr, speed in (("up", "up_speed"), ("down", "down_speed")):
        value, mbps = getattr(node, attr), getattr(node, speed)
        if value is not None and not _valid_bandwidth(value):
            unsupported.append(attr)
        if mbps is not None and (type(mbps) is not int or mbps <= 0):
            unsupported.append(speed)
        if value is None and mbps is None:
            unsupported.append(attr)
    if node.ports is not None and _encode_server_ports(node.ports) is None:
        unsupported.append("ports")
    if node.hop_interval is not None and (node.hop_interval <= 0 or not _is_uint32(node.hop_interval)):
        unsupported.append("hop_interval")
    return unsupported


def _parse_hysteria(data: dict[str, Any]) -> dict[str, Any]:
    fields = {
        "up": _optional_string(data, "up"),
        "down": _optional_string(data, "down"),
        "up_speed": _optional_int(data, "up_mbps"),
        "down_speed": _optional_int(data, "down_mbps"),
        "auth": _optional_string(data, "auth"),
        "auth_str": _optional_string(data, "auth_str"),
        "obfs": _optional_string(data, "obfs"),
        "ports": _parse_server_ports(data),
        "hop_interval": _parse_duration_seconds(data, "hop_interval"),
        "tls": _parse_tls(data.get("tls"), force_enabled=True),
    }
    invalid = _check_hysteria(HysteriaNode(name="__bandwidth__", **fields))
    if invalid:
        raise SingBoxCodecError(invalid[0], "Hysteria requires positive up and down bandwidth", "parse.singbox.invalid-field")
    return fields


def _emit_hysteria(out: dict[str, Any], node: Node) -> None:
    assert isinstance(node, HysteriaNode)
    if node.ports is not None:
        encoded_ports = _encode_server_ports(node.ports)
        if encoded_ports:
            out["server_ports"] = encoded_ports
    if node.hop_interval is not None:
        out["hop_interval"] = f"{node.hop_interval}s"
    for attr, key in (("up", "up"), ("down", "down"),
                      ("up_speed", "up_mbps"), ("down_speed", "down_mbps")):
        value = getattr(node, attr)
        if value is not None:
            out[key] = value
    if node.auth:
        out["auth"] = node.auth
    if node.auth_str:
        out["auth_str"] = node.auth_str
    if node.obfs:
        out["obfs"] = node.obfs
    out["tls"] = _emit_tls(node.tls)


CODEC = SingBoxOutboundCodec(
    "hysteria",
    Protocol.HYSTERIA,
    HysteriaNode,
    _keys("auth", "auth_str", "obfs", "server_ports", "hop_interval", "network", "tls", "up", "down", "up_mbps", "down_mbps"),
    _keys("auth", "auth_str", "obfs", "ports", "hop_interval", "tls", "up", "down", "up_speed", "down_speed"),
    parse_fields=_parse_hysteria,
    emit_fields=_emit_hysteria,
    check_fields=_check_hysteria,
    network=True,
    force_tls=True,
)
