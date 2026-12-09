from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from subio_v2.adapters.singbox.codecs import (
    anytls, direct, http, hysteria, hysteria2, naive, openconnect, openvpn,
    reject, shadowsocks, shadowtls, snell, socks5, ssh, tailscale, trojan,
    tuic, vless, vmess, wireguard,
)
from subio_v2.adapters.singbox.codecs._fields import SingBoxCodecError
from subio_v2.core.nodes import Node

_OUTBOUND_CODECS = (
    anytls.CODEC, reject.CODEC, direct.CODEC, http.CODEC, hysteria.CODEC,
    hysteria2.CODEC, naive.CODEC, shadowsocks.CODEC, shadowtls.CODEC, snell.CODEC,
    socks5.CODEC, ssh.CODEC, trojan.CODEC, tuic.CODEC, vless.CODEC, vmess.CODEC,
)
_ENDPOINT_CODECS = (openconnect.CODEC, openvpn.CODEC, wireguard.CODEC, tailscale.CODEC)

SINGBOX_OUTBOUND_CODECS = {c.protocol: c for c in _OUTBOUND_CODECS}
SINGBOX_OUTBOUND_CODECS_BY_TYPE = {c.singbox_type: c for c in _OUTBOUND_CODECS}
SINGBOX_ENDPOINT_CODECS = {c.protocol: c for c in _ENDPOINT_CODECS}
SINGBOX_ENDPOINT_CODECS_BY_TYPE = {c.singbox_type: c for c in _ENDPOINT_CODECS}


def _encode(codecs: Mapping, node: Node, suffix: str) -> dict[str, Any]:
    if (codec := codecs.get(node.type)) is None:
        raise SingBoxCodecError("type", f"Protocol '{node.type.value}' is not supported {suffix}", "conversion.unsupported-protocol")
    return codec.encode(node)


def encode_outbound(node: Node) -> dict[str, Any]:
    return _encode(SINGBOX_OUTBOUND_CODECS, node, "by sing-box")


def encode_endpoint(node: Node) -> dict[str, Any]:
    return _encode(SINGBOX_ENDPOINT_CODECS, node, "as a sing-box endpoint")
