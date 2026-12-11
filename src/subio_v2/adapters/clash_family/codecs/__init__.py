from __future__ import annotations

from collections.abc import Iterable

from subio_v2.adapters.clash_family.codecs import (
    anytls,
    direct,
    dns,
    easytier,
    gost_relay,
    http,
    hysteria,
    hysteria2,
    juicity,
    masque,
    mieru,
    openvpn,
    reject,
    rematch,
    shadowquic,
    shadowsocks,
    shadowsocksr,
    snell,
    socks5,
    ssh,
    sudoku,
    tailscale,
    trojan,
    trusttunnel,
    tuic,
    vless,
    vmess,
    wireguard,
    zerotier,
)
from subio_v2.adapters.clash_family.codecs._base import (
    ClashProtocolCodec,
)
from subio_v2.core.nodes import Protocol
from subio_v2.protocols import get_definition

__all__ = [
    "all",
    "by_clash_type",
    "get",
    "protocol_codecs_for",
    "register",
]

_CODECS: tuple[ClashProtocolCodec, ...] = (
    anytls.CODEC,
    direct.CODEC,
    dns.CODEC,
    easytier.CODEC,
    gost_relay.CODEC,
    http.CODEC,
    hysteria.CODEC,
    hysteria2.CODEC,
    juicity.CODEC,
    masque.CODEC,
    mieru.CODEC,
    openvpn.CODEC,
    reject.CODEC,
    rematch.CODEC,
    shadowquic.CODEC,
    shadowsocks.CODEC,
    shadowsocksr.CODEC,
    snell.CODEC,
    socks5.CODEC,
    ssh.CODEC,
    sudoku.CODEC,
    tailscale.CODEC,
    trojan.CODEC,
    trusttunnel.CODEC,
    tuic.CODEC,
    vless.CODEC,
    vmess.CODEC,
    wireguard.CODEC,
    zerotier.CODEC,
)

_registry: dict[Protocol, ClashProtocolCodec] = {}
_clash_type_index: dict[str, ClashProtocolCodec] = {}


def register(codec: ClashProtocolCodec) -> None:
    existing_protocol = _registry.get(codec.protocol)
    if existing_protocol is not None and existing_protocol is not codec:
        raise ValueError(f"Protocol already registered: {codec.protocol.value}")
    existing_type = _clash_type_index.get(codec.clash_type)
    if existing_type is not None and existing_type is not codec:
        raise ValueError(f"Clash type already registered: {codec.clash_type}")
    definition = get_definition(codec.protocol)
    if definition is None:
        raise ValueError(f"Protocol has no definition: {codec.protocol!r}")
    if codec.spec is not None and codec.spec is not definition:
        raise ValueError(f"Protocol definition does not match: {codec.protocol!r}")
    _registry[codec.protocol] = codec
    _clash_type_index[codec.clash_type] = codec


for _codec in _CODECS:
    register(_codec)


def get(protocol: Protocol) -> ClashProtocolCodec | None:
    return _registry.get(protocol)


def protocol_codecs_for(target: str) -> dict[Protocol, ClashProtocolCodec]:
    return {
        protocol: codec
        for protocol, codec in _registry.items()
        if codec.supports_dialect(target)
    }


def by_clash_type(clash_type: str) -> ClashProtocolCodec | None:
    return _clash_type_index.get(clash_type)


def all() -> Iterable[ClashProtocolCodec]:
    return _registry.values()
