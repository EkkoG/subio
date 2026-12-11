from types import MappingProxyType

from subio_v2.core.nodes import Node

from . import (
    anytls,
    http,
    hysteria2,
    juicity,
    naive,
    shadowsocks,
    shadowsocksr,
    socks5,
    trojan,
    tuic,
    vless,
    vmess,
    wireguard,
)
from ._base import LinkCodec

_CODECS = (
    shadowsocks.CODEC,
    shadowsocksr.CODEC,
    vmess.CODEC,
    vless.CODEC,
    trojan.CODEC,
    socks5.CODEC,
    http.CODEC,
    wireguard.CODEC,
    hysteria2.CODEC,
    tuic.CODEC,
    juicity.CODEC,
    anytls.CODEC,
    naive.CODEC,
)

_BY_PROTOCOL = MappingProxyType({codec.protocol: codec for codec in _CODECS})
if len(_BY_PROTOCOL) != len(_CODECS):
    raise RuntimeError("Duplicate link codec protocol")

_BY_SCHEME = MappingProxyType({scheme: codec for codec in _CODECS for scheme in codec.schemes})
if len(_BY_SCHEME) != sum(len(codec.schemes) for codec in _CODECS):
    raise RuntimeError("Duplicate link codec scheme")


def all_codecs() -> tuple[LinkCodec, ...]:
    return _CODECS


def build_url(node: Node, *, target: str | None = None) -> str | None:
    codec = _BY_PROTOCOL.get(node.type)
    if codec is None or (target is not None and target not in codec.targets):
        return None
    return codec.build_for_target(node, target or codec.default_target)


def parse_url(line: str) -> Node | None:
    codec = _BY_SCHEME.get(line.partition("://")[0].lower())
    return codec.parse(line) if codec and codec.parse else None


def input_schemes() -> frozenset[str]:
    return frozenset(_BY_SCHEME)
