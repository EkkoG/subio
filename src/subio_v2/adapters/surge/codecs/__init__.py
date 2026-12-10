from subio_v2.adapters.surge.codecs import (
    anytls,
    direct,
    http,
    hysteria2,
    masque,
    reject,
    shadowsocks,
    snell,
    socks5,
    ssh,
    tailscale,
    trojan,
    trusttunnel,
    tuic,
    vless,
    vmess,
    wireguard,
)
from subio_v2.adapters.surge.codecs._base import (
    DEFAULT_SURGE_TARGET as DEFAULT_SURGE_TARGET,
    SurgeCodecSpec as SurgeCodecSpec,
    SurgeUdpBehavior as SurgeUdpBehavior,
)
from subio_v2.core.nodes import Protocol

SURGE_CODEC_SPECS = (
    *shadowsocks.CODECS,
    *vmess.CODECS,
    *vless.CODECS,
    *trojan.CODECS,
    *socks5.CODECS,
    *http.CODECS,
    *anytls.CODECS,
    *ssh.CODECS,
    *snell.CODECS,
    *tuic.CODECS,
    *hysteria2.CODECS,
    *wireguard.CODECS,
    *tailscale.CODECS,
    *masque.CODECS,
    *trusttunnel.CODECS,
    *direct.CODECS,
    *reject.CODECS,
)

SURGE_CODEC_BY_KEYWORD = {spec.keyword: spec for spec in SURGE_CODEC_SPECS}
if len(SURGE_CODEC_BY_KEYWORD) != len(SURGE_CODEC_SPECS):
    raise RuntimeError("Duplicate Surge codec keyword")

SURGE_PROTOCOL_CODECS: dict[Protocol, SurgeCodecSpec] = {}
for _spec_item in SURGE_CODEC_SPECS:
    SURGE_PROTOCOL_CODECS.setdefault(_spec_item.protocol, _spec_item)


def get_surge_codec(keyword: str) -> SurgeCodecSpec | None:
    return SURGE_CODEC_BY_KEYWORD.get(keyword.lower())
