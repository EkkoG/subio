from __future__ import annotations

from subio_v2.adapters.checks import TlsMode
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import str_param, tls_param
from subio_v2.core.nodes import Protocol

CODECS = tuple(
    _spec(
        kw,
        protocol=Protocol.SOCKS5,
        udp=SurgeUdpBehavior.EXPLICIT,
        resolve_keyword=lambda node: "socks5-tls" if node.tls.enabled else "socks5",
        params=(
            str_param("username", positional_index=0),
            str_param("password", positional_index=1),
            tls_param(mode="keyword", enabled_keywords=("socks5-tls",)),
        ),
        constraints={"features": {"tls"}},
        supported_fields=("username", "password"),
        tls_mode=TlsMode.OPTIONAL,
    )
    for kw in ("socks5", "socks5-tls")
)
