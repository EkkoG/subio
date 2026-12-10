from __future__ import annotations

from subio_v2.adapters.checks import TlsMode
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._shared import SurgeProtocolParseContext, _server_str
from subio_v2.core.nodes import Node, Protocol, Socks5Node


def parse_socks5(context: SurgeProtocolParseContext) -> Node:
    values, positional = context.values, context.positional
    return Socks5Node(
        name=context.record.name, type=Protocol.SOCKS5, server=context.server, port=context.port,
        username=values.get("username") or (positional[0] if positional else None),
        password=values.get("password") or (positional[1] if len(positional) > 1 else None),
        tls=context.build_tls(enabled=context.keyword == "socks5-tls"),
        udp=context.get_bool("udp-relay", False),
    )


def emit_socks5(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, Socks5Node)
    parts = ["socks5-tls" if node.tls.enabled else "socks5", _server_str(node), str(node.port)]
    if node.username:
        parts.append(f"username={node.username}")
    if node.password:
        parts.append(f"password={node.password}")
    return parts


CODECS = tuple(
    _spec(
        kw, protocol=Protocol.SOCKS5, udp=SurgeUdpBehavior.EXPLICIT,
        parser=parse_socks5, emitter=emit_socks5,
        consumed=("username", "password", "udp-relay"), constraints={"features": {"tls"}},
        supported_fields=("username", "password"),
        tls_mode=TlsMode.OPTIONAL,
    )
    for kw in ("socks5", "socks5-tls")
)
