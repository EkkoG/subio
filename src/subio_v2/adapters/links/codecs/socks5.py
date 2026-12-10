from subio_v2.adapters.links.codecs._base import LinkCodec, build_uri, format_userinfo
from subio_v2.core.nodes import Node, Protocol, Socks5Node


def build(node: Node) -> str:
    assert isinstance(node, Socks5Node)
    return build_uri(
        "socks5", node.server, node.port, node.name,
        userinfo=format_userinfo(node.username, node.password),
    )


CODEC = LinkCodec(
    Protocol.SOCKS5,
    frozenset({"dae", "v2rayn"}),
    build,
    supported_fields=frozenset({"username", "password"}),
)
