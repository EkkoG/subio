from subio_v2.adapters.checks import TlsMode, UdpMode
from subio_v2.adapters.links.codecs._base import LinkCodec, build_uri, format_userinfo
from subio_v2.core.nodes import HttpNode, HttpVariant, Node, Protocol


def build(node: Node) -> str:
    assert isinstance(node, HttpNode)
    return build_uri(
        "https" if node.tls.enabled else "http",
        node.server, node.port, node.name,
        userinfo=format_userinfo(node.username, node.password),
    )


CODEC = LinkCodec(
    Protocol.HTTP,
    frozenset({"dae"}),
    build,
    target_constraints={"dae": {"features": {"tls"}}},
    supported_fields=frozenset({"username", "password"}),
    equivalent_defaults={"variant": frozenset({HttpVariant.AUTO, HttpVariant.HTTP, HttpVariant.HTTPS})},
    udp_mode=UdpMode.BOTH,
    tls_mode=TlsMode.OPTIONAL,
    allow_matching_server_sni=True,
)
