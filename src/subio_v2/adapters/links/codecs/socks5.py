from subio_v2.adapters.links.codecs._base import LinkCodec, build_uri, format_userinfo
from subio_v2.core.nodes import Node, Protocol, Socks5Node
from subio_v2.core.results import IssueDraft, IssueSeverity


def build(node: Node) -> str | None:
    assert isinstance(node, Socks5Node)
    if node.tls.enabled:
        return None
    return build_uri(
        "socks5", node.server, node.port, node.name,
        userinfo=format_userinfo(node.username, node.password),
    )


def check(node: Node, _proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, Socks5Node)
    if node.tls and node.tls.enabled:
        return [IssueDraft(IssueSeverity.ERROR, f"SOCKS5 TLS is not supported by {platform}", "tls")]
    return []


CODEC = LinkCodec(Protocol.SOCKS5, frozenset({"dae", "v2rayn"}), build, check=check)
