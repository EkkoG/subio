from subio_v2.adapters.checks import TlsMode
from subio_v2.adapters.links.codecs._base import (
    LINK_TLS_FIELDS,
    LinkCodec,
    add_tls_params,
    build_uri,
    format_token_userinfo,
)
from subio_v2.core.nodes import AnyTLSNode, Node, Protocol


def build(node: Node) -> str:
    assert isinstance(node, AnyTLSNode)
    params: dict[str, str] = {}
    add_tls_params(params, node.tls, insecure_key="insecure")
    return build_uri(
        "anytls", node.server, node.port, node.name,
        userinfo=format_token_userinfo(node.password), path="/", params=params,
    )


CODEC = LinkCodec(
    Protocol.ANYTLS,
    frozenset({"dae"}),
    build,
    supported_fields=frozenset({"password"}),
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=LINK_TLS_FIELDS,
)
