from subio_v2.adapters.checks import TlsMode, check_tuic_version
from subio_v2.adapters.links.codecs._base import (
    LINK_TLS_FIELDS,
    LinkCodec,
    add_tls_params,
    build_uri,
    format_token_userinfo,
    format_userinfo,
)
from subio_v2.core.nodes import Node, Protocol, TUICNode


def build(node: Node) -> str:
    assert isinstance(node, TUICNode)
    params: dict[str, str] = {}
    add_tls_params(params, node.tls, insecure_key="allow_insecure")
    userinfo = (
        format_userinfo(node.uuid, node.password)
        if node.effective_version == 5
        else format_token_userinfo(node.token)
    )
    return build_uri("tuic", node.server, node.port, node.name, userinfo=userinfo, params=params)


CODEC = LinkCodec(
    Protocol.TUIC,
    frozenset({"dae"}),
    build,
    check=check_tuic_version,
    target_constraints={"dae": {"versions": {5}}},
    supported_fields=frozenset({"token", "password", "uuid", "version"}),
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=LINK_TLS_FIELDS,
)
