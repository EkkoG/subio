import urllib.parse

from subio_v2.adapters.checks import check_tuic_version
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    add_tls_params,
    build_uri,
    check_no_port_hopping,
    format_userinfo,
)
from subio_v2.core.nodes import Node, Protocol, TUICNode
from subio_v2.core.results import IssueDraft


def build(node: Node) -> str:
    assert isinstance(node, TUICNode)
    params: dict[str, str] = {}
    add_tls_params(params, node.tls, insecure_key="allow_insecure")
    userinfo = (
        format_userinfo(node.uuid, node.password)
        if node.version == 5 or (node.uuid and node.password)
        else f"{urllib.parse.quote(node.token or '', safe='')}@"
    )
    return build_uri("tuic", node.server, node.port, node.name, userinfo=userinfo, params=params)


def check(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, TUICNode)
    return check_no_port_hopping(node) + check_tuic_version(node, proto_caps, platform)


CODEC = LinkCodec(
    Protocol.TUIC, frozenset({"dae"}), build, check=check,
    target_constraints={"dae": {"versions": {5}}},
)
