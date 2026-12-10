from subio_v2.adapters.checks import TlsMode, check_hysteria2
from subio_v2.adapters.links.codecs._base import (
    LINK_TLS_FIELDS,
    LinkCodec,
    add_tls_params,
    build_uri,
    format_token_userinfo,
)
from subio_v2.core.nodes import Hysteria2Node, Node, Protocol
from subio_v2.core.results import IssueDraft


def build(node: Node) -> str:
    assert isinstance(node, Hysteria2Node)
    params: dict[str, str] = {}
    add_tls_params(params, node.tls, insecure_key="insecure")
    if node.obfs:
        params["obfs"] = node.obfs
        if node.obfs_password:
            params["obfs-password"] = node.obfs_password
    if node.up:
        params["up"] = node.up
    if node.down:
        params["down"] = node.down
    return build_uri(
        "hysteria2", node.server, node.port, node.name,
        userinfo=format_token_userinfo(node.password), path="/", params=params,
    )


def check(node: Node, constraints: dict, target: str) -> list[IssueDraft]:
    assert isinstance(node, Hysteria2Node)
    return check_hysteria2(node, constraints, target, check_port_hopping=False)


CODEC = LinkCodec(
    Protocol.HYSTERIA2,
    frozenset({"dae"}),
    build,
    check=check,
    target_constraints={"dae": {"features": {"obfs"}}},
    supported_fields=frozenset({"password", "obfs", "obfs_password", "up", "down"}),
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=LINK_TLS_FIELDS,
)
