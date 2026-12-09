import urllib.parse

from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    add_tls_params,
    build_uri,
    check_no_port_hopping,
)
from subio_v2.core.nodes import Hysteria2Node, Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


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
        userinfo=f"{urllib.parse.quote(node.password, safe='')}@", path="/", params=params,
    )


def check(node: Node, _constraints: dict, _target: str) -> list[IssueDraft]:
    assert isinstance(node, Hysteria2Node)
    issues = check_no_port_hopping(node)
    if node.obfs and not node.obfs_password:
        issues.append(IssueDraft(IssueSeverity.ERROR, "Hysteria2 obfs requires a password", "obfs_password"))
    return issues


CODEC = LinkCodec(
    Protocol.HYSTERIA2, frozenset({"dae"}), build, check=check,
    target_constraints={"dae": {"features": {"obfs"}}},
)
