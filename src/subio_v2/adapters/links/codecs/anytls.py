from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    add_tls_params,
    build_uri,
    format_token_userinfo,
)
from subio_v2.core.nodes import AnyTLSNode, Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


def build(node: Node) -> str:
    assert isinstance(node, AnyTLSNode)
    params: dict[str, str] = {}
    add_tls_params(params, node.tls, insecure_key="insecure")
    return build_uri(
        "anytls", node.server, node.port, node.name,
        userinfo=format_token_userinfo(node.password), path="/", params=params,
    )


def check(node: Node, _proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, AnyTLSNode)
    issues = [
        IssueDraft(
            IssueSeverity.ERROR, f"AnyTLS session field cannot be represented by {platform}",
            attr, code="conversion.unsupported-platform-field",
        )
        for attr in ("min_idle_session", "idle_session_timeout", "idle_session_check_interval")
        if getattr(node, attr) is not None
    ]
    if not node.reuse:
        issues.append(IssueDraft(IssueSeverity.ERROR, f"AnyTLS reuse=false cannot be represented by {platform}", "reuse"))
    return issues


CODEC = LinkCodec(Protocol.ANYTLS, frozenset({"dae"}), build, check=check)
