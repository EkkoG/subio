from subio_v2.adapters.links.codecs._base import LinkCodec, build_uri, format_userinfo
from subio_v2.core.nodes import HttpNode, HttpVariant, Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


def build(node: Node) -> str:
    assert isinstance(node, HttpNode)
    return build_uri(
        "https" if node.tls.enabled else "http",
        node.server, node.port, node.name,
        userinfo=format_userinfo(node.username, node.password),
    )


def check(node: Node, _constraints: dict, target: str) -> list[IssueDraft]:
    assert isinstance(node, HttpNode)
    issues: list[IssueDraft] = []
    if node.variant == HttpVariant.H2_CONNECT:
        issues.append(IssueDraft(IssueSeverity.ERROR, f"HTTP/2 CONNECT is not supported by {target}", "variant"))
    elif node.tls and node.tls.enabled:
        tls = node.tls
        unsupported = [
            label
            for present, label in (
                (bool(tls.server_name and tls.server_name != node.server), "sni"),
                (tls.skip_cert_verify, "skip-cert-verify"),
                (bool(tls.alpn), "alpn"),
                (bool(tls.certificate_sha256), "fingerprint"),
                (bool(tls.client_fingerprint), "client-fingerprint"),
                (bool(tls.verify_name), "name-cert-verify"),
                (bool(tls.reality_opts), "reality-opts"),
                (bool(tls.ech_opts), "ech-opts"),
                (bool(tls.certificate or tls.private_key), "client-certificate"),
            )
            if present
        ]
        if unsupported:
            issues.append(IssueDraft(
                IssueSeverity.ERROR,
                f"HTTP TLS options cannot be represented by {target}: {', '.join(unsupported)}",
                unsupported[0],
            ))
    if node.headers:
        issues.append(IssueDraft(
            IssueSeverity.ERROR, "HTTP links cannot preserve required headers",
            "headers", code="conversion.unsupported-platform-field",
        ))
    return issues


CODEC = LinkCodec(
    Protocol.HTTP, frozenset({"dae"}), build, check=check,
    target_constraints={"dae": {"features": {"tls"}}},
)
