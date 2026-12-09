from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, tls_group
from subio_v2.core.nodes import HttpNode, HttpVariant, Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


class HttpCodec(StructuredClashProtocolCodec):
    protocol = Protocol.HTTP
    clash_dialects = frozenset({"mihomo", "clash", "stash"})
    stash_dialect_fields = stash_fields("username", "password", "headers", tls=True)
    target_constraints = {
        target: {"features": {"tls"}} for target in ("clash", "mihomo", "stash")
    }
    fields = (
        scalar_field("username", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("password", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("headers", emit_policy=EmitPolicy.TRUTHY),
        tls_group(exclude=("servername", "reality-opts", "ech-opts")),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, HttpNode):
            return []
        features = proto_caps.get("features", set())
        if node.variant == HttpVariant.H2_CONNECT:
            if "h2-connect" not in features:
                return [IssueDraft(IssueSeverity.ERROR, f"HTTP/2 CONNECT is not supported by {platform}", "variant")]
            if node.udp and "connect-udp" not in features:
                return [IssueDraft(IssueSeverity.ERROR, f"CONNECT-UDP is not supported by {platform}", "udp")]
        if node.tls and node.tls.enabled and "tls" not in features:
            return [IssueDraft(IssueSeverity.ERROR, f"HTTP TLS is not supported by {platform}", "tls")]
        return []


CODEC = HttpCodec()
