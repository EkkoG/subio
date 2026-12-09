from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, tls_group
from subio_v2.core.nodes import Node, Protocol, Socks5Node
from subio_v2.core.results import IssueDraft, IssueSeverity


class Socks5Codec(StructuredClashProtocolCodec):
    protocol = Protocol.SOCKS5
    clash_dialects = frozenset({"mihomo", "clash", "stash"})
    stash_dialect_fields = stash_fields("username", "password", tls=True)
    target_constraints = {
        target: {"features": {"tls"}} for target in ("clash", "mihomo", "stash")
    }
    fields = (
        scalar_field("username", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("password", emit_policy=EmitPolicy.TRUTHY),
        tls_group(exclude=("servername", "reality-opts", "ech-opts")),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if isinstance(node, Socks5Node) and node.tls and node.tls.enabled and "tls" not in proto_caps.get("features", set()):
            return [IssueDraft(IssueSeverity.ERROR, f"SOCKS5 TLS is not supported by {platform}", "tls")]
        return []


CODEC = Socks5Codec()
