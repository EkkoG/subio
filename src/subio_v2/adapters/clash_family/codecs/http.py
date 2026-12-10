from __future__ import annotations

from subio_v2.adapters.checks import check_http
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, tls_group
from subio_v2.core.nodes import HttpNode, Node, Protocol
from subio_v2.core.results import IssueDraft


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
        return check_http(node, proto_caps, platform) if isinstance(node, HttpNode) else []


CODEC = HttpCodec()
