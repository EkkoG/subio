from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, tls_group
from subio_v2.core.nodes import HttpVariant, Protocol


class HttpCodec(StructuredClashProtocolCodec):
    protocol = Protocol.HTTP
    clash_dialects = frozenset({"mihomo", "clash", "stash"})
    stash_dialect_fields = stash_fields("username", "password", "headers", tls=True)
    target_constraints = {
        target: {"features": {"tls"}} for target in ("clash", "mihomo", "stash")
    }
    equivalent_defaults = {
        "variant": frozenset({HttpVariant.AUTO, HttpVariant.HTTP, HttpVariant.HTTPS}),
    }
    fields = (
        scalar_field("username", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("password", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("headers", emit_policy=EmitPolicy.TRUTHY),
        tls_group(exclude=("servername", "reality-opts", "ech-opts")),
    )


CODEC = HttpCodec()
