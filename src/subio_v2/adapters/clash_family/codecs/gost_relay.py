from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group, tls_group
from subio_v2.core.nodes import Protocol


class GostRelayCodec(StructuredClashProtocolCodec):
    protocol = Protocol.GOST_RELAY
    target_constraints = {"mihomo": {"features": {"smux"}}}
    fields = (
        scalar_field("forward", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("mux", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("username"),
        scalar_field("password"),
        tls_group(exclude=("servername", "alpn", "reality-opts", "ech-opts")),
        smux_group(),
    )


CODEC = GostRelayCodec()
