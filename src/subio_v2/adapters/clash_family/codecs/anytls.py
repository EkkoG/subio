from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group, tls_group
from subio_v2.adapters.clash_family.fields import parse_strict_bool
from subio_v2.core.nodes import Protocol


class AnyTLSCodec(StructuredClashProtocolCodec):
    protocol = Protocol.ANYTLS
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_dialect_fields = stash_fields("password", "client-fingerprint", "ech-opts", tls=True)
    target_constraints = {"mihomo": {"features": {"smux"}}}
    unsupported_fields = {"stash": frozenset({"reuse"}), "clash": frozenset({"reuse"})}
    stash_warn_smux = True
    fields = (
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        tls_group(exclude=("tls", "servername", "reality-opts"), force_enabled=True),
        scalar_field("idle-session-check-interval"),
        scalar_field("idle-session-timeout"),
        scalar_field("min-idle-session"),
        scalar_field("client-metadata"),
        scalar_field(
            "disable-reuse",
            "reuse",
            default=False,
            decode=lambda v: not parse_strict_bool({"disable-reuse": v}, "disable-reuse", False),
            encode=lambda _: True,
            emit_if=lambda _node, value: not value,
        ),
        smux_group(),
    )


CODEC = AnyTLSCodec()
