from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field
from subio_v2.core.nodes import Protocol


class SSHCodec(StructuredClashProtocolCodec):
    protocol = Protocol.SSH
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_aliases = {"user": "username"}
    stash_lossless_defaults = {"udp": True}
    stash_dialect_fields = stash_fields(
        "user", "password", "private-key", "private-key-passphrase",
        exclude=("udp", "tfo"),
    )
    target_constraints = {
        target: {"auth_methods": {"password", "private_key"}}
        for target in ("mihomo", "stash")
    }
    unsupported_fields = {"stash": frozenset({"host_key", "host_key_algorithms"})}
    fields = (
        scalar_field("username", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("password", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("private-key", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("private-key-passphrase", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("host-key", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("host-key-algorithms", emit_policy=EmitPolicy.TRUTHY),
    )


CODEC = SSHCodec()
