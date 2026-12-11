from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, tls_group
from subio_v2.core.nodes import Protocol


class JuicityCodec(StructuredClashProtocolCodec):
    protocol = Protocol.JUICITY
    clash_dialects = frozenset({"stash"})
    stash_lossless_defaults = {"udp": True}
    stash_dialect_fields = stash_fields(
        "uuid", "password", "ports", "hop-interval",
        tls=True, exclude=("udp", "tfo", "tls"),
    )
    fields = (
        scalar_field("uuid", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("ports", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("hop-interval"),
        tls_group(consumed_keys=("sni", "skip-cert-verify", "fingerprint", "alpn"), force_enabled=True),
    )


CODEC = JuicityCodec()
