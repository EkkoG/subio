from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import (
    stash_fields,
)
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    scalar_field,
    smux_group,
)
from subio_v2.core.nodes import Node, Protocol, ShadowsocksRNode
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.protocols.specs import SHADOWSOCKSR_SPEC as SPEC


class ShadowsocksRCodec(StructuredClashProtocolCodec):
    spec = SPEC
    protocol = Protocol.SHADOWSOCKSR
    clash_dialects = frozenset({"mihomo", "stash"})
    clash_type = "ssr"
    dialect_fields = {
        "stash": stash_fields(
            "cipher",
            "password",
            "obfs",
            "protocol",
            "obfs-param",
            "protocol-param",
        )
    }
    target_constraints = {"stash": {"ciphers": {
        "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
        "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "rc4-md5",
        "chacha20", "chacha20-ietf", "xchacha20", "salsa20",
        "none", "table", "rc4", "bf-cfb", "cast5-cfb", "des-cfb",
        "rc2-cfb", "seed-cfb",
    }}}
    fields = (
        scalar_field("cipher", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("obfs", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field(
            "protocol", "ssr_protocol", default="", emit_policy=EmitPolicy.ALWAYS
        ),
        scalar_field("obfs-param", "obfs_param", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("protocol-param", "protocol_param", emit_policy=EmitPolicy.TRUTHY),
        smux_group(),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, ShadowsocksRNode):
            return []
        supported_ciphers = proto_caps.get("ciphers", set())
        if not supported_ciphers or node.cipher in supported_ciphers:
            return []
        return [
            IssueDraft(
                severity=IssueSeverity.ERROR,
                message=f"Cipher '{node.cipher}' is not supported by {platform}",
                field="cipher",
                suggestion=f"Supported ciphers: {', '.join(sorted(supported_ciphers))}",
            )
        ]


CODEC = ShadowsocksRCodec()
