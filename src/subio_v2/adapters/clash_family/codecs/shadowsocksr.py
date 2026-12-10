from __future__ import annotations

from subio_v2.adapters.checks import check_cipher
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group
from subio_v2.core.nodes import Node, Protocol, ShadowsocksRNode
from subio_v2.core.results import IssueDraft


class ShadowsocksRCodec(StructuredClashProtocolCodec):
    protocol = Protocol.SHADOWSOCKSR
    clash_dialects = frozenset({"mihomo", "stash"})
    clash_type = "ssr"
    stash_dialect_fields = stash_fields(
        "cipher", "password", "obfs", "protocol", "obfs-param", "protocol-param",
    )
    target_constraints = {
        "stash": {
            "ciphers": {
                "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
                "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "rc4-md5",
                "chacha20", "chacha20-ietf", "xchacha20", "salsa20",
                "none", "table", "rc4", "bf-cfb", "cast5-cfb", "des-cfb",
                "rc2-cfb", "seed-cfb",
            }
        }
    }
    fields = (
        scalar_field("cipher", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("obfs", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("protocol", "ssr_protocol", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("obfs-param", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("protocol-param", emit_policy=EmitPolicy.TRUTHY),
        smux_group(),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        assert isinstance(node, ShadowsocksRNode)
        if not proto_caps.get("ciphers"):
            return []
        return check_cipher(node.cipher, proto_caps, platform, with_suggestion=True)


CODEC = ShadowsocksRCodec()
