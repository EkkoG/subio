from __future__ import annotations

from subio_v2.adapters.checks import check_cipher, check_transport
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import (
    VMESS_CIPHERS,
    VMESS_CIPHERS_STASH,
    stash_fields,
)
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    scalar_field,
    smux_group,
    tls_group,
    transport_group,
)
from subio_v2.adapters.clash_family.fields import parse_strict_bool, parse_strict_int
from subio_v2.core.nodes import Node, Protocol, VmessNode
from subio_v2.core.results import IssueDraft

_VMESS_TRANSPORTS = {"tcp", "ws", "httpupgrade", "grpc", "h2", "http"}


class VmessCodec(StructuredClashProtocolCodec):
    protocol = Protocol.VMESS
    clash_dialects = frozenset({"mihomo", "clash", "stash"})
    stash_dialect_fields = stash_fields(
        "uuid", "cipher", "alterId", "packet-encoding",
        "client-fingerprint", "reality-opts", "ech-opts",
        tls=True, transport=True,
    )
    target_constraints = {
        "clash": {"ciphers": VMESS_CIPHERS, "transports": {"tcp", "ws", "h2", "http"}},
        "mihomo": {
            "ciphers": VMESS_CIPHERS,
            "transports": _VMESS_TRANSPORTS,
            "features": {"reality", "smux"},
        },
        "stash": {
            "ciphers": VMESS_CIPHERS_STASH,
            "transports": _VMESS_TRANSPORTS,
            "features": {"reality"},
        },
    }
    fields = (
        scalar_field("uuid", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field(
            "alterId",
            "alter_id",
            default=0,
            decode=lambda v: parse_strict_int({"alterId": v}, "alterId", 0),
            emit_policy=EmitPolicy.ALWAYS,
        ),
        scalar_field("cipher", default="auto", emit_policy=EmitPolicy.ALWAYS),
        scalar_field(
            "global-padding",
            default=False,
            decode=lambda v: parse_strict_bool({"global-padding": v}, "global-padding", False),
            emit_policy=EmitPolicy.TRUTHY,
        ),
        scalar_field("packet-encoding", emit_policy=EmitPolicy.TRUTHY),
        tls_group(),
        transport_group(exclude=("xhttp-opts",)),
        smux_group(),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        assert isinstance(node, VmessNode)
        return [
            *check_cipher(node.cipher, proto_caps, platform),
            *check_transport(node, proto_caps, platform, allow_mihomo_unknown=True),
        ]


CODEC = VmessCodec()
