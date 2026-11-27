from __future__ import annotations

from subio_v2.adapters.checks import (
    check_cipher,
    check_reality,
    check_smux,
    check_transport,
)
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import (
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
from subio_v2.adapters.clash_family.errors import ClashParseError
from subio_v2.core.nodes import Node, Protocol, VmessNode
from subio_v2.core.results import IssueDraft
from subio_v2.protocols.values import (
    TRANSPORT_GRPC,
    TRANSPORT_H2,
    TRANSPORT_HTTP,
    TRANSPORT_TCP,
    TRANSPORT_WS,
    VMESS_CIPHERS,
)
from subio_v2.protocols.specs import VMESS_SPEC as SPEC


def _decode_alter_id(value: object) -> int:
    if value is None:
        return 0
    if type(value) is bool:
        raise ClashParseError("alterId must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError as exc:
            raise ClashParseError("alterId must be an integer") from exc
    raise ClashParseError("alterId must be an integer")


def _decode_global_padding(value: object) -> bool:
    if value is None:
        return False
    if type(value) is not bool:
        raise ClashParseError("global-padding must be a boolean")
    return value


class VmessCodec(StructuredClashProtocolCodec):
    spec = SPEC
    protocol = Protocol.VMESS
    clash_dialects = frozenset({"mihomo", "clash", "stash"})
    clash_type = "vmess"
    dialect_fields = {
        "stash": stash_fields("uuid", "cipher", "alterId", tls=True, transport=True)
    }
    target_constraints = {
        "clash": {
            "ciphers": VMESS_CIPHERS,
            "transports": {
                TRANSPORT_TCP,
                TRANSPORT_WS,
                TRANSPORT_H2,
                TRANSPORT_HTTP,
            },
        },
        "mihomo": {
            "ciphers": VMESS_CIPHERS,
            "transports": {
                TRANSPORT_TCP,
                TRANSPORT_WS,
                TRANSPORT_GRPC,
                TRANSPORT_H2,
                TRANSPORT_HTTP,
            },
            "features": {"reality", "smux"},
        },
        "stash": {
            "ciphers": VMESS_CIPHERS_STASH,
            "transports": {
                TRANSPORT_TCP,
                TRANSPORT_WS,
                TRANSPORT_GRPC,
                TRANSPORT_H2,
                TRANSPORT_HTTP,
            },
        },
    }
    fields = (
        scalar_field("uuid", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field(
            "alterId",
            "alter_id",
            default=0,
            decode=_decode_alter_id,
            emit_policy=EmitPolicy.ALWAYS,
        ),
        scalar_field("cipher", default="auto", emit_policy=EmitPolicy.ALWAYS),
        scalar_field(
            "global-padding",
            "global_padding",
            default=False,
            decode=_decode_global_padding,
            emit_policy=EmitPolicy.TRUTHY,
        ),
        scalar_field(
            "packet-encoding", "packet_encoding", emit_policy=EmitPolicy.TRUTHY
        ),
        tls_group(),
        transport_group(
            consumed_keys=(
                "network",
                "ws-opts",
                "h2-opts",
                "http-opts",
                "grpc-opts",
            )
        ),
        smux_group(),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, VmessNode):
            return []
        return [
            *check_cipher(node.cipher, proto_caps, platform),
            *check_transport(node, proto_caps, platform, allow_mihomo_unknown=True),
            *check_smux(node, proto_caps, platform),
            *check_reality(node, proto_caps, platform, protocol_label="VMess"),
        ]


CODEC = VmessCodec()
