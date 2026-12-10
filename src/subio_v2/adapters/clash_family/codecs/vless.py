from __future__ import annotations

from subio_v2.adapters.checks import check_allowed_option, check_reality, check_transport
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    scalar_field,
    smux_group,
    tls_group,
    transport_group,
)
from subio_v2.core.nodes import Node, Protocol, VlessNode
from subio_v2.core.results import IssueDraft

_VLESS_TRANSPORTS = {"tcp", "ws", "grpc", "h2", "http", "xhttp"}


class VlessCodec(StructuredClashProtocolCodec):
    protocol = Protocol.VLESS
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_dialect_fields = stash_fields(
        "uuid", "flow", "client-fingerprint", "reality-opts", tls=True, transport=True,
    )
    target_constraints = {
        "mihomo": {
            "transports": _VLESS_TRANSPORTS,
            "features": {"reality", "smux"},
            "flows": {"xtls-rprx-vision"},
        },
        "stash": {
            "transports": _VLESS_TRANSPORTS,
            "features": {"reality"},
            "flows": {
                "xtls-rprx-origin", "xtls-rprx-direct", "xtls-rprx-splice", "xtls-rprx-vision",
            },
        },
    }
    fields = (
        scalar_field("uuid", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("flow", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("packet-encoding", emit_policy=EmitPolicy.TRUTHY),
        tls_group(),
        transport_group(),
        smux_group(),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, VlessNode):
            return []
        return [
            *check_transport(node, proto_caps, platform, allow_mihomo_unknown=True),
            *check_allowed_option(
                node.flow, proto_caps, "flows",
                label="Flow", field="flow", platform=platform, plural="flows",
            ),
            *check_reality(node, proto_caps, platform),
        ]


CODEC = VlessCodec()
