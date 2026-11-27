from __future__ import annotations

from subio_v2.adapters.checks import check_reality, check_smux, check_transport
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    scalar_field,
    smux_group,
    tls_group,
    transport_group,
)
from subio_v2.core.nodes import Node, Protocol, TrojanNode
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.protocols.specs import TROJAN_SPEC as SPEC
from subio_v2.protocols.values import (
    TRANSPORT_GRPC,
    TRANSPORT_H2,
    TRANSPORT_TCP,
    TRANSPORT_WS,
)


class TrojanCodec(StructuredClashProtocolCodec):
    spec = SPEC

    def normalize_stash(self, data: dict[str, object]) -> dict[str, object]:
        data.setdefault("tls", True)
        return data

    protocol = Protocol.TROJAN
    clash_dialects = frozenset({"mihomo", "clash", "stash"})
    clash_type = "trojan"
    dialect_fields = {"stash": stash_fields("password", tls=True, transport=True)}
    target_constraints = {
        "clash": {"transports": {TRANSPORT_TCP, TRANSPORT_WS}},
        "mihomo": {
            "transports": {
                TRANSPORT_TCP,
                TRANSPORT_WS,
                TRANSPORT_GRPC,
                TRANSPORT_H2,
            },
            "features": {"reality", "smux"},
        },
        "stash": {"transports": {TRANSPORT_TCP, TRANSPORT_WS, TRANSPORT_GRPC}},
    }
    fields = (
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        tls_group(default_enabled=True),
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
        if not isinstance(node, TrojanNode):
            return []
        warnings: list[IssueDraft] = []
        if not node.tls.enabled:
            warnings.append(
                IssueDraft(
                    IssueSeverity.ERROR,
                    "Trojan requires TLS on this target",
                    "tls.enabled",
                    code="conversion.unsupported-platform-field",
                )
            )
        warnings.extend(check_transport(node, proto_caps, platform, allow_mihomo_unknown=True))
        warnings.extend(check_smux(node, proto_caps, platform))
        warnings.extend(check_reality(node, proto_caps, platform, protocol_label="Trojan"))
        return warnings


CODEC = TrojanCodec()
