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


class TrojanCodec(StructuredClashProtocolCodec):
    protocol = Protocol.TROJAN
    clash_dialects = frozenset({"mihomo", "clash", "stash"})
    stash_dialect_fields = stash_fields("password", tls=True, transport=True)
    target_constraints = {
        "clash": {"transports": {"tcp", "ws"}},
        "mihomo": {"transports": {"tcp", "ws", "grpc", "h2"}, "features": {"reality", "smux"}},
        "stash": {"transports": {"tcp", "ws", "grpc"}},
    }
    fields = (
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        tls_group(default_enabled=True),
        transport_group(exclude=("xhttp-opts",)),
        smux_group(),
    )

    def normalize_stash(self, data: dict[str, object]) -> dict[str, object]:
        data.setdefault("tls", True)
        return data

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, TrojanNode):
            return []
        warnings: list[IssueDraft] = []
        if not node.tls.enabled:
            warnings.append(IssueDraft(
                IssueSeverity.ERROR,
                "Trojan requires TLS on this target",
                "tls.enabled",
                code="conversion.unsupported-platform-field",
            ))
        warnings.extend(check_transport(node, proto_caps, platform, allow_mihomo_unknown=True))
        warnings.extend(check_smux(node, proto_caps, platform))
        warnings.extend(check_reality(node, proto_caps, platform, protocol_label="Trojan"))
        return warnings


CODEC = TrojanCodec()
