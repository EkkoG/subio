from __future__ import annotations

from subio_v2.adapters.checks import check_transport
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
from subio_v2.core.results import IssueDraft


class TrojanCodec(StructuredClashProtocolCodec):
    protocol = Protocol.TROJAN
    clash_dialects = frozenset({"mihomo", "clash", "stash"})
    stash_dialect_fields = stash_fields(
        "password", "client-fingerprint", "reality-opts", "ech-opts",
        tls=True, transport=True,
    )
    target_constraints = {
        "clash": {"transports": {"tcp", "ws"}},
        "mihomo": {"transports": {"tcp", "ws", "httpupgrade", "grpc", "h2"}, "features": {"reality", "smux"}},
        "stash": {"transports": {"tcp", "ws", "httpupgrade", "grpc"}, "features": {"reality"}},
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
        assert isinstance(node, TrojanNode)
        return check_transport(node, proto_caps, platform, allow_mihomo_unknown=True)


CODEC = TrojanCodec()
