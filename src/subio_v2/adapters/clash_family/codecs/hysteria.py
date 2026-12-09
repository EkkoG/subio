from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group, tls_group
from subio_v2.core.nodes import HysteriaNode, Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


class HysteriaCodec(StructuredClashProtocolCodec):
    protocol = Protocol.HYSTERIA
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_dialect_fields = stash_fields(
        "ports", "hop-interval", "up-speed", "down-speed",
        "auth-str", "auth", "protocol", "obfs", tls=True,
    )
    target_constraints = {target: {"features": {"obfs"}} for target in ("mihomo", "stash")}
    fields = (
        scalar_field("ports", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("protocol", "hysteria_protocol", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("obfs-protocol", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("up", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("down", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("up-speed"),
        scalar_field("down-speed"),
        scalar_field("auth-str", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("auth", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("obfs", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("hop-interval"),
        tls_group(exclude=("tls", "servername", "client-fingerprint", "reality-opts"), default_enabled=True),
        smux_group(),
    )

    def post_stash_emit(
        self, data: dict[str, object], node: Node
    ) -> tuple[dict[str, object], tuple[str, ...]]:
        from subio_v2.adapters.clash_family.stash import _mbps_value

        dropped: list[str] = []
        for source, target in (("up", "up-speed"), ("down", "down-speed")):
            if source not in data:
                continue
            value = _mbps_value(data.pop(source))
            if target in data or value is None:
                dropped.append(source)
            else:
                data[target] = value
        return data, tuple(sorted(dropped))

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if isinstance(node, HysteriaNode) and node.obfs and "obfs" not in proto_caps.get("features", set()):
            return [IssueDraft(IssueSeverity.ERROR, f"Obfs is not supported for Hysteria on {platform}", "obfs")]
        return []


CODEC = HysteriaCodec()
