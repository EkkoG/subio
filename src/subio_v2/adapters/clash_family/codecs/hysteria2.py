from __future__ import annotations

from subio_v2.adapters.checks import check_hysteria2
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group, tls_group
from subio_v2.core.nodes import Hysteria2Node, Node, Protocol
from subio_v2.core.results import IssueDraft


class Hysteria2Codec(StructuredClashProtocolCodec):
    protocol = Protocol.HYSTERIA2
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_aliases = {"auth": "password", "up-speed": "up", "down-speed": "down"}
    stash_dialect_fields = stash_fields(
        "ports", "hop-interval", "auth", "fast-open",
        "obfs", "obfs-password", "up-speed", "down-speed", tls=True,
    )
    target_constraints = {
        "mihomo": {"features": {"obfs", "smux"}, "obfs_modes": {"salamander", "gecko"}},
        "stash": {"features": {"obfs"}, "obfs_modes": {"salamander", "gecko"}},
    }
    fields = (
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("ports", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("hop-interval"),
        scalar_field("up", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("down", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("obfs", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("obfs-password", emit_policy=EmitPolicy.TRUTHY),
        tls_group(exclude=("tls", "servername", "client-fingerprint", "reality-opts"), force_enabled=True),
        smux_group(),
    )

    def post_stash_emit(
        self, data: dict[str, object], node: Node
    ) -> tuple[dict[str, object], tuple[str, ...]]:
        from subio_v2.adapters.clash_family.stash import _mbps_value

        dropped: list[str] = []
        for key in ("up-speed", "down-speed"):
            if key not in data:
                continue
            value = _mbps_value(data[key])
            if value is None:
                data.pop(key, None)
                dropped.append(key)
            else:
                data[key] = value
        return data, tuple(sorted(dropped))

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, Hysteria2Node):
            return []
        return check_hysteria2(node, proto_caps, platform)


CODEC = Hysteria2Codec()
