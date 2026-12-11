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
        "obfs", "obfs-password", "up-speed", "down-speed", "ech-opts", tls=True,
    )
    dropped_warning_fields = {"stash": frozenset({"handshake_timeout"})}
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
        scalar_field("handshake-timeout"),
        tls_group(exclude=("tls", "servername", "client-fingerprint", "reality-opts"), force_enabled=True),
        smux_group(),
    )

    def normalize_stash(self, data: dict[str, object]) -> dict[str, object]:
        for key in ("up", "down"):
            if type(data.get(key)) is int:
                data[key] = str(data[key])
        return data

    def post_stash_emit(
        self, data: dict[str, object], node: Node
    ) -> tuple[dict[str, object], tuple[str, ...]]:
        from subio_v2.adapters.clash_family.stash import convert_mbps_fields

        return convert_mbps_fields(data, (("up-speed", "up-speed"), ("down-speed", "down-speed")))

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        assert isinstance(node, Hysteria2Node)
        return check_hysteria2(node, proto_caps, platform)


CODEC = Hysteria2Codec()
