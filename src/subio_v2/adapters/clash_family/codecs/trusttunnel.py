from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group, tls_group
from subio_v2.core.nodes import Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


class TrustTunnelCodec(StructuredClashProtocolCodec):
    protocol = Protocol.TRUSTTUNNEL
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_lossless_defaults = {"udp": False}
    target_constraints = {"mihomo": {"features": {"smux"}}}
    stash_dialect_fields = stash_fields(
        "username", "password", "quic", tls=True,
        exclude=("udp", "tfo", "dialer-proxy", "interface-name", "tls"),
    )
    fields = (
        scalar_field("username", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        tls_group(exclude=("tls", "servername", "reality-opts"), force_enabled=True),
        scalar_field("health-check"),
        scalar_field("quic", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("congestion-controller"),
        scalar_field("cwnd"),
        scalar_field("bbr-profile"),
        scalar_field("max-connections"),
        scalar_field("min-streams"),
        scalar_field("max-streams"),
        smux_group(),
    )

    def normalize_stash(self, data: dict[str, object]) -> dict[str, object]:
        data.setdefault("udp", False)
        return data

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        surge_code = (
            "conversion.unsupported-protocol-variant"
            if platform == "stash"
            else "conversion.unconsumed-source-field"
        )
        warnings = [
            IssueDraft(
                IssueSeverity.ERROR,
                f"Trust Tunnel field '{field}' is Surge-only",
                field,
                code=surge_code,
            )
            for field in ("headers", "websocket")
            if getattr(node, field)
        ]
        if platform == "stash":
            for field, value in (
                ("health_check", node.health_check),
                ("congestion_controller", node.congestion_controller),
                ("cwnd", node.cwnd),
                ("bbr_profile", node.bbr_profile),
                ("max_connections", node.max_connections),
                ("min_streams", node.min_streams),
                ("max_streams", node.max_streams),
                ("smux", node.smux.enabled),
            ):
                if value is not None and value is not False:
                    warnings.append(IssueDraft(
                        IssueSeverity.WARNING,
                        f"Trust Tunnel field '{field}' is Mihomo-only",
                        field,
                        code="conversion.unconsumed-source-field",
                    ))
        return warnings


CODEC = TrustTunnelCodec()
