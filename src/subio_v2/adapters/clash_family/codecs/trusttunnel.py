from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group, tls_group
from subio_v2.core.nodes import Protocol


class TrustTunnelCodec(StructuredClashProtocolCodec):
    protocol = Protocol.TRUSTTUNNEL
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_lossless_defaults = {"udp": False}
    target_constraints = {"mihomo": {"features": {"smux"}}}
    stash_dialect_fields = stash_fields(
        "username", "password", "quic", "ech-opts", tls=True,
        exclude=("udp", "tfo", "interface-name", "tls"),
    )
    dropped_warning_fields = {
        "stash": frozenset({
            "health_check", "congestion_controller", "cwnd", "bbr_profile",
            "max_connections", "min_streams", "max_streams",
        }),
    }
    error_codes_by_target = {
        "mihomo": {
            "headers": "conversion.unconsumed-source-field",
            "websocket": "conversion.unconsumed-source-field",
            "client_random_auth_key": "conversion.unconsumed-source-field",
            "client_random_prefix": "conversion.unconsumed-source-field",
        },
        "stash": {
            "headers": "conversion.unsupported-protocol-variant",
            "websocket": "conversion.unsupported-protocol-variant",
            "client_random_auth_key": "conversion.unsupported-protocol-variant",
            "client_random_prefix": "conversion.unsupported-protocol-variant",
        },
    }
    stash_warn_smux = True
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


CODEC = TrustTunnelCodec()
