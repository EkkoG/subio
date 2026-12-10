from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    scalar_field,
    smux_group,
    tls_group,
)
from subio_v2.core.nodes import Node, Protocol, ShadowQUICNode
from subio_v2.core.results import IssueDraft, IssueSeverity


class ShadowQUICCodec(StructuredClashProtocolCodec):
    protocol = Protocol.SHADOWQUIC
    target_constraints = {"mihomo": {"features": {"smux"}}}
    fields = (
        scalar_field("username"),
        scalar_field("password"),
        tls_group(consumed_keys=("sni", "alpn"), force_enabled=True),
        scalar_field("quic-versions"),
        scalar_field("udp-over-stream", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("zero-rtt", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("keep-alive-interval"),
        scalar_field("congestion-controller"),
        scalar_field("up"),
        scalar_field("down"),
        scalar_field("cwnd"),
        scalar_field("bbr-profile"),
        scalar_field("recv-window-conn"),
        scalar_field("recv-window"),
        scalar_field("disable-mtu-discovery", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("max-datagram-frame-size"),
        scalar_field("max-open-streams"),
        smux_group(),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if isinstance(node, ShadowQUICNode) and not node.tls.enabled:
            return [IssueDraft(
                IssueSeverity.ERROR,
                "ShadowQUIC cannot preserve this TLS setting",
                "tls.enabled",
                code="conversion.unsupported-platform-field",
            )]
        return []


CODEC = ShadowQUICCodec()
