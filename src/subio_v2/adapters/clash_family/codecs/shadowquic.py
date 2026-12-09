from __future__ import annotations

import copy
from collections.abc import Mapping, MutableMapping

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    field_group,
    scalar_field,
    smux_group,
)
from subio_v2.core.nodes import Node, Protocol, ShadowQUICNode, TLSSettings
from subio_v2.core.results import IssueDraft, IssueSeverity


def _parse_tls(data: Mapping[str, object]) -> dict[str, object]:
    return {
        "tls": TLSSettings(
            enabled=True, server_name=data.get("sni"), alpn=copy.deepcopy(data.get("alpn"))
        )
    }


def _emit_tls(out: MutableMapping[str, object], node: Node) -> None:
    assert isinstance(node, ShadowQUICNode)
    if node.tls.server_name is not None:
        out["sni"] = node.tls.server_name
    if node.tls.alpn is not None:
        out["alpn"] = copy.deepcopy(node.tls.alpn)


class ShadowQUICCodec(StructuredClashProtocolCodec):
    protocol = Protocol.SHADOWQUIC
    target_constraints = {"mihomo": {"features": {"smux"}}}
    fields = (
        scalar_field("username"),
        scalar_field("password"),
        field_group(
            consumed_keys=("sni", "alpn"),
            node_attrs=("tls",),
            parse_kwargs=_parse_tls,
            emit_into=_emit_tls,
        ),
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
        if not isinstance(node, ShadowQUICNode):
            return []
        defaults = TLSSettings(enabled=True)
        return [
            IssueDraft(
                IssueSeverity.ERROR,
                "ShadowQUIC cannot preserve this TLS setting",
                f"tls.{attr}",
                code="conversion.unsupported-platform-field",
            )
            for attr in defaults.__dataclass_fields__
            if attr not in {"server_name", "alpn"}
            and getattr(node.tls, attr) != getattr(defaults, attr)
        ]


CODEC = ShadowQUICCodec()
