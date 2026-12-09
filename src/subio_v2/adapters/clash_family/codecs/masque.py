from __future__ import annotations

from collections.abc import Mapping, MutableMapping
from typing import Any, Dict

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    field_group,
    scalar_field,
    smux_group,
    tls_group,
)
from subio_v2.adapters.clash_family.errors import ClashParseError
from subio_v2.core.nodes import MasqueMode, MasqueNode, Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


def _parse_network(data: Mapping[str, Any]) -> dict[str, Any]:
    network = str(data.get("network") or "quic")
    if network == "h3-l4proxy":
        return {"mode": MasqueMode.H3_L4_PROXY, "transport": "h3"}
    return {"mode": MasqueMode.CONNECT_IP, "transport": "h3" if network == "quic" else network}


def _emit_network(out: MutableMapping[str, Any], node: Node) -> None:
    assert isinstance(node, MasqueNode)
    if node.mode == MasqueMode.H3_L4_PROXY:
        out["network"] = "h3-l4proxy"
    elif node.mode != MasqueMode.CONNECT_IP:
        raise ClashParseError("Unsupported Mihomo MASQUE mode or transport")
    elif node.transport != "h3":
        out["network"] = node.transport


class MasqueCodec(StructuredClashProtocolCodec):
    protocol = Protocol.MASQUE
    clash_dialects = frozenset({"mihomo", "stash"})
    default_udp = False
    stash_aliases = {"connect-uri": "uri"}
    stash_lossless_defaults = {"udp": False, "remote-dns-resolve": False}
    stash_dialect_fields = stash_fields(
        "private-key", "public-key", "ip", "ipv6", "dns",
        "network", "sni", "connect-uri", "mtu", "keepalive",
        exclude=("udp", "tfo", "dialer-proxy", "interface-name"),
    )
    fields = (
        scalar_field("uri", "connect_uri"),
        scalar_field("ports"),
        scalar_field("hop-interval"),
        scalar_field("private-key"),
        scalar_field("public-key"),
        scalar_field("ip", "interface_ip"),
        scalar_field("ipv6", "interface_ipv6"),
        scalar_field("mtu"),
        scalar_field("remote-dns-resolve", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("dns", "dns_servers"),
        scalar_field("congestion-controller"),
        scalar_field("cwnd"),
        scalar_field("bbr-profile"),
        scalar_field("handshake-timeout"),
        field_group(
            consumed_keys=("network",),
            node_attrs=("mode", "transport"),
            parse_kwargs=_parse_network,
            emit_into=_emit_network,
        ),
        tls_group(
            consumed_keys=("sni", "skip-cert-verify", "fingerprint", "client-fingerprint", "alpn", "ech-opts"),
            force_enabled=True,
        ),
        smux_group(),
    )

    def post_stash_emit(
        self, data: dict[str, object], node: Node
    ) -> tuple[dict[str, object], tuple[str, ...]]:
        if node.transport == "h3":
            data.setdefault("network", "h3")
        return data, ()

    def after_emit(self, out: Dict[str, Any], node: Node) -> None:
        out.pop("tls", None)

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, MasqueNode):
            return []
        warnings: list[IssueDraft] = [
            IssueDraft(
                IssueSeverity.ERROR,
                f"MASQUE port hopping cannot be represented by {platform}",
                attr,
                code="conversion.unsupported-platform-field",
            )
            for attr in ("ports", "hop_interval")
            if getattr(node, attr) is not None
        ]
        if node.mode == MasqueMode.H3_L4_PROXY and node.transport != "h3":
            warnings.append(IssueDraft(
                IssueSeverity.ERROR, "MASQUE h3-l4proxy requires h3 transport", "transport",
                code="conversion.unsupported-field-combination",
            ))
        supported_modes = {
            "mihomo": {MasqueMode.CONNECT_IP, MasqueMode.H3_L4_PROXY},
            "stash": {MasqueMode.CONNECT_IP},
        }.get(platform)
        if supported_modes is not None and node.mode not in supported_modes:
            warnings.append(IssueDraft(
                IssueSeverity.ERROR, f"MASQUE mode '{node.mode.value}' is not supported by {platform}",
                "mode", code="conversion.unsupported-protocol-variant",
            ))
            return warnings
        if platform == "stash":
            if node.transport not in {"h2", "h3"}:
                warnings.append(IssueDraft(
                    IssueSeverity.ERROR, f"MASQUE transport '{node.transport}' is not supported by {platform}",
                    "transport", code="conversion.unsupported-protocol-variant",
                ))
            for field, value in (
                ("remote_dns_resolve", node.remote_dns_resolve),
                ("congestion_controller", node.congestion_controller),
                ("cwnd", node.cwnd),
                ("bbr_profile", node.bbr_profile),
                ("handshake_timeout", node.handshake_timeout),
                ("smux", node.smux.enabled),
            ):
                if value is not None and value is not False:
                    warnings.append(IssueDraft(
                        IssueSeverity.WARNING, f"MASQUE field '{field}' is Mihomo-only",
                        field, code="conversion.unconsumed-source-field",
                    ))
        return warnings


CODEC = MasqueCodec()
