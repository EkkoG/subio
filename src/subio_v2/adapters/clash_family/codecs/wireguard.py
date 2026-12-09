from __future__ import annotations

import copy
from typing import Any, Dict

from subio_v2.adapters.checks import wireguard_peer_keepalive
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group
from subio_v2.adapters.clash_family.errors import ClashParseError
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, Protocol, WireguardNode, WireguardPeer
from subio_v2.core.results import IssueDraft, IssueSeverity

_PEER_KEYS = {
    "server", "port", "public-key", "pre-shared-key", "preshared-key", "reserved", "allowed-ips",
}


def _decode_allowed_ips(value: Any) -> list[str] | None:
    if value is not None and not isinstance(value, list):
        raise ClashParseError("WireGuard allowed-ips must be a list")
    return value


def _decode_peers(value: Any) -> list[WireguardPeer] | None:
    if value is None:
        return None
    if not isinstance(value, list):
        raise ClashParseError("WireGuard peers must be a list")
    peers: list[WireguardPeer] = []
    for index, peer in enumerate(value):
        if not isinstance(peer, dict):
            raise ClashParseError(f"WireGuard peer {index} must be an object")
        allowed_ips = _decode_allowed_ips(peer.get("allowed-ips"))
        peers.append(
            WireguardPeer(
                server=peer.get("server", ""),
                port=peer.get("port", 0),
                public_key=peer.get("public-key", ""),
                preshared_key=peer.get("pre-shared-key") or peer.get("preshared-key"),
                reserved=peer.get("reserved"),
                allowed_ips=allowed_ips if allowed_ips is not None else [],
            )
        )
    return peers


def _encode_peers(value: list[WireguardPeer] | None) -> list[dict[str, Any]] | None:
    if value is None:
        return None
    peers: list[dict[str, Any]] = []
    for peer in value:
        encoded: dict[str, Any] = {
            "server": peer.server,
            "port": peer.port,
            "public-key": peer.public_key,
            "allowed-ips": peer.allowed_ips,
        }
        if peer.preshared_key:
            encoded["pre-shared-key"] = peer.preshared_key
        if peer.reserved:
            encoded["reserved"] = peer.reserved
        peers.append(encoded)
    return peers


class WireguardCodec(StructuredClashProtocolCodec):
    protocol = Protocol.WIREGUARD
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_aliases = {"keepalive": "persistent-keepalive"}
    stash_dialect_fields = stash_fields(
        "ip", "ipv6", "private-key", "public-key", "preshared-key",
        "dns", "mtu", "reserved", "keepalive",
    )
    fields = (
        scalar_field("private-key", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("public-key", default="", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("preshared-key", aliases=("pre-shared-key",), emit_policy=EmitPolicy.TRUTHY),
        scalar_field("ip", "interface_ip"),
        scalar_field("ipv6", "interface_ipv6"),
        scalar_field("allowed-ips", decode=_decode_allowed_ips),
        scalar_field("reserved", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("mtu"),
        scalar_field("workers"),
        scalar_field("persistent-keepalive"),
        scalar_field("amnezia-wg-option", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("peers", decode=_decode_peers, encode=_encode_peers, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("remote-dns-resolve"),
        scalar_field("dns", "dns_servers", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("refresh-server-ip-interval"),
        smux_group(),
    )

    def after_parse(self, node: Node, data: dict[str, Any]) -> Node:
        raw = data.get("peers")
        if isinstance(raw, list):
            unknown = [
                {k: copy.deepcopy(v) for k, v in peer.items() if k not in _PEER_KEYS}
                for peer in raw
            ]
            if any(unknown):
                node.source_extensions.setdefault(node.source_context.dialect, {}).update(
                    peers=unknown,
                    semantic_fields=[
                        f"peers[{i}].{k}" for i, peer in enumerate(unknown) for k in peer
                    ],
                )
        return node

    def emit_clash(self, node: Node, context: DialectContext | None = None) -> dict[str, Any]:
        context = context or DialectContext("mihomo", "yaml")
        out = super().emit_clash(node, context)
        if (
            node.source_context
            and node.source_context.dialect == context.dialect
            and isinstance(out.get("peers"), list)
        ):
            unknown = node.source_extensions.get(context.dialect, {}).get("peers", [])
            for peer, extra in zip(out["peers"], unknown):
                for key, value in extra.items():
                    if key not in _PEER_KEYS:
                        peer.setdefault(key, copy.deepcopy(value))
        return out

    def after_emit(self, out: Dict[str, Any], node: Node) -> None:
        if isinstance(node, WireguardNode) and node.peers:
            out.pop("server", None)
            out.pop("port", None)
        out["udp"] = True

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        issues = wireguard_peer_keepalive(node)
        if platform == "stash" and isinstance(node, WireguardNode) and node.peers:
            issues.append(IssueDraft(
                IssueSeverity.ERROR,
                "WireGuard peers cannot be represented by Stash",
                "peers",
                code="conversion.unsupported-platform-field",
            ))
        return issues


CODEC = WireguardCodec()
