from __future__ import annotations

from ipaddress import ip_interface, ip_network
from typing import Any

from subio_v2.adapters.checks import wireguard_peer_keepalive
from subio_v2.adapters.singbox.codecs._base import SingBoxEndpointCodec
from subio_v2.adapters.singbox.codecs._fields import (
    _COMMON_KEYS,
    _ENDPOINT_COMMON_NODE_FIELDS,
    SingBoxCodecError,
    _common_kwargs,
    _is_uint32,
    _optional_int,
    _optional_string,
    _optional_uint32,
    _prefix_codec_errors,
    _reject_unknown_keys,
    _string_or_list,
)
from subio_v2.core.nodes import Node, Protocol, WireguardNode, WireguardPeer
from subio_v2.core.results import IssueDraft
from subio_v2.core.validation import is_valid_port

_WIREGUARD_KEYS = _COMMON_KEYS | frozenset({"address", "private_key", "peers", "mtu", "workers"})
_WIREGUARD_PEER_KEYS = frozenset({
    "address", "port", "public_key", "pre_shared_key", "allowed_ips", "reserved", "persistent_keepalive_interval",
})


def _collapse(values: list[str]) -> str | list[str] | None:
    return None if not values else (values[0] if len(values) == 1 else values)


def _valid_prefixes(values: list[str]) -> bool:
    try:
        for value in values:
            if "/" not in value:
                return False
            ip_network(value, strict=False)
    except ValueError:
        return False
    return True


def _valid_reserved(value: Any) -> bool:
    return isinstance(value, list) and len(value) in {0, 3} and all(type(v) is int and 0 <= v <= 255 for v in value)


def _node_addresses(node: WireguardNode) -> list[tuple[str, int]] | None:
    addresses: list[tuple[str, int]] = []
    for value, expected_version in ((node.interface_ip, 4), (node.interface_ipv6, 6)):
        values = [value] if isinstance(value, str) else value
        if values is None:
            continue
        for item in values:
            try:
                version = ip_interface(item).version
            except ValueError:
                return None
            if version != expected_version:
                return None
            addresses.append((item, version))
    return addresses


def _parse_addresses(data: dict[str, Any]) -> tuple[str | list[str] | None, str | list[str] | None]:
    ipv4: list[str] = []
    ipv6: list[str] = []
    for value in _string_or_list(data, "address") or []:
        try:
            version = ip_interface(value).version
        except ValueError as exc:
            raise SingBoxCodecError("address", "Sing-box WireGuard address must be an IP address or prefix", "parse.singbox.invalid-field") from exc
        (ipv4 if version == 4 else ipv6).append(value)
    return _collapse(ipv4), _collapse(ipv6)


def _parse_peer(data: Any, index: int) -> tuple[WireguardPeer, int | None]:
    field = f"peers[{index}]"
    if not isinstance(data, dict):
        raise SingBoxCodecError(field, "Sing-box WireGuard peer must be an object", "parse.singbox.invalid-field")
    _reject_unknown_keys(data, _WIREGUARD_PEER_KEYS, prefix=field, label="Sing-box WireGuard peer")
    with _prefix_codec_errors(field):
        address = _optional_string(data, "address")
        port = _optional_int(data, "port")
        public_key = _optional_string(data, "public_key")
        allowed_ips = _string_or_list(data, "allowed_ips")
        preshared_key = _optional_string(data, "pre_shared_key")
        keepalive = _optional_int(data, "persistent_keepalive_interval")
    for key, value in (("address", address), ("port", port), ("public_key", public_key), ("allowed_ips", allowed_ips)):
        if not value:
            raise SingBoxCodecError(f"{field}.{key}", f"Sing-box WireGuard peer requires '{key}'", "parse.singbox.invalid-field")
    if not is_valid_port(port):
        raise SingBoxCodecError(f"{field}.port", "Sing-box WireGuard peer port must be between 1 and 65535", "parse.singbox.invalid-field")
    if keepalive is not None and not 0 <= keepalive <= 65535:
        raise SingBoxCodecError(
            f"{field}.persistent_keepalive_interval",
            "Sing-box WireGuard persistent_keepalive_interval must be between 0 and 65535",
            "parse.singbox.invalid-field",
        )
    if not _valid_prefixes(allowed_ips):
        raise SingBoxCodecError(f"{field}.allowed_ips", "WireGuard allowed_ips must contain IP prefixes", "parse.singbox.invalid-field")
    reserved = data.get("reserved")
    if reserved is not None:
        if not _valid_reserved(reserved):
            raise SingBoxCodecError(f"{field}.reserved", "Sing-box WireGuard reserved must be a byte array", "parse.singbox.unsupported-field")
        reserved = list(reserved)
    return (
        WireguardPeer(
            server=address, port=port, public_key=public_key,
            preshared_key=preshared_key, allowed_ips=allowed_ips, reserved=reserved,
        ),
        keepalive,
    )


class SingBoxWireguardEndpointCodec(SingBoxEndpointCodec):
    singbox_type = "wireguard"
    protocol = Protocol.WIREGUARD
    node_class = WireguardNode
    allowed_keys = _WIREGUARD_KEYS
    allowed_node_fields = _ENDPOINT_COMMON_NODE_FIELDS | frozenset({
        "private_key", "interface_ip", "interface_ipv6", "mtu", "workers", "persistent_keepalive", "peers",
    })
    expected_udp = True

    def check(self, node: Node) -> list[IssueDraft]:
        return super().check(node) + wireguard_peer_keepalive(node)

    def parse(self, data: dict[str, Any]) -> WireguardNode:
        peers = data.get("peers")
        if not isinstance(peers, list) or not peers:
            raise SingBoxCodecError(
                "peers", "Sing-box WireGuard endpoint requires a non-empty peers array",
                "parse.singbox.unsupported-protocol-variant",
            )
        interface_ip, interface_ipv6 = _parse_addresses(data)
        parsed_peers_and_ka = [_parse_peer(peer, idx) for idx, peer in enumerate(peers)]
        parsed_peers = [p for p, _ in parsed_peers_and_ka]
        keepalives = [ka for _, ka in parsed_peers_and_ka]
        if len(set(keepalives)) > 1:
            raise SingBoxCodecError(
                "peers", "Sing-box WireGuard peers with different persistent_keepalive_interval values are not supported",
                "parse.singbox.unsupported-protocol-variant",
            )
        return WireguardNode(
            **_common_kwargs(data, udp=True),
            private_key=_optional_string(data, "private_key") or "",
            interface_ip=interface_ip, interface_ipv6=interface_ipv6,
            mtu=_optional_uint32(data, "mtu", "Sing-box WireGuard mtu"),
            workers=_optional_int(data, "workers"),
            persistent_keepalive=keepalives[0],
            peers=parsed_peers,
        )

    def _check_protocol(self, node: Node) -> list[str]:
        assert isinstance(node, WireguardNode)
        unsupported = []
        if not node.peers:
            unsupported.append("peers")
        if node.mtu is not None and not _is_uint32(node.mtu):
            unsupported.append("mtu")
        if node.persistent_keepalive is not None and not 0 <= node.persistent_keepalive <= 65535:
            unsupported.append("persistent_keepalive")
        if _node_addresses(node) is None:
            unsupported.append("address")
        for idx, peer in enumerate(node.peers or ()):
            if not _valid_prefixes(peer.allowed_ips):
                unsupported.append(f"peers[{idx}].allowed_ips")
            if peer.reserved is not None and not _valid_reserved(peer.reserved):
                unsupported.append(f"peers[{idx}].reserved")
        return unsupported

    def _emit_protocol(self, out: dict[str, Any], node: Node) -> None:
        assert isinstance(node, WireguardNode)
        if addresses := [v for v, _ in (_node_addresses(node) or [])]:
            out["address"] = _collapse(addresses)
        out["private_key"] = node.private_key
        if node.mtu is not None:
            out["mtu"] = node.mtu
        if node.workers is not None:
            out["workers"] = node.workers
        out["peers"] = [
            {
                "address": p.server, "port": p.port, "public_key": p.public_key,
                "allowed_ips": list(p.allowed_ips),
                **({"pre_shared_key": p.preshared_key} if p.preshared_key else {}),
                **({"reserved": list(p.reserved)} if p.reserved is not None else {}),
                **(
                    {"persistent_keepalive_interval": node.persistent_keepalive}
                    if node.persistent_keepalive is not None
                    else {}
                ),
            }
            for p in node.peers or []
        ]


CODEC = SingBoxWireguardEndpointCodec()
