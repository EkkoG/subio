from __future__ import annotations

import copy

from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import (
    EndpointMode,
    SurgeEmissionError,
    SurgeSectionCodec,
    append_unknown_section_lines,
    client_id_bytes,
    require_section,
    section_scalar,
    server_str,
)
from subio_v2.adapters.surge.resources import (
    SurgeNamedSection,
    get_surge_node_attachments,
    peek_surge_node_attachments,
)
from subio_v2.adapters.surge.syntax import (
    SurgeParameter,
    SurgeParameters,
    SurgeProxyRecord,
    parse_parameter_list,
    serialize_comma_separated,
    serialize_parameter_list,
    split_comma_separated,
)
from subio_v2.adapters.surge.validation import (
    SURGE_WG_PEER_KEYS,
    SURGE_WG_PEER_ORDER,
    SURGE_WG_SECTION_KEYS,
    _strict_bool,
    _strict_int,
    validate_passthrough_ports,
)
from subio_v2.core.nodes import Node, Protocol, WireguardNode, WireguardPeer
from subio_v2.core.results import IssueDraft, IssueSeverity


def _parse_endpoint(endpoint: str) -> tuple[str, int]:
    endpoint = endpoint.strip()
    if endpoint.startswith("["):
        closing = endpoint.rfind("]:")
        if closing < 0:
            raise ValueError("WireGuard peer endpoint must include a port")
        server, port_value = endpoint[1:closing], endpoint[closing + 2:]
    else:
        if ":" not in endpoint:
            raise ValueError("WireGuard peer endpoint must include a port")
        server, port_value = endpoint.rsplit(":", 1)
    port = int(port_value)
    if not server or not 1 <= port <= 65535:
        raise ValueError("WireGuard peer endpoint is invalid")
    return server, port


def parse_wireguard_section(
    record: SurgeProxyRecord,
    named_sections: dict[tuple[str, str], SurgeNamedSection],
) -> WireguardNode:
    section_name, section_key, section, values = require_section(record, named_sections, "wireguard", "WireGuard")
    private_key = values.get("private-key", [""])[-1]
    keystore_name = values.get("private-key-keystore-name", [""])[-1]
    self_ip = values.get("self-ip", [None])[-1]
    self_ipv6 = values.get("self-ip-v6", [None])[-1]
    if private_key and keystore_name:
        raise ValueError("private-key and private-key-keystore-name are mutually exclusive")
    if not private_key and not keystore_name:
        raise ValueError("private-key or private-key-keystore-name is required")
    if not self_ip and not self_ipv6:
        raise ValueError("self-ip or self-ip-v6 is required")

    listen_port = _strict_int(values["listen-port"][-1], "listen-port", minimum=1, maximum=65535) if "listen-port" in values else None
    allow_peer_access: bool | None = None
    allow_peer_access_key = "allow-peer-access"
    for alias in ("accept-incoming", "allow-peer-access"):
        if alias in values:
            allow_peer_access = _strict_bool(values[alias][-1], alias)
            allow_peer_access_key = alias
    passthrough = (
        validate_passthrough_ports(values["peer-passthrough-ports"][-1])
        if "peer-passthrough-ports" in values
        else None
    )

    surge_peers: list[dict[str, str]] = []
    wireguard_peers: list[WireguardPeer] = []
    required_peer_keys = ("public-key", "allowed-ips") if listen_port is not None else ("public-key", "allowed-ips", "endpoint")
    for peer_line in values.get("peer", []):
        for raw_peer in split_comma_separated(peer_line):
            peer = raw_peer.strip()
            if not (peer.startswith("(") and peer.endswith(")")):
                raise ValueError("peer entries must be parenthesized")
            pv = parse_parameter_list(peer[1:-1]).last_values
            if missing := [k for k in required_peer_keys if not pv.get(k)]:
                raise ValueError("WireGuard peer is missing " + ", ".join(missing))
            server, port = _parse_endpoint(pv["endpoint"]) if pv.get("endpoint") else ("", 0)
            surge_peers.append(pv)
            wireguard_peers.append(WireguardPeer(
                server=server, port=port, public_key=pv["public-key"],
                preshared_key=pv.get("preshared-key"),
                allowed_ips=list(split_comma_separated(pv["allowed-ips"])),
                reserved=client_id_bytes(pv["client-id"]) if pv.get("client-id") else None,
            ))
    if not wireguard_peers:
        raise ValueError("at least one peer is required")

    first = wireguard_peers[0]
    single = len(wireguard_peers) == 1
    dns_servers = [s for line in values.get("dns-server", []) for s in split_comma_separated(line)]
    keepalives = [int(p["keepalive"]) if p.get("keepalive") else None for p in surge_peers]
    node = WireguardNode(
        name=record.name, type=Protocol.WIREGUARD, server=first.server, port=first.port,
        private_key=private_key, public_key=first.public_key if single else "",
        preshared_key=first.preshared_key if single else None,
        interface_ip=self_ip, interface_ipv6=self_ipv6,
        allowed_ips=first.allowed_ips if single else None,
        reserved=first.reserved if single else None,
        mtu=int(values["mtu"][-1]) if values.get("mtu") else None,
        persistent_keepalive=keepalives[0] if len(set(keepalives)) == 1 else None,
        peers=None if single else wireguard_peers,
        remote_dns_resolve=bool(dns_servers), dns_servers=dns_servers or None, udp=True,
    )
    node.source_extensions["surge"] = {
        "section_name": section_name,
        "wireguard": {
            "prefer_ipv6": values.get("prefer-ipv6", [None])[-1],
            "private_key_keystore_name": keystore_name or None,
            "listen_port": listen_port,
            "allow_peer_access": allow_peer_access,
            "allow_peer_access_key": allow_peer_access_key,
            "peer_passthrough_ports": passthrough,
            "peers": surge_peers,
        },
    }
    semantic_fields = [f"wireguard.{k}" for k in sorted(set(values) - SURGE_WG_SECTION_KEYS)]
    for idx, (sp, wp) in enumerate(zip(surge_peers, wireguard_peers)):
        semantic_fields.extend(f"wireguard.peers[{idx}].{k}" for k in sorted(set(sp) - SURGE_WG_PEER_KEYS))
        if sp.get("client-id") and wp.reserved is None:
            semantic_fields.append(f"wireguard.peers[{idx}].client-id")
    if "prefer-ipv6" in values:
        semantic_fields.append("wireguard.prefer-ipv6")
    if listen_port is not None:
        semantic_fields.append("wireguard.listen-port")
    if allow_peer_access is not None:
        semantic_fields.append("wireguard.allow-peer-access")
    if passthrough is not None:
        semantic_fields.append("wireguard.peer-passthrough-ports")
    if len(set(keepalives)) > 1:
        semantic_fields.append("wireguard.peers.keepalive")
    if semantic_fields:
        node.source_extensions["surge"]["semantic_fields"] = semantic_fields
    get_surge_node_attachments(node).named_sections[section_key] = copy.deepcopy(section)
    return node


def _wireguard_peer_parameters(node: WireguardNode) -> list[SurgeParameters]:
    surge_ext = node.source_extensions.get("surge", {})
    wg_ext = surge_ext.get("wireguard", {})
    extension_peers = wg_ext.get("peers", [])
    has_listen_port = wg_ext.get("listen_port") is not None
    heterogeneous_ka = "wireguard.peers.keepalive" in surge_ext.get("semantic_fields", [])

    peers: list[SurgeParameters] = []
    for idx, (prefix, peer) in enumerate(node.peer_entries()):
        values = dict(extension_peers[idx]) if idx < len(extension_peers) else {}
        server = peer.server if prefix else server_str(node)
        allowed_ips = peer.allowed_ips or ["0.0.0.0/0", "::/0"]
        values["public-key"] = str(peer.public_key)
        values["allowed-ips"] = serialize_comma_separated(str(v) for v in allowed_ips)
        endpoint_server = str(server)
        if has_listen_port and not endpoint_server and not peer.port:
            values.pop("endpoint", None)
        else:
            if endpoint_server.startswith("[") or (":" not in endpoint_server and endpoint_server != endpoint_server.lstrip()):
                raise SurgeEmissionError(
                    "Surge WireGuard server cannot be represented faithfully as an endpoint",
                    field=f"{prefix}server",
                    code="conversion.invalid-value",
                )
            values["endpoint"] = f"[{endpoint_server}]:{peer.port}" if ":" in endpoint_server else f"{endpoint_server}:{peer.port}"
        if peer.preshared_key:
            values["preshared-key"] = str(peer.preshared_key)
        else:
            values.pop("preshared-key", None)

        reserved = peer.reserved
        orig_cid = values.pop("client-id", None)
        if reserved is None and orig_cid and client_id_bytes(orig_cid) is None:
            values["client-id"] = orig_cid
        if reserved:
            if isinstance(reserved, list) and any("/" in str(v) for v in reserved):
                raise SurgeEmissionError(
                    "Surge client-id elements cannot contain slashes",
                    field=f"{prefix}reserved",
                    code="conversion.invalid-value",
                )
            values["client-id"] = "/".join(str(v) for v in reserved) if isinstance(reserved, list) else str(reserved)

        keepalive = node.persistent_keepalive
        if not prefix or not heterogeneous_ka or keepalive is not None:
            values.pop("keepalive", None)
        if keepalive is not None:
            values["keepalive"] = str(keepalive)

        params = [SurgeParameter(k, values.pop(k)) for k in SURGE_WG_PEER_ORDER if values.get(k) is not None]
        params.extend(SurgeParameter(str(k), str(v)) for k, v in values.items())
        peers.append(SurgeParameters(params))
    return peers


def emit_wireguard_section(node: Node, existing: SurgeNamedSection | None) -> tuple[str, ...]:
    assert isinstance(node, WireguardNode)
    wg_ext = node.source_extensions.get("surge", {}).get("wireguard", {})
    ks_name = wg_ext.get("private_key_keystore_name")
    att = peek_surge_node_attachments(node)
    ks_entry = att.keystore.get(ks_name) if (ks_name and att) else None
    if ks_name and (ks_entry is None or ks_entry.values.get("base64") == node.private_key):
        lines = ["private-key-keystore-name = " + section_scalar(ks_name, "source_extensions.surge.wireguard.private_key_keystore_name")]
    else:
        lines = ["private-key = " + section_scalar(node.private_key, "private_key")]
    lines.extend(
        f"{key} = {section_scalar(val, attr)}"
        for key, attr in (("self-ip", "interface_ip"), ("self-ip-v6", "interface_ipv6"))
        if (val := getattr(node, attr))
    )
    if node.dns_servers:
        lines.append("dns-server = " + serialize_comma_separated(node.dns_servers))
    if (prefer_ipv6 := wg_ext.get("prefer_ipv6")) is not None:
        lines.append("prefer-ipv6 = " + section_scalar(prefer_ipv6, "source_extensions.surge.wireguard.prefer_ipv6"))
    if node.mtu is not None:
        lines.append(f"mtu = {node.mtu}")
    if (listen_port := wg_ext.get("listen_port")) is not None:
        lines.append(f"listen-port = {listen_port}")
    if (allow_peer := wg_ext.get("allow_peer_access")) is not None:
        lines.append(f"{wg_ext.get('allow_peer_access_key', 'allow-peer-access')} = {str(allow_peer).lower()}")
    if (passthrough := wg_ext.get("peer_passthrough_ports")) is not None:
        lines.append("peer-passthrough-ports = " + section_scalar(passthrough, "source_extensions.surge.wireguard.peer_passthrough_ports"))
    lines.extend(
        f"peer = ({serialize_parameter_list(peer, spaced_equals=True)})"
        for peer in _wireguard_peer_parameters(node)
    )
    return append_unknown_section_lines(lines, existing, SURGE_WG_SECTION_KEYS)


def check_wireguard(node: Node, _constraints: dict) -> list[IssueDraft]:
    assert isinstance(node, WireguardNode)
    issues: list[IssueDraft] = []
    if isinstance(node.interface_ip, list):
        issues.append(IssueDraft(
            IssueSeverity.ERROR, "Surge WireGuard self-ip must be a single address",
            "interface_ip", code="conversion.unsupported-platform-field",
        ))
    if isinstance(node.interface_ipv6, list):
        issues.append(IssueDraft(
            IssueSeverity.ERROR, "Surge WireGuard self-ip-v6 must be a single address",
            "interface_ipv6", code="conversion.unsupported-platform-field",
        ))
    return issues


CODECS = (
    _spec(
        "wireguard",
        protocol=Protocol.WIREGUARD,
        check=check_wireguard,
        udp=SurgeUdpBehavior.AUTOMATIC,
        endpoint=EndpointMode.SECTION,
        section_codec=SurgeSectionCodec("wireguard", "WireGuard", parse_wireguard_section, emit_wireguard_section),
        supported_fields=(
            "private_key", "public_key", "preshared_key", "interface_ip", "interface_ipv6",
            "allowed_ips", "reserved", "mtu", "persistent_keepalive", "peers",
            "remote_dns_resolve", "dns_servers",
        ),
        dropped_warning_fields=("workers", "refresh_server_ip_interval"),
    ),
)
