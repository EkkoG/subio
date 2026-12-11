import binascii
import ipaddress
import re
import urllib.parse
from typing import Any

from subio_v2.adapters.checks import wireguard_peer_keepalive
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    LinkValueError,
    build_uri,
    decode_base64_unpadded,
    format_token_userinfo,
    join_comma_values,
    parse_host_and_optional_port,
    parse_link_name,
    parse_single_query,
)
from subio_v2.core.nodes import Node, Protocol, WireguardNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_ALLOWED_WG_QUERY_KEYS = frozenset({
    "publickey", "presharedkey", "psk", "reserved", "address", "ip", "mtu",
})
_HEX_RESERVED_RE = re.compile(r"^[0-9a-fA-F]{6}$")


def _parse_reserved_bytes(raw: Any) -> list[int] | None:
    if isinstance(raw, list):
        if len(raw) != 3:
            return None
        out: list[int] = []
        for item in raw:
            if type(item) is int and 0 <= item <= 255:
                out.append(item)
            elif isinstance(item, str) and item.isascii() and item.isdigit() and 0 <= int(item) <= 255:
                out.append(int(item))
            else:
                return None
        return out
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            return None
        for sep in (",", "/"):
            if sep in stripped:
                parts = [p.strip() for p in stripped.split(sep)]
                return _parse_reserved_bytes(parts)
        if _HEX_RESERVED_RE.fullmatch(stripped):
            return [int(stripped[i : i + 2], 16) for i in (0, 2, 4)]
        try:
            decoded = decode_base64_unpadded(stripped, urlsafe=True, validate=True)
        except (ValueError, binascii.Error):
            return None
        return list(decoded) if len(decoded) == 3 else None
    return None


def _collect_addresses(node: WireguardNode) -> list[str]:
    out: list[str] = []
    for raw in (node.interface_ip, node.interface_ipv6):
        if isinstance(raw, str) and raw:
            out.append(raw)
        elif isinstance(raw, list):
            out.extend(item for item in raw if item)
    return out


def _allowed_ips_representable(node: WireguardNode, allowed_ips: list[str]) -> bool:
    if not allowed_ips:
        return True
    try:
        normalized = {str(ipaddress.ip_network(cidr, strict=False)) for cidr in allowed_ips}
    except ValueError:
        return False
    if normalized == {"0.0.0.0/0", "::/0"}:
        return True
    if normalized == {"0.0.0.0/0"} and not node.interface_ipv6:
        return True
    if normalized == {"::/0"} and not node.interface_ip:
        return True
    return False


def build(node: Node) -> str:
    assert isinstance(node, WireguardNode)
    peer = node.effective_peers[0]
    params: dict[str, str] = {"publickey": peer.public_key}
    if peer.preshared_key:
        params["presharedkey"] = peer.preshared_key
    if peer.reserved is not None:
        reserved_bytes = _parse_reserved_bytes(peer.reserved)
        if reserved_bytes is None:
            raise LinkValueError("WireGuard reserved must be 3 bytes", field="reserved")
        params["reserved"] = ",".join(str(b) for b in reserved_bytes)
    if addresses := _collect_addresses(node):
        params["address"] = join_comma_values(addresses, field="interface_ip")
    if node.mtu is not None:
        params["mtu"] = str(node.mtu)
    return build_uri(
        "wireguard", peer.server, peer.port, node.name,
        userinfo=format_token_userinfo(node.private_key), params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlsplit(line)
        if url.path not in {"", "/"}:
            return None
        query = parse_single_query(url.query)
        if query is None or not (set(query) <= _ALLOWED_WG_QUERY_KEYS):
            return None
        auth = parse_host_and_optional_port(url.netloc)
        if auth is None:
            return None
        userinfo, server, port = auth
        private_key = urllib.parse.unquote(userinfo) if userinfo else ""
        public_key = query.get("publickey") or ""
        if not private_key or not public_key:
            return None
        if "presharedkey" in query and "psk" in query and query["presharedkey"] != query["psk"]:
            return None
        preshared_key = query.get("presharedkey", query.get("psk")) or None

        reserved: list[int] | None = None
        if "reserved" in query and query["reserved"]:
            reserved = _parse_reserved_bytes(query["reserved"])
            if reserved is None:
                return None

        if "address" in query and "ip" in query and query["address"] != query["ip"]:
            return None
        raw_addr = query.get("address", query.get("ip"))
        v4_addrs: list[str] = []
        v6_addrs: list[str] = []
        if raw_addr:
            for item in raw_addr.split(","):
                addr_text = item.strip()
                if not addr_text:
                    return None
                iface = ipaddress.ip_interface(addr_text)
                if iface.version == 4:
                    v4_addrs.append(addr_text)
                else:
                    v6_addrs.append(addr_text)

        mtu: int | None = None
        if "mtu" in query and query["mtu"]:
            if not (query["mtu"].isascii() and query["mtu"].isdigit()):
                return None
            mtu = int(query["mtu"])
            if not 68 <= mtu <= 65535:
                return None

        parsed_url = urllib.parse.ParseResult(url.scheme, "", url.path, "", url.query, url.fragment)
        return WireguardNode(
            name=parse_link_name(parsed_url, server, port),
            type=Protocol.WIREGUARD,
            server=server,
            port=port,
            private_key=private_key,
            public_key=public_key,
            preshared_key=preshared_key,
            reserved=reserved,
            interface_ip=(v4_addrs[0] if len(v4_addrs) == 1 else v4_addrs) if v4_addrs else None,
            interface_ipv6=(v6_addrs[0] if len(v6_addrs) == 1 else v6_addrs) if v6_addrs else None,
            mtu=mtu,
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, _constraints: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, WireguardNode)
    issues = wireguard_peer_keepalive(node)
    peer_entries = node.peer_entries()
    if len(peer_entries) != 1:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            f"Multi-peer WireGuard cannot be represented by {platform}",
            "peers",
            code="conversion.unsupported-protocol-variant",
        ))
        return issues
    prefix, peer = peer_entries[0]
    if not _allowed_ips_representable(node, peer.allowed_ips):
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            f"Custom WireGuard allowed_ips cannot be represented by {platform}",
            f"{prefix}allowed_ips",
            code="conversion.unsupported-platform-field",
        ))
    if peer.reserved is not None and _parse_reserved_bytes(peer.reserved) is None:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            "WireGuard reserved must be a 3-byte value",
            f"{prefix}reserved",
            code="conversion.invalid-value",
        ))
    if node.mtu is not None and not 68 <= node.mtu <= 65535:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            "WireGuard mtu must be between 68 and 65535",
            "mtu",
            code="conversion.invalid-value",
        ))
    return issues


CODEC = LinkCodec(
    Protocol.WIREGUARD,
    frozenset({"v2rayn"}),
    build,
    schemes=frozenset({"wireguard", "wg"}),
    parse=parse,
    check=check,
    supported_fields=frozenset({
        "private_key", "public_key", "preshared_key", "interface_ip",
        "interface_ipv6", "allowed_ips", "reserved", "mtu", "peers",
    }),
)
