"""Custom semantic validators shared by ProtocolSpec definitions."""

from __future__ import annotations

from collections.abc import Collection
import re
from typing import Any
from urllib.parse import urlsplit

from subio_v2.core.nodes import (
    EasyTierNode,
    HttpNode,
    HttpVariant,
    Hysteria2Node,
    MasqueMode,
    MasqueNode,
    MieruNode,
    Node,
    OpenConnectNode,
    OpenVPNNode,
    RematchNode,
    ShadowsocksNode,
    ShadowQUICNode,
    SnellNode,
    SSHNode,
    SudokuNode,
    TLSSettings,
    TrustTunnelNode,
    TUICNode,
    WireguardNode,
    ZeroTierNode,
)
from subio_v2.core.validation import NodeValidationError, is_valid_port

OPENCONNECT_FLAVORS = frozenset({"anyconnect", "gp", "fortinet", "f5", "pulse", "nc"})
UINT32_MAX = 4_294_967_295
SNELL_V6_MODES = frozenset({"default", "unshaped", "unsafe-raw"})
TAILSCALE_NONPORTABLE_EXIT_NODES = frozenset({"auto", "auto:any", "none"})

_OPENVPN_PROTOS = {"udp", "udp4", "tcp", "tcp-client", "tcp4", "tcp4-client"}
_OPENVPN_DEVICES = {"tun"}
OPENVPN_CIPHERS = {
    "AES-128-GCM", "AES-192-GCM", "AES-256-GCM",
    "AES-CBC", "AES-128-CBC", "AES-192-CBC", "AES-256-CBC",
    "CHACHA20-POLY1305",
}
OPENVPN_AUTH_METHODS = frozenset({"MD5", "SHA1", "SHA256", "SHA384", "SHA512"})
OPENVPN_COMP_LZO_MODES = frozenset({"yes", "no", "adaptive"})
_OPENVPN_KEY_DIRECTIONS = {"0", "1"}

_SHADOWQUIC_CC = {"cubic", "new_reno", "bbr_meta_v1", "bbr_meta_v2", "bbr"}
_SHADOWQUIC_BBR_PROFILES = {"standard", "conservative", "aggressive"}

_SUDOKU_AEAD_METHODS = {"chacha20-poly1305", "aes-128-gcm", "none"}
_SUDOKU_TABLE_TYPES = {
    "entropy", "prefer_entropy", "ascii", "prefer_ascii",
    "up_ascii_down_entropy", "up_entropy_down_ascii",
}
_SUDOKU_HTTP_MASK_MODES = {"legacy", "stream", "poll", "auto", "ws"}
_SUDOKU_MULTIPLEX_MODES = {"off", "auto", "on"}
_SUDOKU_LEGACY_STRATEGIES = {"random", "post", "websocket"}
_ZEROTIER_NETWORK_RE = re.compile(r"^[0-9a-fA-F]{16}$")
_ZEROTIER_FALLBACK_MODES = ("auto", "force", "disable")
EASYTIER_ENCRYPTION_ALGORITHMS = (
    "xor", "aes-gcm", "aes-256-gcm", "chacha20",
    "openssl-aes-gcm", "openssl-aes-256-gcm", "chacha20-poly1305", "openssl-chacha20",
)


def _check_enum(
    errors: list[NodeValidationError],
    field: str,
    value: str | None,
    supported: Collection[str],
    prefix: str,
    *,
    optional: bool = False,
    label: str | None = None,
) -> None:
    if optional and value is None:
        return
    if value not in supported:
        display = label or field.replace("_", "-")
        errors.append(NodeValidationError(field, f"Unsupported {prefix} {display}: {value}"))


_OPENCONNECT_AUTHORITY_RE = re.compile(r"(?:\[[^\]]+\]|[^:\[\]]+)(?::[0-9]*)?\Z", re.ASCII)


def validate_hysteria2(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, Hysteria2Node)
    if node.obfs and not node.obfs_password:
        return [NodeValidationError("obfs_password", "Hysteria2 obfs requires a password")]
    return []


def validate_snell(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, SnellNode)
    errors: list[NodeValidationError] = []
    if node.tls != TLSSettings():
        errors.append(NodeValidationError("tls", "Snell cannot preserve an additional TLS layer"))
    version = node.version if node.version is not None else 1
    if node.udp_port is not None and version < 3:
        errors.append(NodeValidationError("udp_port", f"Snell version {version} does not support udp-port"))
    if node.mode:
        if version != 6:
            errors.append(NodeValidationError("mode", "Snell mode is only supported by version 6"))
        elif node.mode not in SNELL_V6_MODES:
            errors.append(NodeValidationError("mode", f"Unsupported Snell mode: {node.mode}"))
    if node.userkey is not None:
        if version != 6:
            errors.append(NodeValidationError("userkey", "Snell userkey is only supported by version 6"))
        elif len(node.userkey.encode("utf-8")) > 255:
            errors.append(NodeValidationError("userkey", "Snell userkey must not exceed 255 UTF-8 bytes"))
    return errors


def validate_http(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, HttpNode)
    if node.variant == HttpVariant.AUTO:
        return []
    expected_tls = node.variant in {HttpVariant.HTTPS, HttpVariant.H2_CONNECT}
    if node.tls.enabled != expected_tls:
        return [NodeValidationError("tls.enabled", "Explicit HTTP variant must agree with TLS enabled state")]
    return []


def validate_masque(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, MasqueNode)
    errors: list[NodeValidationError] = []
    if node.mode == MasqueMode.FORWARD_PROXY:
        if bool(node.username) != bool(node.password):
            errors.append(NodeValidationError("username", "MASQUE Basic authentication requires both username and password"))
        return errors
    for field in ("private_key", "public_key"):
        if not getattr(node, field):
            errors.append(NodeValidationError(field, f"MASQUE {node.mode.value} requires {field}"))
    if node.mode == MasqueMode.CONNECT_IP and not (node.interface_ip or node.interface_ipv6):
        errors.append(NodeValidationError("interface_ip", "MASQUE CONNECT-IP requires an IPv4 or IPv6 tunnel address"))
    if node.mode == MasqueMode.H3_L4_PROXY and node.udp:
        errors.append(NodeValidationError("udp", "Mihomo h3-l4proxy mode does not support UDP"))
    return errors


def _valid_port_range(value: str) -> bool:
    parts = value.split("-", 1)
    if not all(len(part) <= 5 and part.isascii() and part.isdigit() for part in parts):
        return False
    return 1 <= int(parts[0]) <= int(parts[-1]) <= 65535


def validate_mieru(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, MieruNode)
    errors: list[NodeValidationError] = []
    if not isinstance(node.server, str) or not node.server:
        errors.append(NodeValidationError("server", "Server is required"))
    has_port = node.port is not None
    has_range = bool(node.port_range)
    if has_port == has_range:
        errors.append(NodeValidationError("port_range", "Mieru requires exactly one of port or port-range"))
        return errors
    if has_port and not is_valid_port(node.port):
        errors.append(NodeValidationError("port", f"Port must be between 1 and 65535, got {node.port!r}"))
    if node.port_range and not _valid_port_range(node.port_range):
        errors.append(NodeValidationError("port_range", f"Invalid Mieru port range: {node.port_range!r}"))
    return errors


def is_valid_openconnect_server(value: Any) -> bool:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return False
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
    except ValueError:
        return False
    return (
        parsed.scheme.lower() == "https"
        and hostname is not None
        and _OPENCONNECT_AUTHORITY_RE.fullmatch(parsed.netloc) is not None
        and parsed.username is None
        and parsed.password is None
        and not parsed.query
        and not parsed.fragment
    )


def validate_openconnect(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, OpenConnectNode)
    errors: list[NodeValidationError] = []
    if not is_valid_openconnect_server(node.server):
        errors.append(NodeValidationError(
            "server", "OpenConnect server must be an HTTPS URL without user information, query, fragment, or whitespace",
        ))
    if node.port is not None:
        errors.append(NodeValidationError("port", "OpenConnect server includes its endpoint in 'server'"))
    if node.flavor is not None and node.flavor not in OPENCONNECT_FLAVORS:
        errors.append(NodeValidationError("flavor", "Unsupported OpenConnect flavor"))
    if node.mtu is not None and not 0 <= node.mtu <= UINT32_MAX:
        errors.append(NodeValidationError("mtu", f"OpenConnect mtu must be between 0 and {UINT32_MAX}"))
    return errors


def validate_openvpn(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, OpenVPNNode)
    errors: list[NodeValidationError] = []
    for field, val, allowed, optional in (
        ("proto", node.proto, _OPENVPN_PROTOS, False),
        ("dev", node.dev, _OPENVPN_DEVICES, False),
        ("cipher", node.cipher, OPENVPN_CIPHERS, False),
        ("auth", node.auth, OPENVPN_AUTH_METHODS, False),
        ("comp_lzo", node.comp_lzo, OPENVPN_COMP_LZO_MODES, False),
        ("key_direction", node.key_direction, _OPENVPN_KEY_DIRECTIONS, True),
    ):
        _check_enum(errors, field, val, allowed, "OpenVPN", optional=optional)

    has_cert = bool(node.certificate)
    has_key = bool(node.private_key)
    if has_cert != has_key:
        errors.append(NodeValidationError("certificate", "OpenVPN cert and key must be configured together"))
    if not (has_cert and has_key) and not node.username:
        errors.append(NodeValidationError("username", "OpenVPN username is required when cert/key are not configured"))

    if sum(bool(v) for v in (node.tls_auth, node.tls_crypt, node.tls_crypt_v2)) > 1:
        errors.append(NodeValidationError("tls_auth", "OpenVPN tls-auth, tls-crypt, and tls-crypt-v2 are mutually exclusive"))
    return errors


def validate_rematch(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, RematchNode)
    if node.target_rematch_name is None and node.target_sub_rule is None:
        return [NodeValidationError("target_rematch_name", "Rematch requires target-rematch-name or target-sub-rule")]
    return []


def validate_shadowquic(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, ShadowQUICNode)
    errors: list[NodeValidationError] = []
    _check_enum(errors, "congestion_controller", node.congestion_controller, _SHADOWQUIC_CC, "ShadowQUIC", optional=True, label="congestion controller")
    _check_enum(errors, "bbr_profile", node.bbr_profile, _SHADOWQUIC_BBR_PROFILES, "ShadowQUIC", optional=True, label="BBR profile")
    return errors


def validate_shadowsocks(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, ShadowsocksNode)
    errors: list[NodeValidationError] = []
    if node.cipher != "none" and not node.password:
        errors.append(NodeValidationError("password", "Required field 'password' is missing"))
    allowed_uot_versions = {1, 2} if node.udp_over_tcp else {0, 1, 2}
    if node.udp_over_tcp_version is not None and node.udp_over_tcp_version not in allowed_uot_versions:
        errors.append(NodeValidationError("udp_over_tcp_version", "Shadowsocks udp-over-tcp-version must be 1 or 2"))
    return errors


def validate_ssh(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, SSHNode)
    if not (node.password or node.private_key or node.keystore_id):
        return [NodeValidationError("password", "SSH requires password or private key authentication")]
    return []


def _valid_sudoku_table(value: str) -> bool:
    return len(value) == 8 and value.count("x") == 2 and value.count("p") == 2 and value.count("v") == 4


def validate_sudoku(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, SudokuNode)
    errors: list[NodeValidationError] = []
    for field, val, allowed, optional in (
        ("aead_method", node.aead_method, _SUDOKU_AEAD_METHODS, False),
        ("table_type", node.table_type, _SUDOKU_TABLE_TYPES, False),
        ("multiplex", node.multiplex, _SUDOKU_MULTIPLEX_MODES, False),
        ("legacy_http_mask_mode", node.legacy_http_mask_mode, _SUDOKU_HTTP_MASK_MODES, True),
        ("legacy_http_mask_strategy", node.legacy_http_mask_strategy, _SUDOKU_LEGACY_STRATEGIES, True),
        ("legacy_http_mask_multiplex", node.legacy_http_mask_multiplex, _SUDOKU_MULTIPLEX_MODES, True),
    ):
        _check_enum(errors, field, val, allowed, "Sudoku", optional=optional)

    for field, val in (("padding_min", node.padding_min), ("padding_max", node.padding_max)):
        if not 0 <= val <= 100:
            errors.append(NodeValidationError(field, f"Sudoku {field} must be between 0 and 100"))
    if node.padding_max < node.padding_min:
        errors.append(NodeValidationError("padding_max", "Sudoku padding-max must not be less than padding-min"))
    if node.enable_pure_downlink is False and node.aead_method == "none":
        errors.append(NodeValidationError("aead_method", "Sudoku aead-method cannot be none when pure downlink is disabled"))

    if node.httpmask is not None:
        _check_enum(errors, "httpmask.mode", node.httpmask.mode, _SUDOKU_HTTP_MASK_MODES, "Sudoku", optional=True)
        _check_enum(errors, "httpmask.multiplex", node.httpmask.multiplex, _SUDOKU_MULTIPLEX_MODES, "Sudoku", optional=True)

    if node.custom_table is not None and not _valid_sudoku_table(node.custom_table):
        errors.append(NodeValidationError("custom_table", "Sudoku custom-table must contain exactly 2 x, 2 p, and 4 v characters"))
    if node.custom_tables is not None and any(not _valid_sudoku_table(v) for v in node.custom_tables):
        errors.append(NodeValidationError("custom_tables", "Every Sudoku custom table must contain exactly 2 x, 2 p, and 4 v characters"))
    return errors


def validate_trusttunnel(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, TrustTunnelNode)
    errors: list[NodeValidationError] = []
    if node.max_streams is not None and (node.max_connections is not None or node.min_streams is not None):
        errors.append(NodeValidationError("max_streams", "Trust Tunnel max-streams conflicts with max-connections/min-streams"))
    if node.quic and node.websocket:
        errors.append(NodeValidationError("websocket", "Trust Tunnel QUIC and WebSocket modes conflict"))
    if node.client_random_auth_key and node.client_random_prefix:
        errors.append(NodeValidationError(
            "client_random_prefix",
            "Trust Tunnel client-random-auth-key and client-random-prefix are mutually exclusive",
        ))
    return errors


def validate_tuic(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, TUICNode)
    if node.version is not None and node.version not in {4, 5}:
        return [NodeValidationError("version", "TUIC version must be 4 or 5")]
    has_v5_creds = bool(node.uuid or node.password)
    if node.version is None and node.token and has_v5_creds:
        return [NodeValidationError("token", "TUIC cannot mix v4 token with v5 UUID/password credentials")]
    effective = node.effective_version
    if effective is None:
        return [NodeValidationError("token", "TUIC requires either a v4 token or v5 UUID/password")]
    errors: list[NodeValidationError] = []
    if effective == 4:
        if not node.token:
            errors.append(NodeValidationError("token", "TUIC v4 requires a token"))
        if has_v5_creds:
            errors.append(NodeValidationError("uuid", "TUIC v4 cannot use v5 UUID/password credentials"))
    else:
        if not node.uuid:
            errors.append(NodeValidationError("uuid", "TUIC v5 requires a UUID"))
        if not node.password:
            errors.append(NodeValidationError("password", "TUIC v5 requires a password"))
        if node.token:
            errors.append(NodeValidationError("token", "TUIC v5 cannot use a v4 token"))
    return errors


def validate_wireguard(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, WireguardNode)
    errors: list[NodeValidationError] = []
    if not node.private_key:
        errors.append(NodeValidationError("private_key", "Required field 'private_key' is missing"))
    has_listen_port = bool(node.source_extensions.get("surge", {}).get("wireguard", {}).get("listen_port"))
    for prefix, peer in node.peer_entries():
        if not (has_listen_port and not peer.server and peer.port in {None, 0}):
            if not peer.server:
                errors.append(NodeValidationError(f"{prefix}server", "WireGuard peer requires 'server'" if prefix else "Required field 'server' is missing"))
            if not is_valid_port(peer.port):
                errors.append(NodeValidationError(f"{prefix}port", "WireGuard peer port must be between 1 and 65535" if prefix else "Port must be between 1 and 65535"))
        if not peer.public_key:
            errors.append(NodeValidationError(f"{prefix}public_key", "WireGuard peer requires 'public_key'" if prefix else "Required field 'public_key' is missing"))
        if prefix and not peer.allowed_ips:
            errors.append(NodeValidationError(f"{prefix}allowed_ips", "WireGuard peer requires 'allowed_ips'"))
    return errors


def validate_zerotier(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, ZeroTierNode)
    errors: list[NodeValidationError] = []
    if node.network and not _ZEROTIER_NETWORK_RE.fullmatch(node.network):
        errors.append(NodeValidationError("network", "ZeroTier network must be a 16-character hexadecimal ID"))
    if node.mtu is not None and not 1280 <= node.mtu <= 10000:
        errors.append(NodeValidationError("mtu", "ZeroTier mtu must be between 1280 and 10000"))
    if not 510 <= node.physical_mtu <= 10324:
        errors.append(NodeValidationError("physical_mtu", "ZeroTier physical-mtu must be between 510 and 10324"))
    _check_enum(errors, "tcp_fallback_mode", node.tcp_fallback_mode, _ZEROTIER_FALLBACK_MODES, "ZeroTier")
    if node.orbit:
        for idx, item in enumerate(node.orbit):
            if not _ZEROTIER_NETWORK_RE.fullmatch(item.world):
                errors.append(NodeValidationError(f"orbit[{idx}].world", "ZeroTier orbit world must be 16 hex characters"))
            if not re.fullmatch(r"[0-9a-fA-F]{10}", item.seed):
                errors.append(NodeValidationError(f"orbit[{idx}].seed", "ZeroTier orbit seed must be 10 hex characters"))
    return errors


def validate_easytier(node: Node) -> list[NodeValidationError]:
    assert isinstance(node, EasyTierNode)
    errors: list[NodeValidationError] = []
    _check_enum(errors, "encryption_algorithm", node.encryption_algorithm, EASYTIER_ENCRYPTION_ALGORITHMS, "EasyTier")
    if not (node.peers or node.listeners or not node.no_listener):
        errors.append(NodeValidationError("peers", "EasyTier requires peers, listeners, or no-listener=false"))
    if node.no_listener and node.listeners:
        errors.append(NodeValidationError("listeners", "EasyTier listeners cannot be set when no-listener is true"))
    if node.local_public_key and not node.local_private_key:
        errors.append(NodeValidationError("local_private_key", "EasyTier local-public-key requires local-private-key"))
    if node.secure_mode is False and (node.local_private_key or node.local_public_key):
        errors.append(NodeValidationError("secure_mode", "EasyTier key material cannot be configured when secure-mode is false"))
    if node.mtu <= 0:
        errors.append(NodeValidationError("mtu", "EasyTier mtu must be positive"))
    return errors
