"""Authoritative ProtocolSpec entries for all 30 supported protocols."""

from __future__ import annotations

from subio_v2.core.nodes import (
    AnyTLSNode,
    DirectNode,
    DNSNode,
    EasyTierNode,
    GostRelayNode,
    HttpNode,
    Hysteria2Node,
    HysteriaNode,
    JuicityNode,
    MasqueNode,
    MieruNode,
    NaiveNode,
    OpenConnectNode,
    OpenVPNNode,
    Protocol,
    RejectNode,
    RematchNode,
    ShadowsocksNode,
    ShadowsocksRNode,
    ShadowQUICNode,
    ShadowTLSNode,
    SnellNode,
    Socks5Node,
    SSHNode,
    SudokuNode,
    TailscaleNode,
    TrojanNode,
    TrustTunnelNode,
    TUICNode,
    VlessNode,
    VmessNode,
    WireguardNode,
    ZeroTierNode,
)
from subio_v2.protocols.spec import ProtocolSpec
from subio_v2.protocols.validators import (
    validate_easytier,
    validate_http,
    validate_hysteria2,
    validate_masque,
    validate_mieru,
    validate_openconnect,
    validate_openvpn,
    validate_rematch,
    validate_shadowquic,
    validate_shadowsocks,
    validate_snell,
    validate_ssh,
    validate_sudoku,
    validate_trusttunnel,
    validate_tuic,
    validate_wireguard,
    validate_zerotier,
)

ANYTLS_SPEC = ProtocolSpec(
    protocol=Protocol.ANYTLS, required_fields=("password",), node_class=AnyTLSNode,
    user_override_fields=frozenset({"server", "port", "password"}),
    terminal_native_fields=frozenset({
        "client_metadata", "idle_session_check_interval", "idle_session_timeout",
        "min_idle_session", "password", "reuse", "smux", "tls",
    }),
)
DIRECT_SPEC = ProtocolSpec(
    protocol=Protocol.DIRECT, node_class=DirectNode, requires_endpoint=False,
    user_override_fields=frozenset({"server", "port"}), terminal_native_fields=frozenset({"smux"}),
)
DNS_SPEC = ProtocolSpec(
    protocol=Protocol.DNS, node_class=DNSNode, requires_endpoint=False,
    user_override_fields=frozenset({"server", "port"}), terminal_native_fields=frozenset({"smux"}),
)
EASYTIER_SPEC = ProtocolSpec(
    protocol=Protocol.EASYTIER, required_fields=("network_name",),
    node_class=EasyTierNode, validator=validate_easytier, requires_endpoint=False,
    user_override_fields=frozenset({"network_secret", "local_private_key", "local_public_key"}),
    terminal_native_user_override_fields=frozenset({"network_secret", "local_private_key", "local_public_key"}),
    terminal_native_fields=frozenset({
        "accept_dns", "dhcp", "disable_kcp_input", "disable_p2p", "disable_quic_input",
        "enable_encryption", "enable_exit_node", "enable_kcp_proxy", "enable_quic_proxy",
        "encryption_algorithm", "exit_nodes", "hostname", "instance_name", "ipv4",
        "latency_first", "listeners", "local_private_key", "local_public_key",
        "mapped_listeners", "mtu", "network_name", "network_secret", "no_listener",
        "peers", "private_mode", "proxy_networks", "secure_mode", "smux", "state_dir",
        "tld_dns_zone",
    }),
)
GOST_RELAY_SPEC = ProtocolSpec(
    protocol=Protocol.GOST_RELAY, node_class=GostRelayNode,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_fields=frozenset({"forward", "mux", "password", "smux", "tls", "username"}),
)
HTTP_SPEC = ProtocolSpec(
    protocol=Protocol.HTTP, node_class=HttpNode, validator=validate_http,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_fields=frozenset({"always_use_connect", "headers", "max_streams", "password", "tls", "username", "variant"}),
)
HYSTERIA_SPEC = ProtocolSpec(
    protocol=Protocol.HYSTERIA, node_class=HysteriaNode,
    user_override_fields=frozenset({"server", "port", "auth", "auth_str"}),
    terminal_native_fields=frozenset({
        "auth", "auth_str", "down", "down_speed", "hop_interval", "hysteria_protocol",
        "obfs", "obfs_protocol", "ports", "smux", "tls", "up", "up_speed",
    }),
)
HYSTERIA2_SPEC = ProtocolSpec(
    protocol=Protocol.HYSTERIA2, required_fields=("password",), node_class=Hysteria2Node,
    validator=validate_hysteria2,
    user_override_fields=frozenset({"server", "port", "password", "obfs_password"}),
    terminal_native_fields=frozenset({
        "down", "handshake_timeout", "hop_interval", "obfs", "obfs_password",
        "password", "ports", "smux", "tls", "up",
    }),
)
JUICITY_SPEC = ProtocolSpec(
    protocol=Protocol.JUICITY, required_fields=("uuid", "password"), node_class=JuicityNode,
    user_override_fields=frozenset({"server", "port", "uuid", "password"}),
    terminal_native_fields=frozenset({
        "congestion_controller", "hop_interval", "password",
        "pinned_certchain_sha256", "ports", "tls", "uuid",
    }),
)
MASQUE_SPEC = ProtocolSpec(
    protocol=Protocol.MASQUE, node_class=MasqueNode, validator=validate_masque,
    user_override_fields=frozenset({"server", "port", "username", "password", "private_key", "public_key"}),
    terminal_native_fields=frozenset({
        "bbr_profile", "congestion_controller", "connect_uri", "cwnd", "dns_servers",
        "handshake_timeout", "hop_interval", "interface_ip", "interface_ipv6", "mode", "mtu",
        "password", "ports", "private_key", "public_key", "remote_dns_resolve", "smux", "tls",
        "transport", "username",
    }),
)
MIERU_SPEC = ProtocolSpec(
    protocol=Protocol.MIERU, required_fields=("transport", "username", "password"),
    node_class=MieruNode, validator=validate_mieru, requires_endpoint=False,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_fields=frozenset({"handshake_mode", "multiplexing", "password", "port_range", "smux", "traffic_pattern", "transport", "username"}),
)
NAIVE_SPEC = ProtocolSpec(
    protocol=Protocol.NAIVE, node_class=NaiveNode,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_excluded_fields=frozenset({"username", "password", "quic", "insecure_concurrency", "tls"}),
    native_public=False,
)
OPENCONNECT_SPEC = ProtocolSpec(
    protocol=Protocol.OPENCONNECT, node_class=OpenConnectNode, validator=validate_openconnect,
    requires_endpoint=False,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_excluded_fields=frozenset({"flavor", "username", "password", "auth_group", "cookie", "mtu"}),
    native_public=False,
)
OPENVPN_SPEC = ProtocolSpec(
    protocol=Protocol.OPENVPN, required_fields=("ca",), node_class=OpenVPNNode, validator=validate_openvpn,
    user_override_fields=frozenset({"server", "port", "username", "password", "auth", "cipher", "private_key"}),
    terminal_native_user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_fields=frozenset({
        "auth", "ca", "certificate", "cipher", "comp_lzo", "data_ciphers", "data_ciphers_fallback",
        "dev", "dns_servers", "handshake_timeout", "key_direction", "mtu", "password", "peer_info",
        "ping", "ping_restart", "private_key", "proto", "remote_dns_resolve", "smux", "tls_auth",
        "tls_crypt", "tls_crypt_v2", "tran_window", "username",
    }),
)
REJECT_SPEC = ProtocolSpec(
    protocol=Protocol.REJECT, node_class=RejectNode, requires_endpoint=False,
    user_override_fields=frozenset({"server", "port"}), terminal_native_fields=frozenset({"mode", "smux"}),
)
REMATCH_SPEC = ProtocolSpec(
    protocol=Protocol.REMATCH, node_class=RematchNode, validator=validate_rematch, requires_endpoint=False,
    user_override_fields=frozenset({"server", "port"}),
    terminal_native_fields=frozenset({"smux", "target_rematch_name", "target_sub_rule"}),
)
SHADOWQUIC_SPEC = ProtocolSpec(
    protocol=Protocol.SHADOWQUIC, node_class=ShadowQUICNode, validator=validate_shadowquic,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_fields=frozenset({
        "bbr_profile", "congestion_controller", "cwnd", "disable_mtu_discovery", "down",
        "keep_alive_interval", "max_datagram_frame_size", "max_open_streams", "password",
        "quic_versions", "recv_window", "recv_window_conn", "smux", "tls",
        "udp_over_stream", "up", "username", "zero_rtt",
    }),
)
SHADOWSOCKS_SPEC = ProtocolSpec(
    protocol=Protocol.SHADOWSOCKS, required_fields=("cipher",), node_class=ShadowsocksNode, validator=validate_shadowsocks,
    user_override_fields=frozenset({"server", "port", "cipher", "password"}),
    terminal_native_fields=frozenset({
        "cipher", "obfs_uri", "password", "plugin", "plugin_opts", "smux",
        "udp_over_tcp", "udp_over_tcp_version", "udp_port",
    }),
)
SHADOWSOCKSR_SPEC = ProtocolSpec(
    protocol=Protocol.SHADOWSOCKSR, required_fields=("cipher", "password"), node_class=ShadowsocksRNode,
    user_override_fields=frozenset({"server", "port", "cipher", "password"}),
    terminal_native_fields=frozenset({"cipher", "obfs", "obfs_param", "password", "protocol_param", "smux", "ssr_protocol"}),
)
SHADOWTLS_SPEC = ProtocolSpec(
    protocol=Protocol.SHADOWTLS, node_class=ShadowTLSNode,
    user_override_fields=frozenset({"server", "port", "password"}),
    terminal_native_excluded_fields=frozenset({"version", "password", "tls"}),
    native_public=False,
)
SNELL_SPEC = ProtocolSpec(
    protocol=Protocol.SNELL, required_fields=("psk",), node_class=SnellNode,
    validator=validate_snell,
    user_override_fields=frozenset({"server", "port", "psk", "userkey"}),
    terminal_native_fields=frozenset({
        "mode", "obfs", "obfs_host", "obfs_opts", "obfs_uri", "psk", "reuse",
        "smux", "tls", "udp_port", "userkey", "version",
    }),
)
SOCKS5_SPEC = ProtocolSpec(
    protocol=Protocol.SOCKS5, node_class=Socks5Node,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_fields=frozenset({"password", "tls", "username"}),
)
SSH_SPEC = ProtocolSpec(
    protocol=Protocol.SSH, required_fields=("username",), node_class=SSHNode, validator=validate_ssh,
    user_override_fields=frozenset({"server", "port", "username", "password", "private_key", "private_key_passphrase"}),
    terminal_native_fields=frozenset({"host_key", "host_key_algorithms", "idle_timeout", "password", "private_key", "private_key_passphrase", "server_fingerprints", "username"}),
    terminal_native_excluded_fields=frozenset({"keystore_id"}),
)
SUDOKU_SPEC = ProtocolSpec(
    protocol=Protocol.SUDOKU, required_fields=("key",), node_class=SudokuNode, validator=validate_sudoku,
    user_override_fields=frozenset({"server", "port"}),
    terminal_native_fields=frozenset({
        "aead_method", "custom_table", "custom_tables", "enable_pure_downlink", "httpmask", "key",
        "legacy_http_mask", "legacy_http_mask_host", "legacy_http_mask_mode", "legacy_http_mask_multiplex",
        "legacy_http_mask_strategy", "legacy_http_mask_tls", "legacy_path_root", "multiplex",
        "padding_max", "padding_min", "smux", "table_type",
    }),
)
TAILSCALE_SPEC = ProtocolSpec(
    protocol=Protocol.TAILSCALE, node_class=TailscaleNode, requires_endpoint=False,
    user_override_fields=frozenset({"server", "port", "auth_key"}),
    terminal_native_user_override_fields=frozenset({"auth_key"}),
    terminal_native_fields=frozenset({
        "accept_routes", "auth_key", "auto_add_magic_dns_rule", "control_url", "derp_only",
        "dns_servers", "ephemeral", "exit_node", "exit_node_allow_lan_access",
        "exit_node_auto_fallback", "hostname", "idle_keepalive", "mtu", "prefer_ipv6", "smux", "state_dir",
    }),
    terminal_native_excluded_fields=frozenset({"interactive_login"}),
)
TROJAN_SPEC = ProtocolSpec(
    protocol=Protocol.TROJAN, required_fields=("password",), node_class=TrojanNode,
    user_override_fields=frozenset({"server", "port", "password"}),
    terminal_native_fields=frozenset({"password", "smux", "tls", "transport"}),
)
TRUSTTUNNEL_SPEC = ProtocolSpec(
    protocol=Protocol.TRUSTTUNNEL, required_fields=("username", "password"),
    node_class=TrustTunnelNode, validator=validate_trusttunnel,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_fields=frozenset({
        "bbr_profile", "client_random_auth_key", "client_random_prefix",
        "congestion_controller", "cwnd", "headers", "health_check",
        "max_connections", "max_streams", "min_streams", "password", "quic", "smux", "tls",
        "username", "websocket",
    }),
)
TUIC_SPEC = ProtocolSpec(
    protocol=Protocol.TUIC, node_class=TUICNode, validator=validate_tuic,
    user_override_fields=frozenset({"server", "port", "token", "uuid", "password"}),
    terminal_native_fields=frozenset({"hop_interval", "password", "ports", "smux", "tls", "token", "uuid", "version"}),
)
VLESS_SPEC = ProtocolSpec(
    protocol=Protocol.VLESS, required_fields=("uuid",), node_class=VlessNode,
    user_override_fields=frozenset({"server", "port", "uuid"}),
    terminal_native_fields=frozenset({"encryption", "flow", "packet_encoding", "smux", "tls", "transport", "uuid"}),
)
VMESS_SPEC = ProtocolSpec(
    protocol=Protocol.VMESS, required_fields=("uuid",), node_class=VmessNode,
    user_override_fields=frozenset({"server", "port", "uuid", "alter_id", "cipher"}),
    terminal_native_fields=frozenset({"alter_id", "cipher", "global_padding", "packet_encoding", "smux", "tls", "transport", "uuid", "vmess_aead"}),
)
WIREGUARD_SPEC = ProtocolSpec(
    protocol=Protocol.WIREGUARD, required_fields=("private_key",),
    node_class=WireguardNode, validator=validate_wireguard, requires_endpoint=False,
    user_override_fields=frozenset({"server", "port", "private_key", "public_key", "preshared_key"}),
    terminal_native_user_override_fields=frozenset({"server", "port", "private_key", "public_key", "preshared_key"}),
    terminal_native_fields=frozenset({
        "allowed_ips", "amnezia_wg_option", "dns_servers", "interface_ip", "interface_ipv6",
        "mtu", "peers", "persistent_keepalive", "preshared_key", "private_key", "public_key",
        "refresh_server_ip_interval", "remote_dns_resolve", "reserved", "smux", "workers",
    }),
)
ZEROTIER_SPEC = ProtocolSpec(
    protocol=Protocol.ZEROTIER, required_fields=("network",),
    node_class=ZeroTierNode, validator=validate_zerotier, requires_endpoint=False,
    user_override_fields=frozenset({"identity_secret"}),
    terminal_native_user_override_fields=frozenset({"identity_secret"}),
    terminal_native_fields=frozenset({
        "dns_servers", "encrypted_hello", "identity_secret", "low_bandwidth", "mtu",
        "network", "orbit", "physical_mtu", "planet", "primary_port",
        "remote_dns_resolve", "remote_trace_level", "remote_trace_target",
        "secondary_port", "smux", "state_dir", "tcp_fallback_mode", "tcp_fallback_relay",
    }),
)

ALL_SPECS: tuple[ProtocolSpec, ...] = (
    ANYTLS_SPEC, DIRECT_SPEC, DNS_SPEC, EASYTIER_SPEC, GOST_RELAY_SPEC, HTTP_SPEC, HYSTERIA_SPEC, HYSTERIA2_SPEC,
    JUICITY_SPEC, MASQUE_SPEC, MIERU_SPEC, NAIVE_SPEC, OPENCONNECT_SPEC, OPENVPN_SPEC, REJECT_SPEC,
    REMATCH_SPEC, SHADOWQUIC_SPEC, SHADOWSOCKS_SPEC, SHADOWSOCKSR_SPEC, SHADOWTLS_SPEC, SNELL_SPEC,
    SOCKS5_SPEC, SSH_SPEC, SUDOKU_SPEC, TAILSCALE_SPEC, TROJAN_SPEC, TRUSTTUNNEL_SPEC, TUIC_SPEC,
    VLESS_SPEC, VMESS_SPEC, WIREGUARD_SPEC, ZEROTIER_SPEC,
)
