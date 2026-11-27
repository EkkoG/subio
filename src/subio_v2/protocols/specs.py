"""Declarative ProtocolSpec entries without custom semantic validators."""

from __future__ import annotations

from subio_v2.core.nodes import (
    AnyTLSNode,
    DirectNode,
    DNSNode,
    GostRelayNode,
    Hysteria2Node,
    HysteriaNode,
    JuicityNode,
    NaiveNode,
    Protocol,
    RejectNode,
    ShadowsocksRNode,
    ShadowTLSNode,
    SnellNode,
    Socks5Node,
    TailscaleNode,
    TrojanNode,
    VlessNode,
    VmessNode,
)
from subio_v2.protocols.spec import ProtocolSpec

ANYTLS_SPEC = ProtocolSpec(
    protocol=Protocol.ANYTLS,
    required_fields=("password",),
    node_class=AnyTLSNode,
    user_override_fields=frozenset({"server", "port", "password"}),
    terminal_native_fields=frozenset(
        {"idle_session_check_interval", "idle_session_timeout", "min_idle_session", "password", "reuse", "tls"}
    ),
)

DIRECT_SPEC = ProtocolSpec(
    protocol=Protocol.DIRECT,
    node_class=DirectNode,
    requires_endpoint=False,
    user_override_fields=frozenset({"server", "port"}),
    terminal_native_fields=frozenset({"smux"}),
)

DNS_SPEC = ProtocolSpec(
    protocol=Protocol.DNS,
    node_class=DNSNode,
    requires_endpoint=False,
    user_override_fields=frozenset({"server", "port"}),
    terminal_native_fields=frozenset({"smux"}),
)

GOST_RELAY_SPEC = ProtocolSpec(
    protocol=Protocol.GOST_RELAY,
    node_class=GostRelayNode,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_fields=frozenset({"forward", "mux", "password", "smux", "tls", "username"}),
)

HYSTERIA_SPEC = ProtocolSpec(
    protocol=Protocol.HYSTERIA,
    node_class=HysteriaNode,
    user_override_fields=frozenset({"server", "port", "auth", "auth_str"}),
    terminal_native_fields=frozenset(
        {
            "auth", "auth_str", "down", "down_speed", "hop_interval",
            "hysteria_protocol", "obfs", "obfs_protocol", "ports",
            "smux", "tls", "up", "up_speed",
        }
    ),
)

HYSTERIA2_SPEC = ProtocolSpec(
    protocol=Protocol.HYSTERIA2,
    required_fields=("password",),
    node_class=Hysteria2Node,
    user_override_fields=frozenset({"server", "port", "password", "obfs_password"}),
    terminal_native_fields=frozenset(
        {"down", "hop_interval", "obfs", "obfs_password", "password", "ports", "smux", "tls", "up"}
    ),
)

JUICITY_SPEC = ProtocolSpec(
    protocol=Protocol.JUICITY,
    required_fields=("uuid", "password"),
    node_class=JuicityNode,
    user_override_fields=frozenset({"server", "port", "uuid", "password"}),
    terminal_native_fields=frozenset({"password", "tls", "uuid"}),
)

NAIVE_SPEC = ProtocolSpec(
    protocol=Protocol.NAIVE,
    node_class=NaiveNode,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_excluded_fields=frozenset({"username", "password", "tls"}),
    native_public=False,
)

REJECT_SPEC = ProtocolSpec(
    protocol=Protocol.REJECT,
    node_class=RejectNode,
    requires_endpoint=False,
    user_override_fields=frozenset({"server", "port"}),
    terminal_native_fields=frozenset({"mode", "smux"}),
)

SHADOWSOCKSR_SPEC = ProtocolSpec(
    protocol=Protocol.SHADOWSOCKSR,
    required_fields=("cipher", "password"),
    node_class=ShadowsocksRNode,
    user_override_fields=frozenset({"server", "port", "cipher", "password"}),
    terminal_native_fields=frozenset(
        {"cipher", "obfs", "obfs_param", "password", "protocol_param", "smux", "ssr_protocol"}
    ),
)

SHADOWTLS_SPEC = ProtocolSpec(
    protocol=Protocol.SHADOWTLS,
    node_class=ShadowTLSNode,
    user_override_fields=frozenset({"server", "port", "password"}),
    terminal_native_excluded_fields=frozenset({"version", "password", "tls"}),
    native_public=False,
)

SNELL_SPEC = ProtocolSpec(
    protocol=Protocol.SNELL,
    required_fields=("psk",),
    node_class=SnellNode,
    user_override_fields=frozenset({"server", "port", "psk"}),
    terminal_native_fields=frozenset(
        {"mode", "obfs", "obfs_host", "obfs_opts", "obfs_uri", "psk", "reuse", "smux", "tls", "udp_port", "version"}
    ),
)

SOCKS5_SPEC = ProtocolSpec(
    protocol=Protocol.SOCKS5,
    node_class=Socks5Node,
    user_override_fields=frozenset({"server", "port", "username", "password"}),
    terminal_native_fields=frozenset({"password", "tls", "username"}),
)

TAILSCALE_SPEC = ProtocolSpec(
    protocol=Protocol.TAILSCALE,
    node_class=TailscaleNode,
    requires_endpoint=False,
    user_override_fields=frozenset({"server", "port", "auth_key"}),
    terminal_native_user_override_fields=frozenset({"auth_key"}),
    terminal_native_fields=frozenset(
        {
            "accept_routes", "auth_key", "auto_add_magic_dns_rule", "control_url",
            "derp_only", "dns_servers", "ephemeral", "exit_node",
            "exit_node_allow_lan_access", "exit_node_auto_fallback", "hostname",
            "idle_keepalive", "mtu", "prefer_ipv6", "smux", "state_dir",
        }
    ),
    terminal_native_excluded_fields=frozenset({"interactive_login"}),
)

TROJAN_SPEC = ProtocolSpec(
    protocol=Protocol.TROJAN,
    required_fields=("password",),
    node_class=TrojanNode,
    user_override_fields=frozenset({"server", "port", "password"}),
    terminal_native_fields=frozenset({"password", "smux", "tls", "transport"}),
)

VLESS_SPEC = ProtocolSpec(
    protocol=Protocol.VLESS,
    required_fields=("uuid",),
    node_class=VlessNode,
    user_override_fields=frozenset({"server", "port", "uuid"}),
    terminal_native_fields=frozenset({"flow", "packet_encoding", "smux", "tls", "transport", "uuid"}),
)

VMESS_SPEC = ProtocolSpec(
    protocol=Protocol.VMESS,
    required_fields=("uuid",),
    node_class=VmessNode,
    user_override_fields=frozenset({"server", "port", "uuid", "alter_id", "cipher"}),
    terminal_native_fields=frozenset(
        {"alter_id", "cipher", "global_padding", "packet_encoding", "smux", "tls", "transport", "uuid", "vmess_aead"}
    ),
)

DECLARATIVE_SPECS: tuple[ProtocolSpec, ...] = (
    ANYTLS_SPEC,
    DIRECT_SPEC,
    DNS_SPEC,
    GOST_RELAY_SPEC,
    HYSTERIA_SPEC,
    HYSTERIA2_SPEC,
    JUICITY_SPEC,
    NAIVE_SPEC,
    REJECT_SPEC,
    SHADOWSOCKSR_SPEC,
    SHADOWTLS_SPEC,
    SNELL_SPEC,
    SOCKS5_SPEC,
    TAILSCALE_SPEC,
    TROJAN_SPEC,
    VLESS_SPEC,
    VMESS_SPEC,
)
