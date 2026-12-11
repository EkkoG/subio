"""Behavioral, schema-domain, and contract tests for Mihomo/Clash-family protocols."""

import pytest

from subio_v2.adapters.catalog import get_emitter, get_parser
from subio_v2.adapters.clash_family.emitter import ClashEmitter
from subio_v2.adapters.clash_family.parser import ClashParser
from subio_v2.adapters.surge.parser import SurgeParser
from subio_v2.adapters.target import TargetValidationService
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import (
    DNSNode,
    GostRelayNode,
    MasqueMode,
    MasqueNode,
    MieruHandshakeMode,
    MieruMultiplexing,
    MieruNode,
    MieruTransport,
    OpenVPNNode,
    Protocol,
    RejectMode,
    RejectNode,
    RematchNode,
    ShadowQUICNode,
    SnellNode,
    SSHNode,
    SudokuHTTPMaskSettings,
    SudokuNode,
)


def _parse_proxy(proxy: dict, *, source_kind: str = "unknown"):
    result = ClashParser(source_kind=source_kind).parse_result({"proxies": [proxy]})
    assert result.issues == []
    assert len(result.nodes) == 1
    return result.nodes[0]


def _parse_node(kind: str, **fields):
    return _parse_proxy(
        {"type": kind, "name": "node", "server": "example.test", "port": 443, **fields}
    )


def _emit_mihomo(nodes):
    return ClashEmitter(platform="mihomo").emit_result(nodes)


# --- Mieru & Snell ---


def test_mihomo_mieru_port_range_round_trip_uses_strong_ir():
    node = _parse_proxy(
        {
            "name": "mieru-range",
            "type": "mieru",
            "server": "example.com",
            "port-range": "2000-2010",
            "transport": "UDP",
            "udp": True,
            "username": "user",
            "password": "secret",
            "multiplexing": "MULTIPLEXING_HIGH",
            "handshake-mode": "HANDSHAKE_NO_WAIT",
            "traffic-pattern": "dHJhZmZpYw==",
            "smux": {"enabled": True, "max-connections": 8},
        }
    )
    assert isinstance(node, MieruNode)
    assert node.port is None
    assert node.port_range == "2000-2010"
    assert node.transport is MieruTransport.UDP
    assert node.multiplexing is MieruMultiplexing.HIGH
    assert node.handshake_mode is MieruHandshakeMode.NO_WAIT
    assert node.traffic_pattern == "dHJhZmZpYw=="
    assert node.smux.enabled is True
    assert node.extra == {}

    emission = _emit_mihomo([node])
    assert emission.errors == []
    proxy = emission.content["proxies"][0]
    assert "port" not in proxy
    assert proxy["port-range"] == "2000-2010"
    assert proxy["transport"] == "UDP"
    assert proxy["multiplexing"] == "MULTIPLEXING_HIGH"
    assert proxy["handshake-mode"] == "HANDSHAKE_NO_WAIT"
    assert proxy["traffic-pattern"] == "dHJhZmZpYw=="
    assert proxy["smux"]["max-connections"] == 8


def test_mihomo_mieru_accepts_single_port_and_canonicalizes_range_in_port():
    base = {"type": "mieru", "server": "example.com", "transport": "TCP", "username": "user", "password": "secret"}
    nodes = ClashParser().parse_result(
        {"proxies": [{"name": "single", "port": 2999, **base}, {"name": "range-in-port", "port": "3000-3010", **base}]}
    ).nodes
    assert nodes[0].port == 2999 and nodes[0].port_range is None
    assert nodes[1].port is None and nodes[1].port_range == "3000-3010"

    proxies = _emit_mihomo(nodes).content["proxies"]
    assert proxies[0]["port"] == 2999 and "port-range" not in proxies[0]
    assert "port" not in proxies[1] and proxies[1]["port-range"] == "3000-3010"


@pytest.mark.parametrize(
    "changes, expected_field",
    [
        ({"port": None, "port_range": None}, "port_range"),
        ({"port": 2999, "port_range": "3000-3010"}, "port_range"),
        ({"port": None, "port_range": "3010-3000"}, "port_range"),
        ({"username": ""}, "username"),
        ({"password": ""}, "password"),
    ],
)
def test_mieru_capability_rejects_invalid_required_fields(changes, expected_field):
    kwargs = {
        "name": "mieru",
        "type": Protocol.MIERU,
        "server": "example.com",
        "port": 2999,
        "transport": MieruTransport.TCP,
        "username": "user",
        "password": "secret",
        **changes,
    }
    result = TargetValidationService("mihomo").check_node(MieruNode(**kwargs))
    assert result.supported is False
    assert expected_field in {w.field for w in result.warnings}


def test_mieru_rejects_values_outside_mihomo_schema_domains():
    parsed = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "invalid",
                    "type": "mieru",
                    "server": "example.com",
                    "port": 2999,
                    "transport": "tcp",
                    "username": "user",
                    "password": "secret",
                }
            ]
        }
    )
    assert parsed.nodes == []
    assert len(parsed.issues) == 1
    assert parsed.issues[0].code == "parse.node"


def test_mihomo_snell_maps_reuse_and_rejects_surge_udp_port():
    mihomo_node = _parse_proxy(
        {"name": "snell-reuse", "type": "snell", "server": "example.com", "port": 443, "psk": "secret", "version": 4, "reuse": False}
    )
    assert mihomo_node.reuse is False
    assert "reuse" not in mihomo_node.extra
    assert _emit_mihomo([mihomo_node]).content["proxies"][0]["reuse"] is False

    surge_node = SurgeParser().parse_result(
        "snell-udp = snell, example.com, 443, psk=secret, version=4, udp-port=8443"
    ).nodes[0]
    emission = _emit_mihomo([surge_node])
    assert emission.content["proxies"] == []
    assert any(
        i.code == "conversion.unconsumed-source-field" and i.field == "udp_port"
        for i in emission.errors
    )


def test_mihomo_snell_reuse_follows_schema_version_domain():
    node = _parse_proxy(
        {"name": "snell-v3-reuse", "type": "snell", "server": "example.com", "port": 443, "psk": "secret", "version": 3, "reuse": True}
    )
    result = TargetValidationService("mihomo").check_node(node)
    assert result.supported is False
    assert "reuse" in {w.field for w in result.warnings}


# --- Mihomo-specific protocols (DNS, Rematch, GostRelay, ShadowQUIC, OpenVPN, Sudoku, Reject) ---


def test_mihomo_dns_outbound_uses_strong_ir_and_smux():
    node = _parse_proxy(
        {"name": "dns-out", "type": "dns", "dialer-proxy": "upstream", "smux": {"enabled": True, "max-connections": 3}}
    )
    assert isinstance(node, DNSNode)
    assert node.server is None and node.port is None
    assert node.dialer_proxy == "upstream"
    assert node.smux.max_connections == 3
    emission = _emit_mihomo([node])
    assert emission.errors == []
    assert emission.content["proxies"][0]["smux"]["max-connections"] == 3


def test_mihomo_rematch_uses_strong_ir_and_requires_a_target():
    node = _parse_proxy(
        {"name": "rematch", "type": "rematch", "target-rematch-name": "streaming", "target-sub-rule": "media", "smux": {"enabled": True}}
    )
    assert isinstance(node, RematchNode)
    assert node.target_rematch_name == "streaming"
    assert node.target_sub_rule == "media"
    emission = _emit_mihomo([node])
    assert emission.errors == []
    assert emission.content["proxies"][0]["target-sub-rule"] == "media"

    invalid = _parse_proxy({"name": "invalid", "type": "rematch"})
    invalid_emission = _emit_mihomo([invalid])
    assert invalid_emission.content["proxies"] == []
    assert invalid_emission.errors[0].field == "target_rematch_name"


def test_mihomo_gost_relay_uses_strong_ir_for_tls_and_mux():
    node = _parse_proxy(
        {
            "name": "gost",
            "type": "gost-relay",
            "server": "gost.example.com",
            "port": 443,
            "forward": True,
            "mux": True,
            "username": "user",
            "password": "secret",
            "tls": True,
            "sni": "relay.example.com",
            "fingerprint": "AA:BB",
            "client-fingerprint": "chrome",
            "smux": {"enabled": True},
        }
    )
    assert isinstance(node, GostRelayNode)
    assert node.forward is True and node.mux is True
    assert node.tls.server_name == "relay.example.com"
    assert node.tls.certificate_sha256 == "AA:BB"
    emission = _emit_mihomo([node])
    assert emission.errors == []
    proxy = emission.content["proxies"][0]
    assert proxy["forward"] is True and proxy["mux"] is True
    assert proxy["fingerprint"] == "AA:BB"


def test_mihomo_shadowquic_uses_strong_ir_for_quic_tuning():
    node = _parse_proxy(
        {
            "name": "shadowquic",
            "type": "shadowquic",
            "server": "quic.example.com",
            "port": 443,
            "username": "user",
            "password": "secret",
            "sni": "edge.example.com",
            "alpn": ["h3"],
            "quic-versions": ["v1", "v2"],
            "udp-over-stream": True,
            "zero-rtt": True,
            "keep-alive-interval": 15000,
            "congestion-controller": "bbr",
            "up": "20 Mbps",
            "down": "100 Mbps",
            "cwnd": 64,
            "bbr-profile": "aggressive",
            "recv-window-conn": 1048576,
            "recv-window": 2097152,
            "disable-mtu-discovery": True,
            "max-datagram-frame-size": 1350,
            "max-open-streams": 512,
            "smux": {"enabled": True},
        }
    )
    assert isinstance(node, ShadowQUICNode)
    assert node.quic_versions == ["v1", "v2"]
    assert node.tls.server_name == "edge.example.com"
    assert node.max_open_streams == 512
    emission = _emit_mihomo([node])
    assert emission.errors == []
    proxy = emission.content["proxies"][0]
    assert proxy["quic-versions"] == ["v1", "v2"]
    assert proxy["max-datagram-frame-size"] == 1350

    invalid = _parse_proxy(
        {"name": "invalid", "type": "shadowquic", "server": "quic.example.com", "port": 443, "congestion-controller": "unknown"}
    )
    assert _emit_mihomo([invalid]).errors[0].field == "congestion_controller"


def test_mihomo_openvpn_uses_strong_ir_for_credentials_and_runtime_options():
    node = _parse_proxy(
        {
            "name": "openvpn",
            "type": "openvpn",
            "server": "vpn.example.com",
            "port": 1194,
            "proto": "tcp-client",
            "cipher": "AES-256-GCM",
            "data-ciphers": ["AES-256-GCM", "CHACHA20-POLY1305"],
            "ca": "ca-content",
            "cert": "cert-content",
            "key": "key-content",
            "tls-crypt-v2": "tls-key",
            "key-direction": 1,
            "peer-info": {"IV_VER": "3.10"},
            "ping": 10,
            "ping-restart": 30,
            "handshake-timeout": 15,
            "mtu": 1400,
            "remote-dns-resolve": True,
            "dns": ["1.1.1.1"],
            "smux": {"enabled": True},
        },
        source_kind="local",
    )
    assert isinstance(node, OpenVPNNode)
    assert node.proto == "tcp-client"
    assert node.private_key == "key-content"
    assert node.key_direction == "1"
    assert node.dns_servers == ["1.1.1.1"]
    emission = _emit_mihomo([node])
    assert emission.errors == []
    proxy = emission.content["proxies"][0]
    assert proxy["cert"] == "cert-content"
    assert proxy["key"] == "key-content"
    assert proxy["key-direction"] == "1"
    assert proxy["smux"]["enabled"] is True


def test_mihomo_openvpn_preserves_legacy_cipher_and_freeform_fallback():
    node = _parse_proxy(
        {
            "name": "openvpn-legacy",
            "type": "openvpn",
            "server": "vpn.example.com",
            "port": 1194,
            "cipher": "AES-CBC",
            "data-ciphers": ["AES-CBC"],
            "data-ciphers-fallback": "custom-cipher",
            "ca": "ca-content",
            "username": "user",
        },
        source_kind="local",
    )
    emission = _emit_mihomo([node])
    assert emission.errors == []
    proxy = emission.content["proxies"][0]
    assert proxy["cipher"] == "AES-CBC"
    assert proxy["data-ciphers"] == ["AES-CBC"]
    assert proxy["data-ciphers-fallback"] == "custom-cipher"


@pytest.mark.parametrize(
    "overrides, expected_fields",
    [
        ({"ca": ""}, {"ca"}),
        ({"cert": "cert", "username": "user"}, {"certificate"}),
        ({"username": None}, {"username"}),
        ({"tls-auth": "a", "tls-crypt": "b"}, {"tls_auth"}),
        ({"proto": "invalid"}, {"proto"}),
        ({"cipher": "BF-CBC"}, {"cipher"}),
        ({"data-ciphers": ["BF-CBC"]}, {"data_ciphers"}),
        ({"data-ciphers-fallback": []}, {"data_ciphers_fallback"}),
        ({"data-ciphers": ["invalid"]}, {"data_ciphers"}),
    ],
)
def test_mihomo_openvpn_rejects_invalid_schema_combinations(overrides, expected_fields):
    proxy = {
        "name": "openvpn-invalid",
        "type": "openvpn",
        "server": "vpn.example.com",
        "port": 1194,
        "ca": "ca-content",
        "username": "user",
        **overrides,
    }
    parsed = ClashParser(source_kind="local").parse_result({"proxies": [proxy]})
    if parsed.issues:
        assert parsed.nodes == []
        assert expected_fields <= {i.field for i in parsed.issues}
        return
    emission = _emit_mihomo(parsed.nodes)
    assert emission.content["proxies"] == []
    assert expected_fields <= {i.field for i in emission.errors}


def test_mihomo_sudoku_uses_strong_ir_for_httpmask_and_legacy_fields():
    node = _parse_proxy(
        {
            "name": "sudoku",
            "type": "sudoku",
            "server": "sudoku.example.com",
            "port": 443,
            "key": "private-key",
            "aead-method": "aes-128-gcm",
            "padding-min": 5,
            "padding-max": 40,
            "table-type": "up_ascii_down_entropy",
            "multiplex": "auto",
            "http-mask": True,
            "http-mask-mode": "stream",
            "http-mask-host": "legacy.example.com",
            "http-mask-multiplex": "auto",
            "httpmask": {
                "disable": False,
                "mode": "ws",
                "tls": True,
                "host": "mask.example.com",
                "path-root": "/tunnel/",
                "multiplex": "off",
            },
            "custom-table": "xxppvvvv",
            "custom-tables": ["xpxpvvvv", "ppxxvvvv"],
            "smux": {"enabled": True},
        }
    )
    assert isinstance(node, SudokuNode)
    assert isinstance(node.httpmask, SudokuHTTPMaskSettings)
    assert node.httpmask.mode == "ws"
    assert node.legacy_http_mask_mode == "stream"
    assert node.custom_tables == ["xpxpvvvv", "ppxxvvvv"]
    emission = _emit_mihomo([node])
    assert emission.errors == []
    proxy = emission.content["proxies"][0]
    assert proxy["http-mask-mode"] == "stream"
    assert proxy["httpmask"]["path-root"] == "/tunnel/"
    assert proxy["custom-table"] == "xxppvvvv"
    assert proxy["smux"]["enabled"] is True


@pytest.mark.parametrize(
    "overrides, expected_fields",
    [
        ({"key": ""}, {"key"}),
        ({"aead-method": "invalid"}, {"aead_method"}),
        ({"padding-min": -1}, {"padding_min"}),
        ({"padding-min": 50, "padding-max": 40}, {"padding_max"}),
        ({"enable-pure-downlink": False, "aead-method": "none"}, {"aead_method"}),
        ({"httpmask": {"mode": "invalid"}}, {"httpmask.mode"}),
        ({"custom-table": "xxxxxxxx"}, {"custom_table"}),
        ({"custom-tables": ["xxppvvvv", "invalid"]}, {"custom_tables"}),
    ],
)
def test_mihomo_sudoku_rejects_invalid_schema_values(overrides, expected_fields):
    proxy = {
        "name": "sudoku-invalid",
        "type": "sudoku",
        "server": "sudoku.example.com",
        "port": 443,
        "key": "private-key",
        **overrides,
    }
    node = _parse_proxy(proxy, source_kind="local")
    emission = _emit_mihomo([node])
    assert emission.content["proxies"] == []
    assert expected_fields <= {i.field for i in emission.errors}


@pytest.mark.parametrize("mode", [RejectMode.DROP, RejectMode.NO_DROP, RejectMode.TINYGIF])
def test_surge_only_reject_modes_are_rejected_by_mihomo(mode):
    node = SurgeParser().parse_result(f"deny = {mode.value}").nodes[0]
    emission = _emit_mihomo([node])
    assert emission.content["proxies"] == []
    assert len(emission.errors) == 1
    assert emission.errors[0].field == "mode"
    assert emission.errors[0].code == "conversion.unsupported-protocol-variant"


def test_mihomo_reject_smux_uses_existing_strong_setting():
    node = _parse_proxy(
        {"name": "reject-smux", "type": "reject", "smux": {"enabled": True, "max-connections": 6}}
    )
    assert isinstance(node, RejectNode)
    assert node.smux.enabled is True and node.smux.max_connections == 6
    assert _emit_mihomo([node]).content["proxies"][0] == {
        "name": "reject-smux",
        "type": "reject",
        "smux": {
            "enabled": True,
            "protocol": "smux",
            "max-connections": 6,
            "min-streams": 4,
            "max-streams": 0,
            "padding": False,
        },
    }


# --- Clash-family contract regressions ---


@pytest.mark.parametrize("target", ["mihomo", "stash"])
def test_ssh_timeout_cannot_be_silently_lost(target):
    node = SSHNode(name="ssh", server="example.test", port=22, username="u", password="p", idle_timeout=60)
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes
    assert any(i.field == "idle_timeout" for i in result.errors)


@pytest.mark.parametrize("version,accepted", [(None, True), (1, True), (6, True), (7, False)])
def test_stash_checks_effective_snell_version(version, accepted):
    node = SnellNode(name="snell", server="example.test", port=443, psk="p-long-enough", version=version)
    assert bool(get_emitter("stash").emit_result([node]).supported_nodes) is accepted


def test_h3_l4proxy_requires_h3():
    node = MasqueNode(
        name="masque",
        server="example.test",
        port=443,
        private_key="private",
        public_key="public",
        udp=False,
        mode=MasqueMode.H3_L4_PROXY,
        transport="h2",
    )
    result = get_emitter("mihomo").emit_result([node])
    assert not result.supported_nodes
    assert any(i.field == "transport" for i in result.errors)


@pytest.mark.parametrize(
    "kind,fields",
    [("hysteria2", {"password": "p"}), ("trusttunnel", {"username": "u", "password": "p"})],
)
def test_mihomo_supported_smux_roundtrip(kind, fields):
    node = _parse_node(kind, smux={"enabled": True, "max-connections": 7}, **fields)
    result = get_emitter("mihomo").emit_result([node])
    assert not result.errors
    assert result.content["proxies"][0]["smux"]["max-connections"] == 7
    again = get_parser("mihomo").parse_result(result.content)
    assert not again.issues and again.nodes[0].smux.enabled


@pytest.mark.parametrize("enabled", [False, True])
def test_smux_unknown_fields_are_source_bound(enabled):
    node = _parse_node(
        "ss", cipher="aes-128-gcm", password="p",
        smux={"enabled": enabled, "max-connections": 9, "future-option": 1},
    )
    node.smux.max_connections = 3
    result = get_emitter("mihomo").emit_result([node])
    assert not result.errors
    payload = result.content["proxies"][0]["smux"]
    assert payload["future-option"] == 1 and payload["enabled"] is enabled
    assert payload["max-connections"] == 3
    cross = get_emitter("sing-box").emit_result([node])
    assert any(i.code == "conversion.unconsumed-source-field" for i in cross.issues)
    assert "future-option" not in str(cross.content)


@pytest.mark.parametrize(
    "kind,fields",
    [("vmess", {"uuid": "synthetic"}), ("vless", {"uuid": "synthetic"}), ("trojan", {"password": "p"})],
)
def test_future_transport_only_replays_in_source_dialect(kind, fields):
    node = _parse_node(kind, network="future", **fields)
    assert get_emitter("mihomo").emit_result([node]).supported_nodes
    for source in [None, DialectContext("v2rayn", "text"), DialectContext("stash", "yaml")]:
        node.source_context = source
        result = get_emitter("mihomo").emit_result([node])
        assert not result.supported_nodes
        assert any(i.field == "transport.network" for i in result.errors)


@pytest.mark.parametrize("field,value", [("ports", "443,8443"), ("hop-interval", 30)])
def test_masque_hopping_is_parsed_and_explicitly_checked(field, value):
    node = _parse_node(
        "masque", **{"private-key": "private", "public-key": "public", "ip": "10.0.0.2", field: value}
    )
    assert getattr(node, field.replace("-", "_")) == value
    for target in ["mihomo", "stash"]:
        result = get_emitter(target).emit_result([node])
        assert not result.supported_nodes
        assert any(i.field == field.replace("-", "_") for i in result.errors)


@pytest.mark.parametrize(
    "cipher,accepted",
    [("aes-256-cfb", True), ("rc4-md5", True), ("2022-blake3-aes-128-gcm", False), ("aes-128-gcm", False)],
)
def test_stash_ssr_has_its_own_cipher_set(cipher, accepted):
    node = _parse_node("ssr", cipher=cipher, password="p", obfs="plain", protocol="origin")
    assert bool(get_emitter("stash").emit_result([node]).supported_nodes) is accepted


@pytest.mark.parametrize("obfs,accepted", [("salamander", True), ("gecko", True), ("xor", False)])
def test_mihomo_hysteria2_obfs_enum(obfs, accepted):
    node = _parse_node("hysteria2", password="p", obfs=obfs, **{"obfs-password": "p"})
    assert bool(get_emitter("mihomo").emit_result([node]).supported_nodes) is accepted


def test_snell_unknown_obfs_fields_are_source_bound_and_model_wins():
    node = _parse_node(
        "snell", psk="p", version=4,
        **{"obfs-opts": {"mode": "http", "host": "old.test", "future-option": True}},
    )
    node.obfs, node.obfs_host = "tls", "edited.test"
    result = get_emitter("mihomo").emit_result([node])
    assert not result.errors
    assert result.content["proxies"][0]["obfs-opts"] == {
        "mode": "tls",
        "host": "edited.test",
        "future-option": True,
    }
    cross = get_emitter("stash").emit_result([node])
    assert any(i.code == "conversion.unconsumed-source-field" for i in cross.issues)
    assert "future-option" not in str(cross.content)


@pytest.mark.parametrize("peer", [False, True])
@pytest.mark.parametrize("allowed", ["10.0.0.0/8", {}, 1, False])
def test_wireguard_invalid_allowed_ips_is_local_parse_error(peer, allowed):
    wireguard = {
        "name": "bad",
        "type": "wireguard",
        "server": "example.test",
        "port": 443,
        "private-key": "p",
        "public-key": "q",
        "ip": "10.0.0.2",
    }
    if peer:
        wireguard["peers"] = [{"server": "example.test", "port": 443, "public-key": "q", "allowed-ips": allowed}]
    else:
        wireguard["allowed-ips"] = allowed
    sibling = {
        "name": "good",
        "type": "ss",
        "server": "example.test",
        "port": 443,
        "cipher": "aes-128-gcm",
        "password": "p",
    }
    result = get_parser("mihomo").parse_result({"proxies": [wireguard, sibling]})
    assert [n.name for n in result.nodes] == ["good"]
    assert result.issues and result.issues[0].severity.value == "error"


def test_mihomo_zerotier_and_easytier_roundtrip_and_block_remote_paths():
    zt_proxy = {
        "name": "zt",
        "type": "zerotier",
        "network": "8056c2e21c000001",
        "remote-dns-resolve": True,
        "dns": ["10.147.17.1"],
        "orbit": [{"world": "00000000deadbeef", "seed": "abcdef0123"}],
    }
    et_proxy = {
        "name": "et",
        "type": "easytier",
        "network-name": "team-overlay",
        "network-secret": "secret",
        "peers": ["tcp://et.example.com:11010"],
        "enable-quic-proxy": True,
    }
    parsed = ClashParser(source_kind="local").parse_result({"proxies": [zt_proxy, et_proxy]})
    assert parsed.issues == []
    assert [n.type for n in parsed.nodes] == [Protocol.ZEROTIER, Protocol.EASYTIER]

    emitted = _emit_mihomo(parsed.nodes)
    assert emitted.errors == []
    assert [p["type"] for p in emitted.content["proxies"]] == ["zerotier", "easytier"]
    assert emitted.content["proxies"][0]["orbit"] == [{"world": "00000000deadbeef", "seed": "abcdef0123"}]
    assert emitted.content["proxies"][1]["enable-quic-proxy"] is True

    remote = ClashParser(source_kind="remote").parse_result({
        "proxies": [
            {**zt_proxy, "planet": "/etc/mihomo/planet"},
            {**et_proxy, "state-dir": "/var/lib/easytier"},
        ]
    })
    assert remote.nodes == []
    assert {i.field for i in remote.issues} == {"planet", "state_dir"}
    assert all(i.code == "security.local-credential-blocked" for i in remote.issues)


def test_mihomo_snell_v6_tuic_disable_sni_ss_plugins_and_httpupgrade():
    proxies = [
        {
            "name": "snell6",
            "type": "snell",
            "server": "snell.example.com",
            "port": 443,
            "psk": "snell-v6-psk-1234",
            "version": 6,
            "reuse": True,
            "mode": "unshaped",
            "userkey": "alice",
        },
        {
            "name": "tuic-nosni",
            "type": "tuic",
            "server": "tuic.example.com",
            "port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "password": "pw",
            "disable-sni": True,
        },
        {
            "name": "ss-kcptun",
            "type": "ss",
            "server": "ss.example.com",
            "port": 8388,
            "cipher": "aes-256-gcm",
            "password": "pw",
            "udp-over-tcp": True,
            "udp-over-tcp-version": 2,
            "plugin": "kcptun",
            "plugin-opts": {"key": "k", "crypt": "aes"},
        },
        {
            "name": "vless-hu",
            "type": "vless",
            "server": "vless.example.com",
            "port": 443,
            "uuid": "00000000-0000-0000-0000-000000000002",
            "tls": True,
            "reality-opts": {
                "public-key": "dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4",
                "support-x25519mlkem768": True,
            },
            "network": "ws",
            "ws-opts": {"path": "/hu", "v2ray-http-upgrade": True, "headers": {"Host": "cdn.example.com"}},
        },
    ]
    parsed = ClashParser(source_kind="local").parse_result({"proxies": proxies})
    assert parsed.issues == []
    assert parsed.nodes[1].tls.sni_disabled is True
    assert parsed.nodes[3].transport.network.value == "httpupgrade"
    assert parsed.nodes[3].tls.reality_opts["support-x25519mlkem768"] is True

    emitted = _emit_mihomo(parsed.nodes)
    assert emitted.errors == []
    by_name = {p["name"]: p for p in emitted.content["proxies"]}
    assert by_name["snell6"]["mode"] == "unshaped" and by_name["snell6"]["userkey"] == "alice"
    assert by_name["tuic-nosni"]["disable-sni"] is True
    assert by_name["ss-kcptun"]["udp-over-tcp"] is True and by_name["ss-kcptun"]["udp-over-tcp-version"] == 2
    assert by_name["vless-hu"]["network"] == "ws"
    assert by_name["vless-hu"]["ws-opts"]["v2ray-http-upgrade"] is True
