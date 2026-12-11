import pytest

from subio_v2.adapters.clash_family.emitter import ClashEmitter, StashEmitter
from subio_v2.adapters.clash_family.parser import ClashParser, StashParser
from subio_v2.core.nodes import (
    HttpNode,
    JuicityNode,
    MasqueMode,
    MasqueNode,
    MieruMultiplexing,
    MieruNode,
    MieruTransport,
    Protocol,
    SSHNode,
    TLSSettings,
    TailscaleNode,
    TrustTunnelNode,
)

STASH_SHARED_PROTOCOLS = {
    "shadowsocks",
    "shadowsocksr",
    "vmess",
    "vless",
    "trojan",
    "http",
    "socks5",
    "snell",
    "wireguard",
    "hysteria",
    "hysteria2",
    "tuic",
    "ssh",
    "anytls",
    "direct",
}

STASH_CROSS_PLATFORM_PROTOCOLS = {"tailscale", "masque", "trusttunnel"}


def _stash_nodes():
    return {
        "proxies": [
            {
                "name": "ss",
                "type": "ss",
                "server": "ss.example.com",
                "port": 8388,
                "cipher": "2022-blake3-aes-128-gcm",
                "password": "secret",
                "udp": True,
                "plugin": "shadow-tls",
                "plugin-opts": {
                    "password": "shadow-secret",
                    "host": "apple.com",
                    "version": 3,
                },
            },
            {
                "name": "ssr",
                "type": "ssr",
                "server": "ssr.example.com",
                "port": 8388,
                "cipher": "chacha20-ietf",
                "password": "secret",
                "obfs": "http_simple",
                "protocol": "origin",
            },
            {
                "name": "socks",
                "type": "socks5",
                "server": "socks.example.com",
                "port": 443,
                "username": "user",
                "password": "secret",
                "tls": True,
                "server-cert-fingerprint": "AA:BB",
                "udp": True,
            },
            {
                "name": "http",
                "type": "http",
                "server": "http.example.com",
                "port": 443,
                "username": "user",
                "password": "secret",
                "headers": {"X-Test": "value"},
                "tls": True,
                "server-cert-fingerprint": "AA:BB",
            },
            {
                "name": "vmess",
                "type": "vmess",
                "server": "vmess.example.com",
                "port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "cipher": "auto",
                "alterId": 0,
                "network": "http",
                "http-opts": {
                    "method": "GET",
                    "path": ["/transport"],
                    "headers": {"Host": ["vmess.example.com"]},
                },
                "tls": True,
                "sni": "vmess.example.com",
            },
            {
                "name": "snell",
                "type": "snell",
                "server": "snell.example.com",
                "port": 443,
                "psk": "secret",
                "version": 4,
                "reuse": True,
                "udp": True,
                "obfs-opts": {"mode": "http", "host": "bing.com"},
            },
            {
                "name": "trojan",
                "type": "trojan",
                "server": "trojan.example.com",
                "port": 443,
                "password": "secret",
                "network": "grpc",
                "grpc-opts": {"grpc-service-name": "service"},
                "sni": "trojan.example.com",
                "server-cert-fingerprint": "AA:BB",
            },
            {
                "name": "anytls",
                "type": "anytls",
                "server": "anytls.example.com",
                "port": 443,
                "password": "secret",
                "sni": "anytls.example.com",
                "server-cert-fingerprint": "AA:BB",
            },
            {
                "name": "hysteria",
                "type": "hysteria",
                "server": "hysteria.example.com",
                "port": 443,
                "up-speed": 100,
                "down-speed": 200,
                "auth-str": "secret",
                "protocol": "udp",
                "obfs": "obfs-secret",
                "sni": "hysteria.example.com",
            },
            {
                "name": "hysteria2",
                "type": "hysteria2",
                "server": "hysteria2.example.com",
                "port": 443,
                "auth": "secret",
                "fast-open": True,
                "obfs": "gecko",
                "obfs-password": "obfs-secret",
                "up-speed": 100,
                "down-speed": 200,
                "server-cert-fingerprint": "AA:BB",
            },
            {
                "name": "vless",
                "type": "vless",
                "server": "vless.example.com",
                "port": 443,
                "uuid": "00000000-0000-0000-0000-000000000002",
                "flow": "xtls-rprx-direct",
                "tls": True,
                "client-fingerprint": "chrome",
                "reality-opts": {"public-key": "public", "short-id": "abcd"},
                "network": "xhttp",
                "xhttp-opts": {
                    "mode": "stream-up",
                    "path": "/xhttp",
                    "host": "vless.example.com",
                    "headers": {"User-Agent": "Stash"},
                },
            },
            {
                "name": "tuic",
                "type": "tuic",
                "server": "tuic.example.com",
                "port": 443,
                "version": 5,
                "uuid": "00000000-0000-0000-0000-000000000003",
                "password": "secret",
                "ports": "443,8443-8450",
                "hop-interval": 30,
                "sni": "tuic.example.com",
                "alpn": ["h3"],
            },
            {
                "name": "wireguard",
                "type": "wireguard",
                "server": "wireguard.example.com",
                "port": 51820,
                "ip": "10.0.0.2",
                "private-key": "private",
                "public-key": "public",
                "preshared-key": "shared",
                "dns": ["1.1.1.1"],
                "mtu": 1420,
                "reserved": [0, 0, 0],
                "keepalive": 45,
                "dialer-proxy": "ss",
            },
            {
                "name": "ssh",
                "type": "ssh",
                "server": "ssh.example.com",
                "port": 22,
                "user": "root",
                "private-key": "private",
                "private-key-passphrase": "passphrase",
            },
            {
                "name": "direct",
                "type": "direct",
                "interface-name": "utun3",
            },
        ]
    }


def _stash_cross_platform_source():
    return {
        "proxies": [
            {
                "name": "tailnet-auto",
                "type": "tailscale",
                "hostname": "stash-client",
                "control-url": "https://control.example.com",
                "ephemeral": True,
            },
            {
                "name": "masque",
                "type": "masque",
                "server": "masque.example.com",
                "port": 443,
                "private-key": "private",
                "public-key": "public",
                "ip": "172.16.0.2/32",
                "dns": ["1.1.1.1"],
                "network": "h3",
                "sni": "masque.example.com",
                "connect-uri": "https://masque.example.com/.well-known/masque",
                "mtu": 1280,
                "keepalive": 30,
            },
            {
                "name": "trust",
                "type": "trusttunnel",
                "server": "trust.example.com",
                "port": 443,
                "username": "user",
                "password": "secret",
                "quic": False,
                "sni": "trust.example.com",
                "alpn": ["h2"],
                "skip-cert-verify": True,
                "server-cert-fingerprint": "AA:BB",
            },
        ]
    }


def test_stash_dialect_preserves_common_fields_and_isolates_unknowns():
    parsed = StashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "http",
                    "type": "http",
                    "server": "example.com",
                    "port": 443,
                    "tls": True,
                    "server-cert-fingerprint": "AA:BB",
                    "udp": False,
                    "tfo": True,
                    "dialer-proxy": "upstream",
                    "benchmark-url": "https://example.com/ping",
                    "benchmark-disabled": True,
                }
            ]
        }
    )

    assert parsed.issues == []
    node = parsed.nodes[0]
    assert isinstance(node, HttpNode)
    assert node.udp is False
    assert node.tfo is True
    assert node.dialer_proxy == "upstream"
    assert node.extra == {
        "benchmark-url": "https://example.com/ping",
        "benchmark-disabled": True,
    }
    assert node.source_context.dialect == "stash"

    stash = StashEmitter().emit_result([node])
    assert stash.errors == []
    stash_proxy = stash.content["proxies"][0]
    assert stash_proxy["server-cert-fingerprint"] == "AA:BB"
    assert "fingerprint" not in stash_proxy
    assert stash_proxy["benchmark-url"] == "https://example.com/ping"
    assert stash_proxy["benchmark-disabled"] is True

    mihomo = ClashEmitter("clash-meta").emit_result([node])
    mihomo_proxy = mihomo.content["proxies"][0]
    assert mihomo_proxy["fingerprint"] == "AA:BB"
    assert "benchmark-disabled" not in mihomo_proxy
    assert "benchmark-url" not in mihomo_proxy
    assert any(
        issue.code == "conversion.unconsumed-source-field"
        and "benchmark-disabled" in issue.message
        for issue in mihomo.issues
    )


def test_stash_parser_rejects_conflicting_alias_fields():
    parsed = StashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "http-conflict",
                    "type": "http",
                    "server": "example.com",
                    "port": 443,
                    "tls": True,
                    "server-cert-fingerprint": "AA:BB",
                    "fingerprint": "CC:DD",
                },
                {
                    "name": "ssh-conflict",
                    "type": "ssh",
                    "server": "ssh.example.com",
                    "port": 22,
                    "user": "root",
                    "username": "admin",
                    "password": "secret",
                },
            ]
        }
    )

    assert parsed.nodes == []
    assert [issue.code for issue in parsed.issues] == ["parse.node", "parse.node"]
    assert "Conflicting Stash fields 'server-cert-fingerprint' and 'fingerprint'" in parsed.issues[0].message
    assert "Conflicting Stash fields 'user' and 'username'" in parsed.issues[1].message


def test_stash_emitter_rejects_tls_loss_and_crops_other_common_fields():
    node = HttpNode(
        name="http",
        type=Protocol.HTTP,
        server="example.com",
        port=443,
        tls=TLSSettings(
            enabled=True,
            certificate_sha256="AA:BB",
            verify_name="verify.example.com",
            certificate="client certificate",
        ),
        routing_mark=100,
    )

    emission = StashEmitter().emit_result([node])

    assert not emission.supported_nodes
    assert {i.field for i in emission.errors} >= {"tls.verify_name", "tls.certificate"}
    node.tls.verify_name = node.tls.certificate = None
    emission = StashEmitter().emit_result([node])
    proxy = emission.content["proxies"][0]
    assert proxy["server-cert-fingerprint"] == "AA:BB"
    assert "name-cert-verify" not in proxy
    assert "certificate" not in proxy
    assert "routing-mark" not in proxy
    assert any(
        issue.code == "conversion.unconsumed-source-field"
        and "routing-mark" in issue.message
        for issue in emission.issues
    )


def test_stash_shared_protocols_parse_emit_and_round_trip():
    parser = StashParser(source_kind="local")
    parsed = parser.parse_result(_stash_nodes())

    assert parsed.issues == []
    assert {node.type.value for node in parsed.nodes} == STASH_SHARED_PROTOCOLS
    nodes_by_name = {node.name: node for node in parsed.nodes}
    assert isinstance(nodes_by_name["http"], HttpNode)
    assert nodes_by_name["http"].tls.certificate_sha256 == "AA:BB"
    assert nodes_by_name["http"].source_context.dialect == "stash"
    assert isinstance(nodes_by_name["ssh"], SSHNode)
    assert nodes_by_name["ssh"].username == "root"
    assert "user" not in nodes_by_name["ssh"].extra

    emission = StashEmitter().emit_result(parsed.nodes)
    assert emission.errors == []
    by_name = {proxy["name"]: proxy for proxy in emission.content["proxies"]}
    assert set(by_name) == {proxy["name"] for proxy in _stash_nodes()["proxies"]}
    assert by_name["http"]["server-cert-fingerprint"] == "AA:BB"
    assert "fingerprint" not in by_name["http"]
    assert by_name["hysteria"]["up-speed"] == 100
    assert by_name["hysteria"]["down-speed"] == 200
    assert by_name["hysteria2"]["auth"] == "secret"
    assert by_name["hysteria2"]["up-speed"] == 100
    assert by_name["wireguard"]["keepalive"] == 45
    assert by_name["ssh"]["user"] == "root"
    assert by_name["tuic"]["version"] == 5
    assert by_name["tuic"]["ports"] == "443,8443-8450"
    assert by_name["vless"]["xhttp-opts"]["mode"] == "stream-up"
    assert by_name["direct"] == {
        "name": "direct",
        "type": "direct",
        "interface-name": "utun3",
    }

    reparsed = parser.parse_result(emission.content)
    assert reparsed.issues == []
    assert reparsed.nodes == parsed.nodes


def test_stash_semantic_aliases_convert_to_mihomo_names():
    parsed = StashParser(source_kind="local").parse_result(_stash_nodes())
    emission = ClashEmitter("clash-meta").emit_result(parsed.nodes)
    assert len(emission.errors) == 1
    assert emission.errors[0].node == "vless"
    assert emission.errors[0].field == "flow"
    by_name = {proxy["name"]: proxy for proxy in emission.content["proxies"]}

    assert by_name["http"]["fingerprint"] == "AA:BB"
    assert by_name["hysteria2"]["password"] == "secret"
    assert by_name["hysteria2"]["obfs"] == "gecko"
    assert by_name["wireguard"]["persistent-keepalive"] == 45
    assert by_name["ssh"]["username"] == "root"
    assert by_name["tuic"]["uuid"] == "00000000-0000-0000-0000-000000000003"
    assert "version" not in by_name["tuic"]
    vless = next(node for node in parsed.nodes if node.name == "vless")
    vless.flow = "xtls-rprx-vision"
    converted = ClashEmitter("clash-meta").emit_result([vless])
    assert converted.errors == []
    assert converted.content["proxies"][0]["xhttp-opts"]["mode"] == "stream-up"


@pytest.mark.parametrize(
    ("proxy", "field"),
    [
        (
            {
                "name": "ss",
                "type": "ss",
                "server": "example.com",
                "port": 8388,
                "cipher": "2022-blake3-chacha20-poly1305",
                "password": "secret",
            },
            "cipher",
        ),
        (
            {
                "name": "vmess",
                "type": "vmess",
                "server": "example.com",
                "port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "cipher": "zero",
            },
            "cipher",
        ),
        (
            {
                "name": "hysteria2",
                "type": "hysteria2",
                "server": "example.com",
                "port": 443,
                "auth": "secret",
                "obfs": "unknown",
                "obfs-password": "secret",
            },
            "obfs",
        ),
    ],
)
def test_stash_protocol_values_fail_closed(proxy, field):
    node = StashParser().parse_result({"proxies": [proxy]}).nodes[0]

    emission = StashEmitter().emit_result([node])

    assert emission.supported_nodes == []
    assert emission.errors[0].field == field


def test_stash_rejects_interface_and_dialer_combination():
    proxy = {
        "name": "http",
        "type": "http",
        "server": "example.com",
        "port": 80,
        "interface-name": "en0",
        "dialer-proxy": "upstream",
    }
    node = StashParser().parse_result({"proxies": [proxy]}).nodes[0]

    emission = StashEmitter().emit_result([node])

    assert emission.supported_nodes == []
    assert emission.errors[0].code == "conversion.unsupported-field-combination"


def test_mihomo_plugin_options_are_trimmed_to_stash_documented_fields():
    parsed = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "ss",
                    "type": "ss",
                    "server": "example.com",
                    "port": 8388,
                    "cipher": "aes-256-gcm",
                    "password": "secret",
                    "plugin": "v2ray-plugin",
                    "plugin-opts": {
                        "mode": "websocket",
                        "host": "example.com",
                        "path": "/ws",
                        "mux": 8,
                    },
                }
            ]
        }
    ).nodes[0]

    emission = StashEmitter().emit_result([parsed])

    assert emission.content["proxies"][0]["plugin-opts"] == {
        "mode": "websocket",
        "host": "example.com",
        "path": "/ws",
    }
    assert any(
        issue.code == "conversion.unconsumed-source-field"
        and "plugin-opts.mux" in issue.message
        for issue in emission.issues
    )


def test_stash_mieru_round_trips_and_converts_transport_value_domain():
    source = {
        "proxies": [
            {
                "name": "mieru",
                "type": "mieru",
                "server": "mieru.example.com",
                "port-range": "2012-2022",
                "transport": "tcp",
                "username": "user",
                "password": "secret",
            }
        ]
    }

    node = StashParser().parse_result(source).nodes[0]

    assert isinstance(node, MieruNode)
    assert node.transport is MieruTransport.TCP
    stash = StashEmitter().emit_result([node])
    assert stash.errors == []
    assert stash.content == source

    mihomo = ClashEmitter("clash-meta").emit_result([node])
    assert mihomo.errors == []
    assert mihomo.content["proxies"][0]["transport"] == "TCP"


def test_mihomo_mieru_emits_stash_lowercase_and_rejects_private_semantics():
    common = {
        "name": "mieru",
        "type": Protocol.MIERU,
        "server": "mieru.example.com",
        "port": 2012,
        "transport": MieruTransport.TCP,
        "username": "user",
        "password": "secret",
    }
    node = MieruNode(**common)

    emission = StashEmitter().emit_result([node])

    assert emission.errors == []
    assert emission.content["proxies"][0]["transport"] == "tcp"

    node.multiplexing = MieruMultiplexing.HIGH
    node.traffic_pattern = "dGVzdA=="
    accepted = StashEmitter().emit_result([node])
    assert accepted.errors == []
    assert accepted.content["proxies"][0]["multiplexing"] == "MULTIPLEXING_HIGH"
    assert accepted.content["proxies"][0]["traffic-pattern"] == "dGVzdA=="

    node.transport = MieruTransport.UDP
    rejected = StashEmitter().emit_result([node])
    assert rejected.supported_nodes == []
    assert rejected.errors[0].field == "transport"
    assert rejected.errors[0].code == "conversion.unsupported-protocol-variant"


def test_stash_mieru_rejects_undocumented_udp_transport():
    node = StashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "mieru",
                    "type": "mieru",
                    "server": "mieru.example.com",
                    "port": 2012,
                    "transport": "udp",
                    "username": "user",
                    "password": "secret",
                }
            ]
        }
    ).nodes[0]

    emission = StashEmitter().emit_result([node])

    assert emission.supported_nodes == []
    assert emission.errors[0].field == "transport"


def test_stash_juicity_is_strong_and_round_trips():
    source = {
        "proxies": [
            {
                "name": "juicity",
                "type": "juicity",
                "server": "juicity.example.com",
                "port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "password": "secret",
                "sni": "juicity.example.com",
                "alpn": ["h3"],
                "skip-cert-verify": True,
                "server-cert-fingerprint": "AA:BB",
            }
        ]
    }

    node = StashParser().parse_result(source).nodes[0]

    assert isinstance(node, JuicityNode)
    assert node.tls.enabled is True
    assert node.tls.certificate_sha256 == "AA:BB"
    emission = StashEmitter().emit_result([node])
    assert emission.errors == []
    assert emission.content == source
    assert StashParser().parse_result(emission.content).nodes == [node]


def test_juicity_is_stash_only_and_never_becomes_mihomo_strong_semantics():
    node = JuicityNode(
        name="juicity",
        type=Protocol.JUICITY,
        server="juicity.example.com",
        port=443,
        uuid="00000000-0000-0000-0000-000000000001",
        password="secret",
    )

    emission = ClashEmitter("clash-meta").emit_result([node])

    assert emission.supported_nodes == []
    assert emission.errors[0].field == "type"

    parsed_as_mihomo = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "future-juicity",
                    "type": "juicity",
                    "server": "example.com",
                    "port": 443,
                    "uuid": "u",
                    "password": "p",
                }
            ]
        }
    )
    assert parsed_as_mihomo.nodes == []
    assert parsed_as_mihomo.issues[0].severity.value == "error"
    assert parsed_as_mihomo.issues[0].code == "parse.node"


def test_stash_cross_platform_protocols_round_trip_documented_fields():
    source = _stash_cross_platform_source()
    parsed = StashParser(source_kind="local").parse_result(source)

    assert parsed.issues == []
    assert {node.type.value for node in parsed.nodes} == STASH_CROSS_PLATFORM_PROTOCOLS
    tailscale = parsed.nodes[0]
    assert isinstance(tailscale, TailscaleNode)
    assert tailscale.exit_node is None
    assert tailscale.exit_node_auto_fallback is True
    masque = parsed.nodes[1]
    assert isinstance(masque, MasqueNode)
    assert masque.mode is MasqueMode.CONNECT_IP
    assert masque.transport == "h3"
    assert masque.connect_uri == "https://masque.example.com/.well-known/masque"
    assert masque.extra == {"keepalive": 30}

    emission = StashEmitter().emit_result(parsed.nodes)

    assert emission.errors == []
    assert emission.content == source
    reparsed = StashParser(source_kind="local").parse_result(emission.content)
    assert reparsed.issues == []
    assert reparsed.nodes == parsed.nodes


@pytest.mark.parametrize(
    ("proxy", "expected"),
    [
        (
            {
                "name": "tailscale",
                "type": "tailscale",
                "auth-key": "tskey-auth-example",
                "hostname": "stash-client",
                "exit-node": "100.64.0.10",
            },
            {"hostname": "stash-client", "exit-node": "100.64.0.10"},
        ),
        (
            {
                "name": "masque",
                "type": "masque",
                "server": "masque.example.com",
                "port": 443,
                "private-key": "private",
                "public-key": "public",
                "ipv6": "fd00::2/128",
                "network": "h2",
                "connect-uri": "https://masque.example.com/connect-ip",
            },
            {
                "network": "h2",
                "uri": "https://masque.example.com/connect-ip",
            },
        ),
        (
            {
                "name": "trust",
                "type": "trusttunnel",
                "server": "trust.example.com",
                "port": 443,
                "username": "user",
                "password": "secret",
                "quic": True,
                "server-cert-fingerprint": "AA:BB",
            },
            {"quic": True, "fingerprint": "AA:BB"},
        ),
    ],
)
def test_stash_to_mihomo_cross_platform_golden_matrix(proxy, expected):
    node = StashParser().parse_result({"proxies": [proxy]}).nodes[0]
    node.source_provider = "stash-provider"

    emission = ClashEmitter("clash-meta").emit_result([node])

    assert emission.errors == []
    output = emission.content["proxies"][0]
    for key, value in expected.items():
        assert output[key] == value


def test_tailscale_omitted_exit_node_semantics_are_not_guessed():
    stash_node = StashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "stash-auto",
                    "type": "tailscale",
                    "auth-key": "tskey-auth-example",
                }
            ]
        }
    ).nodes[0]
    stash_node.source_provider = "stash-provider"

    to_mihomo = ClashEmitter("clash-meta").emit_result([stash_node])

    assert to_mihomo.supported_nodes == []
    issue = to_mihomo.errors[0]
    assert issue.protocol == "tailscale"
    assert issue.field == "exit_node_auto_fallback"
    assert issue.source == "stash-provider"
    assert issue.target == "mihomo"

    mihomo_node = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "mihomo-no-exit",
                    "type": "tailscale",
                    "auth-key": "tskey-auth-example",
                }
            ]
        }
    ).nodes[0]
    mihomo_node.source_provider = "mihomo-provider"

    to_stash = StashEmitter().emit_result([mihomo_node])

    assert to_stash.supported_nodes == []
    issue = to_stash.errors[0]
    assert issue.protocol == "tailscale"
    assert issue.field == "exit_node_auto_fallback"
    assert issue.source == "mihomo-provider"
    assert issue.target == "stash"


@pytest.mark.parametrize(
    "node",
    [
        MasqueNode(
            name="mihomo-l4",
            type=Protocol.MASQUE,
            server="masque.example.com",
            port=443,
            udp=False,
            mode=MasqueMode.H3_L4_PROXY,
            private_key="private",
            public_key="public",
            source_provider="mihomo-provider",
        ),
        MasqueNode(
            name="surge-forward",
            type=Protocol.MASQUE,
            server="masque.example.com",
            port=443,
            mode=MasqueMode.FORWARD_PROXY,
            username="user",
            password="secret",
            source_provider="surge-provider",
        ),
    ],
)
def test_stash_rejects_incompatible_masque_profiles(node):
    emission = StashEmitter().emit_result([node])

    assert emission.supported_nodes == []
    issue = emission.errors[0]
    assert issue.protocol == "masque"
    assert issue.field == "mode"
    assert issue.source == node.source_provider
    assert issue.target == "stash"
    assert issue.code == "conversion.unsupported-protocol-variant"


def test_stash_trust_tunnel_diagnoses_platform_only_semantics():
    unsupported = TrustTunnelNode(
        name="surge-ws",
        type=Protocol.TRUSTTUNNEL,
        server="trust.example.com",
        port=443,
        username="user",
        password="secret",
        websocket=True,
        headers="X-Test: value",
        source_provider="surge-provider",
    )

    rejected = StashEmitter().emit_result([unsupported])

    assert rejected.supported_nodes == []
    fields = {issue.field for issue in rejected.errors}
    assert {"headers", "websocket"} <= fields
    assert all(issue.protocol == "trusttunnel" for issue in rejected.errors)
    assert all(issue.source == "surge-provider" for issue in rejected.errors)
    assert all(issue.target == "stash" for issue in rejected.errors)

    lossy = TrustTunnelNode(
        name="mihomo-health",
        type=Protocol.TRUSTTUNNEL,
        server="trust.example.com",
        port=443,
        username="user",
        password="secret",
        health_check=True,
        source_provider="mihomo-provider",
    )
    warned = StashEmitter().emit_result([lossy])

    assert warned.errors == []
    issue = next(issue for issue in warned.issues if issue.field == "health_check")
    assert issue.protocol == "trusttunnel"
    assert issue.source == "mihomo-provider"
    assert issue.target == "stash"
    assert issue.code == "conversion.unconsumed-source-field"


def test_stash_3_6_to_5_1_ech_reality_snell_v6_xhttp_and_ssh_host_key():
    proxies = [
        {
            "name": "trojan-reality-ech",
            "type": "trojan",
            "server": "tr.example.com",
            "port": 443,
            "password": "secret",
            "sni": "www.example.com",
            "client-fingerprint": "chrome",
            "reality-opts": {
                "public-key": "dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4",
                "short-id": "0123",
                "support-x25519mlkem768": True,
            },
            "ech-opts": {"enable": True, "query-server-name": "ech.example.com"},
            "network": "ws",
            "ws-opts": {"path": "/hu", "v2ray-http-upgrade": True},
        },
        {
            "name": "vless-enc-xhttp",
            "type": "vless",
            "server": "vl.example.com",
            "port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "encryption": "mlkem768x25519plus.native.0rtt.key",
            "flow": "xtls-rprx-vision",
            "packet-encoding": "xudp",
            "network": "xhttp",
            "xhttp-opts": {
                "mode": "auto",
                "path": "/xhttp",
                "x-padding-bytes": "100-1000",
                "reuse-settings": {"max-concurrency": "16-32"},
            },
        },
        {
            "name": "snell-v6",
            "type": "snell",
            "server": "sn.example.com",
            "port": 443,
            "psk": "snell-psk-123456",
            "version": 6,
            "reuse": True,
            "mode": "unshaped",
            "userkey": "user-1",
        },
        {
            "name": "ssh-pinned",
            "type": "ssh",
            "server": "ssh.example.com",
            "port": 22,
            "username": "alice",
            "password": "pw",
            "host-key": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA"],
            "host-key-algorithms": ["ssh-ed25519"],
        },
        {
            "name": "juicity-hop",
            "type": "juicity",
            "server": "jc.example.com",
            "port": 443,
            "uuid": "00000000-0000-0000-0000-000000000002",
            "password": "pw",
            "ports": "443,8443-8450",
            "hop-interval": 30,
        },
    ]
    parsed = StashParser(source_kind="local").parse_result({"proxies": proxies})
    assert parsed.issues == []
    stash_out = StashEmitter().emit_result(parsed.nodes)
    assert stash_out.errors == []
    by_name = {p["name"]: p for p in stash_out.content["proxies"]}
    assert by_name["trojan-reality-ech"]["reality-opts"]["support-x25519mlkem768"] is True
    assert by_name["trojan-reality-ech"]["ech-opts"] == {"enable": True, "query-server-name": "ech.example.com"}
    assert by_name["trojan-reality-ech"]["ws-opts"]["v2ray-http-upgrade"] is True
    assert by_name["vless-enc-xhttp"]["encryption"] == "mlkem768x25519plus.native.0rtt.key"
    assert by_name["vless-enc-xhttp"]["packet-encoding"] == "xudp"
    assert by_name["vless-enc-xhttp"]["xhttp-opts"]["reuse-settings"] == {"max-concurrency": "16-32"}
    assert by_name["snell-v6"]["mode"] == "unshaped" and by_name["snell-v6"]["userkey"] == "user-1"
    assert by_name["ssh-pinned"]["user"] == "alice"
    assert by_name["ssh-pinned"]["host-key-algorithms"] == ["ssh-ed25519"]
    assert by_name["juicity-hop"]["ports"] == "443,8443-8450"

    # Cross-dialect Stash -> Mihomo preserves shared XHTTP extra, ECH, Snell v6, and SSH host-key
    mihomo_out = ClashEmitter("mihomo").emit_result(parsed.nodes[:4])
    assert mihomo_out.errors == []
    m_by_name = {p["name"]: p for p in mihomo_out.content["proxies"]}
    assert m_by_name["vless-enc-xhttp"]["xhttp-opts"]["x-padding-bytes"] == "100-1000"
    assert m_by_name["trojan-reality-ech"]["ech-opts"]["enable"] is True
