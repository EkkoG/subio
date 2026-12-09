"""Round-trip tests for all Clash Meta proxy types (meta-json-schema)."""

import json
from pathlib import Path

import pytest

import subio_v2.adapters.clash_family.codecs as clash_registry
from subio_v2.adapters.clash_family.emitter import ClashEmitter, StashEmitter
from subio_v2.adapters.clash_family.parser import ClashParser, StashParser
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import (
    DirectNode,
    DNSNode,
    GostRelayNode,
    MasqueNode,
    MieruNode,
    OpenVPNNode,
    Protocol,
    RematchNode,
    ShadowQUICNode,
    SourcePassthroughNode,
    SudokuNode,
    TailscaleNode,
    TrustTunnelNode,
)


def _roundtrip(yaml_text: str) -> list[dict]:
    nodes = ClashParser(source_kind="local").parse_result(yaml_text).nodes
    out = ClashEmitter().emit_result(nodes).content
    return out["proxies"]


def test_all_clash_meta_proxy_types_parse_and_roundtrip():
    yaml_text = """
proxies:
  - {name: ss1, type: ss, server: s1, port: 100, cipher: aes-256-gcm, password: p}
  - {name: ssr1, type: ssr, server: s2, port: 101, cipher: aes-256-cfb, password: p2, obfs: tls1.2_ticket_auth, protocol: auth_aes128_sha1}
  - {name: vm1, type: vmess, server: s3, port: 443, uuid: u, cipher: auto, tls: true, sni: h}
  - {name: vl1, type: vless, server: s4, port: 443, uuid: v, tls: true, sni: h}
  - {name: tr1, type: trojan, server: s5, port: 443, password: tp, tls: true, sni: h}
  - {name: sk1, type: socks5, server: s6, port: 1080, tls: true, sni: socks.example.com}
  - {name: ht1, type: http, server: s7, port: 8080, tls: true, sni: tls.example.com, headers: {User-Agent: UA}, future-field: false}
  - {name: sn1, type: snell, server: s8, port: 9000, psk: key, version: 3, obfs-opts: {mode: tls, host: bing.com}}
  - {name: hy1, type: hysteria, server: s9, port: 8443, up: 10 Mbps, down: 50 Mbps, auth-str: secret}
  - {name: h21, type: hysteria2, server: s10, port: 8443, password: hpw, sni: h2}
  - {name: wg1, type: wireguard, server: s11, port: 51820, private-key: pk, public-key: pub, ip: 10.0.0.2/32}
  - {name: tc1, type: tuic, server: s12, port: 8443, uuid: 00000000-0000-0000-0000-000000000001, password: pw, sni: t}
  - {name: at1, type: anytls, server: s13, port: 8443, password: apw, sni: a}
  - {name: sh1, type: ssh, server: s14, port: 22, username: u, password: p, private-key: key, private-key-passphrase: passphrase, host-key: [host-key], host-key-algorithms: [ssh-ed25519]}
  - {name: mr1, type: mieru, server: s15, port: 2999, transport: TCP, username: mu, password: mp}
  - {name: gr1, type: gost-relay, server: s15b, port: 443, forward: true, tls: true}
  - {name: rm1, type: rematch, target-rematch-name: streaming}
  - {name: sq1, type: shadowquic, server: s15c, port: 443, zero-rtt: true}
  - {name: sd1, type: sudoku, server: s16, port: 8443, key: mykey}
  - {name: mq1, type: masque, server: s17, port: 443, private-key: pk2, public-key: pub2, ip: 10.1.0.2/32}
  - {name: tt1, type: trusttunnel, server: s18, port: 443, username: tu, password: tp}
  - name: ov1
    type: openvpn
    server: s19
    port: 1194
    ca: ca-content
    tls-crypt: tc-content
    username: ou
  - {name: ts1, type: tailscale, auth-key: ak}
  - {name: dr1, type: direct}
  - {name: dn1, type: dns}
  - {name: reject1, type: reject}
"""
    schema = Path(__file__).parent / "fixtures/mihomo/schema/proxies-88d5239.json"
    expected_types = set(json.loads(schema.read_text())["proxy_types"])
    nodes = ClashParser(source_kind="local").parse_result(yaml_text).nodes
    assert len(nodes) == len(expected_types)
    types = {n.type for n in nodes}
    assert Protocol.SHADOWSOCKS in types
    assert Protocol.SHADOWSOCKSR in types
    assert Protocol.MIERU in types
    assert Protocol.SUDOKU in types
    assert Protocol.TAILSCALE in types
    assert Protocol.DIRECT in types
    by_node_name = {node.name: node for node in nodes}
    assert isinstance(by_node_name["mq1"], MasqueNode)
    assert isinstance(by_node_name["mr1"], MieruNode)
    assert isinstance(by_node_name["gr1"], GostRelayNode)
    assert isinstance(by_node_name["rm1"], RematchNode)
    assert isinstance(by_node_name["sq1"], ShadowQUICNode)
    assert isinstance(by_node_name["sd1"], SudokuNode)
    assert isinstance(by_node_name["ov1"], OpenVPNNode)
    assert isinstance(by_node_name["tt1"], TrustTunnelNode)
    assert isinstance(by_node_name["ts1"], TailscaleNode)
    assert isinstance(by_node_name["dr1"], DirectNode)
    assert isinstance(by_node_name["dn1"], DNSNode)

    proxies = _roundtrip(yaml_text)
    assert len(proxies) == len(expected_types)
    assert {proxy["type"] for proxy in proxies} == expected_types
    by_name = {p["name"]: p for p in proxies}
    assert by_name["ssr1"]["type"] == "ssr"
    assert by_name["sn1"]["obfs-opts"]["mode"] == "tls"
    assert by_name["hy1"]["type"] == "hysteria"
    assert by_name["mr1"]["transport"] == "TCP"
    assert by_name["ts1"]["type"] == "tailscale"
    assert by_name["dr1"]["type"] == "direct"
    assert by_name["sk1"]["sni"] == "socks.example.com"
    assert by_name["ht1"]["sni"] == "tls.example.com"
    assert by_name["ht1"]["headers"] == {"User-Agent": "UA"}
    assert by_name["ht1"]["future-field"] is False
    assert by_name["sh1"]["private-key-passphrase"] == "passphrase"
    assert by_name["sh1"]["host-key"] == ["host-key"]
    assert by_name["sh1"]["host-key-algorithms"] == ["ssh-ed25519"]


def test_shadowsocks_udp_over_tcp_fields_roundtrip():
    yaml_text = """
proxies:
  - name: ss-uot-enabled
    type: ss
    server: s
    port: 443
    cipher: chacha20-ietf-poly1305
    password: pw
    udp-over-tcp: true
    udp-over-tcp-version: 2
  - name: ss-uot-falsy
    type: ss
    server: s
    port: 443
    cipher: chacha20-ietf-poly1305
    password: pw
    udp-over-tcp: false
    udp-over-tcp-version: 0
"""
    nodes = ClashParser(source_kind="local").parse_result(yaml_text).nodes
    nodes_by_name = {node.name: node for node in nodes}
    assert nodes_by_name["ss-uot-enabled"].extra["udp-over-tcp"] is True
    assert nodes_by_name["ss-uot-enabled"].extra["udp-over-tcp-version"] == 2
    assert nodes_by_name["ss-uot-falsy"].extra["udp-over-tcp"] is False
    assert nodes_by_name["ss-uot-falsy"].extra["udp-over-tcp-version"] == 0

    proxies = ClashEmitter().emit_result(nodes).content["proxies"]
    proxies_by_name = {proxy["name"]: proxy for proxy in proxies}
    assert proxies_by_name["ss-uot-enabled"]["udp-over-tcp"] is True
    assert proxies_by_name["ss-uot-enabled"]["udp-over-tcp-version"] == 2
    assert proxies_by_name["ss-uot-falsy"]["udp-over-tcp"] is False
    assert proxies_by_name["ss-uot-falsy"]["udp-over-tcp-version"] == 0


def test_tuic_extra_fields_roundtrip():
    yaml_text = """
proxies:
  - name: tuic-full
    type: tuic
    server: s
    port: 8443
    uuid: 00000000-0000-0000-0000-000000000001
    password: pw
    sni: host
    congestion-controller: bbr
    udp-relay-mode: quic
    heartbeat-interval: 15000
"""
    nodes = ClashParser(source_kind="local").parse_result(yaml_text).nodes
    assert nodes[0].type == Protocol.TUIC
    assert nodes[0].extra.get("congestion-controller") == "bbr"
    proxies = ClashEmitter().emit_result(nodes).content["proxies"]
    assert proxies[0]["congestion-controller"] == "bbr"
    assert proxies[0]["udp-relay-mode"] == "quic"


def test_clash_meta_source_context_is_normalized_to_mihomo():
    node = ClashParser(DialectContext("clash-meta", "yaml")).parse_result(
        {"proxies": [{"name": "future", "type": "future-protocol"}]}
    ).nodes[0]

    assert node.source_context.dialect == "mihomo"
    assert ClashEmitter("mihomo").emit_result([node]).supported_nodes == [node]


@pytest.mark.parametrize(
    ("parser", "emitter", "cross_emitter"),
    [
        (ClashParser(source_kind="local"), ClashEmitter("mihomo"), StashEmitter()),
        (
            ClashParser(DialectContext("clash", "yaml")),
            ClashEmitter("clash"),
            ClashEmitter("mihomo"),
        ),
        (StashParser(), StashEmitter(), ClashEmitter("mihomo")),
    ],
)
def test_unknown_yaml_type_is_lossless_only_within_its_source_platform(
    parser, emitter, cross_emitter
):
    source = {
        "proxies": [
            {
                "name": "future",
                "type": "future-protocol",
                "server": "example.com",
                "port": 443,
                "credential": "secret",
                "enabled": False,
                "count": 0,
                "empty": "",
                "future-opts": {"enabled": False, "count": 0},
            }
        ]
    }

    node = parser.parse_result(source).nodes[0]
    assert isinstance(node, SourcePassthroughNode)
    assert node.type is Protocol.SOURCE_PASSTHROUGH
    assert node.original_type == "future-protocol"
    assert node.raw == source["proxies"][0]
    assert clash_registry.get(node.type) is None
    same_platform = emitter.emit_result([node])
    cross_platform = cross_emitter.emit_result([node])

    assert same_platform.content == source
    assert same_platform.issues == []
    assert cross_platform.content["proxies"] == []
    assert cross_platform.errors == []
    assert cross_platform.issues[0].code == "conversion.ignored-source-passthrough"


def test_clash_parser_invalid_yaml_raises_value_error():
    with pytest.raises(ValueError, match=r"YAML parse error \(ScannerError\); line=1; column=10"):
        ClashParser().parse_result("not: yaml: : :")


def test_clash_parser_missing_proxies_raises_value_error():
    with pytest.raises(ValueError, match="missing 'proxies'"):
        ClashParser().parse_result({"hello": "world"})


def test_clash_parse_result_reports_bad_nodes_instead_of_silently_dropping_them():
    result = ClashParser().parse_result(
        """
proxies:
  - {name: ok, type: ss, server: s, port: 1, cipher: aes-256-gcm, password: p}
  - {name: bad, type: ss, server: s, port: notint, cipher: aes-256-gcm, password: p}
"""
    )

    assert [node.name for node in result.nodes] == ["ok"]
    assert len(result.issues) == 1
    assert result.issues[0].node == "bad"
    assert result.issues[0].stage == "parse"
    assert result.issues[0].code == "parse.node"


def test_emitter_rejects_unknown_platform_and_mihomo_alias_matches_canonical():
    from subio_v2.adapters.catalog import get_emitter
    from subio_v2.adapters.target import TargetValidationService
    from subio_v2.core.nodes import VlessNode

    with pytest.raises(ValueError, match="Unknown platform"):
        ClashEmitter(platform="unknown")

    node = VlessNode(
        name="vless",
        type=Protocol.VLESS,
        server="v.example.com",
        port=443,
        uuid="00000000-0000-0000-0000-000000000001",
    )
    canonical = get_emitter("mihomo")
    alias = get_emitter("clash-meta")
    assert alias.emit_result([node]) == canonical.emit_result([node])
    assert all(issue.target == "mihomo" for issue in alias.emit_result([node]).issues)
    assert TargetValidationService("clash-meta").platform == "mihomo"
    assert TargetValidationService("clash-meta").check_node(node) == TargetValidationService("mihomo").check_node(node)
