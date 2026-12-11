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
    Network,
    OpenVPNNode,
    Protocol,
    RematchNode,
    ShadowQUICNode,
    SourcePassthroughNode,
    SudokuNode,
    TailscaleNode,
    TrustTunnelNode,
)

CERT_SHA256 = ":".join(["AA"] * 32)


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
  - {name: zt1, type: zerotier, network: 8056c2e21c000001, orbit: [{world: 00000000deadbeef, seed: abcdef0123}]}
  - {name: et1, type: easytier, network-name: team-net, peers: ["tcp://et.example.com:11010"]}
  - {name: dr1, type: direct}
  - {name: dn1, type: dns}
  - {name: reject1, type: reject}
"""
    schema = Path(__file__).parent / "fixtures/mihomo/schema/proxies-304a668.json"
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
    assert nodes_by_name["ss-uot-enabled"].udp_over_tcp is True
    assert nodes_by_name["ss-uot-enabled"].udp_over_tcp_version == 2
    assert nodes_by_name["ss-uot-falsy"].udp_over_tcp is False
    assert nodes_by_name["ss-uot-falsy"].udp_over_tcp_version == 0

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


def test_vmess_transports_ws_h2_http_grpc_and_smux_tls_fields():
    yaml_text = f"""
proxies:
  - name: vm-ws
    type: vmess
    server: s
    port: 443
    uuid: u
    network: ws
    ws-opts: {{path: /ws, headers: {{Host: h}}}}
    tls: true
    sni: host
    alpn: ["h2", "http/1.1"]
    fingerprint: {CERT_SHA256}
    client-fingerprint: randomized
    smux: {{enabled: true, protocol: smux, max-connections: 8, min-streams: 4, max-streams: 16, padding: true}}
  - {{name: vm-h2, type: vmess, server: s, port: 443, uuid: u2, network: h2, h2-opts: {{host: ["h2.example"], path: /h2p}}, tls: true, sni: h2.example}}
  - {{name: vm-http, type: vmess, server: s, port: 80, uuid: u3, network: http, http-opts: {{method: GET, path: /http, headers: {{Host: hh}}}}}}
  - {{name: vm-grpc, type: vmess, server: s, port: 8443, uuid: u4, network: grpc, grpc-opts: {{grpc-service-name: svc}}}}
"""
    vm_ws, vm_h2, vm_http, vm_grpc = ClashParser().parse_result(yaml_text).nodes
    assert vm_ws.type == Protocol.VMESS and vm_ws.transport.network == Network.WS
    assert vm_ws.transport.path == "/ws" and vm_ws.transport.headers.get("Host") == "h"
    assert vm_ws.tls.enabled and vm_ws.tls.server_name == "host"
    assert vm_ws.tls.alpn == ["h2", "http/1.1"]
    assert vm_ws.tls.certificate_sha256 == CERT_SHA256 and vm_ws.tls.client_fingerprint == "randomized"
    assert vm_ws.smux.enabled and vm_ws.smux.max_connections == 8 and vm_ws.smux.padding
    assert vm_h2.transport.network == Network.H2
    assert vm_h2.transport.host == ["h2.example"] and vm_h2.transport.path == "/h2p"
    assert vm_http.transport.network == Network.HTTP
    assert vm_http.transport.method == "GET" and vm_http.transport.path == "/http"
    assert vm_http.transport.headers.get("Host") == "hh"
    assert vm_grpc.transport.network == Network.GRPC
    assert vm_grpc.transport.grpc_service_name == "svc"
    assert vm_grpc.tls.enabled is False


def test_grpc_preserves_explicit_tls_false():
    yaml_text = """
proxies:
  - {name: vm-grpc-no-tls, type: vmess, server: s, port: 8443, uuid: u, network: grpc, tls: false}
  - {name: vless-grpc-no-tls, type: vless, server: s, port: 8443, uuid: u, network: grpc, tls: false}
  - {name: trojan-grpc-no-tls, type: trojan, server: s, port: 8443, password: p, network: grpc, tls: false}
"""
    vm, vless, trojan = ClashParser().parse_result(yaml_text).nodes
    assert vm.transport.network == Network.GRPC and vm.tls.enabled is False
    assert vless.transport.network == Network.GRPC and vless.tls.enabled is False
    assert trojan.transport.network == Network.GRPC and trojan.tls.enabled is False


def test_vless_reality_and_tls_options_and_names():
    yaml_text = """
proxies:
  - {name: v-reality, type: vless, server: r.example, port: 443, uuid: uv, tls: true, sni: r.example, reality-opts: {public-key: pk, short-id: sid}}
  - {name: v-tls, type: vless, server: t.example, port: 443, uuid: uv2, tls: true, sni: t.example, alpn: ["h2"], skip-cert-verify: true}
"""
    v_reality, v_tls = ClashParser().parse_result(yaml_text).nodes
    assert v_reality.tls.enabled and v_reality.tls.reality_opts == {"public-key": "pk", "short-id": "sid"}
    assert v_tls.tls.enabled and v_tls.tls.server_name == "t.example" and v_tls.tls.alpn == ["h2"]
    assert v_tls.tls.skip_cert_verify is True


def test_hysteria2_ech_opts_and_rates():
    yaml_text = """
proxies:
  - {name: h2-ech, type: hysteria2, server: s, port: 443, password: p, sni: h2, up: 20 Mbps, down: 100 Mbps, ech-opts: {pqkem-grease: true}, obfs: salamander, obfs-password: op}
"""
    h2n = ClashParser().parse_result(yaml_text).nodes[0]
    assert h2n.tls.enabled and h2n.tls.ech_opts == {"pqkem-grease": True}
    assert h2n.up == "20 Mbps" and h2n.down == "100 Mbps"
    assert h2n.obfs == "salamander" and h2n.obfs_password == "op"


def test_parser_preserves_additional_protocol_fields():
    yaml_text = """
proxies:
  - name: vm-full
    type: vmess
    server: s
    port: 443
    uuid: u
    cipher: auto
    global-padding: true
    packet-encoding: packetmix
    network: ws
    ws-opts: {path: /ws, headers: {Host: h}, max-early-data: 2048, early-data-header-name: Early-Data}
    smux: {brutal-opts: {enabled: true, up: 5, down: 10}}
  - {name: vless-full, type: vless, server: s, port: 443, uuid: v, packet-encoding: packetmix}
  - {name: ss-basic, type: ss, server: s, port: 1, cipher: aes-256-gcm, password: p, udp: false}
  - {name: anytls-full, type: anytls, server: s, port: 8443, password: ap, idle-session-check-interval: 15, idle-session-timeout: 60, min-idle-session: 3}
  - {name: h2-more, type: hysteria2, server: s, port: 8443, password: hpw, ports: "443,444-450", hop-interval: 60}
"""
    vm, vless, ss, anytls, h2 = ClashParser(source_kind="local").parse_result(yaml_text).nodes
    assert vm.global_padding is True
    assert vm.packet_encoding == "packetmix"
    assert vm.transport.max_early_data == 2048
    assert vm.transport.early_data_header_name == "Early-Data"
    assert vm.smux.brutal_opts == {"enabled": True, "up": 5, "down": 10}
    assert vless.packet_encoding == "packetmix"
    assert ss.udp is False
    assert anytls.idle_session_check_interval == 15
    assert anytls.idle_session_timeout == 60
    assert anytls.min_idle_session == 3
    assert h2.ports == "443,444-450"
    assert h2.hop_interval == 60
