from subio_v2.adapters.catalog import get_emitter, get_parser
from subio_v2.adapters.clash_family.emitter import ClashEmitter
from subio_v2.adapters.clash_family.parser import ClashParser
from subio_v2.adapters.links.v2rayn import V2RayNEmitter
from subio_v2.adapters.surge.emitter import SurgeEmitter
from subio_v2.adapters.surge.parser import SurgeParser
from subio_v2.core.nodes import (
    RejectMode,
    RejectNode,
)
from subio_v2.core.results import IssueSeverity

CERT_SHA256 = ":".join(["AA"] * 32)


def _roundtrip(yaml_text: str) -> dict[str, dict]:
    nodes = ClashParser().parse_result(yaml_text).nodes
    proxies = ClashEmitter().emit_result(nodes).content["proxies"]
    return {proxy["name"]: proxy for proxy in proxies}


def _vmess(**extra):
    return {
        "proxies": [
            {
                "name": "vmess",
                "type": "vmess",
                "server": "example.com",
                "port": 443,
                "uuid": "00000000-0000-0000-0000-000000000001",
                "cipher": "auto",
                **extra,
            }
        ]
    }


def test_mihomo_tls_fingerprint_maps_to_server_certificate_sha256():
    node = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "tls",
                    "type": "anytls",
                    "server": "example.com",
                    "port": 443,
                    "password": "secret",
                    "fingerprint": CERT_SHA256,
                    "client-fingerprint": "chrome",
                    "name-cert-verify": "verify.example.com",
                }
            ]
        }
    ).nodes[0]

    assert node.tls.certificate_sha256 == CERT_SHA256
    assert node.tls.client_fingerprint == "chrome"
    assert node.tls.verify_name == "verify.example.com"

    proxy = ClashEmitter(platform="clash-meta").emit_result([node]).content[
        "proxies"
    ][0]
    assert proxy["fingerprint"] == CERT_SHA256
    assert proxy["client-fingerprint"] == "chrome"
    assert proxy["name-cert-verify"] == "verify.example.com"


def test_mihomo_anytls_disable_reuse_converts_to_surge_reuse_false():
    node = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "reuse",
                    "type": "anytls",
                    "server": "example.com",
                    "port": 443,
                    "password": "secret",
                    "disable-reuse": True,
                }
            ]
        }
    ).nodes[0]

    emission = SurgeEmitter().emit_result([node])

    assert node.reuse is False
    assert "disable-reuse" not in node.extra
    assert emission.errors == []
    assert "reuse=false" in emission.content
    mihomo_proxy = ClashEmitter(platform="clash-meta").emit_result([node]).content[
        "proxies"
    ][0]
    assert mihomo_proxy["disable-reuse"] is True


def test_mihomo_masque_uri_enters_shared_semantic_ir():
    connect_uri = "https://masque.example.com/.well-known/masque"
    node = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "masque",
                    "type": "masque",
                    "server": "masque.example.com",
                    "port": 443,
                    "private-key": "private",
                    "public-key": "public",
                    "ip": "10.0.0.2/32",
                    "uri": connect_uri,
                }
            ]
        }
    ).nodes[0]

    assert getattr(node, "connect_uri", None) == connect_uri
    assert "uri" not in node.extra
    proxy = ClashEmitter(platform="clash-meta").emit_result([node]).content[
        "proxies"
    ][0]
    assert proxy["uri"] == connect_uri


def test_mihomo_reject_uses_shared_reject_node_in_both_directions():
    mihomo_node = ClashParser().parse_result(
        {"proxies": [{"name": "deny", "type": "reject"}]}
    ).nodes[0]
    surge_node = SurgeParser().parse_result("deny = reject").nodes[0]
    emission = ClashEmitter(platform="clash-meta").emit_result([surge_node])

    assert isinstance(mihomo_node, RejectNode)
    assert mihomo_node.mode is RejectMode.REJECT
    assert emission.errors == []
    assert emission.supported_nodes == [surge_node]
    assert emission.content["proxies"][0]["type"] == "reject"


def test_clash_roundtrip_preserves_new_and_unknown_transports():
    proxies = _roundtrip(
        """
proxies:
  - name: vless-xhttp
    type: vless
    server: example.com
    port: 443
    uuid: u
    network: xhttp
    xhttp-opts:
      path: /x
      mode: stream-one
      no-grpc-header: false
  - name: vmess-future
    type: vmess
    server: example.com
    port: 443
    uuid: u
    network: future-transport
    future-opts: {mode: test}
"""
    )

    assert proxies["vless-xhttp"]["network"] == "xhttp"
    assert proxies["vless-xhttp"]["xhttp-opts"] == {
        "path": "/x",
        "mode": "stream-one",
        "no-grpc-header": False,
    }
    assert proxies["vmess-future"]["network"] == "future-transport"
    assert proxies["vmess-future"]["future-opts"] == {"mode": "test"}


def test_clash_roundtrip_preserves_unmodeled_nested_transport_fields():
    yaml_text = """
proxies:
  - name: vmess-ws
    type: vmess
    server: example.com
    port: 443
    uuid: u
    network: ws
    ws-opts:
      path: /ws
      v2ray-http-upgrade: false
      v2ray-http-upgrade-fast-open: true
  - name: trojan-grpc
    type: trojan
    server: example.com
    port: 443
    password: p
    network: grpc
    tls: false
    grpc-opts:
      grpc-service-name: svc
      grpc-user-agent: test-agent
      ping-interval: 0
      max-connections: 7
"""
    nodes = ClashParser().parse_result(yaml_text).nodes
    assert nodes[0].transport.extra["ws-opts"] == {
        "v2ray-http-upgrade": False,
        "v2ray-http-upgrade-fast-open": True,
    }
    assert nodes[1].transport.extra["grpc-opts"] == {
        "grpc-user-agent": "test-agent",
        "ping-interval": 0,
        "max-connections": 7,
    }
    assert nodes[1].tls.enabled is False

    rejected = ClashEmitter().emit_result(nodes)
    assert any(i.node == 'trojan-grpc' and i.field == 'tls.enabled' for i in rejected.errors)
    nodes[1].tls.enabled = True

    proxies = {
        proxy["name"]: proxy
        for proxy in ClashEmitter().emit_result(nodes).content["proxies"]
    }
    assert proxies["vmess-ws"]["ws-opts"] == {
        "path": "/ws",
        "v2ray-http-upgrade": False,
        "v2ray-http-upgrade-fast-open": True,
    }
    assert proxies["trojan-grpc"]["grpc-opts"] == {
        "grpc-service-name": "svc",
        "grpc-user-agent": "test-agent",
        "ping-interval": 0,
        "max-connections": 7,
    }
    assert proxies["trojan-grpc"]["tls"] is True


def test_clash_roundtrip_preserves_clash_only_protocol_fields():
    proxies = _roundtrip(
        """
proxies:
  - name: hysteria-fields
    type: hysteria
    server: example.com
    port: 443
    auth-str: p
    recv-window-conn: 123
    recv-window: 456
    disable-mtu-discovery: true
    fast-open: true
  - name: tuic-fields
    type: tuic
    server: example.com
    port: 443
    uuid: u
    password: p
    disable-sni: true
"""
    )

    assert proxies["hysteria-fields"]["recv-window-conn"] == 123
    assert proxies["hysteria-fields"]["recv-window"] == 456
    assert proxies["hysteria-fields"]["disable-mtu-discovery"] is True
    assert proxies["hysteria-fields"]["fast-open"] is True
    assert proxies["tuic-fields"]["disable-sni"] is True


def test_wireguard_interface_and_allowed_ips_roundtrip_independently():
    yaml_text = """
proxies:
  - name: wg-both
    type: wireguard
    server: example.com
    port: 51820
    private-key: private
    public-key: public
    ip: 10.0.0.2/32
    allowed-ips: [10.0.0.0/8, fd00::/8]
  - name: wg-allowed-only
    type: wireguard
    server: example.com
    port: 51820
    private-key: private
    public-key: public
    allowed-ips: [10.0.0.0/8]
"""
    nodes = ClashParser().parse_result(yaml_text).nodes
    assert nodes[0].interface_ip == "10.0.0.2/32"
    assert nodes[0].allowed_ips == ["10.0.0.0/8", "fd00::/8"]
    assert nodes[1].interface_ip is None
    assert nodes[1].allowed_ips == ["10.0.0.0/8"]

    proxies = {
        proxy["name"]: proxy
        for proxy in ClashEmitter().emit_result(nodes).content["proxies"]
    }
    assert proxies["wg-both"]["ip"] == "10.0.0.2/32"
    assert proxies["wg-both"]["allowed-ips"] == ["10.0.0.0/8", "fd00::/8"]
    assert "ip" not in proxies["wg-allowed-only"]
    assert proxies["wg-allowed-only"]["allowed-ips"] == ["10.0.0.0/8"]


def test_emission_result_normalizes_capability_issue_fields():
    node = (
        ClashParser()
        .parse_result(
            """
proxies:
  - name: socks-tls
    type: socks5
    server: example.com
    port: 443
    tls: true
"""
        )
        .nodes[0]
    )
    node.source_provider = "source-a"

    result = V2RayNEmitter().emit_result([node])

    assert result.content == ""
    assert result.supported_nodes == []
    assert len(result.errors) == 1
    issue = result.errors[0]
    assert issue.severity == IssueSeverity.ERROR
    assert issue.node == "socks-tls"
    assert issue.protocol == "socks5"
    assert issue.source == "source-a"
    assert issue.target == "v2rayn"
    assert issue.field == "tls"
    assert issue.stage == "capability"


def test_semantic_features_are_errors_when_target_would_drop_them():
    hysteria2 = (
        ClashParser()
        .parse_result(
            """
proxies:
  - name: hy2-obfs
    type: hysteria2
    server: example.com
    port: 443
    password: p
    obfs: salamander
    obfs-password: secret
"""
        )
        .nodes[0]
    )
    vmess = (
        ClashParser()
        .parse_result(
            """
proxies:
  - name: vmess-cipher
    type: vmess
    server: example.com
    port: 443
    uuid: u
    cipher: unsupported-cipher
"""
        )
        .nodes[0]
    )

    assert SurgeEmitter().check_node(hysteria2).supported is True
    assert (
        "salamander-password=secret" in SurgeEmitter().emit_result([hysteria2]).content
    )
    assert V2RayNEmitter().check_node(vmess).supported is False


def test_hysteria_mbps_and_http_variants_convert_to_singbox():
    from subio_v2.core.nodes import HttpNode, HttpVariant, TLSSettings

    hy = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "hy-mbps",
                    "type": "hysteria",
                    "server": "hy.example.test",
                    "port": 443,
                    "up-speed": 10,
                    "down-speed": 50,
                    "auth-str": "secret",
                }
            ]
        }
    ).nodes[0]
    assert hy.up is None and hy.down is None
    sb_hy = get_emitter("sing-box").emit_result([hy])
    assert not sb_hy.errors
    assert sb_hy.content["outbounds"][0]["up_mbps"] == 10

    http_node = HttpNode(
        name="https-explicit",
        server="proxy.example.test",
        port=443,
        udp=False,
        variant=HttpVariant.HTTPS,
        tls=TLSSettings(enabled=True),
    )
    sb_http = get_emitter("sing-box").emit_result([http_node])
    assert not sb_http.errors
    assert sb_http.content["outbounds"][0]["type"] == "http"


def test_bool_versions_and_surge_wireguard_list_ip_do_not_bypass_or_crash():
    from pydantic import ValidationError
    import pytest

    from subio_v2.core.nodes import (
        HttpNode,
        ShadowTLSNode,
        SnellNode,
        TLSSettings,
        WireguardNode,
    )

    with pytest.raises(ValidationError):
        SnellNode(name="s", server="example.test", port=443, psk="p", version=True)
    with pytest.raises(ValidationError):
        ShadowTLSNode(name="st", server="example.test", port=443, udp=False, version=True)
    assert not SurgeEmitter().check_node(
        SnellNode(name="s", server="example.test", port=443, psk="p", version=99)
    ).supported
    assert not ClashEmitter().check_node(
        SnellNode(name="s", server="example.test", port=443, psk="p", version=99)
    ).supported
    assert not get_emitter("sing-box").check_node(
        ShadowTLSNode(name="st", server="example.test", port=443, udp=False, version=99)
    ).supported

    wg_list = WireguardNode(
        name="wg",
        server="wg.example.test",
        port=51820,
        private_key="priv",
        public_key="pub",
        interface_ip=["10.0.0.2/32", "10.0.0.3/32"],
    )
    wg_emit = SurgeEmitter().emit_result([wg_list])
    assert wg_emit.supported_nodes == []
    assert any(issue.field == "interface_ip" for issue in wg_emit.errors)

    plain_http = HttpNode(
        name="plain",
        server="example.test",
        port=80,
        tls=TLSSettings(enabled=False, server_name="leak.example.test", skip_cert_verify=True),
    )
    out = SurgeEmitter().emit_result([plain_http]).content
    assert "sni=" not in out and "skip-cert-verify=" not in out


def test_v2rayn_parser_handles_unpadded_base64_trojan_colon_password_and_validates_nodes():
    import base64
    from subio_v2.adapters.links.parser import V2RayNParser

    raw = "trojan://user%3Apass:extra@example.test:443#t1\nvless://uuid@example.test#no-port\n"
    encoded = base64.b64encode(raw.encode()).decode().rstrip("=")
    parsed = V2RayNParser().parse_result(encoded)
    assert len(parsed.nodes) == 1
    assert parsed.nodes[0].name == "t1"
    assert parsed.nodes[0].password == "user:pass:extra"
    assert parsed.issues and any("port" in issue.field for issue in parsed.issues)


def test_unknown_fields_round_trip_only_within_the_same_dialect():
    node = ClashParser().parse_result(
        _vmess(**{"future-mihomo-field": {"enabled": False}})
    ).nodes[0]

    mihomo = ClashEmitter("clash-meta").emit_result([node])
    stash = ClashEmitter("stash").emit_result([node])

    assert mihomo.content["proxies"][0]["future-mihomo-field"] == {
        "enabled": False
    }
    assert "future-mihomo-field" not in stash.content["proxies"][0]
    assert any(
        issue.code == "conversion.unconsumed-source-field"
        and issue.field == "extra.mihomo"
        for issue in stash.issues
    )


def test_nested_transport_extra_is_not_leaked_across_dialects():
    node = ClashParser().parse_result(
        _vmess(
            network="ws",
            **{
                "ws-opts": {
                    "path": "/ws",
                    "headers": {"Host": "example.com"},
                    "future-option": False,
                }
            },
        )
    ).nodes[0]

    mihomo = ClashEmitter("clash-meta").emit_result([node])
    stash = ClashEmitter("stash").emit_result([node])

    assert mihomo.content["proxies"][0]["ws-opts"]["future-option"] is False
    assert "future-option" not in stash.content["proxies"][0]["ws-opts"]
    assert any(
        issue.field == "transport.extra.mihomo"
        and issue.code == "conversion.unconsumed-source-field"
        for issue in stash.issues
    )


def test_modeled_fields_are_gated_by_target_capability():
    node = ClashParser().parse_result(
        _vmess(
            tfo=True,
            tls=True,
            smux={"enabled": True},
            **{"ech-opts": {"pqkem-grease": True}},
        )
    ).nodes[0]

    clash = ClashEmitter("clash").emit_result([node])
    assert not clash.supported_nodes
    assert any(issue.field == "tls.ech_opts" for issue in clash.errors)
    node.tls.ech_opts = None
    clash = ClashEmitter("clash").emit_result([node])
    proxy = clash.content["proxies"][0]

    assert "tfo" not in proxy
    assert "smux" not in proxy
    assert "ech-opts" not in proxy
    assert any(
        issue.code == "conversion.unconsumed-source-field"
        for issue in clash.issues
    )


def test_clash_strict_bool_rejects_string_false_and_non_bools():
    cases = [
        {"name": "n", "type": "trojan", "server": "example.test", "port": 443,
         "password": "p", "skip-cert-verify": "false"},
        {"name": "n", "type": "vmess", "server": "example.test", "port": 443,
         "uuid": "u", "tls": "false"},
        {"name": "n", "type": "ss", "server": "example.test", "port": 443,
         "cipher": "aes-256-gcm", "password": "p", "udp": "false"},
        {"name": "n", "type": "ss", "server": "example.test", "port": 443,
         "cipher": "aes-256-gcm", "password": "p", "tfo": "false"},
        {"name": "n", "type": "anytls", "server": "example.test", "port": 443,
         "password": "p", "disable-reuse": "false"},
        {"name": "n", "type": "vmess", "server": "example.test", "port": 443,
         "uuid": "u", "global-padding": "false"},
        {"name": "n", "type": "trojan", "server": "example.test", "port": 443,
         "password": "p", "smux": {"enabled": "false"}},
        {"name": "n", "type": "vmess", "server": "example.test", "port": 443,
         "uuid": "u", "alterId": True},
    ]
    parser = get_parser("mihomo", source_kind="local")
    for proxy in cases:
        parsed = parser.parse_result({"proxies": [proxy]})
        assert not parsed.nodes, f"expected parse error for {proxy}"
        assert parsed.issues
