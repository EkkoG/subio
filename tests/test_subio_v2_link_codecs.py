import base64
import json
import urllib.parse
from urllib.parse import parse_qs, urlencode, urlsplit

import pytest
import yaml

from subio_v2.adapters.catalog import get_emitter, get_parser
from subio_v2.adapters.clash_family.parser import ClashParser
from subio_v2.adapters.links import codecs as link
from subio_v2.adapters.links.parser import V2RayNParser
from subio_v2.adapters.links.v2rayn import V2RayNEmitter
from subio_v2.adapters.surge.emitter import SurgeEmitter
from subio_v2.adapters.surge.parser import SurgeParser
from subio_v2.core.dialect import DialectContext
from subio_v2.core.errors import ArtifactGenerationError
from subio_v2.core.nodes import (
    AnyTLSNode, DirectNode, HttpNode, HttpVariant, Hysteria2Node, JuicityNode,
    NaiveNode, Network, Protocol, ShadowsocksNode, ShadowsocksRNode, SnellNode,
    Socks5Node, SSHNode, TLSSettings, TransportSettings, TrojanNode,
    TrustTunnelNode, TUICNode, VlessNode, VmessNode, WireguardNode, WireguardPeer,
)
from subio_v2.workflow.config import ConfigLoader
from subio_v2.workflow.engine import WorkflowEngine
from subio_v2.workflow.parameters import normalize_parameters
from subio_v2.workflow.rendering import prepare_resources

USER_ID = "2cae91b3-f85c-433b-88ee-a002b9ed6d61"
PUBLIC_KEY = "dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4"
VLESS_BASE = f"vless://{USER_ID}@example.com:443?"


def _b64(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def _vmess_uri(**fields) -> str:
    data = {"ps": "vm", "add": "example.test", "port": 443, "id": "synthetic", "net": "tcp", **fields}
    return "vmess://" + _b64(json.dumps(data))


def _node(protocol: str = "vmess"):
    data = {"name": "node", "type": protocol, "server": "example.test", "port": 443, "tls": True}
    if protocol in {"vmess", "vless", "tuic"}:
        data["uuid"] = "synthetic-uuid"
    if protocol not in {"vmess", "vless"}:
        data["password"] = "synthetic-password"
    if protocol == "tuic":
        data["version"] = 5
    if protocol == "ss":
        data.update(cipher="aes-256-gcm", plugin="obfs")
    result = get_parser("mihomo").parse_result(yaml.safe_dump({"proxies": [data]}))
    assert not result.issues
    return result.nodes[0]


def _payload(uri: str) -> dict:
    if uri.startswith("vmess://"):
        return json.loads(base64.b64decode(uri.removeprefix("vmess://")))
    return {key: values[0] for key, values in parse_qs(urlsplit(uri).query).items()}


def _ss(name="ss-hk", server="hk.example.com", port=8388):
    return ShadowsocksNode(name=name, type=Protocol.SHADOWSOCKS, server=server, port=port, cipher="aes-256-gcm", password="p@ss")


def _vmess(name="vm", server="vm.example.com", port=443):
    return VmessNode(
        name=name, type=Protocol.VMESS, server=server, port=port,
        uuid="11111111-1111-1111-1111-111111111111", alter_id=0, cipher="auto",
        transport=TransportSettings(network=Network.WS, path="/ray", headers={"Host": "vm.example.com"}),
        tls=TLSSettings(enabled=True, server_name="vm.example.com"),
    )


def _vless(name="vl"):
    return VlessNode(
        name=name, type=Protocol.VLESS, server="vl.example.com", port=443,
        uuid="22222222-2222-2222-2222-222222222222", flow="xtls-rprx-vision",
        tls=TLSSettings(enabled=True, server_name="vl.example.com"),
        transport=TransportSettings(network=Network.TCP),
    )


def _trojan(name="tj"):
    return TrojanNode(name=name, type=Protocol.TROJAN, server="tj.example.com", port=443, password="trojanpass", tls=TLSSettings(enabled=True, server_name="tj.example.com"))


def _hysteria2(name="hy2"):
    return Hysteria2Node(name=name, type=Protocol.HYSTERIA2, server="hy.example.com", port=443, password="hypass", obfs="salamander", obfs_password="oo", tls=TLSSettings(enabled=True, server_name="hy.example.com"))


def _tuic(name="tu"):
    return TUICNode(name=name, type=Protocol.TUIC, server="tu.example.com", port=443, uuid="33333333-3333-3333-3333-333333333333", password="tuicpass", version=5, tls=TLSSettings(enabled=True, server_name="tu.example.com"))


def _anytls(name="at"):
    return AnyTLSNode(name=name, type=Protocol.ANYTLS, server="at.example.com", port=443, password="anytlspass", tls=TLSSettings(enabled=True, server_name="at.example.com"))


def _socks5(name="s5"):
    return Socks5Node(name=name, type=Protocol.SOCKS5, server="s5.example.com", port=1080, username="u", password="p")


def _http(name="hp"):
    return HttpNode(name=name, type=Protocol.HTTP, server="hp.example.com", port=8080, username="u", password="p")


# ============== URL parsing & codec round-trips ==============


def test_v2rayn_parse_vmess_uri():
    obj = {"v": "2", "ps": "vm", "add": "host", "port": "443", "id": "uuid-1", "aid": "0", "scy": "auto", "net": "ws", "path": "/p", "host": "h", "tls": "tls", "sni": "sni", "alpn": "h2,http/1.1"}
    node = link.parse_url("vmess://" + _b64(json.dumps(obj)))
    assert node and node.type == Protocol.VMESS
    assert node.transport.network.value == "ws"
    assert node.tls.enabled and node.tls.server_name == "sni"
    assert node.name == "vm"


def test_v2rayn_parse_ss_uri_plain_and_b64_userinfo():
    node1 = link.parse_url("ss://aes-256-gcm:pass@server:1234#myname")
    assert node1 and node1.type == Protocol.SHADOWSOCKS
    assert (node1.cipher, node1.password, node1.server, node1.port, node1.name) == ("aes-256-gcm", "pass", "server", 1234, "myname")
    node2 = link.parse_url(f"ss://{_b64('aes-256-gcm:pass')}@server:5678#n")
    assert node2 and node2.port == 5678 and node2.name == "n"


def test_ss_percent_encoded_base64_padding():
    result = get_parser("v2rayn").parse_result("ss://YWVzLTEyOC1nY206cA%3D%3D@example.test:443#ss")
    assert not result.issues
    assert (result.nodes[0].cipher, result.nodes[0].password) == ("aes-128-gcm", "p")


def test_ss_bare_plugin_flag_and_percent_credentials_roundtrip():
    parsed = V2RayNParser().parse_result("ss://aes-128-gcm:abc%2Bdef%3D@example.test:443/?plugin=v2ray-plugin%3Btls%3Bhost%3Dedge.test#ss")
    assert not parsed.issues
    node = parsed.nodes[0]
    assert node.password == "abc+def=" and node.plugin_opts == {"tls": True, "host": "edge.test"}
    again = link.parse_url(link.build_url(node))
    assert (again.password, again.plugin_opts) == (node.password, node.plugin_opts)


def test_legacy_ss_full_payload_base64():
    payload = base64.urlsafe_b64encode(b"aes-128-gcm:secret@[::1]:443").decode().rstrip("=")
    parsed = V2RayNParser().parse_result(f"ss://{payload}#legacy")
    assert not parsed.issues
    node = parsed.nodes[0]
    assert (node.server, node.port, node.cipher, node.password) == ("::1", 443, "aes-128-gcm", "secret")


@pytest.mark.parametrize("encode", [base64.b64encode, base64.urlsafe_b64encode])
@pytest.mark.parametrize("authority", ["example.test:443", "[::1]:443"])
def test_legacy_ss_preserves_standard_base64_slash(encode, authority):
    payload = encode(f"aes-128-gcm:???@{authority}".encode()).decode()
    parsed = V2RayNParser().parse_result(f"ss://{payload}#legacy")
    assert not parsed.issues
    assert parsed.nodes[0].password == "???"
    assert parsed.nodes[0].server == ("::1" if authority.startswith("[") else "example.test")


def test_v2rayn_parse_trojan_and_vless():
    node_t = link.parse_url("trojan://pass@t.example:443?sni=example.com&allowInsecure=1#tname")
    assert node_t and node_t.type == Protocol.TROJAN and node_t.tls.enabled
    assert node_t.tls.server_name == "example.com" and node_t.tls.skip_cert_verify is True
    node_v = link.parse_url("vless://uuid@vhost:8443?type=ws&security=tls&path=/x&host=h&sni=s#vname")
    assert node_v and node_v.type == Protocol.VLESS and node_v.transport.network.value == "ws"
    assert node_v.tls.enabled and node_v.tls.server_name == "s"


def test_v2rayn_parse_subscription_base64_multiple_lines():
    content = "\n".join([
        "vmess://" + _b64(json.dumps({"v": "2", "ps": "n", "add": "s", "port": "80", "id": "u"})),
        "ss://aes-256-gcm:pass@server:1234#n2",
    ])
    assert len(V2RayNParser().parse_result(_b64(content)).nodes) == 2


def test_v2rayn_invalid_content_type_raises_value_error():
    with pytest.raises(ValueError, match="Invalid content type"):
        V2RayNParser().parse_result({"bad": "type"}).nodes


def test_v2rayn_parse_result_reports_unparseable_links():
    result = V2RayNParser().parse_result("ss://aes-256-gcm:pass@server:1234#valid\nunknown://payload#bad")
    assert [node.name for node in result.nodes] == ["valid"]
    assert len(result.issues) == 1
    assert (result.issues[0].node, result.issues[0].protocol, result.issues[0].code, result.issues[0].target) == ("bad", "unknown", "parse.link", None)


def test_bad_link_error_path_keeps_sibling():
    result = get_parser("v2rayn").parse_result("unknown://[#bad\nss://aes-128-gcm:p@example.test:443#good")
    assert [n.name for n in result.nodes] == ["good"]
    assert len(result.issues) == 1 and result.issues[0].code == "parse.link"


def test_vless_reality_grpc_codec_roundtrip_preserves_semantics():
    node = link.parse_url("vless://uuid@example.com:443?type=grpc&security=reality&serviceName=svc&sni=example.com&pbk=public&sid=short&fp=chrome#node")
    assert node is not None and node.transport.network == Network.GRPC and node.transport.grpc_service_name == "svc"
    assert node.tls.client_fingerprint == "chrome" and node.tls.certificate_sha256 is None
    assert node.tls.reality_opts == {"public-key": "public", "short-id": "short"}
    query = parse_qs(urllib.parse.urlparse(link.build_url(node)).query)
    assert query["security"] == ["reality"] and query["serviceName"] == ["svc"]
    assert query["fp"] == ["chrome"] and query["pbk"] == ["public"] and query["sid"] == ["short"]


def test_vless_grpc_without_tls_is_not_upgraded():
    node = link.parse_url("vless://uuid@example.com:80?type=grpc&security=none&serviceName=svc#node")
    assert node is not None and node.tls.enabled is False
    query = parse_qs(urllib.parse.urlparse(link.build_url(node)).query)
    assert query["security"] == ["none"] and query["serviceName"] == ["svc"]


def test_trojan_ws_and_alpn_codec_roundtrip():
    node = link.parse_url("trojan://pass@example.com:443?type=ws&path=%2Fws&host=cdn.example.com&sni=example.com#node")
    assert node is not None and node.transport.network == Network.WS
    assert node.transport.path == "/ws" and node.transport.headers == {"Host": "cdn.example.com"}
    query = parse_qs(urllib.parse.urlparse(link.build_url(node)).query)
    assert query["type"] == ["ws"] and query["path"] == ["/ws"] and query["host"] == ["cdn.example.com"]

    alpn_node = link.parse_url("trojan://pw@example.test:443?alpn=h2%2Chttp%2F1.1")
    assert alpn_node.tls.alpn == ["h2", "http/1.1"]
    assert link.parse_url(link.build_url(alpn_node)).tls.alpn == alpn_node.tls.alpn


def test_vmess_grpc_codec_roundtrip_does_not_force_tls():
    payload = {"v": "2", "ps": "vmess-grpc", "add": "example.com", "port": "80", "id": "uuid", "aid": "0", "scy": "auto", "net": "grpc", "path": "svc", "tls": ""}
    node = link.parse_url("vmess://" + _b64(json.dumps(payload)))
    assert node is not None and node.transport.network == Network.GRPC
    assert node.transport.grpc_service_name == "svc" and node.tls.enabled is False
    rebuilt = _payload(link.build_url(node))
    assert (rebuilt["net"], rebuilt["path"], rebuilt["tls"]) == ("grpc", "svc", "")


@pytest.mark.parametrize("suffix", ["", "&mode=stream-up"])
def test_xhttp_path_host_and_mode_are_preserved(suffix):
    result = get_parser("v2rayn").parse_result("vless://synthetic@example.test:443?type=xhttp&security=tls&path=%2Fhidden&host=edge.test" + suffix)
    assert not result.issues
    transport = result.nodes[0].transport
    assert transport.path == "/hidden" and transport.host == "edge.test"
    assert transport.xhttp_mode == ("stream-up" if suffix else None)
    output = get_emitter("mihomo").emit_result(result.nodes)
    assert not output.errors and output.content["proxies"][0]["xhttp-opts"]["path"] == "/hidden"


def test_tcp_http_disguise_is_rejected_for_vmess_and_vless():
    vmess_result = get_parser("v2rayn").parse_result(_vmess_uri(type="http", host="front.test", path="/hidden"))
    assert not vmess_result.nodes and vmess_result.issues[0].code == "parse.link"
    vless_result = V2RayNParser().parse_result("vless://synthetic@example.test:443?type=tcp&security=none&headerType=http&host=front.test&path=%2F")
    assert not vless_result.nodes and vless_result.issues[0].code == "parse.link"


def test_vmess_h2_host_list_does_not_become_sni():
    node = link.parse_url(_vmess_uri(net="h2", tls="tls", host="a.test,b.test"))
    assert node.transport.host == ["a.test", "b.test"] and node.tls.server_name is None
    explicit = link.parse_url(_vmess_uri(net="h2", tls="tls", host="a.test,b.test", sni="tls.test"))
    assert explicit.tls.server_name == "tls.test"


def test_vmess_http_paths_roundtrip_as_list():
    node = _node("vmess")
    node.transport.network, node.transport.path = Network.HTTP, ["/one", "/two"]
    assert link.parse_url(link.build_url(node)).transport.path == ["/one", "/two"]


def test_trojan_grpc_fields_reach_target_validation():
    parsed = get_parser("v2rayn").parse_result("trojan://p@example.test:443?type=grpc&serviceName=svc&mode=multi&authority=grpc.test")
    assert not parsed.issues
    assert parsed.nodes[0].transport.grpc_mode == "multi" and parsed.nodes[0].transport.grpc_authority == "grpc.test"
    dae_result = get_emitter("dae").emit_result(parsed.nodes)
    assert not dae_result.supported_nodes
    assert {i.field for i in dae_result.errors} >= {"transport.grpc_mode", "transport.grpc_authority"}
    v2rayn_result = get_emitter("v2rayn").emit_result(parsed.nodes)
    assert not v2rayn_result.errors
    roundtripped = get_parser("v2rayn").parse_result(v2rayn_result.fragments.plain_list)
    assert not roundtripped.issues
    assert (roundtripped.nodes[0].transport.grpc_mode, roundtripped.nodes[0].transport.grpc_authority) == ("multi", "grpc.test")


# ============== link.build_url, URI authority & delimiter encoding ==============


def test_build_ss_url_sip002():
    node = _ss()
    url = link.build_url(node)
    assert url.startswith("ss://")
    head, _, frag = url.partition("#")
    assert frag == urllib.parse.quote(node.name, safe="")
    userinfo_b64 = head[len("ss://") : head.index("@")]
    decoded = base64.urlsafe_b64decode(userinfo_b64 + "=" * (-len(userinfo_b64) % 4)).decode()
    assert decoded == "aes-256-gcm:p@ss" and "hk.example.com:8388" in head


def test_build_vmess_url_base64_json():
    node = _vmess()
    url = link.build_url(node)
    assert url.startswith("vmess://")
    data = _payload(url)
    assert (data["ps"], data["add"], data["port"], data["net"], data["path"], data["host"], data["tls"], data["sni"]) == (
        node.name, node.server, "443", "ws", "/ray", "vm.example.com", "tls", "vm.example.com"
    )


def test_build_vless_trojan_hysteria2_tuic_anytls_socks5_http_urls():
    vl = link.build_url(_vless())
    assert vl.startswith("vless://22222222-2222-2222-2222-222222222222@vl.example.com:443?")
    vl_qs = parse_qs(urllib.parse.urlparse(vl).query)
    assert vl_qs["security"] == ["tls"] and vl_qs["flow"] == ["xtls-rprx-vision"] and vl_qs["sni"] == ["vl.example.com"]

    tj = urllib.parse.urlparse(link.build_url(_trojan()))
    assert (tj.scheme, tj.hostname, tj.port) == ("trojan", "tj.example.com", 443)
    assert parse_qs(tj.query)["sni"] == ["tj.example.com"]

    hy2 = link.build_url(_hysteria2())
    assert hy2.startswith("hysteria2://hypass@hy.example.com:443/?")
    hy2_qs = parse_qs(urllib.parse.urlparse(hy2).query)
    assert hy2_qs["sni"] == ["hy.example.com"] and hy2_qs["obfs"] == ["salamander"] and hy2_qs["obfs-password"] == ["oo"]

    tu = link.build_url(_tuic())
    tu_parsed = urllib.parse.urlparse(tu)
    assert tu_parsed.scheme == "tuic" and "33333333-3333-3333-3333-333333333333:tuicpass" in tu
    assert parse_qs(tu_parsed.query)["sni"] == ["tu.example.com"]

    at = link.build_url(_anytls())
    assert at.startswith("anytls://anytlspass@at.example.com:443/?")
    assert parse_qs(urllib.parse.urlparse(at).query)["sni"] == ["at.example.com"]

    assert link.build_url(_socks5()).startswith("socks5://u:p@s5.example.com:1080#")
    assert link.build_url(_http()).startswith("http://u:p@hp.example.com:8080#")


@pytest.mark.parametrize("factory", [_ss, _http, _socks5, _anytls, _hysteria2, _trojan, _vless, _tuic])
def test_uri_builders_bracket_ipv6_authorities(factory):
    node = factory()
    node.server = "2001:db8::123"
    parsed = urlsplit(link.build_url(node))
    assert parsed.hostname == node.server and parsed.port == node.port
    assert f"@[{node.server}]:{node.port}" in parsed.netloc


@pytest.mark.parametrize("server, hostname", [
    ("good.example", "good.example"), ("good.example.", "good.example."),
    ("localhost", "localhost"), ("node_name-1.example", "node_name-1.example"),
    ("192.0.2.1", "192.0.2.1"), ("::1", "::1"),
    ("[2001:db8::1]", "2001:db8::1"), ("::ffff:192.0.2.1", "::ffff:192.0.2.1"),
])
def test_uri_authorities_preserve_safe_neighbors(server, hostname):
    node = _socks5()
    node.server = server
    result = V2RayNEmitter().emit_result([node])
    assert not result.errors
    parsed = urlsplit(result.fragments.plain_list)
    assert parsed.hostname == hostname and parsed.port == 1080


@pytest.mark.parametrize("server", [
    "good.example#fragment", "good.example:1080", "good.example%23fragment",
    "[example.com]", "[::1", "fe80::1%eth0",
])
def test_uri_authority_errors_are_structured_and_drop_nodes(server):
    node = _socks5()
    node.server = server
    result = V2RayNEmitter().emit_result([node])
    assert not result.supported_nodes and not result.content and len(result.errors) == 1
    issue = result.errors[0]
    assert (issue.field, issue.code, issue.stage) == ("server", "conversion.invalid-value", "emit")
    assert server not in issue.message


def test_uri_userinfo_and_fragment_delimiters_decode_exactly_once():
    delimiters = "@:#?/%2F+=&'\" \\\u96ea"
    socks = _socks5()
    socks.username, socks.password, socks.name = "user" + delimiters, "password" + delimiters, "name" + delimiters
    parsed = urlsplit(link.build_url(socks))
    assert parsed.hostname == socks.server
    assert (urllib.parse.unquote(parsed.username), urllib.parse.unquote(parsed.password), urllib.parse.unquote(parsed.fragment)) == (socks.username, socks.password, socks.name)

    for factory, field in ((_trojan, "password"), (_vless, "uuid")):
        node = factory()
        node.name = "name" + delimiters
        setattr(node, field, "credential" + delimiters)
        uri = link.build_url(node)
        parsed = urlsplit(uri)
        assert parsed.hostname == node.server and parsed.password is None
        assert urllib.parse.unquote(parsed.username) == getattr(node, field)
        decoded = link.parse_url(uri)
        assert decoded is not None and getattr(decoded, field) == getattr(node, field) and decoded.name == node.name

    tuic = _tuic()
    tuic.uuid, tuic.password, tuic.name = "uuid" + delimiters, "password" + delimiters, "name" + delimiters
    parsed = urlsplit(link.build_url(tuic))
    assert parsed.hostname == tuic.server
    assert (urllib.parse.unquote(parsed.username), urllib.parse.unquote(parsed.password), urllib.parse.unquote(parsed.fragment)) == (tuic.uuid, tuic.password, tuic.name)

    ss = _ss()
    ss.password, ss.name = "password" + delimiters, "name" + delimiters
    uri = link.build_url(ss)
    parsed = urlsplit(uri)
    userinfo = base64.urlsafe_b64decode(parsed.username + "=" * (-len(parsed.username) % 4)).decode()
    assert userinfo == f"{ss.cipher}:{ss.password}" and urllib.parse.unquote(parsed.fragment) == ss.name
    decoded = link.parse_url(uri)
    assert decoded is not None and (decoded.password, decoded.name) == (ss.password, ss.name)


def test_vmess_json_base64_preserves_synthetic_scalars_without_uri_restrictions():
    value = "@:#?/%2F+=&'\" \\\n\t\u96ea {{ params.literal }}"
    node = _vmess(name=value, server=value)
    node.uuid = value
    node.transport.path, node.transport.headers, node.tls.server_name = value, {"Host": value}, value
    result = V2RayNEmitter().emit_result([node])
    assert not result.errors
    uri = base64.b64decode(result.content).decode()
    data = _payload(uri)
    assert all(data[key] == value for key in ("ps", "add", "id", "path", "host", "sni"))
    decoded = link.parse_url(uri)
    assert decoded is not None and (decoded.name, decoded.server, decoded.uuid) == (value, value, value)
    assert (decoded.transport.path, decoded.transport.headers, decoded.tls.server_name) == (value, {"Host": value}, value)


# ============== VLESS security guards, transport/Reality/SNI & workflow ==============


def test_vless_link_grpc_fields_reach_surge_and_link_output():
    parsed = V2RayNParser().parse_result(
        VLESS_BASE + "type=grpc&security=tls&mode=multi&authority=edge.example.com&serviceName=%2Fmy%2Fpath%2Ftun%7Ctunmulti&alpn=h2%2Chttp%2F1.1#node"
    )
    assert parsed.issues == []
    node = parsed.nodes[0]
    assert (node.transport.grpc_mode, node.transport.grpc_authority, node.tls.alpn) == ("multi", "edge.example.com", ["h2", "http/1.1"])

    output = SurgeEmitter().emit_result(parsed.nodes)
    assert output.errors == []
    surge = SurgeParser().parse_result(output.content)
    assert surge.issues == [] and surge.nodes[0].transport == node.transport

    link_output = get_emitter("v2rayn").emit_result(surge.nodes)
    assert link_output.errors == []
    again = V2RayNParser().parse_result(link_output.fragments.plain_list)
    assert again.issues == [] and again.nodes[0].transport == node.transport and again.nodes[0].tls.alpn == node.tls.alpn

    pinned = SurgeParser().parse_result(output.content.rstrip() + f", server-cert-fingerprint-sha256={'a' * 64}")
    assert pinned.issues == []
    v2rayn_pinned = get_emitter("v2rayn").emit_result(pinned.nodes)
    assert v2rayn_pinned.errors == []
    reparsed_pinned = V2RayNParser().parse_result(v2rayn_pinned.fragments.plain_list)
    assert reparsed_pinned.issues == [] and reparsed_pinned.nodes[0].tls.certificate_sha256 == "a" * 64
    rejected_dae = get_emitter("dae").emit_result(pinned.nodes)
    assert not rejected_dae.supported_nodes and any(issue.field == "tls.certificate_sha256" for issue in rejected_dae.errors)


@pytest.mark.parametrize("query", [
    "security=unknown", "security=", "security=tls&security=none", "type=tcp&type=ws",
    "encryption=mlkem768x25519plus", "encryption=", "security=tls&pcs=pin",
    "security=tls&vcn=", "security=none&vcn=verify.example.com",
    "security=tls&ech=example.com+https://dns.google/dns-query",
    f"security=reality&pbk={PUBLIC_KEY}&ech=YWJjZA==",
    "security=reality&pqv=public", "security=reality&spx=%2F",
    f"security=reality&pbk={PUBLIC_KEY}&spx=no-leading-slash",
    "security=tls&fm=mode",
    "type=grpc&security=tls&mode=unknown", "type=tcp&authority=edge.example.com",
    "security=none&pbk=key", "security=tls&alpn=", "security=tls&allowInsecure=unknown",
])
def test_unsupported_vless_security_cannot_become_a_weaker_node(query):
    parsed = V2RayNParser().parse_result(VLESS_BASE + query)
    assert parsed.nodes == [] and parsed.issues[0].code == "parse.link"
    assert USER_ID not in parsed.issues[0].message


def test_vless_raw_reality_and_alpn_reach_surge_and_link_output():
    parsed = V2RayNParser().parse_result(
        VLESS_BASE + f"type=raw&security=reality&pbk={PUBLIC_KEY}&sid=0123456789abcdef&flow=xtls-rprx-vision&alpn=h2#node"
    )
    assert parsed.issues == [] and parsed.nodes[0].transport.network_value == "tcp"
    output = SurgeEmitter().emit_result(parsed.nodes)
    assert output.errors == [] and "reality-public-key=" in output.content and "alpn=h2" in output.content

    parsed.nodes[0].tls.client_fingerprint = "chrome"
    link_output = get_emitter("v2rayn").emit_result(parsed.nodes)
    assert link_output.errors == []
    again = V2RayNParser().parse_result(link_output.fragments.plain_list)
    assert again.issues == []
    assert again.nodes[0].tls.reality_opts == parsed.nodes[0].tls.reality_opts
    assert again.nodes[0].tls.client_fingerprint == "chrome"


@pytest.mark.parametrize("dialect,network", [("mihomo", "ws"), ("stash", "grpc")])
def test_existing_clash_family_vless_inputs_reach_surge(dialect, network):
    opts = {"ws-opts": {"path": "/vless", "headers": {"Host": "edge.example.com"}}} if network == "ws" else {"grpc-opts": {"grpc-service-name": "mygrpc"}}
    parsed = ClashParser(DialectContext(dialect, "yaml")).parse_result({
        "proxies": [{"name": "node", "type": "vless", "server": "example.com", "port": 443, "uuid": USER_ID, "tls": True, "network": network, **opts}]
    })
    assert parsed.issues == []
    output = SurgeEmitter().emit_result(parsed.nodes)
    assert output.errors == []
    again = SurgeParser().parse_result(output.content).nodes[0].transport
    assert (again.network_value, again.path, again.headers, again.grpc_service_name) == (
        network, parsed.nodes[0].transport.path, parsed.nodes[0].transport.headers, parsed.nodes[0].transport.grpc_service_name
    )


def test_mihomo_vless_encryption_cannot_be_downgraded_to_surge():
    parsed = ClashParser().parse_result({
        "proxies": [{"name": "node", "type": "vless", "server": "example.com", "port": 443, "uuid": USER_ID, "tls": True, "encryption": "mlkem768x25519plus"}]
    })
    assert parsed.issues == []
    output = SurgeEmitter().emit_result(parsed.nodes)
    assert output.supported_nodes == [] and any(issue.field == "encryption" for issue in output.errors)


@pytest.mark.parametrize("headers", [
    "X-Token:test", "Host:edge.example.com|X-Token:test", "host:edge.example.com",
    "Host:first.example.com|host:second.example.com", "Host:edge.example.com", None,
])
def test_vless_websocket_headers_are_preserved_or_rejected(headers):
    source = f"node = vless, example.com, 443, username={USER_ID}, tls=true, ws=true"
    if headers is not None:
        source += f", ws-headers={headers}"
    parsed = SurgeParser().parse_result(source)
    assert parsed.issues == []
    output = get_emitter("v2rayn").emit_result(parsed.nodes)
    if headers in {None, "Host:edge.example.com"}:
        assert output.errors == []
        again = V2RayNParser().parse_result(output.fragments.plain_list)
        assert again.issues == [] and again.nodes[0].transport.headers == parsed.nodes[0].transport.headers
    else:
        assert output.supported_nodes == [] and any(issue.field == "transport.headers" for issue in output.errors)


def test_vless_link_rejects_a_host_header_list():
    parsed = SurgeParser().parse_result(f"node = vless, example.com, 443, username={USER_ID}, tls=true, ws=true")
    parsed.nodes[0].transport.headers = {"Host": ["edge.example.com"]}
    output = get_emitter("v2rayn").emit_result(parsed.nodes)
    assert output.supported_nodes == [] and any(issue.field == "transport.headers" for issue in output.errors)


@pytest.mark.parametrize("target", ["mihomo", "stash"])
@pytest.mark.parametrize("disable_sni", [False, True])
def test_vless_sni_off_is_rejected_by_targets_without_a_serializer(target, disable_sni):
    source = f"node = vless, example.com, 443, username={USER_ID}, tls=true" + (", sni=off" if disable_sni else ", sni=edge.example.com")
    parsed = SurgeParser().parse_result(source)
    assert parsed.issues == []
    output = get_emitter(target).emit_result(parsed.nodes)
    if disable_sni:
        assert output.supported_nodes == [] and any(issue.field == "tls.sni_disabled" for issue in output.errors)
    else:
        assert output.errors == [] and len(output.supported_nodes) == 1
        assert output.content["proxies"][0]["sni" if target == "stash" else "servername"] == "edge.example.com"


@pytest.mark.parametrize("target", ["surge", "sing-box"])
def test_vless_sni_off_keeps_supported_target_behavior(target):
    parsed = SurgeParser().parse_result(f"node = vless, example.com, 443, username={USER_ID}, tls=true, sni=off")
    assert parsed.issues == []
    output = get_emitter(target).emit_result(parsed.nodes)
    assert output.errors == []
    if target == "surge":
        assert "sni=off" in output.content
    else:
        assert output.content["outbounds"][0]["tls"]["disable_sni"] is True


@pytest.mark.parametrize("invalid", [False, True])
def test_vless_link_workflow_preserves_grpc_or_blocks_publication(tmp_path, monkeypatch, invalid):
    monkeypatch.chdir(tmp_path)
    query = "type=grpc&security=tls&mode=multi&authority=edge.example.com&serviceName=mygrpc&alpn=h2"
    if invalid:
        query += "&pcs=unmodeled-pin"
    (tmp_path / "nodes.txt").write_text(VLESS_BASE + query + "#node")
    config = tmp_path / "config.toml"
    config.write_text('[[provider]]\nname = "links"\ntype = "v2rayn"\nfile = "nodes.txt"\n\n[[artifact]]\nname = "out.conf"\ntype = "surge"\nproviders = ["links"]\n')
    engine = WorkflowEngine(str(config), dry_run=True)
    output = tmp_path / "dist/out.conf"
    if invalid:
        with pytest.raises(ArtifactGenerationError) as exc_info:
            engine.run()
        assert any(issue.code == "parse.link" for issue in exc_info.value.issues) and not output.exists()
    else:
        engine.run()
        parsed = SurgeParser().parse_result(output.read_text())
        assert parsed.issues == []
        assert (parsed.nodes[0].transport.grpc_mode, parsed.nodes[0].transport.grpc_authority) == ("multi", "edge.example.com")


# ============== Nested link values & HTTP integration smoke ==============


@pytest.mark.parametrize("protocol,target", [
    ("vmess", "v2rayn"), ("vless", "v2rayn"), ("trojan", "v2rayn"),
    ("anytls", "v2rayn"), ("tuic", "dae"), ("hysteria2", "dae"),
])
@pytest.mark.parametrize("value", ["h2,http/1.1", ""])
def test_all_comma_alpn_builders_reject_ambiguous_elements(protocol, target, value):
    node = _node(protocol)
    node.tls.alpn = [value]
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and not result.content and len(result.errors) == 1
    issue = result.errors[0]
    assert (issue.field, issue.code, issue.stage) == ("tls.alpn", "conversion.invalid-value", "emit")


@pytest.mark.parametrize("protocol,target", [
    ("vmess", "v2rayn"), ("vless", "v2rayn"), ("trojan", "v2rayn"),
    ("anytls", "v2rayn"), ("tuic", "dae"), ("hysteria2", "dae"),
])
def test_alpn_safe_elements_survive_outer_decode_and_inner_split(protocol, target):
    node = _node(protocol)
    node.tls.alpn = ["", " h2 ", "", "http/1.1", "%2C;equals=value&plus+", ""]
    result = get_emitter(target).emit_result([node])
    assert not result.errors
    uri = base64.b64decode(result.content).decode() if target == "v2rayn" else result.fragments.subscription
    assert _payload(uri)["alpn"].split(",") == node.tls.alpn


@pytest.mark.parametrize("values", [["", "h2"], ["h2", ""], ["h2", "", "http/1.1"], ["", ""]])
def test_vmess_alpn_empty_neighbors_roundtrip_through_actual_consumer(values):
    node = _node()
    node.tls.alpn = values
    decoded = link.parse_url(link.build_url(node))
    assert decoded is not None and decoded.tls.alpn == values


@pytest.mark.parametrize("protocol", ["vmess", "vless", "trojan"])
@pytest.mark.parametrize("host", [["one.test,two.test"], [""], "one.test,two.test"])
def test_h2_host_builders_reject_ambiguous_list_and_scalar_values(protocol, host):
    node = _node(protocol)
    node.transport.network, node.transport.host = Network.H2, host
    result = get_emitter("v2rayn").emit_result([node])
    assert not result.supported_nodes and not result.content and len(result.errors) == 1
    assert (result.errors[0].field, result.errors[0].code) == ("transport.host", "conversion.invalid-value")


@pytest.mark.parametrize("protocol", ["vmess", "vless", "trojan"])
def test_h2_host_safe_elements_roundtrip_without_trimming(protocol):
    node = _node(protocol)
    node.transport.network = Network.H2
    node.transport.host = ["", " one.test ", "", "two%2C.test;equals=value", ""]
    decoded = link.parse_url(link.build_url(node))
    assert decoded is not None and decoded.transport.host == node.transport.host


@pytest.mark.parametrize("protocol", ["vmess", "vless"])
@pytest.mark.parametrize("path", [["/one,/two"], [""]])
def test_http_path_joins_reject_ambiguous_elements(protocol, path):
    node = _node(protocol)
    node.transport.network, node.transport.path = Network.HTTP, path
    result = get_emitter("v2rayn").emit_result([node])
    assert not result.supported_nodes and not result.content and len(result.errors) == 1
    assert (result.errors[0].field, result.errors[0].code) == ("transport.path", "conversion.invalid-value")


@pytest.mark.parametrize("protocol", ["vmess", "vless"])
def test_http_scalar_comma_path_cannot_be_reinterpreted(protocol):
    node = _node(protocol)
    node.transport.network, node.transport.path = Network.HTTP, "/one,/two"
    result = get_emitter("v2rayn").emit_result([node])
    assert not result.supported_nodes and result.errors[0].field == "transport.path"


@pytest.mark.parametrize("protocol", ["vmess", "vless"])
def test_http_path_safe_elements_survive_outer_decode_and_inner_split(protocol):
    node = _node(protocol)
    node.transport.network = Network.HTTP
    node.transport.path = ["", " /one ", "", "/two%2C;equals=value&plus+", ""]
    uri = link.build_url(node)
    assert _payload(uri)["path"].split(",") == node.transport.path
    if protocol == "vless":
        assert link.parse_url(uri).transport.path == node.transport.path


@pytest.mark.parametrize("value", ["good.test;injected=other", ";", "good.test;"])
def test_ss_plugin_option_semicolons_are_structured_encoding_errors(value):
    node = _node("ss")
    node.plugin_opts = {"mode": "http", "host": value}
    result = get_emitter("v2rayn").emit_result([node])
    assert not result.supported_nodes and not result.content and len(result.errors) == 1
    issue = result.errors[0]
    assert (issue.field, issue.code, issue.stage) == ("plugin_opts", "conversion.invalid-value", "emit")
    assert value not in issue.message


def test_ss_plugin_name_and_static_option_keys_cannot_add_inner_structure():
    node = _node("ss")
    node.plugin = "obfs;injected=other"
    with pytest.raises(ValueError, match="Plugin name is not representable"):
        link.build_url(node)
    node.plugin = "obfs"
    for key in ("host;injected", "host=injected"):
        node.plugin_opts = {key: "value"}
        with pytest.raises(ValueError, match="Plugin option is not representable"):
            link.build_url(node)


def _http_nested_fixture(tmp_path, family: str, case: str, *, empty_neighbors=False):
    native = family == "subio"
    node = {"name": "parameterized", "type": "vmess", "server": "example.test", "port": 443, "uuid": "synthetic-uuid"}
    value = "{{ params.value }}"
    values = [value, "h2" if case == "alpn" else "safe.test", value] if empty_neighbors else [value]
    if case == "alpn":
        node["tls"] = {"enabled": True, "alpn": values} if native else None
        if not native:
            node.pop("tls")
            node.update(tls=True, alpn=values)
    else:
        if native:
            node["transport"] = {"network": "h2", "host": values}
        else:
            node.update(network="h2", **{"h2-opts": {"host": values}})
    safe = {"name": "safe", "type": "vmess", "server": "safe.test", "port": 443, "uuid": "synthetic-safe-uuid"}
    document = {"version": 2, "nodes": [node, safe]} if native else {"proxies": [node, safe]}
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))
    data = {
        "allow_conversion_errors": True,
        "provider": [{"name": "source", "type": family, "file": "nodes.yaml", "parameterized": True}],
        "artifact": [{"name": "out.txt", "type": "v2rayn", "providers": ["source"], "allow_conversion_errors": True, "params": {"value": {"type": "string"}}}],
    }
    path = tmp_path / "config.json"
    path.write_text(json.dumps(data))
    return path, ConfigLoader.load(str(path))


def test_nested_link_http_smoke_skips_unsafe_node(tmp_path, monkeypatch):
    pytest.importorskip("starlette")
    from starlette.testclient import TestClient
    from subio_v2 import server

    value = "h2,http/1.1"
    path, config = _http_nested_fixture(tmp_path, "mihomo", "alpn")
    params = normalize_parameters(config.artifacts[0].params, [("value", value)])
    prepared = prepare_resources(str(path), config).candidates["out.txt"].render("out.txt", params).artifact_result
    assert any(
        (issue.field, issue.code, issue.severity, issue.stage) == ("tls.alpn", "conversion.invalid-value", "error", "emit")
        for issue in prepared.issues
    )
    parsed = get_parser("v2rayn").parse_result(prepared.drafts[0].content)
    assert not parsed.issues and [node.name for node in parsed.nodes] == ["safe"]
    expected = _node("vmess")
    expected.name, expected.server, expected.uuid, expected.tls.enabled = "safe", "safe.test", "synthetic-safe-uuid", False
    assert prepared.drafts[0].content == get_emitter("v2rayn").emit_result([expected]).content
    token = "synthetic_nested_link_token_0123456789"
    monkeypatch.setenv("SUBIO_RENDER_TOKEN", token)
    with TestClient(server.create_app(str(path))) as client:
        response = client.get("/subscription/out.txt?" + urlencode({"token": token, "value": value}))
    assert response.status_code == 200 and response.text == prepared.drafts[0].content
    assert response.headers["cache-control"] == "no-store, private" and not (tmp_path / "dist").exists()


def test_nested_link_http_smoke_valid_roundtrip(tmp_path, monkeypatch):
    pytest.importorskip("starlette")
    from starlette.testclient import TestClient
    from subio_v2 import server

    path, config = _http_nested_fixture(tmp_path, "subio", "host", empty_neighbors=True)
    params = normalize_parameters(config.artifacts[0].params, [("value", "")])
    prepared = prepare_resources(str(path), config).candidates["out.txt"].render("out.txt", params)
    token = "synthetic_nested_link_token_0123456789"
    monkeypatch.setenv("SUBIO_RENDER_TOKEN", token)
    with TestClient(server.create_app(str(path))) as client:
        response = client.get("/subscription/out.txt?" + urlencode({"token": token, "value": ""}))
    assert response.status_code == 200 and response.text == prepared.artifact_result.drafts[0].content
    result = get_parser("v2rayn").parse_result(response.text)
    assert not result.issues and len(result.nodes) == 2
    assert result.nodes[0].transport.host == ["", "safe.test", ""] and not (tmp_path / "dist").exists()


# ============== Emit-boundary fidelity & non-downgrade contracts ==============


@pytest.mark.parametrize("target", ["dae", "surge"])
@pytest.mark.parametrize("field", ["min_idle_session", "idle_session_timeout", "idle_session_check_interval"])
def test_anytls_session_fields_cannot_disappear(target, field):
    node = _node("anytls")
    setattr(node, field, 5)
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(i.field == field for i in result.errors)


@pytest.mark.parametrize("kind,target", [("hysteria2", "dae"), ("trojan", "surge"), ("snell", "surge")])
def test_automatic_udp_cannot_enable_explicitly_disabled_udp(kind, target):
    node = SnellNode(name="s", server="example.test", port=443, version=3, psk="p") if kind == "snell" else _node(kind)
    node.udp = False
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(i.field == "udp" for i in result.errors)


@pytest.mark.parametrize("kind,target", [
    ("ss", "v2rayn"), ("vless", "v2rayn"), ("hysteria2", "dae"),
    ("ss", "surge"), ("snell", "surge"), ("trusttunnel", "surge"),
])
def test_enabled_smux_cannot_disappear(kind, target):
    node = (
        SnellNode(name="s", server="example.test", port=443, version=3, psk="p") if kind == "snell"
        else TrustTunnelNode(name="t", server="example.test", port=443, username="u", password="p", udp=False) if kind == "trusttunnel"
        else _node(kind)
    )
    node.smux.enabled = True
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(i.field == "smux" for i in result.errors)


def test_link_ip_version_cannot_disappear():
    node = _node("hysteria2")
    node.ip_version = "ipv6"
    result = get_emitter("dae").emit_result([node])
    assert not result.supported_nodes and any(i.field == "ip_version" for i in result.errors)


@pytest.mark.parametrize("protocol,field,value", [
    ("tuic", "ports", "443,8443"),
    ("tuic", "hop_interval", 10),
    ("hysteria2", "hop_interval", 10),
])
@pytest.mark.parametrize("target", ["dae", "v2rayn"])
def test_link_hopping_fields_cannot_disappear(protocol, field, value, target):
    node = _node(protocol)
    setattr(node, field, value)
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(i.field == field for i in result.errors)


@pytest.mark.parametrize("kind,target", [("vmess", "v2rayn"), ("vless", "v2rayn"), ("trojan", "surge"), ("vmess", "surge")])
@pytest.mark.parametrize("field,value", [("method", "POST"), ("max_early_data", 2048), ("early_data_header_name", "Sec-WebSocket-Protocol")])
def test_transport_handshake_fields_cannot_disappear(kind, target, field, value):
    node = _node(kind)
    node.transport.network = Network.HTTP if field == "method" else Network.WS
    setattr(node.transport, field, value)
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(i.field == f"transport.{field}" for i in result.errors)


@pytest.mark.parametrize("kind,target,field,value", [
    ("vmess", "v2rayn", "packet_encoding", "packetaddr"),
    ("vmess", "v2rayn", "global_padding", True),
    ("vless", "v2rayn", "packet_encoding", "packetaddr"),
    ("vmess", "surge", "packet_encoding", "xudp"),
    ("vmess", "surge", "global_padding", True),
])
def test_packet_fields_cannot_disappear(kind, target, field, value):
    node = _node(kind)
    setattr(node, field, value)
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(i.field == field for i in result.errors)


@pytest.mark.parametrize("protocol,target,field", [
    ("vmess", "v2rayn", "private_key"),
    ("vless", "v2rayn", "private_key"),
    ("trojan", "v2rayn", "private_key"),
    ("anytls", "v2rayn", "private_key"),
    ("tuic", "v2rayn", "private_key"),
    ("hysteria2", "v2rayn", "private_key"),
    ("vmess", "dae", "certificate_sha256"),
    ("vmess", "dae", "verify_name"),
    ("vless", "dae", "certificate_sha256"),
    ("vless", "dae", "verify_name"),
    ("trojan", "dae", "certificate_sha256"),
    ("trojan", "dae", "verify_name"),
    ("anytls", "dae", "certificate_sha256"),
    ("anytls", "dae", "verify_name"),
    ("tuic", "dae", "certificate_sha256"),
    ("tuic", "dae", "verify_name"),
    ("tuic", "v2rayn", "certificate_sha256"),
    ("tuic", "v2rayn", "verify_name"),
    ("hysteria2", "dae", "verify_name"),
    ("hysteria2", "v2rayn", "verify_name"),
])
def test_link_targets_reject_unrepresentable_tls_identity(protocol, target, field):
    node = _node(protocol)
    setattr(node.tls, field, "synthetic-identity")
    result = get_emitter(target).emit_result([node])
    assert result.supported_nodes == [] and any(i.field == f"tls.{field}" for i in result.errors)


@pytest.mark.parametrize("protocol", ["vmess", "vless", "trojan"])
def test_links_reject_required_ws_headers(protocol):
    node = _node(protocol)
    node.transport.network = "ws"
    node.transport.headers = {"Host": "edge.test", "Authorization": "synthetic"}
    result = get_emitter("v2rayn").emit_result([node])
    assert result.supported_nodes == [] and any(i.field == "transport.headers" for i in result.errors)


def test_http_link_rejects_required_headers():
    node = _node("http")
    node.headers = {"X-Proxy-Token": "synthetic"}
    result = get_emitter("dae").emit_result([node])
    assert not result.supported_nodes and any(i.field == "headers" for i in result.errors)


@pytest.mark.parametrize("target", ["mihomo", "stash", "dae", "v2rayn"])
def test_ss_separate_udp_port_is_rejected(target):
    node = _node("ss")
    node.udp_port = 8443
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(i.field == "udp_port" for i in result.errors)


@pytest.mark.parametrize("target", ["mihomo", "stash"])
def test_ssh_server_fingerprints_cannot_be_dropped(target):
    node = SSHNode(name="ssh", server="example.test", port=22, username="u", password="synthetic", server_fingerprints=["SHA256:synthetic"])
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(i.field == "server_fingerprints" for i in result.errors)


@pytest.mark.parametrize("node", [
    DirectNode(name="tcp", udp=False),
    AnyTLSNode(name="tcp", server="example.test", port=443, password="synthetic", udp=False),
])
def test_singbox_cannot_enable_disabled_udp(node):
    result = get_emitter("sing-box").emit_result([node])
    assert not result.supported_nodes and any(i.field == "udp" for i in result.errors)


# ============== Upstream dae v2.1.3 & v2rayN 8.0.4 link codec coverage ==============


def test_hysteria2_upmbps_downmbps_pin_ech_and_target_port_hopping_roundtrip():
    pin = "ab" * 32
    node = Hysteria2Node(
        name="hy2-full",
        server="hy.example.com",
        port=443,
        password="secret",
        ports="5000-6000",
        up="50 Mbps",
        down="200",
        obfs="salamander",
        obfs_password="obfs-pw",
        tls=TLSSettings(
            enabled=True,
            server_name="hy.example.com",
            skip_cert_verify=True,
            alpn=["h3"],
            certificate_sha256=pin,
            ech_opts={"enable": True, "config": "YWJjZA=="},
        ),
    )

    # dae rejects ech_opts on hysteria2://, v2rayn emits ech=
    dae_ech_err = get_emitter("dae").emit_result([node])
    assert not dae_ech_err.supported_nodes and any(i.field == "tls.ech_opts" for i in dae_ech_err.errors)

    v2_out = get_emitter("v2rayn").emit_result([node])
    assert not v2_out.errors
    v2_uri = v2_out.fragments.plain_list
    v2_qs = _payload(v2_uri)
    assert v2_qs["upmbps"] == "50" and v2_qs["downmbps"] == "200"
    assert "up" not in v2_qs and "down" not in v2_qs
    assert v2_qs["mport"] == "5000-6000" and v2_qs["pinSHA256"] == pin and v2_qs["ech"] == "YWJjZA=="
    reparsed_v2 = V2RayNParser().parse_result(v2_uri)
    assert not reparsed_v2.issues and reparsed_v2.nodes[0].ports == "5000-6000"
    assert reparsed_v2.nodes[0].up == "50 Mbps" and reparsed_v2.nodes[0].down == "200 Mbps"
    assert reparsed_v2.nodes[0].tls.ech_opts == {"enable": True, "config": "YWJjZA=="}

    node.tls.ech_opts = None
    dae_out = get_emitter("dae").emit_result([node])
    assert not dae_out.errors
    dae_uri = dae_out.fragments.subscription
    assert "hy.example.com:443,5000-6000/?" in dae_uri and "mport=" not in dae_uri
    reparsed_dae = V2RayNParser().parse_result(dae_uri)
    assert not reparsed_dae.issues
    assert (reparsed_dae.nodes[0].port, reparsed_dae.nodes[0].ports) == (443, "5000-6000")

    # hy2:// alias with omitted default port 443 and colon-separated SHA-256 pin
    colon_pin = ":".join(["AB"] * 32)
    hy2_alias = V2RayNParser().parse_result(f"hy2://pw@hy.example.com/?sni=hy.example.com&pinSHA256={colon_pin}#alias")
    assert not hy2_alias.issues
    assert hy2_alias.nodes[0].port == 443 and hy2_alias.nodes[0].tls.certificate_sha256 == "ab" * 32

    # Non-Mbps bandwidth string must fail closed instead of emitting raw string
    node.up = "500 Kbps"
    bad_bw = get_emitter("v2rayn").emit_result([node])
    assert not bad_bw.supported_nodes and any(i.field == "up" for i in bad_bw.errors)


def test_vless_v2rayn_modern_fields_and_allow_insecure_rejection():
    enc = "mlkem768x25519plus.native.0rtt.ticket"
    node = VlessNode(
        name="vl-xhttp",
        server="vl.example.com",
        port=443,
        uuid=USER_ID,
        encryption=enc,
        flow="xtls-rprx-vision-udp443",
        tls=TLSSettings(
            enabled=True,
            server_name="vl.example.com",
            client_fingerprint="chrome",
            certificate_sha256="cd" * 32,
            verify_name="verify.vl.example.com",
            ech_opts={"enable": True, "config": "YWJjZA=="},
        ),
        transport=TransportSettings(
            network=Network.XHTTP,
            path="/xhttp",
            host="cdn.vl.example.com",
            headers={"X-Custom": "token"},
            xhttp_mode="stream-up",
            xhttp_extra={
                "x-padding-bytes": "100-1000",
                "no-grpc-header": True,
                "reuse-settings": {"max-concurrency": "16-32", "h-keep-alive-period": 15},
            },
        ),
    )

    v2_out = get_emitter("v2rayn").emit_result([node])
    assert not v2_out.errors
    reparsed = V2RayNParser().parse_result(v2_out.fragments.plain_list)
    assert not reparsed.issues
    rnode = reparsed.nodes[0]
    assert rnode.encryption == enc and rnode.flow == "xtls-rprx-vision-udp443"
    assert rnode.tls.certificate_sha256 == "cd" * 32 and rnode.tls.verify_name == "verify.vl.example.com"
    assert rnode.tls.ech_opts == {"enable": True, "config": "YWJjZA=="}
    assert rnode.transport.headers == {"X-Custom": "token"}
    assert rnode.transport.xhttp_extra == node.transport.xhttp_extra

    # dae rejects VLESS encryption, xhttp, pcs/vcn/ech, and xtls-rprx-vision-udp443
    dae_err = get_emitter("dae").emit_result([node])
    assert not dae_err.supported_nodes
    assert {"encryption", "flow", "transport.network", "tls.certificate_sha256", "tls.verify_name", "tls.ech_opts"} <= {
        i.field for i in dae_err.errors
    }

    # REALITY pqv (mldsa65-verify) & spx (spider-x)
    reality_node = VlessNode(
        name="vl-reality-pqv",
        server="vl.example.com",
        port=443,
        uuid=USER_ID,
        tls=TLSSettings(
            enabled=True,
            server_name="vl.example.com",
            client_fingerprint="chrome",
            reality_opts={"public-key": PUBLIC_KEY, "short-id": "0123", "spider-x": "/spider", "mldsa65-verify": "YWJjZA=="},
        ),
    )
    v2_reality = get_emitter("v2rayn").emit_result([reality_node])
    assert not v2_reality.errors
    r_reality = V2RayNParser().parse_result(v2_reality.fragments.plain_list).nodes[0]
    assert r_reality.tls.reality_opts == reality_node.tls.reality_opts

    dae_pqv_err = get_emitter("dae").emit_result([reality_node])
    assert not dae_pqv_err.supported_nodes and any(i.field == "tls.reality_opts.mldsa65-verify" for i in dae_pqv_err.errors)
    reality_node.tls.reality_opts.pop("mldsa65-verify")
    assert not get_emitter("dae").emit_result([reality_node]).errors


def test_vmess_dae_alter_id_guard_and_standard_uri_parsing():
    legacy = _vmess()
    legacy.alter_id = 16
    assert not get_emitter("v2rayn").emit_result([legacy]).errors
    dae_legacy = get_emitter("dae").emit_result([legacy])
    assert not dae_legacy.supported_nodes and any(i.field == "alter_id" for i in dae_legacy.errors)

    # Xray #716 standard vmess:// URI input + httpupgrade
    parsed = V2RayNParser().parse_result(
        f"vmess://{USER_ID}@vm.example.com:443?type=httpupgrade&security=tls&sni=vm.example.com&fp=firefox&path=%2Fup&host=cdn.example.com&encryption=aes-128-gcm#vm-uri"
    )
    assert not parsed.issues
    vnode = parsed.nodes[0]
    assert vnode.transport.network == Network.HTTPUPGRADE and vnode.cipher == "aes-128-gcm"
    assert vnode.tls.client_fingerprint == "firefox"
    assert not get_emitter("dae").emit_result([vnode]).errors
    assert not get_emitter("v2rayn").emit_result([vnode]).errors


def test_socks5_http_tuic_anytls_link_roundtrips_and_target_guards():
    # socks5:// and base64 socks://
    s5 = _socks5()
    assert link.parse_url(link.build_url(s5)) == s5
    b64_creds = base64.urlsafe_b64encode(b"alice:sec:ret").decode().rstrip("=")
    s_b64 = V2RayNParser().parse_result(f"socks://{b64_creds}@s5.example.com:1080#s5-b64")
    assert not s_b64.issues and (s_b64.nodes[0].username, s_b64.nodes[0].password) == ("alice", "sec:ret")

    # https:// on dae with sni and allowInsecure, while arbitrary web URL fails closed
    https_node = HttpNode(
        name="https-proxy", server="proxy.example.com", port=8443,
        username="u", password="p", variant=HttpVariant.HTTPS,
        tls=TLSSettings(enabled=True, server_name="sni.example.com", skip_cert_verify=True),
    )
    dae_https = get_emitter("dae").emit_result([https_node])
    assert not dae_https.errors
    reparsed_https = V2RayNParser().parse_result(dae_https.fragments.subscription)
    assert not reparsed_https.issues and reparsed_https.nodes[0] == https_node
    assert link.parse_url("https://example.com/api/v1/subscribe?token=abc") is None

    # TUIC on v2rayn & dae (disable_sni=1 only on dae)
    tu = _tuic()
    assert not get_emitter("v2rayn").emit_result([tu]).errors
    assert V2RayNParser().parse_result(link.build_url(tu, target="v2rayn")).nodes[0] == tu
    tu.tls.sni_disabled = True
    assert not get_emitter("dae").emit_result([tu]).errors
    assert "disable_sni=1" in link.build_url(tu, target="dae")
    assert not get_emitter("v2rayn").emit_result([tu]).supported_nodes

    # AnyTLS on v2rayn vs dae (alpn/fp/ech/pcs/vcn only on v2rayn)
    at = _anytls()
    at.tls.alpn = ["h2"]
    at.tls.client_fingerprint = "chrome"
    at.tls.ech_opts = {"enable": True, "config": "YWJjZA=="}
    assert not get_emitter("dae").emit_result([at]).supported_nodes
    at_v2 = get_emitter("v2rayn").emit_result([at])
    assert not at_v2.errors
    assert V2RayNParser().parse_result(at_v2.fragments.plain_list).nodes[0] == at


def test_wireguard_naive_juicity_and_ssr_link_codecs():
    # WireGuard (v2rayN)
    wg = WireguardNode(
        name="wg-v2",
        server="wg.example.com",
        port=51820,
        private_key="cHJpdi1rZXk=",
        public_key="cHViLWtleQ==",
        preshared_key="cHNrLWtleQ==",
        reserved=[1, 2, 3],
        interface_ip="10.0.0.2/32",
        interface_ipv6="fd00::2/128",
        mtu=1420,
    )
    wg_out = get_emitter("v2rayn").emit_result([wg])
    assert not wg_out.errors
    wg_parsed = V2RayNParser().parse_result(wg_out.fragments.plain_list)
    assert not wg_parsed.issues and wg_parsed.nodes[0] == wg

    # Reject multi-peer and restrictive allowed_ips on wireguard://
    wg_multi = WireguardNode(
        name="wg-multi", private_key="priv",
        peers=[
            WireguardPeer("a.example.com", 51820, "pub1", ["0.0.0.0/0"]),
            WireguardPeer("b.example.com", 51820, "pub2", ["::/0"]),
        ],
    )
    assert any(i.field == "peers" for i in get_emitter("v2rayn").emit_result([wg_multi]).errors)
    wg_split = WireguardNode(
        name="wg-split", server="wg.example.com", port=51820,
        private_key="priv", public_key="pub", allowed_ips=["10.0.0.0/8"],
    )
    assert any(i.field == "allowed_ips" for i in get_emitter("v2rayn").emit_result([wg_split]).errors)

    # Naive (v2rayN TCP/QUIC + insecure-concurrency; dae TCP-only + allowInsecure)
    naive_quic = NaiveNode(
        name="naive-q", server="naive.example.com", port=443, udp=False,
        username="u", password="p", quic=True, insecure_concurrency=2,
        tls=TLSSettings(enabled=True, server_name="sni.naive.example.com"),
    )
    n_v2 = get_emitter("v2rayn").emit_result([naive_quic])
    assert not n_v2.errors and n_v2.fragments.plain_list.startswith("naive+quic://")
    assert V2RayNParser().parse_result(n_v2.fragments.plain_list).nodes[0] == naive_quic
    assert any(i.field == "quic" for i in get_emitter("dae").emit_result([naive_quic]).errors)

    naive_dae = NaiveNode(
        name="naive-tcp", server="naive.example.com", port=443, udp=False,
        username="u", password="p",
        tls=TLSSettings(enabled=True, server_name="sni.naive.example.com", skip_cert_verify=True),
    )
    n_dae = get_emitter("dae").emit_result([naive_dae])
    assert not n_dae.errors and "naive+https://" in n_dae.fragments.subscription
    assert V2RayNParser().parse_result(n_dae.fragments.subscription).nodes[0] == naive_dae
    assert any(i.field == "tls.skip_cert_verify" for i in get_emitter("v2rayn").emit_result([naive_dae]).errors)

    # Juicity (dae)
    juicity = JuicityNode(
        name="jc", server="jc.example.com", port=443,
        uuid=USER_ID, password="secret", congestion_controller="bbr",
        pinned_certchain_sha256="ef" * 32,
        tls=TLSSettings(enabled=True, server_name="jc.example.com", skip_cert_verify=True),
    )
    jc_dae = get_emitter("dae").emit_result([juicity])
    assert not jc_dae.errors
    assert V2RayNParser().parse_result(jc_dae.fragments.subscription).nodes[0] == juicity

    # ShadowsocksR (dae)
    ssr = ShadowsocksRNode(
        name="ssr-hk", server="2001:db8::1", port=8388,
        cipher="chacha20-ietf", password="p@ss:word",
        ssr_protocol="auth_aes128_sha1", obfs="tls1.2_ticket_auth",
        obfs_param="cloudflare.com", protocol_param="64",
    )
    ssr_dae = get_emitter("dae").emit_result([ssr])
    assert not ssr_dae.errors
    assert V2RayNParser().parse_result(ssr_dae.fragments.subscription).nodes[0] == ssr
