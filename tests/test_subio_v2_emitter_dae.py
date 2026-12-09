import base64
import urllib.parse

import pytest

from subio_v2.adapters.links.dae import DaeEmitter
from subio_v2.adapters.links.parser import V2RayNParser
from subio_v2.core.nodes import (
    AnyTLSNode, Hysteria2Node, Network, Protocol, ShadowsocksNode, Socks5Node,
    TLSSettings, TransportSettings, TrojanNode, TUICNode, VlessNode, VmessNode,
)


def _ss(name="ss-hk", server="hk.example.com", port=8388):
    return ShadowsocksNode(name=name, type=Protocol.SHADOWSOCKS, server=server, port=port, cipher="aes-256-gcm", password="p@ss")


def _vmess(name="vm", server="vm.example.com", port=443):
    return VmessNode(
        name=name, type=Protocol.VMESS, server=server, port=port,
        uuid="11111111-1111-1111-1111-111111111111", alter_id=0, cipher="auto",
        transport=TransportSettings(network=Network.WS, path="/ray", headers={"Host": "vm.example.com"}),
        tls=TLSSettings(enabled=True, server_name="vm.example.com"),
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


def test_dae_emit_node_block_format():
    lines = DaeEmitter().emit_result([_ss("hk"), _vmess("jp"), _hysteria2(), _tuic(), _anytls()]).content.splitlines()
    assert len(lines) == 5
    assert lines[0].startswith("'hk': '") and lines[0].endswith("'")
    assert lines[1].startswith("'jp': '") and lines[1].endswith("'")
    for line, scheme in zip(lines, ("ss://", "vmess://", "hysteria2://", "tuic://", "anytls://")):
        assert scheme in line


def test_dae_emit_subscription_plaintext():
    sub = DaeEmitter().emit_subscription([_ss("a"), _trojan("b")])
    lines = sub.splitlines()
    assert len(lines) == 2 and lines[0].startswith("ss://") and lines[1].startswith("trojan://")
    with pytest.raises(Exception):
        base64.b64decode(sub, validate=True)


def test_dae_emit_dialer_chain_appends_arrow():
    base_node, chained = _ss("base"), _vmess("chained")
    chained.dialer_proxy = "base"
    lines = DaeEmitter().emit_result([base_node, chained]).content.splitlines()
    base_line = next(line for line in lines if line.startswith("'base':"))
    chained_line = next(line for line in lines if line.startswith("'chained':"))
    assert " -> " not in base_line and " -> " in chained_line and "ss://" in chained_line


def test_dae_emit_dialer_chain_unknown_target_fails():
    chained = _vmess("orphan")
    chained.dialer_proxy = "missing"
    result = DaeEmitter().emit_result([chained])
    assert any("unknown dialer_proxy" in issue.message for issue in result.errors)


def test_dae_rejects_duplicate_node_names():
    result = DaeEmitter().emit_result([_ss("same"), _vmess("same")])
    assert any("Duplicate node name" in issue.message for issue in result.errors)


def test_dae_resolves_full_dialer_chain_and_rejects_cycles():
    base, middle, leaf = _ss("base"), _vmess("middle"), _trojan("leaf")
    middle.dialer_proxy, leaf.dialer_proxy = "base", "middle"
    out = DaeEmitter().emit_result([base, middle, leaf]).content
    leaf_line = next(line for line in out.splitlines() if line.startswith("'leaf':"))
    assert leaf_line.count(" -> ") == 2

    base.dialer_proxy = "leaf"
    result = DaeEmitter().emit_result([base, middle, leaf])
    assert any("Cyclic dae dialer chain" in issue.message for issue in result.errors)


@pytest.mark.parametrize("name", ["x': 'malformed", "trailing\\", "line\nnext", "nul\x00value", "line\u2028separator"])
def test_dae_rejects_unsafe_quoted_wrapper_names(name):
    result = DaeEmitter().emit_result([_socks5(name)])
    assert not result.supported_nodes and not result.content and result.fragments.subscription == ""
    assert len(result.errors) == 1
    assert (result.errors[0].field, result.errors[0].code, result.errors[0].stage) == ("name", "conversion.invalid-value", "emit")


def test_dae_preserves_safe_wrapper_name_neighbors():
    name = 'safe "double" : # & % {value} -> \u96ea'
    result = DaeEmitter().emit_result([_socks5(name)])
    assert not result.errors and result.content.startswith(f"'{name}': 'socks5://")
    assert urllib.parse.unquote(urllib.parse.urlsplit(result.fragments.subscription).fragment) == name


@pytest.mark.parametrize("failure", ["name", "server"])
def test_dae_dialer_index_excludes_unrepresentable_nodes(failure):
    base, leaf = _socks5("base"), _trojan("leaf")
    if failure == "name":
        base.name = "unsafe'base"
    else:
        base.server = "good.example#fragment"
    leaf.dialer_proxy = base.name
    result = DaeEmitter().emit_result([base, leaf])
    assert not result.content and not result.supported_nodes
    assert {issue.field for issue in result.errors} == {failure, "dialer_proxy"}
    assert any("unknown dialer_proxy" in issue.message for issue in result.errors)


def test_dae_emitter_shared_link_encoding_smoke():
    bad_server = _socks5()
    bad_server.server = "good.example#fragment"
    server_err = DaeEmitter().emit_result([bad_server])
    assert not server_err.supported_nodes and not server_err.content
    assert (server_err.errors[0].field, server_err.errors[0].code, server_err.errors[0].stage) == ("server", "conversion.invalid-value", "emit")
    assert bad_server.server not in server_err.errors[0].message

    bad_plugin = _ss()
    bad_plugin.plugin, bad_plugin.plugin_opts = "obfs", {"mode": "http", "host": "good.test;injected=other"}
    plugin_err = DaeEmitter().emit_result([bad_plugin])
    assert not plugin_err.supported_nodes and not plugin_err.content
    assert (plugin_err.errors[0].field, plugin_err.errors[0].code, plugin_err.errors[0].stage) == ("plugin_opts", "conversion.invalid-value", "emit")


def test_dae_emitter_vless_smoke():
    node = VlessNode(
        name="vl", type=Protocol.VLESS, server="example.com", port=443,
        uuid="2cae91b3-f85c-433b-88ee-a002b9ed6d61", flow="xtls-rprx-vision",
        tls=TLSSettings(
            enabled=True, server_name="example.com", alpn=["h2"], client_fingerprint="chrome",
            reality_opts={"public-key": "dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4", "short-id": "0123456789abcdef"},
        ),
        transport=TransportSettings(network=Network.TCP),
    )
    emitted = DaeEmitter().emit_result([node])
    assert not emitted.errors
    again = V2RayNParser().parse_result(emitted.fragments.subscription)
    assert not again.issues and again.nodes[0].tls.reality_opts == node.tls.reality_opts
    assert again.nodes[0].tls.client_fingerprint == "chrome"

    node.tls.certificate_sha256 = "a" * 64
    rejected = DaeEmitter().emit_result([node])
    assert not rejected.supported_nodes and any(issue.field == "tls.certificate_sha256" for issue in rejected.errors)
