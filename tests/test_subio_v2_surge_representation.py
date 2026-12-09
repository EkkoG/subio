import json

import pytest
import yaml

from subio_v2.adapters.catalog import get_emitter, get_parser
from subio_v2.adapters.surge.parser import SurgeParser
from subio_v2.adapters.surge.syntax import (
    SurgeParameter, SurgeParameters, SurgeProxyRecord,
    parse_parameter_list, parse_proxy_line,
    serialize_comma_separated, serialize_parameter_list, serialize_proxy_line,
    split_comma_separated,
)
from subio_v2.core.nodes import Protocol, TailscaleNode, WireguardNode
from subio_v2.workflow.config import ConfigLoader
from subio_v2.workflow.engine import WorkflowEngine
from subio_v2.workflow.parameters import normalize_parameters
from subio_v2.workflow.rendering import prepare_resources

TOKEN = "synthetic_surge_boundary_0123456789"
PARAM = "{{ params.value }}"
SCALARS = [
    ("tailscale", (field,))
    for field in ("auth_key", "hostname", "control_url", "exit_node")
] + [
    ("wireguard", (field,))
    for field in ("private_key", "interface_ip", "interface_ipv6")
]
SOURCE_KEYS = {
    "auth_key": "auth-key", "control_url": "control-url", "exit_node": "exit-node",
    "private_key": "private-key", "public_key": "public-key",
    "preshared_key": "preshared-key", "interface_ip": "ip", "interface_ipv6": "ipv6",
    "allowed_ips": "allowed-ips", "dns_servers": "dns",
}


def _source_key(family, key):
    return SOURCE_KEYS.get(key, key) if family == "mihomo" else key


def _source_node(family, protocol, *, peers=False):
    node = {"name": "safe", "type": protocol}
    fields = {
        "socks5": {"server": "example.test", "port": 1080, "username": "user", "password": "password"},
        "tailscale": {"auth_key": "auth", "hostname": "client", "control_url": "https://control.test", "exit_node": "exit", "udp": True},
        "wireguard": {
            "server": "example.test", "port": 51820, "private_key": "private",
            "public_key": "public", "preshared_key": "shared",
            "interface_ip": "10.0.0.2", "interface_ipv6": "fd00::2",
            "allowed_ips": ["0.0.0.0/0", "::/0"],
        },
    }[protocol]
    node.update({_source_key(family, key): value for key, value in fields.items()})
    if peers:
        node["peers"] = [
            {_source_key(family, key): value for key, value in {
                "server": f"peer{index}.test", "port": 51820 + index,
                "public_key": f"public{index}", "preshared_key": f"shared{index}",
                "allowed_ips": ["0.0.0.0/0", "::/0"],
            }.items()}
            for index in range(2)
        ]
    return node


def _source_with_value(family, protocol, field, value):
    node = _source_node(family, protocol, peers=field[0] == "peers")
    target = node
    for key in field[:-1]:
        source_key = _source_key(family, key)
        if isinstance(target, dict) and source_key not in target:
            target[source_key] = ["static", "neighbor"]
        target = target[source_key]
    if isinstance(target, list):
        target[:] = ["static", "neighbor"]
    target[_source_key(family, field[-1])] = value
    return node


def _document(family, node):
    key = "nodes" if family == "subio" else "proxies"
    document = {key: [node, _source_node(family, "socks5")]}
    document[key][1]["name"] = "neighbor"
    if family == "subio":
        document["version"] = 2
    return document


def _document_fixture(tmp_path, family, node, *, parameterized=True, value_type="string"):
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(_document(family, node)))
    (tmp_path / "client.j2").write_text("[Proxy]\n{{ nodes.render() }}")
    config = {
        "allow_conversion_errors": True,
        "provider": [{"name": "source", "type": family, "file": "nodes.yaml", "parameterized": parameterized}],
        "artifact": [{
            "name": "surge.conf", "type": "surge", "providers": ["source"],
            "template": "client.j2", "allow_conversion_errors": True,
            "params": {"value": {"type": value_type}},
        }],
    }
    if not parameterized:
        config["artifact"][0].pop("params")
    path = tmp_path / "config.json"
    path.write_text(json.dumps(config))
    return path


def _prepare(path, value):
    config = ConfigLoader.load(str(path))
    values = normalize_parameters(config.artifacts[0].params, [("value", value)])
    candidate = prepare_resources(str(path), config).candidates["surge.conf"]
    return candidate.render("surge.conf", values)


def _http(path, value, monkeypatch):
    pytest.importorskip("starlette")
    pytest.importorskip("uvicorn")
    pytest.importorskip("httpx")
    from starlette.testclient import TestClient

    from subio_v2.server import create_app

    monkeypatch.setenv("SUBIO_RENDER_TOKEN", TOKEN)
    with TestClient(create_app(str(path))) as client:
        response = client.get("/subscription/surge.conf", params={"token": TOKEN, "value": value})
    assert response.headers["cache-control"] == "no-store, private"
    return response


def _read(node, field):
    value = node
    for key in field:
        value = value[key] if isinstance(key, int) else getattr(value, key)
    return value


def _round_trip(content, field, value):
    parsed = get_parser("surge").parse_result(content)
    assert parsed.issues == [] and len(parsed.nodes) == 2
    node = parsed.nodes[0]
    assert _read(node, field) == value
    if isinstance(field[-1], int):
        assert _read(node, field[:-1]) == [value, "neighbor"]
    return node


def _assert_only_neighbor(content):
    parsed = get_parser("surge").parse_result(content)
    assert not parsed.issues and len(parsed.nodes) == 1
    node = parsed.nodes[0]
    assert (node.name, node.type, node.server, node.port, node.username, node.password) == (
        "neighbor", Protocol.SOCKS5, "example.test", 1080, "user", "password"
    )
    assert content == "[Proxy]\n" + get_emitter("surge").emit_result(parsed.nodes).content


def _emit(family, node):
    parsed = get_parser(family).parse_result(json.dumps(_document(family, node)))
    assert not parsed.issues and len(parsed.nodes) == 2
    return get_emitter("surge").emit_result(parsed.nodes)


def _emitted_success(result, field, expected):
    assert not result.issues
    return _round_trip("[Proxy]\n" + result.content, field, expected)


def _assert_invalid_value(result, field):
    assert any(
        (issue.field, issue.code, issue.severity, issue.stage)
        == (field, "conversion.invalid-value", "error", "emit")
        for issue in result.issues
    )


def _emitted_rejection(result, field):
    _assert_invalid_value(result, field)
    _assert_only_neighbor("[Proxy]\n" + result.content)


def _issue_field(field):
    return ".".join(str(item) for item in field).replace("peers.0.", "peers[0].")


def _prepare_success(path, value, field, expected):
    prepared = _prepare(path, value).artifact_result
    assert not prepared.issues
    return _round_trip(prepared.drafts[0].content, field, expected)


def _prepare_rejection(path, value, field):
    result = _prepare(path, value).artifact_result
    _assert_invalid_value(result, field)
    _assert_only_neighbor(result.drafts[0].content)
    assert not (path.parent / "dist").exists()
    return result


# --- Representation & boundary tests ---


@pytest.mark.parametrize("field,value", [
    (("server",), "("), (("server",), ")"), (("server",), "left("),
    (("server",), "right)"), (("server",), "balanced(value)"),
    (("username",), "comma,value"), (("username",), " padded "),
    (("password",), 'say "hello"'), (("password",), r"back\slash"),
])
def test_literal_atom_values_round_trip(field, value):
    node = _source_with_value("subio", "socks5", field, value)
    _emitted_success(_emit("subio", node), field, value)


@pytest.mark.parametrize("family,protocol,value", [
    ("mihomo", "wireguard", "internal space"),
    ("subio", "tailscale", "balanced(name)"),
])
def test_generated_section_names_round_trip_with_safe_names(tmp_path, family, protocol, value):
    node = _source_with_value(family, protocol, ("name",), PARAM)
    _prepare_success(_document_fixture(tmp_path, family, node), value, ("name",), value)


UNREPRESENTABLE = [
    (protocol, ("name",), value)
    for protocol in ("wireguard", "tailscale")
    for value in ("right]", "a[b]", "[whole]")
] + [
    (protocol, field, value)
    for protocol, field in SCALARS
    for value in ((" leading", "trailing ", " both ") if field == ("auth_key",) else (" both ",))
] + [
    ("wireguard", field, value)
    for field in (("server",), ("peers", 0, "server"))
    for value in (" leading", "[2001:db8::1]")
]


@pytest.mark.parametrize("protocol, field, value", UNREPRESENTABLE)
def test_unrepresentable_section_values_skip_node(protocol, field, value):
    node = _source_with_value("subio", protocol, field, value)
    _emitted_rejection(_emit("subio", node), _issue_field(field))


@pytest.mark.parametrize("protocol, field", SCALARS)
def test_raw_section_scalars_preserve_faithful_neighbors(protocol, field):
    for value in ("literal=value", '(balanced), "quoted" \\ interior'):
        node = _source_with_value("subio", protocol, field, value)
        _emitted_success(_emit("subio", node), field, value)


@pytest.mark.parametrize("family,protocol,field,value,valid", [
    ("mihomo", "wireguard", ("name",), "right]", False),
    ("subio", "tailscale", ("name",), "[whole]", False),
    ("mihomo", "tailscale", ("auth_key",), " leading", False),
    ("subio", "wireguard", ("peers", 0, "server"), " both ", False),
    ("mihomo", "wireguard", ("interface_ip",), "literal=value", True),
    ("subio", "tailscale", ("control_url",), '(balanced), "quoted" \\ interior', True),
])
def test_section_values_in_prepare(tmp_path, family, protocol, field, value, valid):
    node = _source_with_value(family, protocol, field, PARAM)
    path = _document_fixture(tmp_path, family, node)
    if valid:
        _prepare_success(path, value, field, value)
    else:
        _prepare_rejection(path, value, _issue_field(field))


@pytest.mark.parametrize("protocol,field", [
    ("wireguard", ("dns_servers", 0)), ("wireguard", ("allowed_ips", 0)),
    ("wireguard", ("peers", 0, "allowed_ips", 0)), ("tailscale", ("dns_servers", 0)),
])
def test_nested_csv_values_keep_one_element_and_exact_text(protocol, field):
    for value in ("comma,value", " padded ", "left(", 'say "hello"', r"back\slash", ""):
        node = _source_with_value("subio", protocol, field, value)
        _emitted_success(_emit("subio", node), field, value)


@pytest.mark.parametrize("field", [
    ("preshared_key",), ("peers", 0, "preshared_key"), ("peers", 0, "public_key"), ("peers", 0, "server"),
])
def test_peer_atoms_and_flat_preshared_key_round_trip(field):
    values = ("literal=value", "comma,value", "left(", 'say "hello"', r"back\slash")
    if field[-1] != "server":
        values += (" padded ",)
    for value in values:
        node = _source_with_value("subio", "wireguard", field, value)
        _emitted_success(_emit("subio", node), field, value)


@pytest.mark.parametrize("field", [("server",), ("peers", 0, "server")])
def test_wireguard_endpoint_neighbors_keep_the_original_server(field):
    for value in ("trailing ", "2001:db8::1", " 2001:db8::1 ", "a[b]"):
        node = _source_with_value("subio", "wireguard", field, value)
        _emitted_success(_emit("subio", node), field, value)


@pytest.mark.parametrize("family,protocol,field,value", [
    ("mihomo", "socks5", ("server",), "left("),
    ("subio", "socks5", ("password",), 'say "hello"'),
    ("mihomo", "wireguard", ("peers", 0, "preshared_key"), "literal=value"),
    ("subio", "wireguard", ("preshared_key",), " padded "),
    ("mihomo", "wireguard", ("peers", 0, "allowed_ips", 0), "comma,value"),
    ("subio", "tailscale", ("dns_servers", 0), ""),
    ("mihomo", "wireguard", ("peers", 0, "server"), " 2001:db8::1 "),
    ("subio", "wireguard", ("server",), "trailing "),
])
def test_atom_and_nested_csv_values_in_prepare(tmp_path, family, protocol, field, value):
    node = _source_with_value(family, protocol, field, PARAM)
    _prepare_success(_document_fixture(tmp_path, family, node), value, field, value)


@pytest.mark.parametrize("protocol, field", SCALARS)
def test_raw_section_line_breaks_fail_with_safe_field_issue(protocol, field):
    node = (
        TailscaleNode(name="tail", type=Protocol.TAILSCALE, auth_key="auth")
        if protocol == "tailscale" else WireguardNode(
            name="wg", type=Protocol.WIREGUARD, server="host", port=51820,
            private_key="private", public_key="public", interface_ip="10.0.0.2",
        )
    )
    setattr(node, field[0], "canary\nnew-section")
    emitted = get_emitter("surge").emit_result([node])
    assert not emitted.content and not emitted.supported_nodes
    assert any(issue.field == field[0] and issue.code == "conversion.invalid-value" for issue in emitted.errors)
    assert all("canary" not in issue.message for issue in emitted.issues)


def _nested_node(family, protocol):
    node = {"name": "safe", "type": protocol, "server": "example.test", "port": 443}
    if protocol in {"vmess", "tuic"}:
        node["uuid"] = "synthetic-uuid"
    if protocol not in {"vmess", "socks5", "http", "masque"}:
        node["password"] = "synthetic-password"
    if protocol in {"ssh", "trusttunnel"}:
        node["username"] = "synthetic-user"
    if protocol in {"http", "trusttunnel"}:
        node["udp"] = False
    if protocol == "tuic" and family == "subio":
        node["version"] = 5
    if family == "subio":
        if protocol != "ssh":
            node["tls"] = {"enabled": True}
    elif protocol in {"vmess", "trojan", "socks5", "http"}:
        node["tls"] = True
    return node


def _header_node(family, protocol, key, value):
    node = _nested_node(family, protocol)
    headers = {key: value, "X-Static": "neighbor"}
    if protocol == "http":
        node["headers"] = headers
        return node, ("headers",)
    if family == "subio":
        node["transport"] = {"network": "ws", "headers": headers}
    else:
        node.update(network="ws", **{"ws-opts": {"headers": headers}})
    return node, ("transport", "headers")


@pytest.mark.parametrize("protocol,separator", [("http", ";"), ("trojan", "|")])
@pytest.mark.parametrize("value", [
    "safe|Injected:changed", "safe;Injected:changed", " padded ", "",
    "safe;equal=value%2C+", "safe|equal=value%2C+",
    'comma,quotes"(value)=equal%2C+\\backslash',
])
def test_header_inner_values_are_faithful_or_skip_node(protocol, separator, value):
    node, field = _header_node("subio", protocol, "X-Review", value)
    emitted = _emit("subio", node)
    if separator in value or value != value.strip():
        _emitted_rejection(emitted, _issue_field(field))
    else:
        _emitted_success(emitted, field, {"X-Review": value, "X-Static": "neighbor"})


@pytest.mark.parametrize("protocol,separator", [("http", ";"), ("trojan", "|")])
@pytest.mark.parametrize("key", [" padded ", "Colon:Key", "Inner|Key", "Inner;Key", ""])
def test_header_keys_obey_only_the_selected_inner_grammar(protocol, separator, key):
    node, field = _header_node("subio", protocol, key, "safe")
    emitted = _emit("subio", node)
    if separator in key or ":" in key or key != key.strip():
        _emitted_rejection(emitted, _issue_field(field))
    else:
        _emitted_success(emitted, field, {key: "safe", "X-Static": "neighbor"})


@pytest.mark.parametrize("family,protocol,variant,key,value,valid", [
    ("mihomo", "http", None, "X-Review", "safe;Injected:changed", False),
    ("subio", "http", "http", "X-Review", "safe|Injected:changed", True),
    ("subio", "http", "https", "Inner|Key", "", True),
    ("subio", "http", "h2-connect", "Inner;Key", "safe", False),
    ("mihomo", "vmess", None, "X-Review", "safe|Injected:changed", False),
    ("mihomo", "trojan", None, "Inner;Key", "safe", True),
    ("subio", "trojan", None, "X-Review", "safe;Injected:changed", True),
    ("subio", "vmess", None, "Colon:Key", "safe", False),
])
def test_headers_in_prepare(tmp_path, family, protocol, variant, key, value, valid):
    node, field = _header_node(family, protocol, key, PARAM)
    if variant is not None:
        node["variant"] = variant
        node["tls"]["enabled"] = variant != "http"
    path = _document_fixture(tmp_path, family, node)
    if valid:
        _prepare_success(path, value, field, {key: value, "X-Static": "neighbor"})
    else:
        _prepare_rejection(path, value, _issue_field(field))


def _tls_node(family, protocol, field, value):
    node = _nested_node(family, protocol)
    if family == "subio":
        node["tls"][field] = value
    else:
        node["sni" if field == "server_name" else field] = value
    return node


@pytest.mark.parametrize("protocol,expected,valid", [
    ("trojan", [" h2 "], True), ("trojan", [""], False),
    ("trojan", ["h2,http/1.1"], False), ("trojan", ["%2C;equal=value+"], True),
    ("masque", [" h2 "], False), ("masque", [""], False), ("masque", ["h2"], True),
    ("trojan", [" h2 ", "h3"], False), ("trojan", ["", "h3"], True),
    ("trojan", ["h3", "h2,http/1.1"], False), ("trojan", ["h3", "%2C;equal=value+"], True),
    ("trojan", ["", "h3", ""], True),
    ("masque", [" h2 ", " h2 "], False), ("masque", ["h2", "h2"], True),
    ("masque", ["h3", "h2,http/1.1"], False), ("masque", ["h3", "%2C;equal=value+"], True),
])
def test_shared_alpn_preserves_exact_elements_or_skips_node(protocol, expected, valid):
    emitted = _emit("subio", _tls_node("subio", protocol, "alpn", expected))
    if valid:
        _emitted_success(emitted, ("tls", "alpn"), expected)
    else:
        _emitted_rejection(emitted, "tls.alpn")


@pytest.mark.parametrize("family,protocol,shape,value,valid", [
    ("mihomo", "trojan", [PARAM], " h2 ", True),
    ("mihomo", "trusttunnel", [PARAM], " h2 ", False),
    ("mihomo", "trojan", [PARAM, "h3", PARAM], "h2,http/1.1", False),
    ("subio", "trojan", [PARAM, "h3", PARAM], "", True),
    ("subio", "masque", ["h3", PARAM], "%2C;equal=value+", True),
    ("subio", "masque", [PARAM], "", False),
])
def test_alpn_in_prepare(tmp_path, family, protocol, shape, value, valid):
    path = _document_fixture(tmp_path, family, _tls_node(family, protocol, "alpn", shape))
    if valid:
        _prepare_success(path, value, ("tls", "alpn"), [value if item == PARAM else item for item in shape])
    else:
        _prepare_rejection(path, value, "tls.alpn")


@pytest.mark.parametrize("protocol", ["trojan", "masque"])
@pytest.mark.parametrize("value", ["off", "OFF", " off ", "safe.example"])
def test_literal_sni_off_cannot_become_the_disable_instruction(protocol, value):
    emitted = _emit("subio", _tls_node("subio", protocol, "server_name", value))
    if value == "off":
        _emitted_rejection(emitted, "tls.server_name")
    else:
        parsed = _emitted_success(emitted, ("tls", "server_name"), value)
        assert not parsed.tls.sni_disabled


@pytest.mark.parametrize("protocol", ["trojan", "masque"])
def test_explicit_sni_disable_remains_supported(protocol):
    node = _tls_node("subio", protocol, "server_name", "off")
    node["tls"]["sni_disabled"] = True
    parsed = _emitted_success(_emit("subio", node), ("tls", "sni_disabled"), True)
    assert parsed.tls.server_name is None


@pytest.mark.parametrize("family,protocol,value", [
    ("mihomo", "trojan", "off"), ("mihomo", "trusttunnel", "OFF"), ("subio", "masque", " off "),
])
def test_literal_sni_in_prepare(tmp_path, family, protocol, value):
    path = _document_fixture(tmp_path, family, _tls_node(family, protocol, "server_name", PARAM))
    if value == "off":
        _prepare_rejection(path, value, "tls.server_name")
    else:
        _prepare_success(path, value, ("tls", "server_name"), value)


def test_explicit_sni_disable_in_prepare(tmp_path):
    node = _tls_node("subio", "masque", "server_name", PARAM)
    node["tls"]["sni_disabled"] = True
    parsed = _prepare_success(_document_fixture(tmp_path, "subio", node), "off", ("tls", "sni_disabled"), True)
    assert parsed.tls.server_name is None


@pytest.mark.parametrize("value", ["one,two", "", " padded ", "%2C;equal=value+", 'say "hello"(fingerprint)'])
def test_native_ssh_fingerprint_elements_are_faithful_or_skip_node(value):
    node = _nested_node("subio", "ssh")
    node["server_fingerprints"] = [value, "neighbor"]
    emitted = _emit("subio", node)
    if not value or "," in value:
        _emitted_rejection(emitted, "server_fingerprints")
    else:
        _emitted_success(emitted, ("server_fingerprints",), [value, "neighbor"])


@pytest.mark.parametrize("peers", [False, True])
def test_mihomo_wireguard_client_id_elements_cannot_grow_the_inner_list(peers):
    field = ("peers", 0, "reserved") if peers else ("reserved",)
    for value in ("1/2", "/", "1/", "/2", "1/2/3"):
        node = _source_with_value("mihomo", "wireguard", field, [value, 2, 3])
        _emitted_rejection(_emit("mihomo", node), _issue_field(field))


@pytest.mark.parametrize("peers", [False, True])
@pytest.mark.parametrize("value", [0, 1, 255])
def test_wireguard_integer_client_id_neighbors_remain_exact(peers, value):
    field = ("peers", 0, "reserved") if peers else ("reserved",)
    node = _source_with_value("subio", "wireguard", field, [value, 2, 3])
    _emitted_success(_emit("subio", node), field, [value, 2, 3])


@pytest.mark.parametrize("family,field,value,value_type", [
    ("mihomo", ("reserved",), 0, "integer"),
    ("subio", ("peers", 0, "reserved"), 255, "integer"),
    ("mihomo", ("peers", 0, "reserved"), "1/2", "string"),
])
def test_wireguard_client_id_in_prepare(tmp_path, family, field, value, value_type):
    node = _source_with_value(family, "wireguard", field, [PARAM, 2, 3])
    path = _document_fixture(tmp_path, family, node, value_type=value_type)
    if value_type == "integer":
        _prepare_success(path, str(value), field, [value, 2, 3])
    else:
        _prepare_rejection(path, value, _issue_field(field))


@pytest.mark.parametrize("value", ["1", " 1 ", -1, 256])
def test_client_id_guard_does_not_add_numeric_or_byte_validation(value):
    node = get_parser("mihomo").parse_result(
        yaml.safe_dump({"proxies": [_source_node("mihomo", "wireguard")]})
    ).nodes[0]
    node.reserved = [value, 2, 3]
    emitted = get_emitter("surge").emit_result([node])
    assert not emitted.issues
    parsed = get_parser("surge").parse_result("[Proxy]\n" + emitted.content)
    assert not parsed.issues
    peer = parsed.nodes[0].source_extensions["surge"]["wireguard"]["peers"][0]
    assert peer["client-id"] == f"{value}/2/3"


def _section_like_proxy(family, name, case, value):
    protocol = "http" if case == "headers" else ("anytls" if case == "anytls-password" else "socks5")
    node = _nested_node(family, protocol)
    node.update(name=name, udp=protocol == "anytls")
    if case in {"password", "anytls-password"}:
        node["password"] = value
        return node, ("password",)
    if case == "interface":
        node["interface_name" if family == "subio" else "interface-name"] = value
        return node, ("interface_name",)
    if case == "sni":
        if family == "subio":
            node["tls"]["server_name"] = value
        else:
            node["sni"] = value
        return node, ("tls", "server_name")
    node["headers"] = {"X-Review": value}
    return node, ("headers",)


def _assert_proxy_and_following_neighbor(content, name, field, value):
    parsed = get_parser("surge").parse_result(content)
    assert not parsed.issues
    assert [node.name for node in parsed.nodes] == [name, "neighbor"]
    assert _read(parsed.nodes[0], field) == value
    assert parsed.nodes[1].server == "example.test"
    assert parsed.nodes[1].password == "password"


@pytest.mark.parametrize("family,name,case,value", [
    ("mihomo", "[literal]", "password", "pw]"),
    ("subio", "[open", "interface", "pw],"),
    ("mihomo", "[open", "sni", 'quoted"pw]'),
    ("subio", "[literal]", "headers", "pw]x"),
    ("mihomo", "[open", "anytls-password", "pw]"),
    ("subio", "plain", "password", "safe"),
])
def test_complete_proxy_line_preserves_both_nodes_through_prepare(tmp_path, family, name, case, value):
    node, field = _section_like_proxy(family, name, case, PARAM)
    result = _prepare(_document_fixture(tmp_path, family, node), value).artifact_result
    assert not result.issues
    expected = {"X-Review": value} if case == "headers" else value
    _assert_proxy_and_following_neighbor(result.drafts[0].content, name, field, expected)
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize("family,name", [("mihomo", "[literal]"), ("subio", "[open")])
def test_parameterized_bracketed_name_with_static_closing_atom_remains_a_proxy(tmp_path, family, name):
    node, field = _section_like_proxy(family, PARAM, "password", "pw]")
    prepared = _prepare(_document_fixture(tmp_path, family, node), name).artifact_result
    assert not prepared.issues
    _assert_proxy_and_following_neighbor(prepared.drafts[0].content, name, field, "pw]")


# --- Static opt-out WorkflowEngine & HTTP smoke tests ---


def test_static_opt_out_allows_partial_draft_for_invalid_representation(tmp_path):
    node = _nested_node("subio", "trojan")
    node["tls"]["alpn"] = ["h2,http/1.1", "h3"]
    result = WorkflowEngine(str(_document_fixture(tmp_path, "subio", node, parameterized=False))).prepare().artifact_result
    assert len(result.drafts) == 1
    assert any(issue.severity == "error" and issue.code == "conversion.invalid-value" for issue in result.issues)
    _assert_only_neighbor(result.drafts[0].content)


def test_static_opt_out_keeps_both_nodes_for_section_like_proxy_line(tmp_path):
    node, field = _section_like_proxy("mihomo", "[literal]", "headers", "pw]")
    result = WorkflowEngine(str(_document_fixture(tmp_path, "mihomo", node, parameterized=False))).prepare().artifact_result
    assert not result.issues
    _assert_proxy_and_following_neighbor(result.drafts[0].content, "[literal]", field, {"X-Review": "pw]"})


def test_http_valid_parameterized_round_trip(tmp_path, monkeypatch):
    node = _source_with_value("mihomo", "wireguard", ("interface_ip",), PARAM)
    response = _http(_document_fixture(tmp_path, "mihomo", node), "literal=value", monkeypatch)
    assert response.status_code == 200
    assert response.headers["content-disposition"] == 'inline; filename="surge.conf"; filename*=UTF-8\'\'surge.conf'
    _round_trip(response.text, ("interface_ip",), "literal=value")


def test_http_invalid_value_skips_node(tmp_path, monkeypatch):
    node = _source_with_value("mihomo", "wireguard", ("name",), PARAM)
    path = _document_fixture(tmp_path, "mihomo", node)
    prepared = _prepare_rejection(path, "right]", "name")
    response = _http(path, "right]", monkeypatch)
    assert response.status_code == 200
    assert response.text == prepared.drafts[0].content
    _assert_only_neighbor(response.text)
    assert not (tmp_path / "dist").exists()


def test_http_bracketed_proxy_name_round_trip(tmp_path, monkeypatch):
    node, field = _section_like_proxy("mihomo", PARAM, "password", "pw]")
    response = _http(_document_fixture(tmp_path, "mihomo", node), "[literal]", monkeypatch)
    assert response.status_code == 200
    _assert_proxy_and_following_neighbor(response.text, "[literal]", field, "pw]")


# --- Syntax tokenizer / serializer tests ---


def test_parse_preserves_order_duplicates_and_last_value_lookup():
    record = parse_proxy_line(
        "Example = vmess, host.example.com, 443, tag = first, "
        'ws-headers="Host:cdn.example.com,X-Trace:a=b", tag=second'
    )
    assert (record.name, record.type, record.positional) == ("Example", "vmess", ("host.example.com", "443"))
    assert record.parameters.items() == (
        ("tag", "first"), ("ws-headers", "Host:cdn.example.com,X-Trace:a=b"), ("tag", "second"),
    )
    assert record.parameters.get("tag") == "second"
    assert record.parameters.get_all("tag") == ("first", "second")
    assert record.parameters.get("missing") is None
    assert record.parameters.get("missing", "fallback") == "fallback"


def test_parse_supports_quoted_commas_whitespace_and_value_equals():
    record = parse_proxy_line(
        "  Spaced Name  =  http  ,  proxy.example.com  ,  8080  , "
        'note = "  keep, this = value  " , expression=a=b=c  '
    )
    assert (record.name, record.type, record.positional) == ("Spaced Name", "http", ("proxy.example.com", "8080"))
    assert record.parameters.get("note") == "  keep, this = value  "
    assert record.parameters.get("expression") == "a=b=c"


def test_serialize_quotes_only_when_required_and_round_trips():
    record = SurgeProxyRecord(
        name="Example", type="custom", positional=("host.example.com", "a=b", " padded ", ""),
        parameters=SurgeParameters((
            SurgeParameter("plain", "a=b"), SurgeParameter("list", "h3,h2"),
            SurgeParameter("quoted", 'say "hello"'), SurgeParameter("tag", "one"), SurgeParameter("tag", "two"),
        )),
    )
    line = serialize_proxy_line(record)
    assert line == (
        'Example = custom, host.example.com, "a=b", " padded ", "", '
        'plain=a=b, list="h3,h2", quoted="say \\"hello\\"", tag=one, tag=two'
    )
    assert parse_proxy_line(line) == record


def test_parameter_list_supports_quoted_commas_and_repeated_keys():
    parameters = parse_parameter_list('type = p12, password = "a,b", tag=one, tag=two')
    assert parameters.items() == (("type", "p12"), ("password", "a,b"), ("tag", "one"), ("tag", "two"))
    assert serialize_parameter_list(parameters, spaced_equals=True) == 'type = p12, password = "a,b", tag = one, tag = two'


def test_split_list_keeps_parenthesized_wireguard_peers_intact():
    peers = split_comma_separated(
        '(public-key = a, allowed-ips = "0.0.0.0/0, ::/0", endpoint = a:1), '
        "(public-key = b, allowed-ips = 10.0.0.0/8, endpoint = b:2)"
    )
    assert len(peers) == 2 and peers[0].startswith("(public-key = a") and peers[1].endswith("endpoint = b:2)")


@pytest.mark.parametrize(("line", "message"), [
    ("missing separator", "must contain '='"),
    (" = http, host, 80", "name is required"),
    ("name = ", "type is required"),
    ('name = http, "unterminated', "unterminated double quote"),
    ("name = http, host, 80, =value", "parameter key is required"),
])
def test_invalid_lines_raise_value_error(line, message):
    with pytest.raises(ValueError, match=message):
        parse_proxy_line(line)


@pytest.mark.parametrize(("name", "message"), [
    ("bad=name", "name cannot contain"),
    ("#hidden", "Surge proxy name"),
    (" leading", "Surge proxy name"),
])
def test_serializer_rejects_invalid_record_identity(name, message):
    with pytest.raises(ValueError, match=message):
        serialize_proxy_line(SurgeProxyRecord(name=name, type="direct"))


@pytest.mark.parametrize("name", ["plain", "foo#bar", "foo//bar", "internal space"])
def test_serializer_preserves_names_with_internal_comment_markers_or_spaces(name):
    record = SurgeProxyRecord(name=name, type="direct")
    assert parse_proxy_line(serialize_proxy_line(record)) == record


@pytest.mark.parametrize("value", [
    "(", ")", "left(", "right)", "balanced(value)", "comma,value",
    'say "hello"', " padded ", r"back\slash", r'quoted\"slash', "literal=value",
])
def test_literal_atoms_and_csv_elements_keep_parentheses_and_other_delimiters(value):
    record = SurgeProxyRecord(
        name="literal", type="custom", positional=(value,),
        parameters=SurgeParameters((SurgeParameter("value", value),)),
    )
    assert parse_proxy_line(serialize_proxy_line(record)) == record
    values = [value, "neighbor", ""]
    assert split_comma_separated(serialize_comma_separated(values)) == tuple(values)


def test_quoted_literal_parentheses_do_not_replace_structural_peer_parentheses():
    peer = serialize_parameter_list([
        SurgeParameter("public-key", "left("), SurgeParameter("endpoint", "right):51820"),
    ], spaced_equals=True)
    record = "(" + peer + ")"
    peers = split_comma_separated(record + ", " + record)
    assert peers == (record, record)
    assert parse_parameter_list(peers[0][1:-1]).last_values == {"public-key": "left(", "endpoint": "right):51820"}


@pytest.mark.parametrize(("name", "value", "placement"), [
    ("plain", "safe", "positional"),
    ("[literal]", "pw]", "positional"),
    ("[literal]", "pw]x", "parameter"),
    ("[open", "pw]", "parameter"),
    ("[open", "pw],", "positional"),
    ("[open", 'quoted"pw]', "parameter"),
])
def test_proxy_line_does_not_become_a_document_section(name, value, placement):
    record = SurgeProxyRecord(
        name=name, type="socks5",
        positional=("example.test", "1080", "user", value) if placement == "positional" else ("example.test", "1080"),
        parameters=SurgeParameters([SurgeParameter("password", value)]) if placement == "parameter" else SurgeParameters(),
    )
    line = serialize_proxy_line(record)
    assert parse_proxy_line(line) == record
    for prefix in ("", "[Proxy]\n"):
        parsed = get_parser("surge").parse_result(prefix + line + "\nhealthy = socks5, healthy.test, 1080")
        assert not parsed.issues and [node.name for node in parsed.nodes] == [name, "healthy"]
        assert parsed.nodes[0].password == value and parsed.nodes[1].server == "healthy.test"


# --- Fidelity / same-dialect preservation tests ---


def _wg(second="", *, keepalive="25", options=""):
    keepalive_option = f", keepalive = {keepalive}" if keepalive is not None else ""
    return SurgeParser().parse_result(f"""[Proxy]
wg = wireguard, section-name=office
[WireGuard office]
private-key = synthetic
self-ip = 10.0.0.2
{options}
peer = (public-key = peer-a, allowed-ips = 0.0.0.0/0, endpoint = a.test:443, client-id = 1/2/3{keepalive_option})
""" + second)


def test_keystore_valid_redefinition_clears_prior_syntax_error():
    result = SurgeParser(source_kind="local").parse_result("""[Proxy]
ssh = ssh, example.test, 22, username=user, private-key=k
[Keystore]
k = invalid
k = type=openssh-private-key, base64=S0VZ
""")
    assert not result.issues and result.nodes[0].private_key == "KEY"


@pytest.mark.parametrize("multiple", [False, True])
def test_base64_wireguard_client_id_roundtrips_and_model_can_override(multiple):
    second = ("peer = (public-key = peer-b, allowed-ips = 10.0.0.0/8, endpoint = b.test:443, client-id = U4An)"
              if multiple else "")
    emitted = get_emitter("surge").emit_result(_wg(second).nodes).content.replace("1/2/3", "U4An")
    parsed = SurgeParser().parse_result("[Proxy]\n" + emitted)
    assert not parsed.issues
    node = parsed.nodes[0]
    peer = node.peers[0] if multiple else node
    assert peer.reserved == [83, 128, 39]
    peer.reserved = [4, 5, 6]
    result = get_emitter("surge").emit_result([node])
    assert not result.errors and "client-id = 4/5/6" in result.content
    again = SurgeParser().parse_result("[Proxy]\n" + result.content)
    assert not again.issues
    assert (again.nodes[0].peers[0] if multiple else again.nodes[0]).reserved == [4, 5, 6]


def test_unknown_wireguard_peer_field_is_preserved_and_diagnosed_across_targets():
    content = get_emitter("surge").emit_result(_wg(options="").nodes).content.replace(
        "public-key = peer-a", "future-peer-option = keep, public-key = peer-a"
    )
    parsed = SurgeParser().parse_result("[Proxy]\n" + content)
    assert not parsed.issues
    assert "future-peer-option = keep" in get_emitter("surge").emit_result(parsed.nodes).content
    cross = get_emitter("mihomo").emit_result(parsed.nodes)
    assert any(i.code == "conversion.unconsumed-source-field" and "future-peer-option" in i.message for i in cross.issues)


@pytest.mark.parametrize("parameters,field,expected", [
    ("skip-cert-verify=true, skip-cert-verify=false", "skip_cert_verify", False),
    ("sni=old.test, sni=new.test", "server_name", "new.test"),
])
def test_consumed_duplicate_parameters_cannot_restore_stale_tls(parameters, field, expected):
    parsed = SurgeParser().parse_result("[Proxy]\nsocks = socks5-tls, example.test, 443, " + parameters)
    assert not parsed.issues and getattr(parsed.nodes[0].tls, field) == expected
    emitted = get_emitter("surge").emit_result(parsed.nodes)
    assert not emitted.errors
    again = SurgeParser().parse_result("[Proxy]\n" + emitted.content)
    assert not again.issues and getattr(again.nodes[0].tls, field) == expected
    assert "skip-cert-verify=true" not in emitted.content


def test_unknown_duplicates_and_owned_fingerprints_are_preserved():
    parsed = SurgeParser().parse_result(
        "[Proxy]\nssh = ssh, example.test, 22, username=user, password=p, "
        "server-fingerprint=first, server-fingerprint=second, future=one, future=two"
    )
    assert not parsed.issues
    result = get_emitter("surge").emit_result(parsed.nodes)
    assert not result.errors
    again = SurgeParser().parse_result("[Proxy]\n" + result.content)
    assert again.nodes[0].server_fingerprints == ["first", "second"]
    assert again.nodes[0].source_extensions["surge"]["parameters"] == [("future", "one"), ("future", "two")]


@pytest.mark.parametrize("keepalive", [0, 25, None])
@pytest.mark.parametrize("source_bound", [False, True])
def test_shared_wireguard_keepalive_applies_to_all_explicit_peers(keepalive, source_bound):
    node = _wg("peer = (public-key = peer-b, allowed-ips = 10.0.0.0/8, endpoint = b.test:443, keepalive = 25)").nodes[0]
    if not source_bound:
        node.source_extensions.clear()
    node.persistent_keepalive = keepalive
    result = get_emitter("surge").emit_result([node])
    assert not result.errors
    again = SurgeParser().parse_result("[Proxy]\n" + result.content)
    assert not again.issues and again.nodes[0].persistent_keepalive == keepalive
    assert result.content.count("keepalive =") == (0 if keepalive is None else 2)


def test_shared_override_replaces_heterogeneous_source_keepalive():
    node = _wg("peer = (public-key = peer-b, allowed-ips = 10.0.0.0/8, endpoint = b.test:443, keepalive = 60)").nodes[0]
    node.persistent_keepalive = 10
    result = get_emitter("surge").emit_result([node])
    assert not result.errors and result.content.count("keepalive = 10") == 2


def test_opaque_source_client_id_is_not_silently_removed():
    content = get_emitter("surge").emit_result(_wg().nodes).content.replace("1/2/3", "future-id")
    parsed = SurgeParser().parse_result("[Proxy]\n" + content)
    assert not parsed.issues
    assert "client-id = future-id" in get_emitter("surge").emit_result(parsed.nodes).content
    cross = get_emitter("mihomo").emit_result(parsed.nodes)
    assert any(i.code == "conversion.unconsumed-source-field" and "client-id" in i.message for i in cross.issues)
