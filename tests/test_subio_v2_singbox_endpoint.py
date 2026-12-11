from pydantic import ValidationError
import pytest

from subio_v2.adapters.catalog import get_emitter, get_parser
from subio_v2.adapters.singbox.codecs import encode_endpoint, encode_outbound
from subio_v2.adapters.singbox.parser import SingBoxParser
from subio_v2.adapters.target import TargetValidationService
from subio_v2.core.nodes import (
    OpenConnectNode,
    OpenVPNNode,
    Protocol,
    TailscaleNode,
    WireguardNode,
    WireguardPeer,
)
from subio_v2.core.results import IssueSeverity
from subio_v2.protocols.specs import OPENVPN_SPEC


def _wireguard() -> dict:
    return {
        "type": "wireguard",
        "tag": "wg",
        "detour": "direct",
        "bind_interface": "en0",
        "routing_mark": 7,
        "tcp_multi_path": True,
        "address": ["10.0.0.2/32", "fd00::2/128"],
        "private_key": "private-secret",
        "mtu": 1420,
        "workers": 2,
        "peers": [
            {
                "address": "wg.example",
                "port": 51820,
                "public_key": "public-key",
                "pre_shared_key": "peer-secret",
                "allowed_ips": ["0.0.0.0/0", "::/0"],
                "reserved": [1, 2, 3],
            }
        ],
    }


def _tailscale() -> dict:
    return {
        "type": "tailscale",
        "tag": "ts",
        "detour": "direct",
        "bind_interface": "en1",
        "routing_mark": 8,
        "tcp_fast_open": True,
        "auth_key": "ts-secret",
        "control_url": "https://controlplane.tailscale.com",
        "ephemeral": True,
        "hostname": "subio",
        "accept_routes": True,
        "exit_node": "100.64.0.1",
        "exit_node_allow_lan_access": True,
    }


def _openconnect() -> dict:
    return {
        "type": "openconnect",
        "tag": "oc",
        "detour": "direct",
        "bind_interface": "en0",
        "routing_mark": 9,
        "tcp_fast_open": True,
        "server": "https://vpn.example.com",
        "flavor": "anyconnect",
        "username": "alice",
        "password": "openconnect-secret",
        "auth_group": "staff",
        "cookie": "cookie-secret",
        "mtu": 1400,
    }


def _openvpn() -> dict:
    return {
        "type": "openvpn-client",
        "tag": "ovpn",
        "detour": "direct",
        "bind_interface": "en1",
        "routing_mark": 10,
        "tcp_multi_path": True,
        "server": "vpn.example.com",
        "server_port": 1194,
        "mode": "tls",
        "network": "tcp",
        "username": "alice",
        "password": "openvpn-secret",
        "tls": {
            "certificate": "-----BEGIN CERTIFICATE-----\nca-secret\n-----END CERTIFICATE-----",
            "client_certificate": "-----BEGIN CERTIFICATE-----\nclient-cert-secret\n-----END CERTIFICATE-----",
            "client_key": "-----BEGIN PRIVATE KEY-----\nclient-key-secret\n-----END PRIVATE KEY-----",
        },
        "data_ciphers": ["AES-256-GCM", "CHACHA20-POLY1305"],
        "data_ciphers_fallback": "AES-128-GCM",
        "auth": "SHA256",
        "compression_lzo": "adaptive",
        "mtu": 1420,
    }


def _wireguard_node() -> WireguardNode:
    return WireguardNode(
        name="wg",
        private_key="private-secret",
        peers=[
            WireguardPeer(
                "wg.example",
                51820,
                "public-key",
                ["0.0.0.0/0"],
                preshared_key="peer-secret",
            )
        ],
    )


def _tailscale_node() -> TailscaleNode:
    return TailscaleNode(name="ts", udp=False, auth_key="ts-secret")


def _openconnect_node() -> OpenConnectNode:
    return OpenConnectNode(
        name="oc",
        server="https://vpn.example.com",
        flavor="anyconnect",
        username="alice",
        password="openconnect-secret",
        auth_group="staff",
        cookie="cookie-secret",
        mtu=1400,
    )


def _openvpn_node() -> OpenVPNNode:
    return OpenVPNNode(
        name="ovpn",
        server="vpn.example.com",
        port=1194,
        proto="tcp-client",
        data_ciphers=["AES-256-GCM", "CHACHA20-POLY1305"],
        data_ciphers_fallback="AES-128-GCM",
        auth="SHA256",
        comp_lzo="adaptive",
        ca="-----BEGIN CERTIFICATE-----\nca-secret\n-----END CERTIFICATE-----",
        certificate="-----BEGIN CERTIFICATE-----\nclient-cert-secret\n-----END CERTIFICATE-----",
        private_key="-----BEGIN PRIVATE KEY-----\nclient-key-secret\n-----END PRIVATE KEY-----",
        username="alice",
        password="openvpn-secret",
        mtu=1420,
    )


def test_singbox_mixed_outbounds_and_endpoints_round_trip():
    parser = SingBoxParser()
    parsed = parser.parse_result(
        {
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "endpoints": [_wireguard(), _tailscale()],
        }
    )

    assert parsed.issues == []
    assert [node.type for node in parsed.nodes] == [
        Protocol.DIRECT,
        Protocol.WIREGUARD,
        Protocol.TAILSCALE,
    ]
    wireguard = parsed.nodes[1]
    tailscale = parsed.nodes[2]
    assert wireguard.server is None
    assert wireguard.port is None
    assert wireguard.public_key == ""
    assert wireguard.interface_name == "en0"
    assert tailscale.interface_name == "en1"

    encoded = {
        "outbounds": [encode_outbound(parsed.nodes[0])],
        "endpoints": [encode_endpoint(wireguard), encode_endpoint(tailscale)],
    }
    reparsed = parser.parse_result(encoded)
    assert reparsed.issues == []
    assert reparsed.nodes == parsed.nodes


@pytest.mark.parametrize(
    ("endpoint", "node_type"),
    [(_openconnect(), OpenConnectNode), (_openvpn(), OpenVPNNode)],
)
def test_client_endpoints_parse_encode_parse_round_trip(endpoint, node_type):
    parser = SingBoxParser()
    parsed = parser.parse_result({"endpoints": [endpoint]})

    assert parsed.issues == []
    assert len(parsed.nodes) == 1
    assert isinstance(parsed.nodes[0], node_type)

    encoded = encode_endpoint(parsed.nodes[0])
    reparsed = parser.parse_result({"endpoints": [encoded]})

    assert reparsed.issues == []
    assert reparsed.nodes == parsed.nodes


def test_singbox_endpoint_parser_errors_are_section_aware():
    result = SingBoxParser().parse_result({"endpoints": [None]})

    assert result.nodes == []
    assert result.issues[0].message == "Sing-box endpoint entry must be an object"


@pytest.mark.parametrize("endpoint_type", ["openvpn-server", "masque", "masque-client", "masque-server"])
def test_singbox_unimplemented_endpoint_types_fail_closed(endpoint_type):
    result = SingBoxParser().parse_result(
        {"endpoints": [{"type": endpoint_type, "tag": "unsupported"}]}
    )

    assert result.nodes == []
    assert result.issues[0].code == "parse.singbox.unsupported-type"
    assert result.issues[0].field == "endpoints[0].type"


@pytest.mark.parametrize(
    ("document", "field"),
    [
        ({"outbounds": [_wireguard()]}, "outbounds[0].type"),
        ({"endpoints": [{"type": "direct", "tag": "direct"}]}, "endpoints[0].type"),
    ],
)
def test_singbox_types_in_the_wrong_section_are_rejected(document, field):
    result = SingBoxParser().parse_result(document)

    assert result.nodes == []
    assert result.issues[0].code == "parse.singbox.unsupported-type"
    assert result.issues[0].field == field


@pytest.mark.parametrize(
    ("endpoint", "field"),
    [
        ({**_tailscale(), "state_directory": "/tmp/DO-NOT-READ"}, "state_directory"),
        ({**_tailscale(), "state_dir": "/tmp/DO-NOT-READ"}, "state_dir"),
        (
            {**_tailscale(), "taildrop_directory": "/tmp/DO-NOT-READ"},
            "taildrop_directory",
        ),
        ({**_tailscale(), "interactive_login": True}, "interactive_login"),
        ({**_tailscale(), "ssh_server": True}, "ssh_server"),
        ({**_wireguard(), "protect_path": "/tmp/DO-NOT-READ"}, "protect_path"),
        ({**_wireguard(), "netns": "runtime-service"}, "netns"),
    ],
)
def test_singbox_endpoint_paths_and_runtime_services_fail_closed(endpoint, field):
    result = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert result.nodes == []
    assert result.issues[0].field == f"endpoints[0].{field}"
    assert "DO-NOT-READ" not in repr(result.issues)
    assert "private-secret" not in repr(result.issues)
    assert "ts-secret" not in repr(result.issues)


@pytest.mark.parametrize(
    ("mutator", "field"),
    [
        (lambda endpoint: endpoint.update(name="wg0"), "name"),
        (lambda endpoint: endpoint.update(system=True), "system"),
        (lambda endpoint: endpoint.update(listen_port=51820), "listen_port"),
    ],
)
def test_singbox_wireguard_does_not_conflate_endpoint_interface_fields(mutator, field):
    endpoint = _wireguard()
    mutator(endpoint)

    result = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert result.nodes == []
    assert result.issues[0].field == f"endpoints[0].{field}"


def test_singbox_wireguard_never_infers_a_peer_from_top_level_fields():
    node = WireguardNode(
        name="legacy-single-peer",
        server="wg.example",
        port=51820,
        private_key="private-secret",
        public_key="public-key",
    )

    result = TargetValidationService("sing-box").encode_node(node)

    assert result.content is None
    assert {issue.field for issue in result.issues} >= {
        "peers",
        "server",
        "port",
        "public_key",
    }
    assert "private-secret" not in repr(result.issues)


def test_singbox_endpoint_target_rejects_unrepresentable_existing_fields():
    wireguard = WireguardNode(
        name="wg",
        private_key="private-secret",
        peers=[WireguardPeer("wg.example", 51820, "public-key", ["0.0.0.0/0"])],
        amnezia_wg_option={"jc": 4},
    )
    tailscale = TailscaleNode(
        name="ts",
        udp=False,
        auth_key="ts-secret",
        state_dir="/tmp/DO-NOT-READ",
        interactive_login=True,
    )

    wg_result = TargetValidationService("sing-box").encode_node(wireguard)
    ts_result = TargetValidationService("sing-box").encode_node(tailscale)

    assert any(issue.field == "amnezia_wg_option" for issue in wg_result.issues)
    assert {issue.field for issue in ts_result.issues} >= {
        "state_dir",
        "interactive_login",
    }
    assert "DO-NOT-READ" not in repr(ts_result.issues)
    assert "ts-secret" not in repr(ts_result.issues)


@pytest.mark.parametrize(
    ("factory", "field", "value"),
    [
        (_wireguard_node, "name", 123),
        (_wireguard_node, "dialer_proxy", 7),
        (_wireguard_node, "tfo", "false"),
        (_wireguard_node, "routing_mark", True),
        (_wireguard_node, "private_key", ["private-secret"]),
        (_wireguard_node, "peers[0].preshared_key", 7),
        (_tailscale_node, "ephemeral", "false"),
        (_openconnect_node, "server", "https://user:uri-secret@vpn.example.com"),
        (_openvpn_node, "data_ciphers", ["BOGUS"]),
        (_openvpn_node, "private_key", ["client-key-secret"]),
    ],
)
def test_singbox_endpoint_target_rejects_malformed_node_values(factory, field, value):
    secrets = (
        "private-secret",
        "peer-secret",
        "ts-secret",
        "openconnect-secret",
        "cookie-secret",
        "openvpn-secret",
        "client-key-secret",
        "uri-secret",
    )
    node = factory()
    try:
        if field.startswith("peers[0]."):
            setattr(node.peers[0], field.split(".", 1)[1], value)
        else:
            setattr(node, field, value)
    except ValidationError as exc:
        leaf = field.split(".", 1)[1] if field.startswith("peers[0].") else field
        assert exc.errors()[0]["loc"] == (leaf,)
        for secret in secrets:
            assert secret not in str(exc) and secret not in repr(exc)
        return

    result = TargetValidationService("sing-box").encode_node(node)

    assert result.content is None
    assert result.supported_node is None
    assert any(
        issue.severity == IssueSeverity.ERROR and issue.field == field
        for issue in result.issues
    )
    for secret in secrets:
        assert secret not in repr(result.issues)


@pytest.mark.parametrize(
    ("peers", "expected_loc"),
    [
        ([{}], ("peers", 0)),
        ([None], ("peers", 0)),
        ("x", ("peers",)),
    ],
)
def test_singbox_wireguard_target_safely_rejects_malformed_peer_shapes(peers, expected_loc):
    node = _wireguard_node()
    with pytest.raises(ValidationError) as exc:
        node.peers = peers
    assert exc.value.errors()[0]["loc"][: len(expected_loc)] == expected_loc
    assert "private-secret" not in str(exc.value) and "private-secret" not in repr(exc.value)


def test_singbox_endpoint_target_validates_constructed_peer_values():
    invalid_port = WireguardNode(
        name="wg",
        private_key="private-secret",
        peers=[
            WireguardPeer(
                "wg.example",
                70_000,
                "public-key",
                ["0.0.0.0/0"],
            )
        ],
    )
    invalid_reserved = WireguardNode(
        name="wg",
        private_key="private-secret",
        peers=[
            WireguardPeer(
                "wg.example",
                51820,
                "public-key",
                ["0.0.0.0/0"],
                reserved=[256],
            )
        ],
    )

    port_result = TargetValidationService("sing-box").encode_node(invalid_port)
    reserved_result = TargetValidationService("sing-box").encode_node(invalid_reserved)

    assert port_result.content is None
    assert reserved_result.content is None
    assert any(issue.field == "peers[0].port" for issue in port_result.issues)
    assert any(issue.field == "peers[0].reserved" for issue in reserved_result.issues)
    assert "private-secret" not in repr(port_result.issues)
    assert "private-secret" not in repr(reserved_result.issues)


@pytest.mark.parametrize(
    ("peer_field", "value"),
    [
        ("address", 7),
        ("port", "51820"),
        ("public_key", 7),
        ("allowed_ips", [7]),
        ("pre_shared_key", 7),
    ],
)
def test_singbox_wireguard_peer_helper_errors_keep_the_nested_path(peer_field, value):
    endpoint = _wireguard()
    endpoint["peers"][0][peer_field] = value

    result = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert result.nodes == []
    assert result.issues[0].field == f"endpoints[0].peers[0].{peer_field}"
    assert "private-secret" not in repr(result.issues)
    assert "peer-secret" not in repr(result.issues)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("allowed_ips", ["not-a-prefix"]),
        ("allowed_ips", ["10.0.0.1"]),
        ("reserved", [1, 2]),
        ("reserved", [1, 2, 3, 4]),
    ],
)
def test_wireguard_bad_prefix_and_reserved_rejected_at_both_boundaries(field, value):
    raw = _wireguard()
    original = raw["peers"][0].get(field)
    raw["peers"][0][field] = value
    parsed = get_parser("sing-box").parse_result({"endpoints": [raw]})
    assert not parsed.nodes and any(
        issue.field.endswith(field) for issue in parsed.issues
    )

    raw["peers"][0][field] = original
    valid = get_parser("sing-box").parse_result({"endpoints": [raw]})
    assert not valid.issues
    setattr(valid.nodes[0].peers[0], field, value)
    emitted = get_emitter("sing-box").emit_result(valid.nodes)
    assert not emitted.supported_nodes and any(
        issue.field == f"peers[0].{field}" for issue in emitted.errors
    )


@pytest.mark.parametrize("exit_node", ["auto", "auto:any", "none"])
def test_singbox_tailscale_rejects_platform_exit_node_selectors(exit_node):
    endpoint = {**_tailscale(), "exit_node": exit_node}
    parsed = SingBoxParser().parse_result({"endpoints": [endpoint]})
    node = _tailscale_node()
    node.exit_node = exit_node
    encoded = TargetValidationService("sing-box").encode_node(node)

    assert parsed.nodes == []
    assert parsed.issues[0].field == "endpoints[0].exit_node"
    assert parsed.issues[0].code == "parse.singbox.unsupported-protocol-variant"
    assert encoded.content is None
    assert encoded.supported_node is None
    assert any(
        issue.severity == IssueSeverity.ERROR and issue.field == "exit_node"
        for issue in encoded.issues
    )
    assert "ts-secret" not in repr(encoded.issues)


@pytest.mark.parametrize(
    ("endpoint", "field"),
    [
        ({**_wireguard(), "routing_mark": -1}, "routing_mark"),
        ({**_wireguard(), "mtu": 4_294_967_296}, "mtu"),
        (
            {**_wireguard(), "peers": [{**_wireguard()["peers"][0], "port": 0}]},
            "peers[0].port",
        ),
        (
            {
                **_wireguard(),
                "peers": [{**_wireguard()["peers"][0], "reserved": [256]}],
            },
            "peers[0].reserved",
        ),
        (
            {
                **_wireguard(),
                "peers": [
                    {**_wireguard()["peers"][0], "persistent_keepalive_interval": 70_000}
                ],
            },
            "peers[0].persistent_keepalive_interval",
        ),
    ],
)
def test_singbox_endpoint_official_ranges_are_validated(endpoint, field):
    result = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert result.nodes == []
    assert result.issues[0].field == f"endpoints[0].{field}"


def test_shared_openvpn_validation_preserves_legacy_cipher_contract():
    node = _openvpn_node()
    node.data_ciphers = ["AES-CBC"]
    node.data_ciphers_fallback = "custom-cipher"

    errors = OPENVPN_SPEC.validate(node)

    assert {error.field for error in errors}.isdisjoint(
        {"data_ciphers", "data_ciphers_fallback"}
    )

    node.cipher = "BF-CBC"
    node.data_ciphers = ["BF-CBC"]
    with pytest.raises(ValidationError):
        node.data_ciphers_fallback = []
    error_fields = {error.field for error in OPENVPN_SPEC.validate(node)}
    assert "cipher" in error_fields
    assert "data_ciphers" not in error_fields


@pytest.mark.parametrize(
    "server",
    [
        "https://vpn.example.com:443/path",
        "https://vpn.example.com:70000",
        "https://vpn.example.com:",
        "HTTPS://vpn.example.com",
        "https://[2001:db8::1]",
        "https://vpn.example.com?",
        "https://vpn.example.com#",
        "https://vpn.example.com?#",
    ],
)
def test_openconnect_accepts_cli_valid_https_server_neighbors(server):
    endpoint = {**_openconnect(), "server": server}
    parsed = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert parsed.issues == []
    assert encode_endpoint(parsed.nodes[0])["server"] == server


@pytest.mark.parametrize(
    ("endpoint", "field"),
    [
        ({**_openconnect(), "server": "http://vpn.example.com"}, "server"),
        (
            {
                **_openconnect(),
                "server": "https://user:uri-secret@vpn.example.com",
            },
            "server",
        ),
        ({**_openconnect(), "server": "https://vpn.example.com?q=x"}, "server"),
        ({**_openconnect(), "server": "https://vpn.example.com/#x"}, "server"),
        ({**_openconnect(), "server": "https://vpn .example.com"}, "server"),
        ({**_openconnect(), "server": "https://vpn.example.com:bad"}, "server"),
        ({**_openconnect(), "server": "https://vpn.example.com:-1"}, "server"),
        ({**_openconnect(), "server": "https://vpn.example.com::443"}, "server"),
        ({**_openconnect(), "server": "https://[2001:db8::1"}, "server"),
        ({**_openvpn(), "server": "vpn .example.com"}, "server"),
        ({**_openvpn(), "server": "[2001:db8::1"}, "server"),
        ({**_openvpn(), "server": "[2001:db8::1]:bad"}, "server"),
        ({**_openvpn(), "server": "[2001:db8::1]:70000"}, "server"),
        ({**_openvpn(), "server": "[2001:db8::1]"}, "server"),
        ({**_openvpn(), "data_ciphers": ["AES-CBC"]}, "data_ciphers"),
        ({**_openvpn(), "data_ciphers": ["BOGUS"]}, "data_ciphers"),
        (
            {**_openvpn(), "data_ciphers_fallback": "AES-CBC"},
            "data_ciphers_fallback",
        ),
        (
            {**_openvpn(), "data_ciphers_fallback": "BOGUS"},
            "data_ciphers_fallback",
        ),
    ],
)
def test_client_endpoints_reject_values_rejected_by_sing_box_cli(endpoint, field):
    result = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert result.nodes == []
    assert result.issues[0].field == f"endpoints[0].{field}"
    assert "uri-secret" not in repr(result.issues)


def test_openvpn_empty_tls_client_credentials_normalize_to_omitted_values():
    endpoint = {
        **_openvpn(),
        "tls": {
            **_openvpn()["tls"],
            "client_certificate": "",
            "client_key": "",
        },
    }
    parsed = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert parsed.issues == []
    node = parsed.nodes[0]
    assert node.certificate is None
    assert node.private_key is None
    encoded = encode_endpoint(node)
    assert encoded["tls"] == {"certificate": _openvpn()["tls"]["certificate"]}
    assert SingBoxParser().parse_result({"endpoints": [encoded]}).nodes == [node]


def test_openvpn_accepts_cli_valid_legacy_canonical_cipher_name():
    endpoint = {
        **_openvpn(),
        "data_ciphers": ["BF-CBC"],
        "data_ciphers_fallback": "BF-CBC",
    }
    parsed = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert parsed.issues == []
    assert encode_endpoint(parsed.nodes[0])["data_ciphers"] == ["BF-CBC"]
    assert encode_endpoint(parsed.nodes[0])["data_ciphers_fallback"] == "BF-CBC"


@pytest.mark.parametrize("server", ["2001:db8::1", "vpn.example.com:bad"])
def test_openvpn_accepts_cli_valid_server_neighbors(server):
    endpoint = {**_openvpn(), "server": server}
    parsed = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert parsed.issues == []
    node = parsed.nodes[0]
    assert encode_endpoint(node)["server"] == server
    assert TargetValidationService("sing-box").encode_node(node).content is not None


@pytest.mark.parametrize(
    ("endpoint", "field"),
    [
        ({**_openconnect(), "server": ["https://vpn.example.com"]}, "server"),
        ({**_openconnect(), "flavor": ["anyconnect"]}, "flavor"),
        (
            {
                **_openvpn(),
                "tls": {**_openvpn()["tls"], "certificate": ["ca-secret"]},
            },
            "tls.certificate",
        ),
        ({**_openvpn(), "network": "udp6"}, "network"),
        ({**_openvpn(), "mode": "static_key"}, "mode"),
    ],
)
def test_client_endpoint_schema_values_outside_the_ir_subset_are_rejected(
    endpoint, field
):
    result = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert result.nodes == []
    assert result.issues[0].field == f"endpoints[0].{field}"
    assert "openconnect-secret" not in repr(result.issues)
    assert "openvpn-secret" not in repr(result.issues)
    assert "client-key-secret" not in repr(result.issues)


@pytest.mark.parametrize(
    ("endpoint", "field", "marker"),
    [
        (
            {**_openconnect(), "csd": {"wrapper_path": "/tmp/DO-NOT-RUN"}},
            "csd",
            "DO-NOT-RUN",
        ),
        (
            {**_openconnect(), "token": {"secret_path": "/tmp/DO-NOT-READ"}},
            "token",
            "DO-NOT-READ",
        ),
        ({**_openvpn(), "servers": []}, "servers", "DO-NOT-READ"),
        (
            {**_openvpn(), "static_key_path": "/tmp/DO-NOT-READ"},
            "static_key_path",
            "DO-NOT-READ",
        ),
        (
            {
                **_openvpn(),
                "tls": {
                    **_openvpn()["tls"],
                    "client_key_path": "/tmp/DO-NOT-READ",
                },
            },
            "tls.client_key_path",
            "DO-NOT-READ",
        ),
    ],
)
def test_client_endpoint_unknown_runtime_and_path_fields_fail_closed(
    endpoint, field, marker
):
    result = SingBoxParser().parse_result({"endpoints": [endpoint]})

    assert result.nodes == []
    assert result.issues[0].field == f"endpoints[0].{field}"
    assert marker not in repr(result.issues)
    assert "openconnect-secret" not in repr(result.issues)
    assert "openvpn-secret" not in repr(result.issues)


def test_singbox_endpoint_credentials_are_hidden_from_repr():
    wireguard = SingBoxParser().parse_result({"endpoints": [_wireguard()]}).nodes[0]
    tailscale = SingBoxParser().parse_result({"endpoints": [_tailscale()]}).nodes[0]
    openconnect = SingBoxParser().parse_result({"endpoints": [_openconnect()]}).nodes[0]
    openvpn = SingBoxParser().parse_result({"endpoints": [_openvpn()]}).nodes[0]

    assert "private-secret" not in repr(wireguard)
    assert "peer-secret" not in repr(wireguard)
    assert "ts-secret" not in repr(tailscale)
    assert "state-secret" not in repr(
        TailscaleNode(name="ts", auth_key="ts-secret", state_dir="state-secret")
    )
    assert "top-level-secret" not in repr(
        WireguardNode(name="wg", preshared_key="top-level-secret")
    )
    for secret in (
        "openconnect-secret",
        "cookie-secret",
        "openvpn-secret",
        "ca-secret",
        "client-cert-secret",
        "client-key-secret",
    ):
        assert secret not in repr(openconnect)
        assert secret not in repr(openvpn)

    malformed = _openconnect_node()
    malformed.server = "https://user:uri-secret@vpn.example.com"
    assert "uri-secret" not in repr(malformed)


def test_singbox_peer_wireguard_maps_to_mihomo_without_top_level_endpoint():
    parsed = SingBoxParser().parse_result({"endpoints": [_wireguard()]})
    assert parsed.issues == []
    node = parsed.nodes[0]
    service = TargetValidationService("mihomo")

    result = service.encode_node(node)

    assert result.supported_node is node
    assert result.issues == []
    assert "server" not in result.content[0]
    assert "port" not in result.content[0]
    assert result.content[0]["peers"] == [
        {
            "server": "wg.example",
            "port": 51820,
            "public-key": "public-key",
            "pre-shared-key": "peer-secret",
            "allowed-ips": ["0.0.0.0/0", "::/0"],
            "reserved": [1, 2, 3],
        }
    ]
    assert "private-secret" not in repr(result.issues)
    assert "peer-secret" not in repr(result.issues)


def test_singbox_peer_wireguard_is_rejected_by_stash_target_validation():
    parsed = SingBoxParser().parse_result({"endpoints": [_wireguard()]})
    assert parsed.issues == []
    node = parsed.nodes[0]
    service = TargetValidationService("stash")

    result = service.encode_node(node)

    assert result.content is None
    assert result.supported_node is None
    assert any(
        issue.severity == IssueSeverity.ERROR and issue.field == "peers"
        for issue in result.issues
    )
    assert "private-secret" not in repr(result.issues)
    assert "peer-secret" not in repr(result.issues)


@pytest.mark.parametrize("target", ["mihomo", "stash"])
def test_legacy_endpoint_wireguard_remains_supported_by_clash_targets(target):
    node = WireguardNode(
        name="legacy-wg",
        server="wg.example",
        port=51820,
        private_key="private-secret",
        public_key="public-key",
    )
    service = TargetValidationService(target)

    result = service.encode_node(node)

    assert result.supported_node is node
    assert result.issues == []
    assert result.content[0]["server"] == "wg.example"
    assert result.content[0]["port"] == 51820
    assert "peers" not in result.content[0]
    assert "private-secret" not in repr(result.issues)


def test_singbox_wireguard_keepalive_and_openvpn_control_wrap_round_trip():
    wg_raw = _wireguard()
    wg_raw["peers"][0]["persistent_keepalive_interval"] = 25
    ovpn_raw = {
        **_openvpn(),
        "cipher": "AES-256-GCM",
        "ping_interval": "15s",
        "ping_restart": "60s",
        "tls": {
            **_openvpn()["tls"],
            "control_wrap": {
                "type": "tls-auth",
                "key": "-----BEGIN OpenVPN Static key V1-----\nstatic-key\n-----END OpenVPN Static key V1-----",
                "direction": "1",
            },
        },
    }
    parser = SingBoxParser(source_kind="local")
    parsed = parser.parse_result({"endpoints": [wg_raw, ovpn_raw]})
    assert parsed.issues == []
    wg_node, ovpn_node = parsed.nodes
    assert wg_node.persistent_keepalive == 25
    assert ovpn_node.cipher == "AES-256-GCM"
    assert ovpn_node.ping == 15 and ovpn_node.ping_restart == 60
    assert ovpn_node.key_direction == "1" and ovpn_node.tls_auth is not None

    encoded = [encode_endpoint(wg_node), encode_endpoint(ovpn_node)]
    assert encoded[0]["peers"][0]["persistent_keepalive_interval"] == 25
    assert encoded[1]["cipher"] == "AES-256-GCM"
    assert encoded[1]["ping_interval"] == "15s"
    assert encoded[1]["tls"]["control_wrap"]["direction"] == "1"
    reparsed = parser.parse_result({"endpoints": encoded})
    assert reparsed.issues == []
    assert reparsed.nodes == parsed.nodes
