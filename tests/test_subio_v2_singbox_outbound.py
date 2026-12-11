import json
from pathlib import Path

from pydantic import ValidationError
import pytest

from subio_v2.adapters.catalog import get_emitter, get_parser
from subio_v2.adapters.clash_family.parser import ClashParser
from subio_v2.adapters.singbox.codecs import (
    SINGBOX_OUTBOUND_CODECS_BY_TYPE,
    encode_outbound,
)
from subio_v2.adapters.singbox.parser import SingBoxParser
from subio_v2.adapters.target import TargetValidationService
from subio_v2.core.nodes import (
    AnyTLSNode,
    HysteriaNode,
    NaiveNode,
    RejectMode,
    RejectNode,
    ShadowsocksNode,
    ShadowTLSNode,
    SnellNode,
    Socks5Node,
    SourcePassthroughNode,
    TLSSettings,
    VlessNode,
    VmessNode,
)

SUPPORTED_TYPES = {
    "anytls",
    "block",
    "direct",
    "http",
    "hysteria",
    "hysteria2",
    "naive",
    "shadowsocks",
    "shadowtls",
    "snell",
    "socks",
    "ssh",
    "trojan",
    "tuic",
    "vless",
    "vmess",
}


def _schema_fixture() -> dict:
    return json.loads(
        (
            Path(__file__).parent
            / "fixtures/singbox/schema/type-disposition-v1.14.9.json"
        ).read_text()
    )


def _mixed_outbounds() -> list[dict]:
    tls = {"enabled": True, "server_name": "tls.example", "alpn": ["h2"]}
    return [
        {
            "type": "anytls",
            "tag": "anytls",
            "server": "anytls.example",
            "server_port": 443,
            "password": "any-secret",
            "tls": tls,
        },
        {"type": "block", "tag": "block"},
        {"type": "direct", "tag": "direct"},
        {
            "type": "http",
            "tag": "http",
            "server": "http.example",
            "server_port": 8080,
            "username": "user",
            "password": "http-secret",
        },
        {
            "type": "hysteria",
            "tag": "hysteria",
            "server": "hy.example",
            "server_port": 443,
            "auth_str": "hy-secret",
            "up_mbps": 100,
            "down_mbps": 200,
            "tls": tls,
        },
        {
            "type": "hysteria2",
            "tag": "hysteria2",
            "server": "hy2.example",
            "server_port": 443,
            "password": "hy2-secret",
            "tls": tls,
        },
        {
            "type": "naive",
            "tag": "naive",
            "server": "naive.example",
            "server_port": 443,
            "username": "user",
            "password": "naive-secret",
            "tls": tls,
        },
        {
            "type": "shadowsocks",
            "tag": "ss",
            "server": "ss.example",
            "server_port": 8388,
            "method": "aes-256-gcm",
            "password": "ss-secret",
            "network": "tcp",
        },
        {
            "type": "shadowtls",
            "tag": "shadowtls",
            "server": "shadowtls.example",
            "server_port": 443,
            "version": 3,
            "password": "shadow-secret",
            "tls": tls,
        },
        {
            "type": "snell",
            "tag": "snell-v4",
            "server": "snell4.example",
            "server_port": 443,
            "version": 4,
            "psk": "snell-secret",
            "reuse": True,
            "obfs_mode": "http",
            "obfs_host": "example.com",
        },
        {
            "type": "snell",
            "tag": "snell-v6",
            "server": "snell6.example",
            "server_port": 443,
            "version": 6,
            "psk": "snell-secret",
            "mode": "unshaped",
        },
        {
            "type": "socks",
            "tag": "socks",
            "server": "socks.example",
            "server_port": 1080,
            "version": "5",
            "username": "user",
            "password": "socks-secret",
        },
        {
            "type": "ssh",
            "tag": "ssh",
            "server": "ssh.example",
            "server_port": 22,
            "user": "root",
            "password": "ssh-secret",
        },
        {
            "type": "trojan",
            "tag": "trojan",
            "server": "trojan.example",
            "server_port": 443,
            "password": "trojan-secret",
            "tls": tls,
        },
        {
            "type": "tuic",
            "tag": "tuic",
            "server": "tuic.example",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000000",
            "password": "tuic-secret",
            "tls": tls,
        },
        {
            "type": "vless",
            "tag": "vless",
            "server": "vless.example",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "flow": "xtls-rprx-vision",
            "network": "tcp",
            "tls": tls,
        },
        {
            "type": "vmess",
            "tag": "vmess",
            "server": "vmess.example",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000002",
            "security": "auto",
            "network": "tcp",
            "tls": tls,
        },
    ]


def test_singbox_outbound_codec_registry_matches_pinned_supported_partition():
    fixture = _schema_fixture()

    assert set(SINGBOX_OUTBOUND_CODECS_BY_TYPE) == set(fixture["outbound"]["supported"])


def test_singbox_mixed_supported_outbounds_round_trip_through_target_codecs():
    parser = SingBoxParser()
    original = _mixed_outbounds()

    parsed = parser.parse_result({"outbounds": original})

    assert parsed.issues == []
    assert {item["type"] for item in original} == SUPPORTED_TYPES
    assert len(parsed.nodes) == len(original)

    service = TargetValidationService("sing-box")
    encoded = []
    for node in parsed.nodes:
        result = service.encode_node(node)
        assert result.issues == [], (node.name, result.issues)
        assert result.supported_node is node
        encoded.append(result.content)

    reparsed = parser.parse_result({"outbounds": encoded})
    assert reparsed.issues == []
    assert reparsed.nodes == parsed.nodes


def test_singbox_standalone_shadowtls_does_not_use_inner_wrapper():
    result = SingBoxParser().parse_result(
        {
            "outbounds": [
                {
                    "type": "shadowtls",
                    "tag": "standalone",
                    "server": "shadow.example",
                    "server_port": 443,
                    "version": 3,
                    "password": "secret",
                    "tls": {"enabled": True, "server_name": "cover.example"},
                }
            ]
        }
    )

    assert result.issues == []
    node = result.nodes[0]
    assert isinstance(node, ShadowTLSNode)
    assert node.shadow_tls.enabled is False
    assert encode_outbound(node)["type"] == "shadowtls"


def test_singbox_shadowtls_uses_official_v1_default_without_password():
    result = SingBoxParser().parse_result(
        {
            "outbounds": [
                {
                    "type": "shadowtls",
                    "tag": "default-version",
                    "server": "shadow.example",
                    "server_port": 443,
                    "tls": {"enabled": True},
                }
            ]
        }
    )

    assert result.issues == []
    node = result.nodes[0]
    assert isinstance(node, ShadowTLSNode)
    assert node.version == 1
    assert encode_outbound(node)["version"] == 1


def test_singbox_shadowtls_v1_rejects_password():
    result = SingBoxParser().parse_result(
        {
            "outbounds": [
                {
                    "type": "shadowtls",
                    "tag": "invalid-v1",
                    "server": "shadow.example",
                    "server_port": 443,
                    "version": 1,
                    "password": "secret",
                    "tls": {"enabled": True},
                }
            ]
        }
    )

    assert result.nodes == []
    assert result.issues[0].code == "parse.singbox.unsupported-protocol-variant"
    assert "secret" not in repr(result.issues)


@pytest.mark.parametrize(
    "tls",
    [None, {"enabled": False}],
)
def test_singbox_shadowtls_requires_explicit_enabled_tls(tls):
    outbound = {
        "type": "shadowtls",
        "tag": "shadowtls",
        "server": "shadow.example",
        "server_port": 443,
        "version": 3,
        "password": "secret",
    }
    if tls is not None:
        outbound["tls"] = tls

    result = SingBoxParser().parse_result({"outbounds": [outbound]})

    assert result.nodes == []
    assert result.issues[0].field in {
        "outbounds[0].tls",
        "outbounds[0].tls.enabled",
    }
    assert "secret" not in repr(result.issues)


@pytest.mark.parametrize(
    "outbound_type", ["bridge", "selector", "tor", "urltest", "future"]
)
def test_singbox_excluded_and_unknown_types_fail_without_passthrough(outbound_type):
    result = SingBoxParser().parse_result(
        {"outbounds": [{"type": outbound_type, "tag": "rejected"}]}
    )

    assert result.nodes == []
    assert result.issues[0].code == "parse.singbox.unsupported-type"
    assert result.issues[0].protocol == outbound_type


@pytest.mark.parametrize(
    "outbound,field",
    [
        (
            {
                "type": "ssh",
                "tag": "ssh",
                "server": "ssh.example",
                "server_port": 22,
                "user": "root",
                "private_key_path": "/tmp/DO-NOT-READ",
            },
            "private_key_path",
        ),
        (
            {
                "type": "naive",
                "tag": "naive",
                "server": "naive.example",
                "server_port": 443,
                "password": "secret",
                "tls": {
                    "enabled": True,
                    "certificate_path": "/tmp/DO-NOT-READ",
                },
            },
            "tls.certificate_path",
        ),
        (
            {
                "type": "vmess",
                "tag": "vmess",
                "server": "vmess.example",
                "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000000",
                "transport": {"type": "ws", "unknown_path": "/secret"},
            },
            "transport.unknown_path",
        ),
        (
            {
                "type": "vless",
                "tag": "vless-ech-path",
                "server": "vless.example",
                "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000000",
                "tls": {"enabled": True, "ech": {"enabled": True, "config_path": "/tmp/DO-NOT-READ"}},
            },
            "tls.ech.config_path",
        ),
        (
            {
                "type": "shadowsocks",
                "tag": "ss-cert-path",
                "server": "ss.example",
                "server_port": 8388,
                "method": "aes-256-gcm",
                "password": "secret",
                "plugin": "v2ray-plugin",
                "plugin_opts": "tls;cert=/tmp/DO-NOT-READ",
            },
            "plugin_opts",
        ),
    ],
)
def test_singbox_unmapped_and_path_fields_reject_whole_node_without_secret_leak(
    outbound, field
):
    result = SingBoxParser().parse_result({"outbounds": [outbound]})

    assert result.nodes == []
    assert len(result.issues) == 1
    issue = result.issues[0]
    assert issue.field == f"outbounds[0].{field}"
    assert issue.code in {
        "parse.singbox.unsafe-field",
        "parse.singbox.unsupported-field",
    }
    assert "DO-NOT-READ" not in repr(result.issues)
    assert "/secret" not in repr(result.issues)


def test_singbox_block_only_accepts_reject_mode():
    node = RejectNode(name="blocked", mode=RejectMode.DROP, udp=False)
    check = TargetValidationService("sing-box").check_node(node)

    assert not check.supported
    assert any(issue.field == "mode" for issue in check.warnings)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("detour", "proxy"),
        ("bind_interface", "en0"),
        ("routing_mark", 1),
        ("tcp_fast_open", True),
        ("tcp_multi_path", True),
    ],
)
def test_singbox_block_rejects_shared_dial_fields(field, value):
    result = SingBoxParser().parse_result(
        {"outbounds": [{"type": "block", "tag": "blocked", field: value}]}
    )

    assert result.nodes == []
    assert result.issues[0].field == f"outbounds[0].{field}"
    assert result.issues[0].code == "parse.singbox.unsupported-field"


def test_singbox_block_emits_only_official_type_and_tag():
    node = RejectNode(name="blocked", mode=RejectMode.REJECT, udp=False)

    assert encode_outbound(node) == {"type": "block", "tag": "blocked"}

    node.interface_name = "en0"
    check = TargetValidationService("sing-box").check_node(node)
    assert not check.supported
    assert any(issue.field == "interface_name" for issue in check.warnings)


def test_singbox_routing_mark_uses_official_unsigned_32_bit_range():
    contract = _schema_fixture()["corrective_contracts"]["routing_mark"]
    valid = {
        "type": "direct",
        "tag": "direct",
        "routing_mark": contract["maximum"],
    }

    parsed = SingBoxParser().parse_result({"outbounds": [valid]})
    assert parsed.issues == []
    assert encode_outbound(parsed.nodes[0])["routing_mark"] == contract["maximum"]

    for value in (contract["minimum"] - 1, contract["maximum"] + 1):
        rejected = SingBoxParser().parse_result(
            {"outbounds": [{**valid, "routing_mark": value}]}
        )
        assert rejected.nodes == []
        assert rejected.issues[0].code == "parse.singbox.invalid-field"


def test_singbox_official_shadowsocks_method_matrix():
    methods = _schema_fixture()["corrective_contracts"]["shadowsocks_method"]
    for method in methods:
        result = SingBoxParser().parse_result(
            {
                "outbounds": [
                    {
                        "type": "shadowsocks",
                        "tag": method,
                        "server": "ss.example",
                        "server_port": 8388,
                        "method": method,
                        "password": "secret",
                    }
                ]
            }
        )
        assert result.issues == [], method

    invalid = ShadowsocksNode(
        name="invalid",
        server="ss.example",
        port=8388,
        cipher="future-cipher",
        password="secret",
    )
    check = TargetValidationService("sing-box").check_node(invalid)
    assert not check.supported
    assert any(issue.field == "cipher" for issue in check.warnings)


def test_singbox_official_vmess_enum_matrix():
    contract = _schema_fixture()["corrective_contracts"]
    base = {
        "type": "vmess",
        "tag": "vmess",
        "server": "vmess.example",
        "server_port": 443,
        "uuid": "00000000-0000-0000-0000-000000000000",
    }
    for security in contract["vmess_security"]:
        result = SingBoxParser().parse_result(
            {"outbounds": [{**base, "security": security}]}
        )
        assert result.issues == [], security
    for packet_encoding in contract["vmess_packet_encoding"]:
        result = SingBoxParser().parse_result(
            {"outbounds": [{**base, "packet_encoding": packet_encoding}]}
        )
        assert result.issues == [], packet_encoding

    invalid = VmessNode(
        name="invalid",
        server="vmess.example",
        port=443,
        uuid=base["uuid"],
        cipher="future-security",
        packet_encoding="future-packet",
    )
    check = TargetValidationService("sing-box").check_node(invalid)
    assert not check.supported
    assert {issue.field for issue in check.warnings} >= {"cipher", "packet_encoding"}


def test_singbox_official_snell_variant_enum_matrix():
    contract = _schema_fixture()["corrective_contracts"]
    base = {
        "type": "snell",
        "tag": "snell",
        "server": "snell.example",
        "server_port": 443,
        "psk": "secret",
    }
    for obfs_mode in contract["snell_v4_obfs_mode"]:
        result = SingBoxParser().parse_result(
            {"outbounds": [{**base, "version": 4, "obfs_mode": obfs_mode}]}
        )
        assert result.issues == [], obfs_mode
    for mode in contract["snell_v6_mode"]:
        result = SingBoxParser().parse_result(
            {"outbounds": [{**base, "version": 6, "mode": mode}]}
        )
        assert result.issues == [], mode

    invalid = SnellNode(
        name="invalid",
        server="snell.example",
        port=443,
        version=4,
        psk="secret",
        obfs="future-obfs",
    )
    check = TargetValidationService("sing-box").check_node(invalid)
    assert not check.supported
    assert any(issue.field == "obfs" for issue in check.warnings)


@pytest.mark.parametrize(
    ("outbound", "field", "code"),
    [
        (
            {
                "type": "shadowsocks",
                "tag": "ss",
                "server": "ss.example",
                "server_port": 8388,
                "method": "future-cipher",
                "password": "secret",
            },
            "method",
            "parse.singbox.invalid-field",
        ),
        (
            {
                "type": "vmess",
                "tag": "vmess-security",
                "server": "vmess.example",
                "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000000",
                "security": "future-security",
            },
            "security",
            "parse.singbox.invalid-field",
        ),
        (
            {
                "type": "vmess",
                "tag": "vmess-packet",
                "server": "vmess.example",
                "server_port": 443,
                "uuid": "00000000-0000-0000-0000-000000000000",
                "packet_encoding": "future-packet",
            },
            "packet_encoding",
            "parse.singbox.invalid-field",
        ),
        (
            {
                "type": "snell",
                "tag": "snell-v4-mode",
                "server": "snell.example",
                "server_port": 443,
                "version": 4,
                "psk": "secret",
                "mode": "default",
            },
            "mode",
            "parse.singbox.unsupported-protocol-variant",
        ),
        (
            {
                "type": "snell",
                "tag": "snell-v6-obfs",
                "server": "snell.example",
                "server_port": 443,
                "version": 6,
                "psk": "secret",
                "obfs_mode": "http",
            },
            "obfs_mode",
            "parse.singbox.unsupported-protocol-variant",
        ),
    ],
)
def test_singbox_rejects_values_outside_official_variant_contracts(
    outbound, field, code
):
    result = SingBoxParser().parse_result({"outbounds": [outbound]})

    assert result.nodes == []
    assert result.issues[0].field == f"outbounds[0].{field}"
    assert result.issues[0].code == code


def test_singbox_socks_tls_is_rejected_instead_of_dropped():
    node = Socks5Node(
        name="socks",
        server="socks.example",
        port=1080,
        tls=TLSSettings(enabled=True, server_name="socks.example"),
    )

    result = TargetValidationService("sing-box").encode_node(node)

    assert result.content is None
    assert result.supported_node is None
    assert any(issue.field == "tls" for issue in result.issues)


def test_singbox_common_target_diagnostics_match_emitted_bind_and_mark_fields():
    node = ShadowsocksNode(
        name="ss",
        server="ss.example",
        port=8388,
        cipher="aes-256-gcm",
        password="secret",
        interface_name="en0",
        routing_mark=7,
    )

    result = TargetValidationService("sing-box").encode_node(node)

    assert result.issues == []
    assert result.content["bind_interface"] == "en0"
    assert result.content["routing_mark"] == 7


def test_singbox_runtime_node_repr_hides_credentials():
    assert "secret" not in repr(
        NaiveNode(
            name="naive",
            server="naive.example",
            port=443,
            password="secret",
        )
    )
    assert "secret" not in repr(
        ShadowTLSNode(
            name="shadowtls",
            server="shadow.example",
            port=443,
            password="secret",
        )
    )
    assert "secret" not in repr(
        HysteriaNode(
            name="hysteria",
            server="hysteria.example",
            port=443,
            auth_str="secret",
        )
    )
    assert "secret" not in repr(
        HysteriaNode(
            name="hysteria-obfs",
            server="hysteria.example",
            port=443,
            obfs="secret",
        )
    )


@pytest.mark.parametrize("outbound_type", ["naive", "shadowtls"])
def test_singbox_only_protocols_do_not_change_mihomo_unknown_passthrough(
    outbound_type,
):
    result = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "future",
                    "type": outbound_type,
                    "server": "example.com",
                    "port": 443,
                }
            ]
        }
    )

    assert result.issues == []
    assert isinstance(result.nodes[0], SourcePassthroughNode)


def _outbound(kind: str, **fields) -> dict:
    return {"type": kind, "tag": "node", "server": "example.test", "server_port": 443, **fields}


def _contract_node(protocol: str):
    if protocol == "anytls":
        return AnyTLSNode(
            name="node", server="example.test", port=443,
            password="synthetic-password", tls=TLSSettings(enabled=True),
        )
    if protocol == "vless":
        return VlessNode(
            name="node", server="example.test", port=443,
            uuid="synthetic-uuid", tls=TLSSettings(enabled=True),
        )
    raise AssertionError(f"Unexpected protocol: {protocol}")


def test_anytls_uses_udp_capable_default():
    node = _contract_node("anytls")
    emitted = get_emitter("sing-box").emit_result([node])
    assert not emitted.errors and emitted.supported_nodes
    again = get_parser("sing-box").parse_result(emitted.content)
    assert not again.issues and again.nodes[0].udp is True


@pytest.mark.parametrize(
    "fields",
    [{"up": "100 Mbps", "down": "640 KBps"}, {"up_mbps": 100, "down_mbps": 200}],
)
def test_hysteria_bandwidth_parse_emit_roundtrip(fields):
    result = get_parser("sing-box").parse_result(
        {"outbounds": [_outbound("hysteria", auth_str="p", **fields)]}
    )
    assert not result.issues
    emitted = get_emitter("sing-box").emit_result(result.nodes)
    assert not emitted.errors
    payload = emitted.content["outbounds"][0]
    assert all(payload[key] == value for key, value in fields.items())
    again = get_parser("sing-box").parse_result(emitted.content)
    assert not again.issues and again.nodes == result.nodes


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"up": "1 Mbps"},
        {"up_speed": 100, "down_speed": 0},
        {"up": "not-bandwidth", "down": "1 Mbps"},
    ],
)
def test_hysteria_missing_or_bad_bandwidth_is_rejected(fields):
    node = HysteriaNode(name="hy", server="example.test", port=443, auth_str="p", **fields)
    result = get_emitter("sing-box").emit_result([node])
    assert not result.supported_nodes
    assert any(issue.field in {"up", "down", "up_speed", "down_speed"} for issue in result.errors)


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"up": "100 Mbps"},
        {"up_mbps": True, "down_mbps": 100},
        {"up": "1 mbps", "down": "100 Mbps"},
    ],
)
def test_hysteria_parser_rejects_bad_bandwidth(fields):
    parsed = get_parser("sing-box").parse_result({"outbounds": [_outbound("hysteria", **fields)]})
    assert not parsed.nodes and parsed.issues


@pytest.mark.parametrize(
    ("field", "value"),
    [("interface_name", 123), ("dialer_proxy", []), ("tfo", 1), ("mptcp", "true"), ("udp", 1)],
)
def test_outbound_common_types_match_parser(field, value):
    node = Socks5Node(name="socks", server="example.test", port=1080)
    with pytest.raises(ValidationError) as exc:
        setattr(node, field, value)
    assert exc.value.errors()[0]["loc"] == (field,)


def test_vless_explicit_empty_packet_encoding_roundtrip():
    result = get_parser("sing-box").parse_result(
        {"outbounds": [_outbound("vless", uuid="synthetic", packet_encoding="")]}
    )
    assert not result.issues
    emitted = get_emitter("sing-box").emit_result(result.nodes)
    assert not emitted.errors and emitted.content["outbounds"][0]["packet_encoding"] == ""


@pytest.mark.parametrize("target", ["sing-box", "v2rayn", "dae"])
@pytest.mark.parametrize(("enabled", "network"), [(False, "tcp"), (True, "ws")])
def test_vless_vision_requires_tls_tcp(target, enabled, network):
    node = _contract_node("vless")
    node.flow, node.tls.enabled, node.transport.network = "xtls-rprx-vision", enabled, network
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(issue.field == "flow" for issue in result.errors)


@pytest.mark.parametrize("target", ["v2rayn", "dae"])
def test_links_require_reality_public_key(target):
    node = _contract_node("vless")
    node.tls.reality_opts = {"short-id": "abcd"}
    result = get_emitter(target).emit_result([node])
    assert not result.supported_nodes and any(
        issue.field == "tls.reality_opts.public-key" for issue in result.errors
    )


def test_singbox_only_supports_its_vless_flow():
    node = _contract_node("vless")
    node.flow = "xtls-rprx-vision-udp443"
    result = get_emitter("sing-box").emit_result([node])
    assert not result.supported_nodes and any(issue.field == "flow" for issue in result.errors)


def test_singbox_v1149_transports_tls_multiplex_and_protocol_extensions_round_trip():
    pk = "dwrjY6KiAMPxKdlF7T4AWFXXBtsxeHCXtBQYeCOdZV4"
    ech_pem = "-----BEGIN ECH CONFIGS-----\nYWJjZA==\n-----END ECH CONFIGS-----"
    cert_pem = "-----BEGIN CERTIFICATE-----\ncert-data\n-----END CERTIFICATE-----"
    key_pem = "-----BEGIN PRIVATE KEY-----\nkey-data\n-----END PRIVATE KEY-----"
    outbounds = [
        {
            "type": "vless",
            "tag": "vless-reality",
            "server": "vless.example",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000001",
            "flow": "xtls-rprx-vision",
            "tls": {
                "enabled": True,
                "server_name": "www.example.com",
                "utls": {"enabled": True, "fingerprint": "chrome"},
                "reality": {"enabled": True, "public_key": pk, "short_id": "0123abcd"},
            },
        },
        {
            "type": "vmess",
            "tag": "vmess-ws-mux",
            "server": "vmess.example",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000002",
            "security": "aes-128-gcm",
            "tls": {
                "enabled": True,
                "server_name": "cdn.example.com",
                "ech": {"enabled": True, "config": ech_pem, "query_server_name": "ech.example.com"},
                "client_certificate": cert_pem,
                "client_key": key_pem,
            },
            "transport": {
                "type": "ws",
                "path": "/ws",
                "headers": {"Host": "cdn.example.com"},
                "max_early_data": 2048,
                "early_data_header_name": "Sec-WebSocket-Protocol",
            },
            "multiplex": {
                "enabled": True,
                "protocol": "yamux",
                "max_connections": 4,
                "min_streams": 4,
                "padding": True,
                "brutal": {"enabled": True, "up_mbps": 50, "down_mbps": 200},
            },
        },
        {
            "type": "trojan",
            "tag": "trojan-httpupgrade",
            "server": "trojan.example",
            "server_port": 443,
            "password": "secret",
            "tls": {"enabled": True, "server_name": "trojan.example"},
            "transport": {"type": "httpupgrade", "host": "up.example", "path": "/up"},
            "multiplex": {"enabled": True, "protocol": "h2mux", "max_streams": 16},
        },
        {
            "type": "vless",
            "tag": "vless-h2",
            "server": "h2.example",
            "server_port": 443,
            "uuid": "00000000-0000-0000-0000-000000000003",
            "tls": {"enabled": True, "server_name": "h2.example"},
            "transport": {"type": "http", "host": ["h2.example"], "path": "/h2"},
        },
        {
            "type": "shadowsocks",
            "tag": "ss-plugin-uot",
            "server": "ss.example",
            "server_port": 8388,
            "method": "chacha20-ietf-poly1305",
            "password": "secret",
            "plugin": "v2ray-plugin",
            "plugin_opts": "mode=websocket;tls;host=cdn.example.com;path=/v2;mux",
            "udp_over_tcp": {"enabled": True, "version": 2},
        },
        {
            "type": "hysteria2",
            "tag": "hy2-full",
            "server": "hy2.example",
            "server_port": 443,
            "password": "secret",
            "network": "tcp",
            "server_ports": ["2080:3000", "4000:5000"],
            "hop_interval": "30s",
            "up_mbps": 50,
            "down_mbps": 200,
            "obfs": {"type": "salamander", "password": "obfs-secret"},
            "tls": {"enabled": True, "server_name": "hy2.example"},
        },
        {
            "type": "hysteria",
            "tag": "hy1-hop",
            "server": "hy1.example",
            "server_port": 443,
            "auth_str": "secret",
            "network": "tcp",
            "server_ports": ["5000:6000"],
            "hop_interval": "25s",
            "up_mbps": 20,
            "down_mbps": 100,
            "tls": {"enabled": True, "server_name": "hy1.example"},
        },
        {
            "type": "http",
            "tag": "http-headers",
            "server": "http.example",
            "server_port": 8080,
            "headers": {"User-Agent": "SubIO", "X-Tag": "v2"},
        },
        {
            "type": "anytls",
            "tag": "anytls-idle",
            "server": "anytls.example",
            "server_port": 443,
            "password": "secret",
            "idle_session_check_interval": "30s",
            "idle_session_timeout": "60s",
            "min_idle_session": 5,
            "tls": {"enabled": True, "server_name": "anytls.example", "utls": {"enabled": True, "fingerprint": "safari"}},
        },
        {
            "type": "naive",
            "tag": "naive-quic",
            "server": "naive.example",
            "server_port": 443,
            "username": "u",
            "password": "p",
            "quic": True,
            "insecure_concurrency": 2,
            "tls": {"enabled": True, "server_name": "naive.example"},
        },
    ]

    parser = SingBoxParser(source_kind="local")
    parsed = parser.parse_result({"outbounds": outbounds})
    assert parsed.issues == []
    assert len(parsed.nodes) == len(outbounds)

    emitted = get_emitter("sing-box").emit_result(parsed.nodes)
    assert emitted.errors == []
    reparsed = parser.parse_result(emitted.content)
    assert reparsed.issues == []
    assert reparsed.nodes == parsed.nodes

    # H2 transport without TLS must be rejected instead of silently downgrading to HTTP/1.1
    bad_h2 = VlessNode(
        name="bad-h2", server="example.com", port=80, uuid="00000000-0000-0000-0000-000000000001",
    )
    bad_h2.transport.network = "h2"
    bad_res = get_emitter("sing-box").emit_result([bad_h2])
    assert bad_res.supported_nodes == []
    assert any(i.field == "transport.network" for i in bad_res.errors)

    # Raw base64 ECH config from Mihomo/Surge is wrapped in PEM ECH CONFIGS on sing-box emit
    raw_ech_node = _contract_node("vless")
    raw_ech_node.tls.ech_opts = {"enable": True, "config": "YWJjZA=="}
    ech_res = get_emitter("sing-box").emit_result([raw_ech_node])
    assert ech_res.errors == []
    assert ech_res.content["outbounds"][0]["tls"]["ech"]["config"].startswith("-----BEGIN ECH CONFIGS-----")
