from pydantic import ValidationError
import pytest

from subio_v2.adapters.catalog import get_emitter, get_parser
from subio_v2.adapters.clash_family.emitter import ClashEmitter
from subio_v2.adapters.clash_family.parser import ClashParser
from subio_v2.adapters.surge.emitter import SurgeEmitter
from subio_v2.adapters.surge.parser import SurgeParser
from subio_v2.adapters.surge.syntax import (
    SurgeParameter,
    SurgeProxyRecord,
    serialize_proxy_line,
)
from subio_v2.adapters.target import TargetValidationService
from subio_v2.core.nodes import (
    DirectNode,
    HttpNode,
    HttpVariant,
    Hysteria2Node,
    MasqueNode,
    Protocol,
    ShadowTLSSettings,
    ShadowsocksNode,
    SnellNode,
    Socks5Node,
    SSHNode,
    SurgePolicyOptions,
    TailscaleNode,
    TrustTunnelNode,
    TUICNode,
    VmessNode,
    WireguardNode,
)

SURGE_SHADOWSOCKS_CIPHERS = {
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "aes-128-gcm",
    "aes-192-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305",
    "rc4",
    "rc4-md5",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "salsa20",
    "chacha20",
    "chacha20-ietf",
    "none",
}


@pytest.mark.parametrize(
    ("surge_value", "generic_value"),
    [
        ("dual", None),
        ("v4-only", "ipv4"),
        ("v6-only", "ipv6"),
        ("prefer-v4", "ipv4-prefer"),
        ("prefer-v6", "ipv6-prefer"),
    ],
)
def test_surge_ip_version_maps_to_generic_and_back(surge_value, generic_value):
    parsed = SurgeParser().parse_result(
        f"node = http, example.com, 80, ip-version={surge_value}"
    )

    assert parsed.issues == []
    assert parsed.nodes[0].ip_version == generic_value
    output = SurgeEmitter().emit_result(parsed.nodes)
    assert output.errors == []
    if surge_value == "dual":
        assert "ip-version=" not in output.content
    else:
        assert f"ip-version={surge_value}" in output.content


def test_surge_ip_version_rejects_unknown_value():
    result = SurgeParser().parse_result(
        "node = http, example.com, 80, ip-version=prefer-v7"
    )

    assert result.nodes == []
    assert result.issues[0].code == "parse.protocol-parameter"
    assert result.issues[0].field == "lines[0]"


@pytest.mark.parametrize(
    "parameter",
    [
        "allow-other-interface=maybe",
        "hybrid=maybe",
        "ecn=maybe",
        "block-quic=maybe",
        "tos=999",
        "test-timeout=0",
        "test-udp=",
        "server-cert-fingerprint-sha256=AA:BB",
    ],
)
def test_surge_common_parameters_are_strictly_rejected(parameter):
    result = SurgeParser().parse_result(
        f"node = https, example.com, 443, {parameter}"
    )

    assert result.nodes == []
    assert result.issues[0].severity.value == "error"
    assert result.issues[0].code == "parse.protocol-parameter"


def test_surge_common_enum_parameters_accept_official_values():
    parser = SurgeParser()
    for parameter in (
        "hybrid=auto",
        "hybrid=on",
        "hybrid=off",
        "hybrid=true",
        "hybrid=false",
        "ecn=auto",
        "ecn=on",
        "ecn=off",
        "ecn=true",
        "ecn=false",
        "block-quic=auto",
        "block-quic=on",
        "block-quic=off",
        "block-quic=adaptive",
    ):
        result = parser.parse_result(f"node = https, example.com, 443, {parameter}")
        assert result.issues == [], parameter


@pytest.mark.parametrize("value", ["000255", "0x000000ff"])
def test_surge_tos_accepts_leading_zero_representations(value):
    result = SurgeParser().parse_result(
        f"node = https, example.com, 443, tos={value}"
    )

    assert result.issues == []


def test_surge_typed_common_options_accept_official_domains():
    node = HttpNode(
        name="typed",
        type=Protocol.HTTP,
        server="example.com",
        port=443,
        surge_options=SurgePolicyOptions(
            hybrid="true",
            ecn="false",
            block_quic="auto",
            tos="0x000000ff",
            test_udp="probe.example@198.51.100.1",
        ),
    )

    assert TargetValidationService("surge").check_node(node).supported


@pytest.mark.parametrize(
    "value",
    [
        "probe.example",
        "probe.example@2001:db8::1",
        "probe.example@198.51.100.1@198.51.100.2",
        "probe.example@256.51.100.1",
    ],
)
def test_surge_test_udp_requires_hostname_and_ipv4(value):
    result = SurgeParser().parse_result(
        f"node = https, example.com, 443, test-udp={value}"
    )

    assert result.nodes == []
    assert result.issues[0].code == "parse.protocol-parameter"


def test_builtin_policy_names_are_reserved_even_with_non_alias_rhs():
    result = SurgeParser().parse_result(
        "DIRECT = http, example.com, 80\nCELLULAR = http, example.com, 80"
    )

    assert result.nodes == []
    assert [issue.code for issue in result.issues] == [
        "parse.ignored-built-in-redefinition",
        "parse.invalid-built-in-redefinition",
    ]


@pytest.mark.parametrize("name", ["DIRECT", "direct", "CELLULAR"])
def test_surge_typed_nodes_cannot_use_builtin_policy_names(name):
    node = DirectNode(name=name, type=Protocol.DIRECT)

    check = TargetValidationService("surge").check_node(node)
    assert not check.supported
    assert any(
        issue.code == "conversion.reserved-policy-name" and issue.field == "name"
        for issue in check.warnings
    )

    emission = SurgeEmitter().emit_result([node])
    assert emission.supported_nodes == []
    assert emission.content == ""
    assert emission.errors[0].code == "conversion.reserved-policy-name"


@pytest.mark.parametrize("name", [
    "#hidden", "//hidden", " #hidden", " //hidden", " ",
    " leading", "trailing ", " both ",
])
def test_surge_target_rejects_names_that_would_be_comments_or_trimmed(name):
    node = HttpNode(name=name, type=Protocol.HTTP, server="example.test", port=80)
    checked = TargetValidationService("surge").check_node(node)
    assert not checked.supported
    assert any(
        issue.field == "name" and issue.code == "conversion.invalid-value"
        for issue in checked.warnings
    )
    emitted = SurgeEmitter().emit_result([node])
    assert not emitted.supported_nodes and not emitted.content
    assert any(issue.field == "name" for issue in emitted.errors)


@pytest.mark.parametrize(
    ("keyword", "options", "server"),
    [
        ("socks5", "username=user=name, password=pass=word", "host=value"),
        ("socks5", "username=user=name, password=pass=word", "=host"),
        ("http", "username=user=name, password=pass=word", "host="),
        ("ss", "encrypt-method=aes-256-gcm, password=pass=word", 'quoted"host=value'),
        ("ss", "encrypt-method=aes-256-gcm, password=pass=word", "host=value"),
        ("trojan", "password=pass=word", "=host"),
    ],
)
def test_surge_positional_servers_cannot_be_reclassified_as_options(keyword, options, server):
    node = SurgeParser().parse_result(
        f"proxy = {keyword}, example.test, 443, {options}"
    ).nodes[0]
    node.server = server
    emitted = SurgeEmitter().emit_result([node])
    assert not emitted.supported_nodes and not emitted.content
    assert any(
        issue.field == "server" and issue.code == "conversion.invalid-value"
        and issue.stage == "emit"
        for issue in emitted.errors
    )
    assert all(server not in issue.message for issue in emitted.issues)


@pytest.mark.parametrize(
    ("keyword", "options", "server"),
    [
        ("socks5", "username=user=name, password=pass=word", "example.test"),
        ("http", "username=user=name, password=pass=word", "comma,host"),
        ("ss", "encrypt-method=aes-256-gcm, password=pass=word", 'quoted"host'),
        ("trojan", "password=pass=word", "comma,host"),
    ],
)
def test_surge_positional_server_neighbors_and_named_option_equals_round_trip(keyword, options, server):
    node = SurgeParser().parse_result(
        f"proxy = {keyword}, example.test, 443, {options}, tfo=true, hybrid=auto"
    ).nodes[0]
    node.server = server
    emitted = SurgeEmitter().emit_result([node])
    assert emitted.issues == []
    parsed = SurgeParser().parse_result(emitted.content)
    assert parsed.issues == [] and len(parsed.nodes) == 1
    assert parsed.nodes[0].server == server
    assert parsed.nodes[0].password == "pass=word"
    assert parsed.nodes[0].tfo is True
    assert parsed.nodes[0].surge_options.hybrid == "auto"


@pytest.mark.parametrize("udp_port", [0, -1, 65536, True])
def test_surge_typed_shadowsocks_udp_port_is_bounded(udp_port):
    if udp_port is True:
        with pytest.raises(ValidationError) as exc:
            ShadowsocksNode(
                name="ss",
                type=Protocol.SHADOWSOCKS,
                server="example.com",
                port=8388,
                password="p",
                udp_port=udp_port,
            )
        assert exc.value.errors()[0]["loc"] == ("udp_port",)
        return
    node = ShadowsocksNode(
        name="ss",
        type=Protocol.SHADOWSOCKS,
        server="example.com",
        port=8388,
        password="p",
        udp_port=udp_port,
    )

    result = TargetValidationService("surge").check_node(node)

    assert not result.supported
    assert any(issue.field == "udp_port" for issue in result.warnings)


def test_surge_port_hopping_rejects_underlying_proxy():
    checker = TargetValidationService("surge")
    for node in (
        TUICNode(
            name="tuic",
            type=Protocol.TUIC,
            server="example.com",
            port=443,
            version=5,
            uuid="u",
            password="p",
            ports="443-445",
            dialer_proxy="base",
        ),
        Hysteria2Node(
            name="hy2",
            type=Protocol.HYSTERIA2,
            server="example.com",
            port=443,
            password="p",
            ports="443-445",
            dialer_proxy="base",
        ),
        MasqueNode(
            name="masque",
            type=Protocol.MASQUE,
            server="example.com",
            port=443,
            ports="1000-2000",
            dialer_proxy="upstream",
        ),
    ):
        result = checker.check_node(node)
        assert not result.supported
        assert "ports" in {warning.field for warning in result.warnings}


def test_surge_target_checks_common_applicability_and_shadow_tls_protocols():
    direct = DirectNode(
        name="local-direct",
        type=Protocol.DIRECT,
        dialer_proxy="upstream",
        surge_options=SurgePolicyOptions(no_error_alert=True, ecn="on"),
    )
    direct_result = TargetValidationService("surge").check_node(direct)
    assert not direct_result.supported
    assert {issue.field for issue in direct_result.warnings} >= {
        "dialer_proxy",
        "surge_options.no_error_alert",
        "surge_options.ecn",
    }

    wireguard = WireguardNode(
        name="wg",
        type=Protocol.WIREGUARD,
        server="example.com",
        port=51820,
        private_key="private",
        interface_name="en0",
    )
    assert not TargetValidationService("surge").check_node(wireguard).supported

    http = HttpNode(
        name="http",
        type=Protocol.HTTP,
        server="example.com",
        port=80,
        shadow_tls=ShadowTLSSettings(password="secret"),
    )
    assert TargetValidationService("surge").check_node(http).supported

    trust = TrustTunnelNode(
        name="trust",
        type=Protocol.TRUSTTUNNEL,
        server="example.com",
        port=443,
        udp=False,
        username="user",
        password="password",
        shadow_tls=ShadowTLSSettings(password="secret"),
    )
    assert TargetValidationService("surge").check_node(trust).supported

    trust.quic = True
    assert not TargetValidationService("surge").check_node(trust).supported


@pytest.mark.parametrize("protocol", ["direct", "reject", "reject-drop"])
def test_surge_raw_aliases_reject_ecn(protocol):
    result = SurgeParser().parse_result(f"local = {protocol}, ecn=on")

    assert result.nodes == []
    assert result.issues[0].code == "parse.protocol-parameter"
    assert "ecn is only supported by proxy policies" in result.issues[0].message


@pytest.mark.parametrize("protocol", ["https", "h2-connect"])
def test_http_headers_use_official_semicolon_syntax_without_duplicate_output(protocol):
    connect_option = ", always-use-connect=true" if protocol == "https" else ""
    result = SurgeParser().parse_result(
        f'proxy = {protocol}, example.com, 443, headers="User-Agent:SubIO;X-Test:a=b"{connect_option}'
    )

    assert result.issues == []
    node = result.nodes[0]
    assert node.headers == {"User-Agent": "SubIO", "X-Test": "a=b"}
    if protocol == "https":
        assert node.always_use_connect is True

    emission = SurgeEmitter().emit_result(result.nodes)
    assert emission.errors == []
    assert emission.content.count("headers=") == 1
    assert "headers=User-Agent:SubIO;X-Test:a=b" in emission.content
    if protocol == "https":
        assert "always-use-connect=true" in emission.content


def test_h2_connect_rejects_always_use_connect():
    result = SurgeParser().parse_result(
        "proxy = h2-connect, example.com, 443, always-use-connect=true"
    )

    assert result.nodes == []
    assert result.issues[0].code == "parse.protocol-parameter"
    assert "only supported by Surge http/https" in result.issues[0].message

    node = HttpNode(
        name="h2",
        type=Protocol.HTTP,
        server="example.com",
        port=443,
        variant=HttpVariant.H2_CONNECT,
        always_use_connect=True,
    )
    check = TargetValidationService("surge").check_node(node)
    assert not check.supported
    assert any(issue.field == "always_use_connect" for issue in check.warnings)


@pytest.mark.parametrize("keyword", ["ss", "snell"])
def test_obfs_uri_round_trips_as_typed_surge_field(keyword):
    if keyword == "ss":
        line = (
            "proxy = ss, example.com, 8388, encrypt-method=aes-256-gcm, "
            "password=p, obfs=http, obfs-uri=https://obfs.example/path"
        )
    else:
        line = (
            "proxy = snell, example.com, 443, psk=p, version=5, obfs=http, "
            "obfs-uri=https://obfs.example/path"
        )

    result = SurgeParser().parse_result(line)
    assert result.issues == []
    assert result.nodes[0].obfs_uri == "https://obfs.example/path"
    output = SurgeEmitter().emit_result(result.nodes)
    assert output.errors == []
    assert "obfs-uri=https://obfs.example/path" in output.content


@pytest.mark.parametrize("keyword", ["ss", "snell"])
def test_obfs_uri_accepts_relative_safe_value(keyword):
    if keyword == "ss":
        line = (
            "proxy = ss, example.com, 8388, encrypt-method=aes-256-gcm, "
            "password=p, obfs=http, obfs-uri=/obfs/path"
        )
    else:
        line = (
            "proxy = snell, example.com, 443, psk=p, version=5, obfs=http, "
            "obfs-uri=/obfs/path"
        )

    result = SurgeParser().parse_result(line)
    assert result.issues == []
    assert result.nodes[0].obfs_uri == "/obfs/path"


@pytest.mark.parametrize("keyword", ["ss", "snell"])
def test_obfs_uri_rejects_tls_obfs_mode(keyword):
    if keyword == "ss":
        line = (
            "proxy = ss, example.com, 8388, encrypt-method=aes-256-gcm, "
            "password=p, obfs=tls, obfs-uri=/obfs/path"
        )
    else:
        line = (
            "proxy = snell, example.com, 443, psk=p, version=5, obfs=tls, "
            "obfs-uri=/obfs/path"
        )

    result = SurgeParser().parse_result(line)
    assert result.nodes == []
    assert result.issues[0].code == "parse.protocol-parameter"


def test_surge_typed_obfs_uri_requires_http_mode():
    node = ShadowsocksNode(
        name="ss",
        type=Protocol.SHADOWSOCKS,
        server="example.com",
        port=8388,
        cipher="aes-256-gcm",
        password="p",
        plugin="obfs",
        plugin_opts={"mode": "http", "host": "example.com"},
        obfs_uri="/obfs/path",
    )

    assert TargetValidationService("surge").check_node(node).supported
    node.plugin_opts["mode"] = "tls"
    assert not TargetValidationService("surge").check_node(node).supported


def test_surge_only_fields_produce_cross_target_diagnostics():
    http = SurgeParser().parse_result(
        'proxy = https, example.com, 443, headers="User-Agent:SubIO", always-use-connect=true'
    ).nodes[0]
    result = ClashEmitter().emit_result([http])
    assert result.supported_nodes == [http]
    assert any(issue.field == "always_use_connect" for issue in result.issues)

    ss = SurgeParser().parse_result(
        "proxy = ss, example.com, 8388, encrypt-method=aes-256-gcm, password=p, obfs=http, obfs-uri=https://obfs.example/path"
    ).nodes[0]
    result = ClashEmitter().emit_result([ss])
    assert any(issue.field == "obfs_uri" for issue in result.issues)
    assert "uri" not in result.content["proxies"][0].get("plugin-opts", {})


def test_vmess_cipher_and_snell_value_domains_are_strict():
    invalid_vmess = SurgeParser().parse_result(
        "vmess = vmess, example.com, 443, username=u, encrypt-method=auto"
    )
    assert invalid_vmess.nodes == []
    assert invalid_vmess.issues[0].code == "parse.protocol-parameter"

    invalid_snell = SurgeParser().parse_result(
        "snell = snell, example.com, 443, psk=p, version=5, udp-port=0"
    )
    assert invalid_snell.nodes == []
    assert invalid_snell.issues[0].code == "parse.protocol-parameter"

    invalid_snell_mode = SurgeParser().parse_result(
        "snell = snell, example.com, 443, psk=p, version=6, mode=quic"
    )
    assert invalid_snell_mode.nodes == []
    assert invalid_snell_mode.issues[0].code == "parse.protocol-parameter"


def test_mihomo_vmess_auto_uses_surges_default_cipher_on_output():
    node = VmessNode(
        name="vmess",
        type=Protocol.VMESS,
        server="example.com",
        port=443,
        uuid="u",
        cipher="auto",
    )

    assert TargetValidationService("surge").check_node(node).supported
    output = SurgeEmitter().emit_result([node])
    assert output.errors == []
    assert "encrypt-method" not in output.content


@pytest.mark.parametrize(
    "line",
    [
        "tuic = tuic-v5, example.com, 443, uuid=u, password=p, shadow-tls-password=s",
        "wg = wireguard, section-name=office, shadow-tls-password=s",
    ],
)
def test_shadow_tls_rejects_inapplicable_surge_protocols(line):
    result = SurgeParser().parse_result(line)
    assert result.nodes == []
    assert result.issues[0].code == "parse.protocol-parameter"


def test_shadow_tls_allows_trust_tunnel_h2_but_rejects_h3_raw():
    h2 = SurgeParser().parse_result(
        "trust = trust-tunnel, example.com, 443, username=u, password=p, shadow-tls-password=s"
    )
    assert h2.issues == []
    assert h2.nodes[0].shadow_tls.enabled

    h3 = SurgeParser().parse_result(
        "trust = trust-tunnel, example.com, 443, username=u, password=p, h3=true, shadow-tls-password=s"
    )
    assert h3.nodes == []
    assert h3.issues[0].code == "parse.protocol-parameter"


def test_surge_checker_accepts_official_ciphers_and_rejects_2022_chacha():
    checker = TargetValidationService("surge")

    for cipher in SURGE_SHADOWSOCKS_CIPHERS:
        if cipher == "2022-blake3-aes-128-gcm":
            password = "MDEyMzQ1Njc4OWFiY2RlZg=="
        elif cipher == "2022-blake3-aes-256-gcm":
            password = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
        else:
            password = "password"
        node = ShadowsocksNode(
            name=cipher,
            type=Protocol.SHADOWSOCKS,
            server="example.com",
            port=8388,
            cipher=cipher,
            password=password,
        )
        assert checker.check_node(node).supported, cipher

    unsupported = ShadowsocksNode(
        name="unsupported-2022-chacha",
        type=Protocol.SHADOWSOCKS,
        server="example.com",
        port=8388,
        cipher="2022-blake3-chacha20-poly1305",
        password="password",
    )
    assert not checker.check_node(unsupported).supported


def test_surge_snell_versions_match_official_baseline():
    checker = TargetValidationService("surge")
    for version in range(1, 7):
        node = SnellNode(
            name=f"snell-v{version}",
            type=Protocol.SNELL,
            server="example.com",
            port=443,
            psk="password",
            version=version,
        )
        assert checker.check_node(node).supported, version


def test_surge_snell_obfs_is_checked_by_protocol_version():
    checker = TargetValidationService("surge")

    def supported(version, obfs):
        node = SnellNode(
            name=f"snell-v{version}-{obfs}",
            type=Protocol.SNELL,
            server="example.com",
            port=443,
            psk="password",
            version=version,
            obfs=obfs,
        )
        return checker.check_node(node).supported

    assert supported(1, "tls")
    assert supported(3, "http")
    assert supported(4, "http")
    assert not supported(4, "tls")
    assert not supported(6, "http")


def test_surge_declares_underlying_proxy_and_hysteria2_obfs():
    node = Hysteria2Node(
        name="hy2-obfs",
        type=Protocol.HYSTERIA2,
        server="example.com",
        port=443,
        password="password",
        obfs="salamander",
        obfs_password="secret",
        dialer_proxy="base",
    )
    result = TargetValidationService("surge").check_node(node)
    assert result.supported
    assert not {"obfs", "dialer_proxy"} & {warning.field for warning in result.warnings}


def test_surge_shadowsocks_conditional_password_rules():
    checker = TargetValidationService("surge")
    key_128 = "MDEyMzQ1Njc4OWFiY2RlZg=="
    user_key_128 = "ZmVkY2JhOTg3NjU0MzIxMA=="
    key_256 = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY="
    user_key_256 = "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTA="
    for name, cipher, password, expected in (
        ("none", "none", "", True),
        ("2022", "2022-blake3-aes-128-gcm", key_128, True),
        ("2022-multi-user", "2022-blake3-aes-128-gcm", f"{key_128}:{user_key_128}", True),
        ("2022-multi-user-256", "2022-blake3-aes-256-gcm", f"{key_256}:{user_key_256}", True),
        ("bad-2022", "2022-blake3-aes-256-gcm", "short", False),
        ("bad-2022-multi-user", "2022-blake3-aes-128-gcm", f"{key_128}:short", False),
        ("bad-2022-empty-identity", "2022-blake3-aes-128-gcm", f"{key_128}:", False),
    ):
        node = ShadowsocksNode(
            name=name,
            type=Protocol.SHADOWSOCKS,
            server="example.com",
            port=8388,
            cipher=cipher,
            password=password,
        )
        assert checker.check_node(node).supported is expected, name


def test_mihomo_ss2022_identity_chain_is_preserved_for_surge():
    password = (
        "MDEyMzQ1Njc4OWFiY2RlZg==:"
        "ZmVkY2JhOTg3NjU0MzIxMA==:"
        "YWJjZGVmMDEyMzQ1Njc4OQ=="
    )
    result = ClashParser().parse_result(
        {
            "proxies": [
                {
                    "name": "ss2022-chain",
                    "type": "ss",
                    "server": "example.com",
                    "port": 8388,
                    "cipher": "2022-blake3-aes-128-gcm",
                    "password": password,
                }
            ]
        }
    )

    assert result.issues == []
    emission = SurgeEmitter().emit_result(result.nodes)
    assert emission.errors == []
    assert f"password={password}" in emission.content


def _emit(node):
    return get_emitter("surge").emit_result([node])


def test_tuic_inferred_v5_keeps_credentials():
    node = TUICNode(name="tuic", server="example.test", port=443, uuid="synthetic", password="secret")
    emitted = _emit(node)
    assert not emitted.errors
    parsed = get_parser("surge").parse_result("[Proxy]\n" + emitted.content)
    assert not parsed.issues and parsed.nodes[0].version == 5
    assert (parsed.nodes[0].uuid, parsed.nodes[0].password) == ("synthetic", "secret")


@pytest.mark.parametrize("factory", [Socks5Node, WireguardNode])
def test_multiple_servers_are_not_silently_reduced(factory):
    node = factory(name="node", server=["a.test", "b.test"], port=443)
    if isinstance(node, WireguardNode):
        node.private_key, node.public_key, node.interface_ip = "private", "public", "10.0.0.2"
    result = _emit(node)
    assert not result.supported_nodes and any(i.field == "server" for i in result.errors)


@pytest.mark.parametrize("factory,field,value", [
    (MasqueNode, "hop_interval", 0), (MasqueNode, "hop_interval", True),
    (TrustTunnelNode, "max_streams", 0), (TrustTunnelNode, "max_streams", True),
    (TailscaleNode, "mtu", 1500), (TailscaleNode, "mtu", 575),
])
def test_numeric_output_contract_matches_input(factory, field, value):
    node = factory(name="node", server="example.test", port=443)
    if isinstance(node, TailscaleNode):
        node.auth_key = "synthetic"
    if isinstance(node, TrustTunnelNode):
        node.username, node.password, node.udp = "user", "secret", False
    if value is True:
        with pytest.raises(ValidationError) as exc:
            setattr(node, field, value)
        assert exc.value.errors()[0]["loc"] == (field,)
        return
    setattr(node, field, value)
    result = _emit(node)
    assert not result.supported_nodes and any(i.field == field for i in result.errors)


@pytest.mark.parametrize("field,value", [
    ("connect_uri", "/connect"), ("private_key", "private"), ("public_key", "public"),
    ("interface_ip", "10.0.0.2"), ("interface_ipv6", "::1"), ("mtu", 1280),
    ("remote_dns_resolve", True), ("dns_servers", ["1.1.1.1"]),
    ("congestion_controller", "bbr"), ("cwnd", 10), ("bbr_profile", "standard"),
    ("handshake_timeout", 10),
])
def test_masque_cannot_drop_typed_fields(field, value):
    node = MasqueNode(name="node", server="example.test", port=443)
    setattr(node, field, value)
    result = _emit(node)
    assert not result.supported_nodes and any(i.field == field for i in result.errors)


@pytest.mark.parametrize("node,field", [
    (SSHNode(name="ssh", server="example.test", port=22, username="user",
             private_key="encrypted", private_key_passphrase="secret"), "private_key_passphrase"),
    (WireguardNode(name="wg", server="example.test", port=443,
                   private_key="private", public_key="public", interface_ip="10.0.0.2",
                   amnezia_wg_option={"jc": 4}), "amnezia_wg_option"),
])
def test_unrepresentable_protocol_settings_are_errors(node, field):
    result = _emit(node)
    assert not result.supported_nodes and any(i.field == field for i in result.errors)


def test_ss_alias_accepts_shadowtls():
    parsed = get_parser("surge").parse_result(
        "[Proxy]\nss = ss, example.test, 443, encrypt-method=aes-128-gcm, "
        "password=secret, shadow-tls-password=outer, shadow-tls-version=3, shadow-tls-sni=example.test"
    )
    assert not parsed.issues and len(parsed.nodes) == 1 and not _emit(parsed.nodes[0]).errors


@pytest.mark.parametrize("separator", ["\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029"])
@pytest.mark.parametrize("part", ["name", "value"])
def test_proxy_serializer_rejects_every_document_line_separator(separator, part):
    _assert_proxy_serializer_rejects_separator(separator, part)


@pytest.mark.parametrize("separator,part", [("\u2028", "type"), ("\n", "positional"), ("\x85", "key")])
def test_proxy_serializer_rejects_line_separators_in_other_parts(separator, part):
    _assert_proxy_serializer_rejects_separator(separator, part)


def _assert_proxy_serializer_rejects_separator(separator, part):
    value = "a" + separator + "b"
    record = SurgeProxyRecord(
        name=value if part == "name" else "node",
        type=value if part == "type" else "socks5",
        positional=(value if part == "positional" else "example.test", "443"),
        parameters=(SurgeParameter(value if part == "key" else "password",
                                   value if part == "value" else "secret"),),
    )
    with pytest.raises(ValueError):
        serialize_proxy_line(record)


@pytest.mark.parametrize("factory,fields", [
    (MasqueNode, {"hop_interval": 1}),
    (TrustTunnelNode, {"max_streams": 1, "username": "user", "password": "secret", "udp": False}),
    (TailscaleNode, {"mtu": 1420, "auth_key": "synthetic"}),
    (Socks5Node, {"server": ["example.test"]}),
])
def test_valid_neighbors_roundtrip(factory, fields):
    node = factory(name="node", port=443, **({"server": "example.test"} | fields))
    result = _emit(node)
    assert not result.errors and result.supported_nodes
    parsed = get_parser("surge").parse_result("[Proxy]\n" + result.content)
    assert not parsed.issues and parsed.nodes


def test_surge_6_tls_httpupgrade_tuic_trusttunnel_and_tailscale_interface():
    lines = "\n".join([
        "[Proxy]",
        "tuic5 = tuic, example.com, 443, uuid=11111111-1111-4111-8111-111111111111, password=secret, ech-config=YWJjZA==",
        "tr-up = trojan, example.com, 443, password=secret, ws=true, ws-http-upgrade=true, ws-path=/up, client-fingerprint=apple-26",
        "vm-up = vmess, example.com, 443, username=11111111-1111-4111-8111-111111111111, tls=true, ws=true, ws-http-upgrade=true, client-fingerprint=chromium-155",
        "tt-auth = trust-tunnel, example.com, 443, username=u, password=p, client-random-auth-key=deadbeef, client-fingerprint=auto",
        "tt-pfx = trust-tunnel, example.com, 443, username=u, password=p, client-random-prefix=abcd/ffff",
        "ts = tailscale, section-name=corp, interface=en0, block-quic=adaptive",
        "[Tailscale corp]",
        "auth-key = tskey-auth-123",
    ])
    parsed = SurgeParser().parse_result(lines)
    assert parsed.issues == []
    assert len(parsed.nodes) == 6
    by_name = {n.name: n for n in parsed.nodes}

    # tuic keyword with v5 credentials must NOT leak uuid/password into surge extension parameters
    assert by_name["tuic5"].effective_version == 5
    assert by_name["tuic5"].source_extensions.get("surge", {}).get("parameters", []) == []
    assert by_name["tr-up"].transport.network.value == "httpupgrade"
    assert by_name["vm-up"].transport.network.value == "httpupgrade"
    assert by_name["tt-auth"].client_random_auth_key == "deadbeef"
    assert by_name["tt-pfx"].client_random_prefix == "abcd/ffff"
    assert by_name["ts"].interface_name == "en0"
    assert by_name["ts"].surge_options.block_quic == "adaptive"

    # Cross-platform tuic5 -> mihomo produces zero unconsumed-source-field issues
    to_mihomo = ClashEmitter().emit_result([by_name["tuic5"]])
    assert to_mihomo.issues == []

    # Surge round-trip
    emitted = SurgeEmitter().emit_result(parsed.nodes)
    assert emitted.errors == []
    assert "client-fingerprint=apple-26" in emitted.content
    assert "ech-config=YWJjZA==" in emitted.content
    assert "ws-http-upgrade=true" in emitted.content
    assert "client-random-auth-key=deadbeef" in emitted.content
    assert "client-random-prefix=abcd/ffff" in emitted.content
    assert "interface=en0" in emitted.content
    assert "block-quic=adaptive" in emitted.content

    # PEM ECHConfigList from sing-box converts cleanly to Surge ech-config
    pem_ech = "-----BEGIN ECH CONFIGS-----\nYWJj\nZA==\n-----END ECH CONFIGS-----"
    hy2 = Hysteria2Node(
        name="hy2", server="example.com", port=443, password="p", up="50 Mbps", down="200 Mbps",
    )
    hy2.tls.ech_opts = {"enable": True, "config": pem_ech}
    hy2_out = SurgeEmitter().emit_result([hy2])
    assert hy2_out.errors == []
    assert "ech-config=YWJjZA==" in hy2_out.content
    assert "upload-bandwidth=" not in hy2_out.content
    assert any(i.field == "up" for i in hy2_out.issues)

    # QUIC rejects client-fingerprint; TrustTunnel rejects client-random-auth-key + sni=off
    bad_quic = SurgeParser().parse_result("hy2 = hysteria2, example.com, 443, password=p, client-fingerprint=auto")
    assert bad_quic.nodes == []
    bad_tt = SurgeParser().parse_result(
        "tt = trust-tunnel, example.com, 443, username=u, password=p, client-random-auth-key=deadbeef, sni=off"
    )
    assert bad_tt.nodes == []
    bad_hop = SurgeParser().parse_result(
        "hy2 = hysteria2, example.com, 443, password=p, port-hopping=5000-6000, underlying-proxy=base"
    )
    assert bad_hop.nodes == []
