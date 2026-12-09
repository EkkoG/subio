from pathlib import Path

import pytest

from subio_v2.adapters.surge.emitter import SurgeEmitter
from subio_v2.adapters.surge.parser import SurgeParser
from subio_v2.adapters.surge.resources import (
    get_surge_node_attachments,
    peek_surge_node_attachments,
)
from subio_v2.adapters.target import TargetValidationService as NodeConversionService
from subio_v2.core.nodes import HttpVariant, Protocol
from subio_v2.core.results import IssueSeverity

FIXTURE_DIR = Path(__file__).parent / "fixtures" / "surge" / "official"


def test_surge_parser_proxy_section_and_no_sections():
    conf = """
[Proxy]
SS1 = ss, s1, 1000, encrypt-method=aes-256-gcm, password=p, udp-relay=true, obfs=http, obfs-host=h
VM2 = vmess, s2, 2000, username=u2, encrypt-method=chacha20-ietf-poly1305, tls=true
TRO3 = trojan, s3, 3000, password=tp
SOCK = socks5, s4, 4000, username=user, password=pass
HTTP = https, s5, 5000, username=aa, password=bb
"""
    nodes = SurgeParser().parse_result(conf).nodes
    names = [n.name for n in nodes]
    assert names == ["SS1", "VM2", "TRO3", "SOCK", "HTTP"]
    assert nodes[0].type == Protocol.SHADOWSOCKS and nodes[0].plugin == "obfs"
    assert nodes[1].type == Protocol.VMESS and nodes[1].tls.enabled
    assert nodes[2].type == Protocol.TROJAN and nodes[2].tls.enabled
    assert nodes[3].type == Protocol.SOCKS5 and nodes[3].username == "user"
    assert nodes[4].type == Protocol.HTTP and nodes[4].tls.enabled

    # No sections style line
    conf2 = "SSa = ss, s, 1, encrypt-method=aes-256-gcm, password=p\nBadLine"
    nodes2 = SurgeParser().parse_result(conf2).nodes
    assert [n.name for n in nodes2] == ["SSa"]


def test_surge_parser_invalid_types_and_values_skip_line():
    conf = "Bad = vmess, s, notaport\n[Proxy]\nN = vmess, s, 80, tls=true"
    nodes = SurgeParser().parse_result(conf).nodes
    assert [n.name for n in nodes] == ["N"]


def test_surge_invalid_content_type_raises_value_error():
    with pytest.raises(ValueError, match="Invalid content type"):
        SurgeParser().parse_result({"not": "str"})


def test_surge_parse_result_reports_bad_lines_and_missing_wireguard_resource():
    result = SurgeParser().parse_result(
        """
[Proxy]
good = ss, example.com, 8388, encrypt-method=aes-256-gcm, password=p
bad = vmess, example.com, not-a-port, username=u
wg = wireguard, section-name, 0
"""
    )

    assert [node.name for node in result.nodes] == ["good"]
    assert [(issue.code, issue.severity) for issue in result.issues] == [
        ("parse.line", IssueSeverity.ERROR),
        ("parse.resource", IssueSeverity.ERROR),
    ]
    assert result.issues[0].node == "bad"
    assert result.issues[0].protocol == "vmess"
    assert result.issues[0].field == "lines[3]"
    assert all(issue.target is None for issue in result.issues)


def test_surge_parse_result_reports_proxy_syntax_errors():
    result = SurgeParser().parse_result(
        '[Proxy]\nbad = ss, example.com, 8388, password="unterminated'
    )

    assert result.nodes == []
    assert len(result.issues) == 1
    assert result.issues[0].code == "parse.syntax"
    assert result.issues[0].node == "bad"
    assert "unterminated double quote" in result.issues[0].message


def test_surge_parser_vmess_aead():
    """Test parsing vmess-aead parameter"""
    conf = """
[Proxy]
vmess1 = vmess, server.example.com, 443, username=4189e3cc-b796-4c5d-85b7-45977ffa7a81, vmess-aead=true
vmess2 = vmess, server.example.com, 443, username=4189e3cc-b796-4c5d-85b7-45977ffa7a81, vmess-aead=false
vmess3 = vmess, server.example.com, 443, username=4189e3cc-b796-4c5d-85b7-45977ffa7a81
"""
    nodes = SurgeParser().parse_result(conf).nodes
    assert len(nodes) == 3
    assert nodes[0].vmess_aead is True
    assert nodes[1].vmess_aead is False
    assert nodes[2].vmess_aead is False  # Default is False

    # Test emitter preserves vmess-aead parameter and does not output encrypt-method
    emitter = SurgeEmitter()
    output = emitter.emit_result([nodes[0]]).content
    assert "vmess-aead=true" in output
    assert "encrypt-method" not in output  # Should not output encrypt-method

    output2 = emitter.emit_result([nodes[1]]).content
    assert "vmess-aead=false" not in output2  # Should not output false
    assert "encrypt-method" not in output2  # Should not output encrypt-method

    output3 = emitter.emit_result([nodes[2]]).content
    assert "vmess-aead" not in output3  # Should not output if False
    assert "encrypt-method" not in output3  # Should not output encrypt-method


def test_surge_emitter_preserves_obfs_host_for_tls_mode():
    """Surge allows obfs-host for both supported simple-obfs modes."""
    from subio_v2.core.nodes import Protocol, ShadowsocksNode

    emitter = SurgeEmitter()

    # Test obfs=tls without host
    node1 = ShadowsocksNode(
        name="ss-tls",
        type=Protocol.SHADOWSOCKS,
        server="server",
        port=443,
        cipher="aes-256-gcm",
        password="password",
        plugin="obfs",
        plugin_opts={"mode": "tls"},
    )
    output1 = emitter.emit_result([node1]).content
    assert "obfs=tls" in output1
    assert "obfs-host" not in output1  # Should not output obfs-host for tls mode

    # Test obfs=tls with host
    node2 = ShadowsocksNode(
        name="ss-tls-host",
        type=Protocol.SHADOWSOCKS,
        server="server",
        port=443,
        cipher="aes-256-gcm",
        password="password",
        plugin="obfs",
        plugin_opts={"mode": "tls", "host": "bing.com"},
    )
    output2 = emitter.emit_result([node2]).content
    assert "obfs=tls" in output2
    assert "obfs-host=bing.com" in output2

    # Test obfs=http with host (should output host)
    node3 = ShadowsocksNode(
        name="ss-http-host",
        type=Protocol.SHADOWSOCKS,
        server="server",
        port=443,
        cipher="aes-256-gcm",
        password="password",
        plugin="obfs",
        plugin_opts={"mode": "http", "host": "bing.com"},
    )
    output3 = emitter.emit_result([node3]).content
    assert "obfs=http" in output3
    assert "obfs-host=bing.com" in output3  # Should output obfs-host for http mode


def test_surge_parser_and_emitter_preserve_quoted_alpn_and_common_options():
    result = SurgeParser().parse_result(
        """
[Proxy]
tuic = tuic-v5, example.com, 443, uuid=u, password=p, alpn="h3,h2", tfo=true, ip-version=prefer-v4, interface=en0, underlying-proxy=entry
"""
    )

    assert result.issues == []
    node = result.nodes[0]
    assert node.tls.alpn == ["h3", "h2"]
    assert node.tfo is True
    assert node.ip_version == "ipv4-prefer"
    assert node.interface_name == "en0"
    assert node.dialer_proxy == "entry"

    output = SurgeEmitter().emit_result(result.nodes).content
    assert 'alpn="h3,h2"' in output
    assert "tfo=true" in output
    assert "ip-version=prefer-v4" in output
    assert "interface=en0" in output
    assert "underlying-proxy=entry" in output


def test_surge_udp_relay_is_emitted_only_for_opt_in_protocols():
    nodes = SurgeParser().parse_result(
        """
[Proxy]
http = http, example.com, 80
vmess = vmess, example.com, 443, username=u
trojan = trojan, example.com, 443, password=p
snell = snell, example.com, 443, psk=p, version=5
tuic = tuic-v5, example.com, 443, uuid=u, password=p
hysteria2 = hysteria2, example.com, 443, password=p
socks = socks5, example.com, 1080, udp-relay=true
ss = ss, example.com, 8388, encrypt-method=aes-256-gcm, password=p, udp-relay=true
"""
    ).nodes

    by_name = {node.name: node for node in nodes}
    assert by_name["http"].udp is False
    assert by_name["vmess"].udp is True
    assert by_name["trojan"].udp is True
    assert by_name["snell"].udp is True
    assert by_name["snell"].tls.enabled is False
    assert by_name["tuic"].udp is True
    assert by_name["hysteria2"].udp is True

    lines = {
        line.split(" = ", 1)[0]: line
        for line in SurgeEmitter().emit_result(nodes).content.splitlines()
        if " = " in line
    }
    for name in ("http", "vmess", "trojan", "snell", "tuic", "hysteria2"):
        assert "udp-relay" not in lines[name]
    assert "udp-relay=true" in lines["socks"]
    assert "udp-relay=true" in lines["ss"]


def test_surge_hysteria2_uses_current_obfs_parameter_names():
    result = SurgeParser().parse_result(
        """
[Proxy]
salamander = hysteria2, example.com, 443, password=p, salamander-password=secret-a
gecko = hysteria2, example.com, 443, password=p, gecko-password=secret-b
invalid = hysteria2, example.com, 443, password=p, salamander-password=a, gecko-password=b
"""
    )

    assert [(node.name, node.obfs, node.obfs_password) for node in result.nodes] == [
        ("salamander", "salamander", "secret-a"),
        ("gecko", "gecko", "secret-b"),
    ]
    assert [issue.node for issue in result.issues] == ["invalid"]

    output = SurgeEmitter().emit_result(result.nodes).content
    assert "salamander-password=secret-a" in output
    assert "gecko-password=secret-b" in output
    assert "obfs=" not in output
    assert "obfs-password=" not in output


def test_surge_vmess_cipher_and_port_hopping_fields_round_trip():
    result = SurgeParser().parse_result(
        """
[Proxy]
default = vmess, example.com, 443, username=u
custom = vmess, example.com, 443, username=u, encrypt-method=chacha20-ietf-poly1305
tuic = tuic-v5, example.com, 443, uuid=u, password=p, port-hopping="443,8443-8445", port-hopping-interval=30
hy2 = hysteria2, example.com, 443, password=p, port-hopping=443-445, port-hopping-interval=20
"""
    )

    assert result.issues == []
    by_name = {node.name: node for node in result.nodes}
    assert by_name["default"].cipher == "aes-128-gcm"
    assert by_name["custom"].cipher == "chacha20-ietf-poly1305"
    assert by_name["tuic"].ports == "443,8443-8445"
    assert by_name["tuic"].hop_interval == 30
    assert by_name["hy2"].ports == "443-445"
    assert by_name["hy2"].hop_interval == 20

    output = SurgeEmitter().emit_result(result.nodes).content
    default_line = next(
        line for line in output.splitlines() if line.startswith("default =")
    )
    custom_line = next(
        line for line in output.splitlines() if line.startswith("custom =")
    )
    assert "encrypt-method" not in default_line
    assert "encrypt-method=chacha20-ietf-poly1305" in custom_line
    assert 'port-hopping="443,8443-8445"' in output
    assert "port-hopping-interval=30" in output


def test_surge_snell_versioned_fields_round_trip():
    nodes = SurgeParser().parse_result(
        """
[Proxy]
snell = snell, example.com, 443, psk=p, version=6, reuse=false, udp-port=8443, mode=unshaped
"""
    ).nodes

    node = nodes[0]
    assert node.reuse is False
    assert node.udp_port == 8443
    assert node.mode == "unshaped"
    output = SurgeEmitter().emit_result(nodes).content
    assert "reuse=false" in output
    assert "udp-port=8443" in output
    assert "mode=unshaped" in output


def test_surge_emitter_ws_path_only_when_has_value():
    """Test that Surge emitter only outputs ws-path when it has a value"""
    from subio_v2.core.nodes import (
        Network,
        Protocol,
        TransportSettings,
        TLSSettings,
        TrojanNode,
        VmessNode,
    )

    emitter = SurgeEmitter()

    # Test trojan with ws-path=None
    node1 = TrojanNode(
        name="trojan-ws",
        type=Protocol.TROJAN,
        server="server",
        port=443,
        password="example",
        tls=TLSSettings(enabled=True),
        transport=TransportSettings(network=Network.WS, path=None),
    )
    output1 = emitter.emit_result([node1]).content
    assert "ws=true" in output1
    assert "ws-path" not in output1  # Should not output ws-path when path is None

    # Test trojan with ws-path value
    node2 = TrojanNode(
        name="trojan-ws-path",
        type=Protocol.TROJAN,
        server="server",
        port=443,
        password="example",
        tls=TLSSettings(enabled=True),
        transport=TransportSettings(network=Network.WS, path="/path"),
    )
    output2 = emitter.emit_result([node2]).content
    assert "ws=true" in output2
    assert "ws-path=/path" in output2  # Should output ws-path when path has value

    # Test vmess with ws-path=None
    node3 = VmessNode(
        name="vmess-ws",
        type=Protocol.VMESS,
        server="server",
        port=443,
        uuid="test-uuid",
        cipher="aes-128-gcm",
        transport=TransportSettings(network=Network.WS, path=None),
    )
    output3 = emitter.emit_result([node3]).content
    assert "ws=true" in output3
    assert "ws-path" not in output3  # Should not output ws-path when path is None

    # Test vmess with ws-path value
    node4 = VmessNode(
        name="vmess-ws-path",
        type=Protocol.VMESS,
        server="server",
        port=443,
        uuid="test-uuid",
        cipher="aes-128-gcm",
        transport=TransportSettings(network=Network.WS, path="/ws-path"),
    )
    output4 = emitter.emit_result([node4]).content
    assert "ws=true" in output4
    assert "ws-path=/ws-path" in output4  # Should output ws-path when path has value


def test_surge_keystore_parse_and_emit():
    """Test parsing and emitting Surge Keystore section"""
    conf = """
[Proxy]
ssh1 = ssh, 1.1.1.1, 22, username=root, password=123
ssh2 = ssh, 1.1.1.1, 22, username=root, private-key=111

[Keystore]
111 = type = openssh-private-key, base64 = LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0KYjNCbGJuTnphQzFyWlhrdGRqRUFBQUFBQkc1dmJtVUFBQUFFYm05dVpRQUFBQUFBQUFBQkFBQUFNd0FBQUF0emMyZ3RaVwpReU5UVXhPUUFBQUNEZmFQald3d2lEU28vdlJaeFdleHRCa1gxeUg0dkVjYTV1c0JkZ2pCNGtqQUFBQUppTGVMak1pM2k0CnpBQUFBQXR6YzJndFpXUXlOVFV4T1FBQUFDRGZhUGpXd3dpRFNvL3ZSWnhXZXh0QmtYMXlINHZFY2E1dXNCZGdqQjRrakEKQUFBRUNETFc5bWtRMzJpc1hLZEVOdW52SFUwLzc2eVZ1TjIyU3NGSjU3UXVZUVBkOW8rTmJEQ0lOS2orOUZuRlo3RzBHUgpmWElmaThSeHJtNndGMkNNSGlTTUFBQUFGSE56YUhCeWIzaDVRSFIxYm01bGJDMXZibXg1QVE9PQotLS0tLUVORCBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0K
"""
    nodes = SurgeParser().parse_result(conf).nodes

    # Check parsing
    assert len(nodes) == 2
    ssh1 = [n for n in nodes if n.name == "ssh1"][0]
    ssh2 = [n for n in nodes if n.name == "ssh2"][0]
    assert ssh1.keystore_id is None
    assert ssh2.keystore_id == "111"
    assert peek_surge_node_attachments(ssh1) is None
    entry = get_surge_node_attachments(ssh2).keystore["111"]
    assert entry.values["type"] == "openssh-private-key"
    assert "base64" in entry.values
    assert ssh2.private_key and "BEGIN OPENSSH PRIVATE KEY" in ssh2.private_key

    # Test emitter
    output = SurgeEmitter().emit_result(nodes).content

    # Check output
    assert "ssh1 = ssh, 1.1.1.1, 22, username=root, password=123" in output
    assert "ssh2 = ssh, 1.1.1.1, 22, username=root, private-key=111" in output
    assert "[Keystore]" in output
    assert "111 = type = openssh-private-key" in output
    assert "base64 = LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0K" in output


def test_surge_parser_keystore_attachments_are_isolated_between_parse_calls():
    parser = SurgeParser(source_kind="local")
    first = parser.parse_result(
        """
[Proxy]
first = ssh, first.example.com, 22, username=root, private-key=first-key
[Keystore]
first-key = type = openssh-private-key, base64 = S0VZLTE=
"""
    ).nodes
    first_attachments = get_surge_node_attachments(first[0])
    assert set(first_attachments.keystore) == {"first-key"}

    second = parser.parse_result(
        """
[Proxy]
second = ssh, second.example.com, 22, username=root, private-key=second-key
[Keystore]
second-key = type = openssh-private-key, base64 = S0VZLTI=
"""
    ).nodes

    second_attachments = get_surge_node_attachments(second[0])
    assert set(second_attachments.keystore) == {"second-key"}
    assert second_attachments.keystore["second-key"].values["base64"] == "S0VZLTI="
    assert set(first_attachments.keystore) == {"first-key"}


def test_surge_missing_referenced_keystore_entry_is_a_parse_error():
    result = SurgeParser().parse_result(
        "[Proxy]\nssh = ssh, example.com, 22, username=root, private-key=missing"
    )

    assert result.nodes == []
    assert result.issues[0].code == "parse.resource"
    assert "missing" in result.issues[0].message


def test_surge_emitter_ssh_auto_keystore_from_clash():
    """Test that Surge emitter auto-generates keystore ID for SSH nodes from clash-like platforms"""
    import base64

    from subio_v2.core.nodes import Protocol, SSHNode

    # SSH node from clash-like platform (no keystore_id, but has private_key in raw format)
    # private_key is stored in raw format internally (without base64)
    raw_key = """-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn
NhAAAAAwEAAQAAAYEAu3ZqXQyZTgqNTUxo8vRZxWextBkX1yH4vEca5usBdfjB4kjAAAIJ
iLeLjMi3i4zAAtzc2g1AAAAB3NzaC1yc2EAAAGBALt2al0MmU4KjU1MaPL0WcVnsbQZF9ch
+LxHGubrAXX4weJIwAACCSi3iyzIt4uMwALc3NoOQAAAAdzc2gtcnNhAAABgQC7dmpdDJlOC
o1NTGjy9FnFZ7G0GRfXIfi8Rxrm6wF2CMHiSMAABFhNzYaHByc3h5QHR9PQ==
-----END OPENSSH PRIVATE KEY-----"""

    node = SSHNode(
        name="ssh-from-clash",
        type=Protocol.SSH,
        server="server.example.com",
        port=22,
        username="root",
        private_key=raw_key,  # Raw format (without base64)
    )
    second = SSHNode(
        name="ssh-from-clash-second",
        type=Protocol.SSH,
        server="server.example.com",
        port=22,
        username="root",
        private_key=raw_key,
    )

    emitter = SurgeEmitter()
    emission = emitter.emit_result([node, second])
    assert emission.errors == []
    output = emission.content
    proxies, keystore = output.split("\n[Keystore]\n")

    assert node.keystore_id is second.keystore_id is None
    proxy_lines = proxies.strip().splitlines()
    assert len(proxy_lines) == 2
    assert len(keystore.splitlines()) == 2
    key_ids = set()
    for ssh_node, line in zip((node, second), proxy_lines, strict=True):
        assert line.startswith(
            f"{ssh_node.name} = ssh, server.example.com, 22, username=root, private-key="
        )
        key_id = line.split("private-key=", 1)[1].split(",", 1)[0]
        assert 0 < len(key_id) < 20
        key_ids.add(key_id)
        prefix = f"{key_id} = type = openssh-private-key, base64 = "
        entry = next(line for line in keystore.splitlines() if line.startswith(prefix))
        assert base64.b64decode(entry.removeprefix(prefix)).decode("utf-8") == raw_key
    assert len(key_ids) == 2
    assert SurgeEmitter().emit_result([node, second]).content == output


def test_surge_anytls_round_trip_with_reuse_and_tls():
    result = SurgeParser().parse_result(
        """
[Proxy]
any = anytls, example.com, 443, password=secret, reuse=false, sni=any.example.com, alpn="h2,http/1.1"
"""
    )

    assert result.issues == []
    node = result.nodes[0]
    assert node.reuse is False
    assert node.tls.enabled is True
    assert node.tls.server_name == "any.example.com"
    assert NodeConversionService("surge").check_node(node).supported

    output = SurgeEmitter().emit_result(result.nodes).content
    assert "any = anytls" in output
    assert "reuse=false" in output
    assert 'alpn="h2,http/1.1"' in output
    assert "udp-relay" not in output


def test_surge_h2_connect_round_trip_and_capability_boundary():
    node = SurgeParser().parse_result(
        """
[Proxy]
h2 = h2-connect, example.com, 443, username=u, password=p, headers="User-Agent:SubIO;X-Test:a=b", max-streams=8, udp-relay=true
"""
    ).nodes[0]

    assert node.variant == HttpVariant.H2_CONNECT
    assert node.tls.enabled is True
    assert node.headers == {"User-Agent": "SubIO", "X-Test": "a=b"}
    assert node.max_streams == 8
    assert node.udp is True
    assert NodeConversionService("surge").check_node(node).supported
    assert not NodeConversionService("clash-meta").check_node(node).supported

    output = SurgeEmitter().emit_result([node]).content
    assert "h2 = h2-connect" in output
    assert "headers=User-Agent:SubIO;X-Test:a=b" in output
    assert "max-streams=8" in output
    assert "udp-relay=true" in output


def test_surge_ssh_idle_timeout_and_fingerprints_round_trip():
    result = SurgeParser().parse_result(
        """
[Proxy]
ssh = ssh, example.com, 22, username=root, password=p, idle-timeout=60, server-fingerprint=SHA256:first, server-fingerprint="SHA256:second,SHA256:third"
"""
    )

    node = result.nodes[0]
    assert node.idle_timeout == 60
    assert node.server_fingerprints == [
        "SHA256:first",
        "SHA256:second",
        "SHA256:third",
    ]
    assert NodeConversionService("surge").check_node(node).supported

    output = SurgeEmitter().emit_result([node]).content
    assert "idle-timeout=60" in output
    assert output.count("server-fingerprint=") == 3


def test_surge_ssh_requires_authentication_material():
    node = SurgeParser().parse_result(
        "[Proxy]\nssh = ssh, example.com, 22, username=root"
    ).nodes[0]

    result = NodeConversionService("surge").check_node(node)

    assert not result.supported
    assert "password" in {warning.field for warning in result.warnings}


@pytest.mark.parametrize(
    ("fixture_name", "source_kind", "expected_names", "expected_types", "expected_issue_code"),
    [
        (
            "basic.conf",
            "unknown",
            ["http", "https", "socks", "ss", "vmess", "trojan", "snell", "tuic", "hysteria2", "ssh"],
            None,
            None,
        ),
        (
            "document-resources.conf",
            "unknown",
            ["Office WG", "My Tailnet", "On", "Off"],
            None,
            None,
        ),
        ("opaque.conf", "remote", None, ["masque", "trusttunnel"], None),
        ("external.conf", "remote", [], None, "parse.unsupported-protocol"),
        ("external.conf", "local", [], None, "parse.unsupported-protocol"),
    ],
)
def test_official_surge_fixtures(
    fixture_name, source_kind, expected_names, expected_types, expected_issue_code
):
    content = (FIXTURE_DIR / fixture_name).read_text()
    result = SurgeParser(source_kind=source_kind).parse_result(content)

    if expected_issue_code is not None:
        assert result.nodes == []
        assert result.issues[0].code == expected_issue_code
        return

    assert result.issues == []
    if expected_names is not None:
        assert [node.name for node in result.nodes] == expected_names
    if expected_types is not None:
        assert [node.type.value for node in result.nodes] == expected_types
    if fixture_name == "basic.conf":
        output = SurgeEmitter().emit_result(result.nodes).content
        assert "test-udp=probe.example@198.51.100.1" in output
        assert len(SurgeParser().parse_result(output).nodes) == len(expected_names)


def test_surge_proxy_groups_remain_outside_node_ir():
    result = SurgeParser().parse_result(
        """
[Proxy]
On = direct

[Proxy Group]
Auto = url-test, On, url=https://example.com/ping
"""
    )

    assert result.issues == []
    assert [node.name for node in result.nodes] == ["On"]


@pytest.mark.parametrize(
    "line",
    [
        "http = http, example.com, 80, udp-relay=true",
        "vmess = vmess, example.com, 443, username=u, udp-relay=false",
        "snell = snell, example.com, 443, psk=p, version=5, udp-relay=true",
        "masque = masque, example.com, 443, udp-relay=true",
        "trust = trust-tunnel, example.com, 443, username=u, password=p, udp-relay=false",
    ],
)
def test_non_explicit_udp_codecs_reject_udp_relay_parameter(line):
    result = SurgeParser().parse_result(line)

    assert result.nodes == []
    assert result.issues[0].code == "parse.protocol-parameter"


@pytest.mark.parametrize("keyword", ["direct", "reject", "reject-drop"])
def test_builtin_aliases_reject_positional_arguments(keyword):
    result = SurgeParser().parse_result(f"Alias = {keyword}, unexpected")

    assert result.nodes == []
    assert result.issues[0].code == "parse.line"
