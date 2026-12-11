import base64
from pathlib import Path

from pydantic import ValidationError
import pytest

from subio_v2.adapters.clash_family.emitter import ClashEmitter
from subio_v2.adapters.surge.emitter import SurgeEmitter
from subio_v2.adapters.surge.parser import SurgeParser
from subio_v2.adapters.surge.resources import (
    SurgeKeystoreEntry,
    SurgeNodeAttachments,
    get_surge_node_attachments,
    peek_surge_node_attachments,
)
from subio_v2.adapters.surge.syntax import parse_parameter_list
from subio_v2.core.errors import ConfigError
from subio_v2.core.nodes import (
    DirectNode,
    HttpNode,
    HysteriaNode,
    Protocol,
    RejectNode,
    SSHNode,
    TailscaleNode,
    TLSSettings,
    WireguardNode,
)
from subio_v2.core.results import IssueSeverity
from subio_v2.workflow.engine import WorkflowEngine


def _write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.write_text(content)
    return path


def keystore_entry(config: str) -> SurgeKeystoreEntry:
    tokens = parse_parameter_list(config)
    return SurgeKeystoreEntry(values=tokens.last_values, tokens=tokens)


def test_surge_common_tls_shadow_tls_and_unknown_parameters_round_trip():
    result = SurgeParser().parse_result(
        """
[Proxy]
proxy = https, example.com, 443, username=u, password=p, interface=en0, allow-other-interface=true, dns-follow-interface=false, no-error-alert=true, ip-version=prefer-v6, hybrid=auto, tfo=true, tos=0x20, ecn=on, block-quic=off, test-url=https://example.com/ping, test-timeout=5, test-udp=probe.example@198.51.100.1, sni=off, server-cert-verify-name=verify.example.com, server-cert-fingerprint-sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef, alpn="h2,http/1.1", client-cert=client, shadow-tls-password=shadow-secret, shadow-tls-sni=shadow.example.com, shadow-tls-version=3, future=one, future=two
[Keystore]
client = type = p12, base64 = Q0VSVA==, password = "p,12"
unused = type = p12, base64 = VU5VU0VE
"""
    )

    assert result.issues == []
    node = result.nodes[0]
    assert node.tls.sni_disabled is True
    assert node.tls.verify_name == "verify.example.com"
    assert node.tls.certificate_sha256 == "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    assert node.tls.client_cert_ref == "client"
    assert node.shadow_tls.password == "shadow-secret"
    assert node.shadow_tls.version == 3
    assert node.surge_options.allow_other_interface is True
    assert node.surge_options.dns_follow_interface is False
    assert node.surge_options.tos == "0x20"
    assert node.surge_options.test_udp == "probe.example@198.51.100.1"
    assert node.source_extensions["surge"]["parameters"] == [
        ("future", "one"),
        ("future", "two"),
    ]

    attachments = get_surge_node_attachments(node)
    assert set(attachments.keystore) == {"client"}
    assert "unused" not in attachments.keystore
    entry = attachments.keystore["client"]
    assert entry.values == {"type": "p12", "base64": "Q0VSVA==", "password": "p,12"}
    assert entry.tokens.get("password") == "p,12"

    output = SurgeEmitter().emit_result(result.nodes).content
    assert "sni=off" in output
    assert "server-cert-verify-name=verify.example.com" in output
    assert "server-cert-fingerprint-sha256=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef" in output
    assert "client-cert=client" in output
    assert "shadow-tls-password=shadow-secret" in output
    assert "shadow-tls-version=3" in output
    assert "test-udp=probe.example@198.51.100.1" in output
    assert "future=one, future=two" in output
    assert 'password = "p,12"' in output
    assert "unused" not in output


def test_surge_missing_client_certificate_is_an_emit_error():
    parsed = SurgeParser().parse_result(
        "[Proxy]\nproxy = https, example.com, 443, client-cert=missing"
    )
    assert parsed.nodes == []
    assert parsed.issues[0].code == "parse.resource"

    node = HttpNode(
        name="proxy",
        type=Protocol.HTTP,
        server="example.com",
        port=443,
        tls=TLSSettings(enabled=True, client_cert_ref="missing"),
        udp=False,
    )

    result = SurgeEmitter().emit_result([node])

    assert result.supported_nodes == []
    assert result.errors[0].field == "tls.client_cert_ref"


def test_surge_source_extensions_warn_on_cross_platform_emit():
    node = SurgeParser().parse_result(
        "[Proxy]\nproxy = http, example.com, 80, future=value, no-error-alert=true"
    ).nodes[0]

    result = ClashEmitter().emit_result([node])

    issue = next(
        issue
        for issue in result.issues
        if issue.code == "conversion.unconsumed-source-field"
    )
    assert issue.field == "source_extensions.surge"
    assert "future" in issue.message
    assert "no-error-alert" in issue.message


def test_sensitive_surge_values_are_hidden_from_repr():
    node = SSHNode(
        name="ssh",
        type=Protocol.SSH,
        server="example.com",
        port=22,
        username="root",
        password="password-secret",
        private_key="private-key-secret",
    )
    attachments = SurgeNodeAttachments(
        keystore={
            "key": SurgeKeystoreEntry(
                values={
                    "type": "p12",
                    "base64": "certificate-secret",
                    "password": "keystore-secret",
                },
                tokens=parse_parameter_list(
                    "type = p12, base64 = certificate-secret, password = keystore-secret"
                ),
            )
        }
    )

    assert "password-secret" not in repr(node)
    assert "private-key-secret" not in repr(node)
    assert "certificate-secret" not in repr(attachments)
    assert "keystore-secret" not in repr(attachments)


def test_surge_wireguard_multiple_peers_and_section_round_trip():
    content = """
[Proxy]
wg = wireguard, section-name=office, underlying-proxy=upstream

[WireGuard office]
private-key = private-secret
self-ip = 10.20.0.2
self-ip-v6 = fd00::2
dns-server = 10.20.0.1, fd00::1
prefer-ipv6 = true
mtu = 1280
peer = (public-key = peer-a, allowed-ips = "0.0.0.0/0, ::/0", endpoint = a.example.com:51820, preshared-key = shared-a, keepalive = 25)
peer = (public-key = peer-b, allowed-ips = 10.0.0.0/8, endpoint = b.example.com:51821, client-id = 83/12/235)
future-section-field = keep-me
"""

    result = SurgeParser().parse_result(content)

    assert result.issues == []
    assert len(result.nodes) == 1
    node = result.nodes[0]
    assert isinstance(node, WireguardNode)
    assert node.server == "a.example.com"
    assert node.port == 51820
    assert node.interface_ip == "10.20.0.2"
    assert node.interface_ipv6 == "fd00::2"
    assert node.dns_servers == ["10.20.0.1", "fd00::1"]
    assert node.peers and len(node.peers) == 2
    assert node.peers[1].reserved == [83, 12, 235]
    assert node.dialer_proxy == "upstream"
    assert ("wireguard", "office") in get_surge_node_attachments(node).named_sections

    emission = SurgeEmitter().emit_result(result.nodes)

    assert emission.errors == []
    assert [node.name for node in emission.supported_nodes] == ["wg"]
    assert (
        "wg = wireguard, section-name=office, underlying-proxy=upstream"
        in emission.content
    )
    assert "[WireGuard office]" in emission.content
    assert 'allowed-ips = "0.0.0.0/0, ::/0"' in emission.content
    assert "client-id = 83/12/235" in emission.content
    assert "future-section-field = keep-me" in emission.content

    reparsed = SurgeParser().parse_result("[Proxy]\n" + emission.content)
    assert reparsed.issues == []
    assert len(reparsed.nodes[0].peers) == 2


def test_surge_tailscale_and_builtin_aliases_are_nodes():
    result = SurgeParser().parse_result(
        """
[Proxy]
Tailnet = tailscale, section-name=office, test-timeout=8
On = direct, interface=en0
Off = reject-drop

[Tailscale office]
auth-key = tskey-auth-example
hostname = surge-client
"""
    )

    assert len(result.nodes) == 3
    assert isinstance(result.nodes[0], TailscaleNode)
    assert result.nodes[0].server is None
    assert result.nodes[0].port is None
    assert isinstance(result.nodes[1], DirectNode)
    assert isinstance(result.nodes[2], RejectNode)
    assert result.nodes[0].hostname == "surge-client"
    assert result.nodes[0].auth_key == "tskey-auth-example"
    assert result.issues == []
    assert ("tailscale", "office") in get_surge_node_attachments(
        result.nodes[0]
    ).named_sections

    emission = SurgeEmitter().emit_result(result.nodes)

    assert emission.supported_nodes == result.nodes
    assert [node.name for node in emission.supported_nodes] == [
        "Tailnet",
        "On",
        "Off",
    ]
    assert (
        "Tailnet = tailscale, section-name=office, test-timeout=8" in emission.content
    )
    assert "On = direct, interface=en0" in emission.content
    assert "Off = reject-drop" in emission.content
    assert "[Tailscale office]" in emission.content
    assert "auth-key = tskey-auth-example" in emission.content


def test_clash_wireguard_defaults_are_made_explicit_for_surge():
    node = WireguardNode(
        name="wg",
        type=Protocol.WIREGUARD,
        server="2001:db8::1",
        port=51820,
        private_key="private",
        public_key="public",
        interface_ip="10.0.0.2",
        reserved="U4An",
    )

    emission = SurgeEmitter().emit_result([node])

    assert emission.errors == []
    assert 'allowed-ips = "0.0.0.0/0, ::/0"' in emission.content
    assert "endpoint = [2001:db8::1]:51820" in emission.content
    assert "client-id = U4An" in emission.content


def test_surge_tailscale_requires_exactly_one_login_method():
    result = SurgeParser().parse_result(
        """
[Proxy]
Tailnet = tailscale, section-name=office
[Tailscale office]
auth-key = tskey-auth-example
interactive-login = true
"""
    )

    assert result.nodes == []
    assert len(result.issues) == 1
    assert result.issues[0].code == "parse.resource"
    assert "exactly one" in result.issues[0].message


def test_unreferenced_surge_sections_and_keystore_are_not_returned():
    result = SurgeParser().parse_result(
        """
[Proxy]
On = direct
[Keystore]
unused = type = p12, base64 = VU5VU0VE
[WireGuard unused]
private-key = secret
"""
    )

    assert result.issues == []
    assert peek_surge_node_attachments(result.nodes[0]) is None
    assert "unused" not in SurgeEmitter().emit_result(result.nodes).content


def test_emitter_ignores_unreferenced_entries_inside_node_attachments():
    node = HttpNode(
        name="proxy",
        type=Protocol.HTTP,
        server="example.com",
        port=443,
        tls=TLSSettings(enabled=True, client_cert_ref="client"),
        udp=False,
    )
    attachments = get_surge_node_attachments(node)
    attachments.keystore["client"] = keystore_entry("type = p12, base64 = Q0xJRU5U")
    attachments.keystore["unused"] = keystore_entry("type = p12, base64 = VU5VU0VE")

    output = SurgeEmitter().emit_result([node]).content

    assert "client = type = p12" in output
    assert "unused" not in output


def test_surge_emitter_does_not_leak_attachments_between_calls():
    emitter = SurgeEmitter()
    ssh = SSHNode(
        name="ssh",
        type=Protocol.SSH,
        server="example.com",
        port=22,
        username="root",
        private_key="KEY",
    )

    first = emitter.emit_result([ssh]).content
    second = emitter.emit_result(
        [DirectNode(name="local-direct", type=Protocol.DIRECT)]
    ).content

    assert "[Keystore]" in first
    assert "[Keystore]" not in second
    assert second == "local-direct = direct"


def test_capability_failed_node_does_not_emit_its_attachment():
    node = SSHNode(
        name="bad",
        type=Protocol.SSH,
        server=None,
        port=None,
        username="root",
        keystore_id="key",
    )
    get_surge_node_attachments(node).keystore["key"] = keystore_entry(
        "type = openssh-private-key, base64 = S0VZ"
    )

    emission = SurgeEmitter().emit_result([node])

    assert emission.supported_nodes == []
    assert "[Keystore]" not in emission.content


def test_identical_keystore_values_dedupe_despite_token_order():
    first = SSHNode(
        name="first",
        type=Protocol.SSH,
        server="first.example.com",
        port=22,
        username="root",
        keystore_id="shared",
    )
    second = SSHNode(
        name="second",
        type=Protocol.SSH,
        server="second.example.com",
        port=22,
        username="root",
        keystore_id="shared",
    )
    get_surge_node_attachments(first).keystore["shared"] = keystore_entry(
        "type = openssh-private-key, base64 = S0VZ"
    )
    get_surge_node_attachments(second).keystore["shared"] = keystore_entry(
        "base64 = S0VZ, type = openssh-private-key"
    )

    emission = SurgeEmitter().emit_result([first, second])

    assert emission.errors == []
    assert [node.name for node in emission.supported_nodes] == ["first", "second"]
    assert emission.content.count("shared = ") == 1


def test_conflicting_final_sections_drop_only_the_second_node():
    first = (
        SurgeParser()
        .parse_result(
            """
[Proxy]
first = tailscale, section-name=shared
[Tailscale shared]
auth-key = first-key
"""
        )
        .nodes[0]
    )
    second = (
        SurgeParser()
        .parse_result(
            """
[Proxy]
second = tailscale, section-name=shared
[Tailscale shared]
auth-key = second-key
"""
        )
        .nodes[0]
    )

    emission = SurgeEmitter().emit_result([first, second])

    assert [node.name for node in emission.supported_nodes] == ["first"]
    assert emission.errors[0].code == "conversion.attachment-conflict"
    assert "first-key" in emission.content
    assert "second-key" not in emission.content


def _dep_source(kind, name, resource, value, dialer=None):
    if kind == "keystore":
        encoded = base64.b64encode(value.encode()).decode()
        content = (
            f"[Proxy]\n{name} = ssh, example.test, 22, username=user, private-key={resource}\n"
            f"[Keystore]\n{resource} = type=openssh-private-key, base64={encoded}\n"
        )
    else:
        content = (
            f"[Proxy]\n{name} = tailscale, section-name={resource}\n"
            f"[Tailscale {resource}]\nauth-key = {value}\n"
        )
    parsed = SurgeParser(source_kind="local").parse_result(content)
    assert not parsed.issues
    node = parsed.nodes[0]
    node.dialer_proxy = dialer
    return node


@pytest.mark.parametrize("kind", ["keystore", "section"])
def test_known_rejected_dialer_cannot_reserve_attachment(kind):
    first = _dep_source(kind, "first", "shared", "FIRST", "bad")
    second = _dep_source(kind, "second", "shared", "SECOND")
    bad = HysteriaNode(name="bad", server="example.test", port=443, auth_str="p")
    emitter = SurgeEmitter()
    result = emitter.emit_result([first, second, bad])
    assert [n.name for n in result.supported_nodes] == ["second"]
    assert any(i.node == "first" and i.field == "dialer_proxy" for i in result.errors)
    assert not any(i.node == "second" for i in result.errors)
    parsed = SurgeParser(source_kind="local").parse_result("[Proxy]\n" + result.content)
    assert not parsed.issues and [n.name for n in parsed.nodes] == ["second"]
    assert emitter.emit_result([second]).content == result.content


@pytest.mark.parametrize("kind", ["keystore", "section"])
def test_attachment_conflict_dependency_loss_releases_earlier_reservation(kind):
    root = _dep_source(kind, "root", "other", "ROOT")
    first = _dep_source(kind, "first", "shared", "FIRST", "upstream")
    second = _dep_source(kind, "second", "shared", "SECOND")
    upstream = _dep_source(kind, "upstream", "other", "CONFLICT")
    result = SurgeEmitter().emit_result([root, first, second, upstream])
    assert [n.name for n in result.supported_nodes] == ["root", "second"]
    assert {(i.node, i.code) for i in result.errors} == {
        ("first", "conversion.missing-dialer-proxy"),
        ("upstream", "conversion.attachment-conflict"),
    }
    again = SurgeParser(source_kind="local").parse_result("[Proxy]\n" + result.content)
    assert not again.issues and [n.name for n in again.nodes] == ["root", "second"]


def test_cascading_dependency_loss_reconsiders_conflict_losers_in_source_order():
    root = _dep_source("keystore", "root", "other", "ROOT")
    first = _dep_source("keystore", "first", "shared", "FIRST", "upstream")
    second = _dep_source("keystore", "second", "shared", "SECOND", "dependent")
    third = _dep_source("keystore", "third", "shared", "THIRD")
    upstream = _dep_source("keystore", "upstream", "other", "CONFLICT")
    dependent = _dep_source("keystore", "dependent", "dependent-key", "DEPENDENT", "first")
    result = SurgeEmitter().emit_result([root, first, second, third, upstream, dependent])
    assert [n.name for n in result.supported_nodes] == ["root", "third"]
    assert not any(i.node == "third" for i in result.errors)
    assert "dependent-key =" not in result.content


def test_external_is_rejected_for_all_sources_without_leaking_command_details():
    content = (
        'unsafe = external, exec="/secret/program", args="secret-argument", '
        "local-port=1080, addresses=192.0.2.1"
    )

    for source_kind in ("local", "remote", "unknown"):
        result = SurgeParser(source_kind=source_kind).parse_result(content)
        assert result.nodes == []
        assert result.issues[0].severity == IssueSeverity.ERROR
        assert result.issues[0].code == "parse.unsupported-protocol"
        assert result.issues[0].target is None
        assert "/secret/program" not in result.issues[0].message
        assert "secret-argument" not in result.issues[0].message
        assert "192.0.2.1" not in result.issues[0].message


def test_capability_rejects_mutated_invalid_reject_mode():
    node = RejectNode(name="bad", type=Protocol.REJECT)
    with pytest.raises(ValidationError) as exc:
        node.mode = "invalid"
    assert exc.value.errors()[0]["loc"] == ("mode",)


def test_surge_emitter_rejects_duplicate_node_policy_names():
    first = DirectNode(name="same", type=Protocol.DIRECT)
    second = RejectNode(name="same", type=Protocol.REJECT)

    emission = SurgeEmitter().emit_result([first, second])

    assert [node.name for node in emission.supported_nodes] == ["same"]
    assert emission.errors[0].code == "conversion.resource-conflict"
    assert emission.content == "same = direct"


def test_allow_unsafe_external_option_is_rejected(tmp_path):
    cfg = _write(
        tmp_path,
        "config.toml",
        """
[[provider]]
name = "source"
type = "surge"
url = "https://example.com/subscription"
allow_unsafe_external = true
""",
    )

    with pytest.raises(ConfigError, match="allow_unsafe_external"):
        WorkflowEngine(str(cfg), dry_run=True)


def test_provider_must_define_exactly_one_source(tmp_path):
    cfg = _write(
        tmp_path,
        "config.toml",
        """
[[provider]]
name = "ambiguous"
type = "surge"
url = "https://example.com/subscription"
file = "local.conf"
""",
    )

    with pytest.raises(ConfigError, match="exactly one"):
        WorkflowEngine(str(cfg), dry_run=True)


def test_surge_ssh_keystore_converts_through_strong_node_fields(tmp_path, monkeypatch):
    _write(
        tmp_path,
        "source.conf",
        """
[Proxy]
ssh = ssh, example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZ
""",
    )
    cfg = _write(
        tmp_path,
        "config.toml",
        """
[[provider]]
name = "source"
type = "surge"
file = "source.conf"

[[artifact]]
name = "out.yaml"
type = "clash-meta"
providers = ["source"]
""",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert result.errors == []
    output = (tmp_path / "dist" / "out.yaml").read_text()
    assert "private-key: KEY" in output
    assert "S0VZ" not in output


def test_attachment_conflict_only_drops_the_conflicting_final_node(
    tmp_path, monkeypatch
):
    _write(
        tmp_path,
        "first.conf",
        """
[Proxy]
first = ssh, first.example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZLTE=
""",
    )
    _write(
        tmp_path,
        "second.conf",
        """
[Proxy]
second = ssh, second.example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZLTI=
""",
    )
    cfg = _write(
        tmp_path,
        "config.toml",
        """
[[provider]]
name = "first"
type = "surge"
file = "first.conf"

[[provider]]
name = "second"
type = "surge"
file = "second.conf"

[[artifact]]
name = "out.conf"
type = "surge"
providers = ["first", "second"]
allow_conversion_errors = true
""",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert [issue.code for issue in result.errors] == ["conversion.attachment-conflict"]
    output = (tmp_path / "dist" / "out.conf").read_text()
    assert "first = ssh" in output
    assert "second = ssh" not in output
    assert "base64 = S0VZLTE=" in output
    assert "S0VZLTI=" not in output


def test_filtered_node_attachments_do_not_conflict_or_leak(tmp_path, monkeypatch):
    _write(
        tmp_path,
        "first.conf",
        """
[Proxy]
first = ssh, first.example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZLTE=
""",
    )
    _write(
        tmp_path,
        "second.conf",
        """
[Proxy]
second = ssh, second.example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZLTI=
""",
    )
    cfg = _write(
        tmp_path,
        "config.toml",
        """
[[provider]]
name = "first"
type = "surge"
file = "first.conf"

[[provider]]
name = "second"
type = "surge"
file = "second.conf"
[provider.filters]
exclude = "second"

[[artifact]]
name = "out.conf"
type = "surge"
providers = ["first", "second"]
""",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert result.errors == []
    output = (tmp_path / "dist" / "out.conf").read_text()
    assert "first = ssh" in output
    assert "second = ssh" not in output
    assert "S0VZLTI=" not in output


def test_unreferenced_keystore_conflicts_do_not_reach_workflow(tmp_path, monkeypatch):
    _write(
        tmp_path,
        "first.conf",
        "[Proxy]\nfirst = direct\n[Keystore]\nshared = type = p12, base64 = RklSU1Q=",
    )
    _write(
        tmp_path,
        "second.conf",
        "[Proxy]\nsecond = direct\n[Keystore]\nshared = type = p12, base64 = U0VDT05E",
    )
    cfg = _write(
        tmp_path,
        "config.toml",
        """
[[provider]]
name = "first"
type = "surge"
file = "first.conf"

[[provider]]
name = "second"
type = "surge"
file = "second.conf"

[[artifact]]
name = "out.conf"
type = "surge"
providers = ["first", "second"]
""",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert result.errors == []
    output = (tmp_path / "dist" / "out.conf").read_text()
    assert "[Keystore]" not in output


def test_surge_wireguard_keystore_hex_client_id_listen_port_and_tailscale_6_options():
    wg_b64 = base64.b64encode(b"\x22" * 32).decode()
    content = f"""
[Proxy]
wg-ks = wireguard, section-name=office-ks
wg-srv = wireguard, section-name=home-server
ts-full = tailscale, section-name=home-ts, interface=en0

[Keystore]
wg-key = type = wireguard-private-key, base64 = {wg_b64}

[WireGuard office-ks]
private-key-keystore-name = wg-key
self-ip = 10.20.0.2
allow-peer-access = true
peer-passthrough-ports = 5900-5909, 49152
peer = (public-key = peer-pub, allowed-ips = 0.0.0.0/0, endpoint = vpn.example.com:51820, client-id = 530ceb)

[WireGuard home-server]
private-key = {wg_b64}
self-ip = 10.8.0.1
listen-port = 51820
peer = (public-key = phone-pub, allowed-ips = 10.8.0.2/32)

[Tailscale home-ts]
auth-key = tskey-auth-example
magic-dns-short-name = true
listen-port = 41641
allow-peer-access = true
peer-passthrough-ports = 5900-5909, 55000-55400
advertise-exit-node = true
advertise-routes = 192.168.1.0/24, fd00:1::/64
"""
    parsed = SurgeParser(source_kind="local").parse_result(content)
    assert parsed.issues == []
    assert len(parsed.nodes) == 3
    wg_ks, wg_srv, ts_full = parsed.nodes
    assert wg_ks.private_key == wg_b64
    assert wg_ks.reserved == [0x53, 0x0C, 0xEB]

    # Surge -> Surge preserves keystore reference, listen-port peer without endpoint, and Tailscale 6.13 keys
    emitted = SurgeEmitter().emit_result(parsed.nodes)
    assert emitted.errors == []
    assert "private-key-keystore-name = wg-key" in emitted.content
    assert "type = wireguard-private-key" in emitted.content
    assert "listen-port = 51820" in emitted.content
    assert "magic-dns-short-name = true" in emitted.content
    assert "advertise-routes = 192.168.1.0/24, fd00:1::/64" in emitted.content
    reparsed = SurgeParser(source_kind="local").parse_result("[Proxy]\n" + emitted.content)
    assert reparsed.issues == []
    assert len(reparsed.nodes) == 3

    # wg-ks converts to Mihomo using decoded keystore key (with semantic_fields warning for Surge-only section keys),
    # while endpoint-less wg-srv is rejected on Mihomo.
    to_mihomo = ClashEmitter().emit_result([wg_ks, wg_srv])
    assert [n.name for n in to_mihomo.supported_nodes] == ["wg-ks"]
    assert to_mihomo.content["proxies"][0]["private-key"] == wg_b64
    assert to_mihomo.content["proxies"][0]["reserved"] == [0x53, 0x0C, 0xEB]
    assert any(i.node == "wg-srv" and i.code == "conversion.unsupported-protocol-variant" for i in to_mihomo.errors)
