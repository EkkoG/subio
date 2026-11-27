import base64
import json

import pytest

from subio_v2.adapters.catalog import get_emitter, get_parser
from subio_v2.core.errors import ArtifactGenerationError
from subio_v2.workflow.engine import WorkflowEngine


CERT = "-----BEGIN CERTIFICATE-----\nSYNTHETIC\n-----END CERTIFICATE-----"
KEY = "-----BEGIN OPENSSH PRIVATE KEY-----\nSYNTHETIC\n-----END OPENSSH PRIVATE KEY-----"
PATH = "./credential-canary.key"


def credential_document(format_name, field, value):
    if format_name == "subio":
        node = {"name": "bad", "type": "ssh", "server": "example.test",
                "port": 22, "username": "u", "private_key": value}
        if field != "ssh":
            node = {"name": "bad", "type": "trojan", "server": "example.test",
                    "port": 443, "password": "p", "tls": {"enabled": True, field: value}}
        return json.dumps({"version": 2, "nodes": [node,
            {"name": "good", "type": "direct"}]})
    if format_name == "sing-box":
        return {"outbounds": [{"tag": "bad", "type": "ssh", "server": "example.test",
            "server_port": 22, "user": "u", "private_key": value},
            {"tag": "good", "type": "direct"}]}
    if format_name == "surge":
        encoded = base64.b64encode(value.encode()).decode()
        return ("[Proxy]\nbad = ssh, example.test, 22, username=u, private-key=key\n"
                "good = direct\n[Keystore]\nkey = type = openssh-private-key, base64 = " + encoded)
    node = {"name": "bad", "type": "ssh", "server": "example.test",
            "port": 22, "username": "u", "private-key": value}
    if field != "ssh":
        node = {"name": "bad", "type": "trojan", "server": "example.test",
                "port": 443, "password": "p", field.replace("_", "-"): value}
    return {"proxies": [node, {"name": "good", "type": "ss", "server": "example.test",
        "port": 443, "cipher": "aes-128-gcm", "password": "p"}]}


CASES = [("mihomo", "ssh"), ("mihomo", "certificate"), ("mihomo", "private_key"),
         ("stash", "ssh"), ("stash", "certificate"), ("stash", "private_key"),
         ("subio", "private_key"), ("sing-box", "ssh"), ("surge", "ssh")]


@pytest.mark.parametrize("format_name,field", CASES)
@pytest.mark.parametrize("source_kind,inline", [("remote", False), ("remote", True), ("local", False)])
def test_credentials_follow_source_authority(format_name, field, source_kind, inline):
    value = (CERT if field == "certificate" else KEY) if inline else PATH
    result = get_parser(format_name, source_kind=source_kind).parse_result(
        credential_document(format_name, field, value))
    if inline or source_kind == "local":
        assert not result.issues
        assert [node.name for node in result.nodes] == ["bad", "good"]
    else:
        assert [node.name for node in result.nodes] == ["good"]
        assert result.issues and all(issue.severity.value == "error" for issue in result.issues)
        assert all(PATH not in issue.message for issue in result.issues)
        assert any(issue.code == "security.local-credential-blocked" for issue in result.issues)


def test_unknown_source_authority_follows_remote_security_policy():
    result = get_parser("mihomo", source_kind="unknown").parse_result(
        credential_document("mihomo", "ssh", PATH)
    )
    assert [node.name for node in result.nodes] == ["good"]
    assert any(issue.code == "security.local-credential-blocked" for issue in result.issues)


def test_remote_shadowsocks_kcptun_key_is_not_treated_as_pem_credential():
    document = {
        "proxies": [
            {
                "name": "kcptun",
                "type": "ss",
                "server": "example.test",
                "port": 443,
                "cipher": "aes-128-gcm",
                "password": "p",
                "plugin": "kcptun",
                "plugin-opts": {"key": "shared-secret", "crypt": "aes"},
            },
            {
                "name": "client-key",
                "type": "ss",
                "server": "example.test",
                "port": 443,
                "cipher": "aes-128-gcm",
                "password": "p",
                "plugin": "kcptun",
                "plugin-opts": {"client-key": PATH},
            },
            {
                "name": "key-path",
                "type": "ss",
                "server": "example.test",
                "port": 443,
                "cipher": "aes-128-gcm",
                "password": "p",
                "plugin": "kcptun",
                "plugin-opts": {"key-path": PATH},
            },
        ]
    }

    result = get_parser("mihomo", source_kind="remote").parse_result(document)

    assert [node.name for node in result.nodes] == ["kcptun"]
    assert result.nodes[0].plugin_opts == {"key": "shared-secret", "crypt": "aes"}
    assert {issue.field for issue in result.issues} == {
        "plugin_opts.client-key", "plugin_opts.key-path",
    }
    assert all(issue.code == "security.local-credential-blocked" for issue in result.issues)


@pytest.mark.parametrize("format_name", ["mihomo", "stash", "subio"])
@pytest.mark.parametrize("source_kind", ["remote", "unknown", "local"])
def test_user_override_cannot_add_local_key_reference(format_name, source_kind):
    document = credential_document(format_name, "ssh", KEY)
    if isinstance(document, str):
        document = json.loads(document)
        document["nodes"][0]["users"] = {"alice": {"private_key": PATH}}
        document = json.dumps(document)
    else:
        document["proxies"][0]["users"] = {"alice": {"private_key": PATH}}
    result = get_parser(format_name, source_kind=source_kind).parse_result(document)
    assert len(result.nodes) == (2 if source_kind == "local" else 1)
    if source_kind != "local":
        assert any("users.alice.private_key" in issue.field for issue in result.issues)


@pytest.mark.parametrize("source_kind", ["remote", "unknown", "local"])
@pytest.mark.parametrize("interactive", [False, True])
def test_tailscale_interactive_state_needs_local_authority(source_kind, interactive):
    content = ("[Proxy]\nbad = tailscale, section-name=office\ngood = direct\n"
               "[Tailscale office]\n" + ("interactive-login=true" if interactive else "auth-key=synthetic"))
    parsed = get_parser("surge", source_kind=source_kind,
                        allow_unsafe_external=True).parse_result(content)
    allowed = not interactive or source_kind == "local"
    assert len(parsed.nodes) == (2 if allowed else 1)
    if allowed:
        assert not parsed.issues
        assert not get_emitter("surge").emit_result(parsed.nodes).errors
    else:
        assert any(issue.field == "interactive_login" for issue in parsed.issues)


@pytest.mark.parametrize("raw_type", ["future-protocol", "ss"])
@pytest.mark.parametrize("field", ["certificate", "private-key-path"])
def test_clash_replay_cannot_restore_known_local_credential_fields(raw_type, field):
    parsed = get_parser("mihomo", source_kind="remote").parse_result({"proxies": [{
        "name": "opaque", "type": raw_type, "server": "example.test", "port": 443,
        "cipher": "aes-128-gcm", "password": "p", field: PATH}]})
    assert not parsed.nodes
    assert any(issue.code == "security.local-credential-blocked" for issue in parsed.issues)


@pytest.mark.parametrize("protocol,fields", [
    ("wireguard", {"private-key": PATH, "public-key": "public", "ip": "10.0.0.2"}),
    ("masque", {"private-key": PATH, "public-key": "public", "ip": "10.0.0.2"}),
])
def test_protocol_keys_do_not_gain_file_semantics(protocol, fields):
    result = get_parser("mihomo", source_kind="remote").parse_result({"proxies": [{
        "name": "protocol", "type": protocol, "server": "example.test", "port": 443, **fields}]})
    assert not result.issues
    assert len(result.nodes) == 1


def test_provider_authority_reaches_real_artifact_gate(tmp_path, monkeypatch):
    config = tmp_path / "config.toml"
    config.write_text('''[remote.cache]
enabled = false
[[provider]]
name = "remote"
type = "mihomo"
url = "https://source.example.test/nodes"
[[artifact]]
name = "output.yaml"
type = "mihomo"
providers = ["remote"]
''')
    from subio_v2.infrastructure.remote import RunRemoteLoader

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(RunRemoteLoader, "fetch", lambda *args, **kwargs:
        json.dumps(credential_document("mihomo", "ssh", PATH)).encode())
    with pytest.raises(ArtifactGenerationError) as error:
        WorkflowEngine(str(config), dry_run=True).run()
    assert any(issue.code == "security.local-credential-blocked" for issue in error.value.issues)
    assert not (tmp_path / "dist").exists()


OPENVPN_STATIC_KEY = (
    "-----BEGIN OpenVPN Static key V1-----\n"
    "00112233445566778899aabbccddeeff\n"
    "-----END OpenVPN Static key V1-----"
)
OPENVPN_TLS_CRYPT_V2 = (
    "-----BEGIN OpenVPN tls-crypt-v2 client key-----\n"
    "SYNTHETIC\n"
    "-----END OpenVPN tls-crypt-v2 client key-----"
)


@pytest.mark.parametrize(
    ("field", "inline_value"),
    [
        ("ca", CERT),
        ("cert", CERT),
        ("key", KEY),
        ("tls-auth", OPENVPN_STATIC_KEY),
        ("tls-crypt", OPENVPN_STATIC_KEY),
        ("tls-crypt-v2", OPENVPN_TLS_CRYPT_V2),
    ],
)
@pytest.mark.parametrize("inline", [False, True])
def test_remote_openvpn_credentials_require_inline_pem(field, inline_value, inline):
    proxy = {
        "name": "ov",
        "type": "openvpn",
        "server": "vpn.example.test",
        "port": 1194,
        "ca": CERT,
        "username": "u",
    }
    if field in {"cert", "key"}:
        proxy["cert"] = CERT
        proxy["key"] = KEY
    proxy[field] = inline_value if inline else PATH
    parsed = get_parser("mihomo", source_kind="remote").parse_result({"proxies": [proxy]})
    if inline:
        assert len(parsed.nodes) == 1
        assert not parsed.issues
    else:
        assert not parsed.nodes
        assert any(issue.code == "security.local-credential-blocked" for issue in parsed.issues)


@pytest.mark.parametrize("protocol,key", [("ss", "plugin-opts"), ("snell", "obfs-opts")])
def test_remote_nested_plugin_and_obfs_credentials_are_blocked(protocol, key):
    proxy = (
        {"name": "n", "type": "ss", "server": "example.test", "port": 443,
         "cipher": "aes-128-gcm", "password": "p", "plugin": "v2ray-plugin",
         key: {"mode": "websocket", "private-key": PATH}}
        if protocol == "ss"
        else {"name": "n", "type": "snell", "server": "example.test", "port": 443,
              "psk": "secret", "version": 3, key: {"mode": "tls", "certificate": PATH}}
    )
    parsed = get_parser("mihomo", source_kind="remote").parse_result({"proxies": [proxy]})
    assert not parsed.nodes
    assert any(issue.code == "security.local-credential-blocked" for issue in parsed.issues)


def test_remote_tailscale_blocks_state_dir_and_requires_auth_key():
    for proxy in (
        {"name": "ts-dir", "type": "tailscale", "auth-key": "tskey", "state-dir": "/tmp/ts"},
        {"name": "ts-noauth", "type": "tailscale", "hostname": "node"},
    ):
        parsed = get_parser("mihomo", source_kind="remote").parse_result({"proxies": [proxy]})
        assert not parsed.nodes
        assert any(issue.code == "security.local-credential-blocked" for issue in parsed.issues)


def test_remote_nested_extra_credentials_are_blocked():
    parsed = get_parser("mihomo", source_kind="remote").parse_result(
        {"proxies": [{
            "name": "nested", "type": "future-proto", "server": "example.test", "port": 443,
            "tls": {"private-key-path": PATH},
        }]}
    )
    assert not parsed.nodes
    assert any(issue.code == "security.local-credential-blocked" for issue in parsed.issues)


def test_remote_surge_keystore_without_inline_material_is_blocked():
    content = (
        "[Proxy]\n"
        "bad = ssh, example.test, 22, username=u, private-key=k1\n"
        "[Keystore]\n"
        "k1 = type = custom-ref, path = /etc/secret\n"
    )
    parsed = get_parser("surge", source_kind="remote").parse_result(content)
    assert not parsed.nodes
    assert any(issue.code == "security.local-credential-blocked" for issue in parsed.issues)


def test_clash_strict_bool_rejects_string_false_and_non_bools():
    cases = [
        {"name": "n", "type": "trojan", "server": "example.test", "port": 443,
         "password": "p", "skip-cert-verify": "false"},
        {"name": "n", "type": "vmess", "server": "example.test", "port": 443,
         "uuid": "u", "tls": "false"},
        {"name": "n", "type": "ss", "server": "example.test", "port": 443,
         "cipher": "aes-128-gcm", "password": "p", "udp": "false"},
        {"name": "n", "type": "ss", "server": "example.test", "port": 443,
         "cipher": "aes-128-gcm", "password": "p", "tfo": "false"},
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


def test_node_credential_fields_are_audited_by_source_authority_invariant():
    from dataclasses import fields as dc_fields

    import subio_v2.protocols as protocol_registry
    from subio_v2.core.nodes import Protocol

    # Every dataclass field whose name hints at credentials/paths/local state must be
    # explicitly classified here as either gated by source_credentials or safe protocol key.
    audited_gated = {
        (Protocol.SSH, "private_key"),
        (Protocol.SSH, "keystore_id"),
        (Protocol.OPENVPN, "ca"),
        (Protocol.OPENVPN, "certificate"),
        (Protocol.OPENVPN, "private_key"),
        (Protocol.OPENVPN, "tls_auth"),
        (Protocol.OPENVPN, "tls_crypt"),
        (Protocol.OPENVPN, "tls_crypt_v2"),
        (Protocol.TAILSCALE, "auth_key"),
        (Protocol.TAILSCALE, "state_dir"),
        (Protocol.TAILSCALE, "interactive_login"),
    }
    audited_non_file = {
        (Protocol.WIREGUARD, "private_key"),
        (Protocol.WIREGUARD, "public_key"),
        (Protocol.WIREGUARD, "preshared_key"),
        (Protocol.MASQUE, "private_key"),
        (Protocol.MASQUE, "public_key"),
        (Protocol.SUDOKU, "key"),
        (Protocol.SUDOKU, "legacy_path_root"),
        (Protocol.SSH, "private_key_passphrase"),
        (Protocol.SSH, "host_key"),
        (Protocol.SSH, "host_key_algorithms"),
        (Protocol.OPENVPN, "key_direction"),
    }
    keywords = ("cert", "key", "ca", "path", "dir", "keystore", "login")
    discovered = {
        (spec.protocol, item.name)
        for spec in protocol_registry.all_definitions()
        for item in dc_fields(spec.node_class)
        if any(token in item.name.lower() for token in keywords)
        and item.name not in {"obfs_uri", "interface_name", "direct", "redirect"}
    }
    assert discovered <= (audited_gated | audited_non_file), (
        f"Unaudited credential/path-like node fields: {sorted(discovered - audited_gated - audited_non_file)}"
    )
