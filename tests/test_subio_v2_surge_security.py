from pathlib import Path

import pytest

from subio_v2.adapters.surge.emitter import SurgeEmitter
from subio_v2.adapters.surge.parser import SurgeParser
from subio_v2.core.errors import ConfigError
from subio_v2.core.nodes import (
    DirectNode,
    MasqueNode,
    Protocol,
    RejectNode,
    TrustTunnelNode,
)
from subio_v2.core.results import IssueSeverity
from subio_v2.workflow.engine import WorkflowEngine


def write(tmp_path: Path, name: str, content: str) -> Path:
    path = tmp_path / name
    path.write_text(content)
    return path


def test_surge_masque_and_trust_tunnel_round_trip_as_strong_nodes():
    content = """
[Proxy]
masque = masque, masque.example.com, 443, username=user, password=pass, port-hopping=8443;9443-9450, port-hopping-interval=20, sni=masque.example.com, future=one, future=two
trust = trust-tunnel, trust.example.com, 443, username=user, password=pass, headers="X-Padding:<random-string(16-32)>,X-Test:a=b", max-streams=5, h3=true
"""

    result = SurgeParser(source_kind="remote").parse_result(content)

    assert [type(node) for node in result.nodes] == [MasqueNode, TrustTunnelNode]
    assert result.issues == []

    emission = SurgeEmitter().emit_result(result.nodes)

    assert emission.errors == []
    assert [node.name for node in emission.supported_nodes] == ["masque", "trust"]
    assert "future=one, future=two" in emission.content
    assert 'headers="X-Padding:<random-string(16-32)>,X-Test:a=b"' in emission.content
    assert SurgeParser(source_kind="remote").parse_result(emission.content).issues == []


@pytest.mark.parametrize(
    ("line", "code", "message"),
    [
        (
            "bad = masque, example.com, 443, port-hopping=8443, underlying-proxy=upstream",
            "parse.protocol",
            "port-hopping cannot be combined",
        ),
        (
            "bad = trust-tunnel, example.com, 443, username=u, password=p, h3=true, ws=true",
            "parse.protocol",
            "h3 and ws cannot be enabled together",
        ),
        (
            "bad = trust-tunnel, example.com, 443, username=u, password=p, udp-relay=true",
            "parse.protocol-parameter",
            "does not support udp-relay",
        ),
    ],
)
def test_surge_strong_protocol_constraints_are_validated(line, code, message):
    result = SurgeParser().parse_result(f"[Proxy]\n{line}")

    assert result.nodes == []
    assert len(result.issues) == 1
    issue = result.issues[0]
    assert (issue.code, issue.field, issue.severity) == (
        code, "lines[1]", IssueSeverity.ERROR
    )
    assert message in issue.message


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
    node.mode = "invalid"

    emission = SurgeEmitter().emit_result([node])

    assert emission.supported_nodes == []
    assert emission.errors[0].field == "mode"


def test_surge_emitter_rejects_duplicate_node_policy_names():
    first = DirectNode(name="same", type=Protocol.DIRECT)
    second = RejectNode(name="same", type=Protocol.REJECT)

    emission = SurgeEmitter().emit_result([first, second])

    assert [node.name for node in emission.supported_nodes] == ["same"]
    assert emission.errors[0].code == "conversion.resource-conflict"
    assert emission.content == "same = direct"


def test_allow_unsafe_external_option_is_rejected(tmp_path):
    cfg = write(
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
    cfg = write(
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


@pytest.mark.parametrize(
    ("provider_options", "expected", "unexpected"),
    [
        (
            '[provider.rename]\nadd_prefix = "renamed-"',
            "renamed-On = direct",
            "On = direct",
        ),
        ('[provider.filters]\nexclude = "On"', None, "On = direct"),
        ('dialer_proxy = "upstream"', "underlying-proxy=upstream", None),
    ],
)
def test_builtin_aliases_follow_provider_processors(
    tmp_path, monkeypatch, provider_options, expected, unexpected
):
    write(tmp_path, "source.conf", "On = direct, interface=en0")
    cfg = write(
        tmp_path,
        "config.toml",
        f"""
[[provider]]
name = "source"
type = "surge"
file = "source.conf"
{provider_options}

[[artifact]]
name = "out.conf"
type = "surge"
providers = ["source"]
allow_conversion_errors = true
allow_empty = true
""",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    if provider_options.startswith('dialer_proxy'):
        assert result.errors
        assert result.errors[0].field == "dialer_proxy"
    else:
        assert result.errors == []
    output = (tmp_path / "dist" / "out.conf").read_text()
    if expected and not provider_options.startswith('dialer_proxy'):
        assert expected in output
    if unexpected:
        assert not any(line.startswith(unexpected) for line in output.splitlines())


def test_global_filter_applies_to_builtin_alias(tmp_path, monkeypatch):
    write(tmp_path, "source.conf", "On = direct, interface=en0")
    cfg = write(
        tmp_path,
        "config.toml",
        """
[filters]
exclude = "On"

[[provider]]
name = "source"
type = "surge"
file = "source.conf"

[[artifact]]
name = "out.conf"
type = "surge"
providers = ["source"]
allow_conversion_errors = true
allow_empty = true
""",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert result.errors == []
    assert "On = direct" not in (tmp_path / "dist" / "out.conf").read_text()


def test_user_artifact_keeps_shared_builtin_alias(tmp_path, monkeypatch):
    write(tmp_path, "source.conf", "On = direct, interface=en0")
    cfg = write(
        tmp_path,
        "config.toml",
        """
[[provider]]
name = "source"
type = "surge"
file = "source.conf"

[[artifact]]
name = "out.conf"
type = "surge"
providers = ["source"]
user = "alice"
allow_conversion_errors = true
allow_empty = true
""",
    )
    monkeypatch.chdir(tmp_path)

    result = WorkflowEngine(str(cfg), dry_run=True).run()

    assert result.errors == []
    assert "On = direct" in (tmp_path / "dist" / "out.conf").read_text()


def test_direct_alias_maps_to_mihomo_node(tmp_path, monkeypatch):
    write(tmp_path, "source.conf", "On = direct, interface=en0")
    cfg = write(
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
    assert "name: 'On'" in output
    assert "type: direct" in output
    assert "interface-name: en0" in output


def test_surge_ssh_keystore_converts_through_strong_node_fields(tmp_path, monkeypatch):
    write(
        tmp_path,
        "source.conf",
        """
[Proxy]
ssh = ssh, example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZ
""",
    )
    cfg = write(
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
    write(
        tmp_path,
        "first.conf",
        """
[Proxy]
first = ssh, first.example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZLTE=
""",
    )
    write(
        tmp_path,
        "second.conf",
        """
[Proxy]
second = ssh, second.example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZLTI=
""",
    )
    cfg = write(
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
    write(
        tmp_path,
        "first.conf",
        """
[Proxy]
first = ssh, first.example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZLTE=
""",
    )
    write(
        tmp_path,
        "second.conf",
        """
[Proxy]
second = ssh, second.example.com, 22, username=root, private-key=shared
[Keystore]
shared = type = openssh-private-key, base64 = S0VZLTI=
""",
    )
    cfg = write(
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
    write(
        tmp_path,
        "first.conf",
        "[Proxy]\nfirst = direct\n[Keystore]\nshared = type = p12, base64 = RklSU1Q=",
    )
    write(
        tmp_path,
        "second.conf",
        "[Proxy]\nsecond = direct\n[Keystore]\nshared = type = p12, base64 = U0VDT05E",
    )
    cfg = write(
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
