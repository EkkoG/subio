import json
import sys
import traceback

import pytest

from subio_v2.adapters.catalog import get_parser
from subio_v2.main import main
from subio_v2.core.errors import TemplateRenderError
from subio_v2.infrastructure import age
from subio_v2.infrastructure.logging import logger
from subio_v2.workflow.config import ProviderConfig
from subio_v2.workflow.providers import ProviderLoaderService
from subio_v2.workflow.report import build_report, render_report


CANARY = "PRIVATE_CANARY_'\\\"\u4e2d\u6587"


@pytest.mark.parametrize("field", ["port", "smux"])
def test_parser_diagnostics_do_not_echo_input_values(field):
    bad = {"name": "bad", "type": "vmess", "uuid": "u", "server": "s", "port": 443}
    bad[field] = CANARY if field != "smux" else {"max-connections": CANARY}
    result = get_parser("mihomo").parse_result({"proxies": [bad,
        {"name": "good", "type": "direct"}]})
    assert [node.name for node in result.nodes] == ["good"]
    assert result.issues[0].code == "parse.node"
    assert result.issues[0].field == "proxies[0]"
    assert "PRIVATE_CANARY" not in result.issues[0].message
    assert result.issues[0].message == (
        "port must be an integer or integer text" if field == "port"
        else "max-connections must be an integer"
    )


def test_recursive_port_diagnostic_keeps_sibling_without_password():
    parsed = get_parser("mihomo", source_kind="local").parse_result('''proxies:
  - &bad {name: bad, type: ss, server: s, password: PRIVATE_CANARY, port: *bad}
  - {name: good, type: direct}
''')
    assert [node.name for node in parsed.nodes] == ["good"]
    assert "PRIVATE_CANARY" not in parsed.issues[0].message


@pytest.mark.parametrize('family,field,value', [
    ('mihomo', 'type', '{password: PRIVATE_CANARY}'),
    ('mihomo', 'type', '[{password: PRIVATE_CANARY}]'),
    ('mihomo', 'type', '*bad'), ('mihomo', 'port', '*bad'),
    ('mihomo', 'name', '*bad'), ('mihomo', 'type', '123'),
    ('stash', 'type', '*bad'),
])
def test_diagnostic_metadata_cannot_stringify_private_containers(family, field, value):
    fields = {'name': 'bad', 'type': 'ss', 'server': 'example.test', 'port': '443',
              'cipher': 'aes-128-gcm', 'password': 'PRIVATE_CANARY'}
    fields[field] = value
    document = 'proxies:\n  - &bad\n' + ''.join(
        f'    {key}: {item}\n' for key, item in fields.items()
    ) + '  - {name: good, type: ss, server: example.test, port: 443, cipher: aes-128-gcm, password: p}\n'
    parsed = get_parser(family, source_kind='local').parse_result(document)
    assert [node.name for node in parsed.nodes] == ['good']
    issue = parsed.issues[0]
    assert (issue.code, issue.field, issue.stage) == ('parse.node', 'proxies[0]', 'parse')
    assert issue.protocol == (None if field == 'type' else 'ss')
    providers = ProviderLoaderService._finish_parse(
        parsed, ProviderConfig(name='source', provider_type=family, url='https://example.test/nodes'), 'synthetic-digest',
    )
    report = build_report(providers)
    assert report['issues'][0]['source'] == 'source'
    for output_format in ('json', 'text'):
        assert 'PRIVATE_CANARY' not in render_report(report, output_format)


@pytest.mark.parametrize("source_kind", ["remote", "unknown"])
def test_untrusted_clash_yaml_aliases_are_rejected_without_echoing_canary(source_kind):
    document = """proxies:
  - &node {name: example, type: socks5, server: example.test, port: 1080}
  - {<<: *node, password: PRIVATE_CANARY}
"""

    with pytest.raises(
        ValueError, match=r"YAML parse error \(ComposerError\); line=3;"
    ) as error:
        get_parser("mihomo", source_kind=source_kind).parse_result(document)
    assert "PRIVATE_CANARY" not in "".join(traceback.format_exception(error.value))


@pytest.mark.parametrize('command', [['check'], ['inspect', 'artifacts']])
def test_real_json_report_does_not_echo_type_alias(tmp_path, monkeypatch, capsys, command):
    (tmp_path / 'nodes.yaml').write_text('''proxies:
  - &bad {name: bad, type: *bad, server: example.test, port: 443, password: PRIVATE_CANARY}
  - {name: good, type: direct}
''')
    config = tmp_path / 'config.json'
    config.write_text(json.dumps({
        'provider': [{'name': 'source', 'type': 'mihomo', 'file': 'nodes.yaml'}],
        'artifact': [{'name': 'out.yaml', 'type': 'mihomo', 'providers': ['source']}],
    }))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, 'argv', ['subio', *command, str(config), '--format', 'json'])
    assert main() == 1
    captured = capsys.readouterr()
    report = json.loads(captured.out)
    assert report['issues'][0]['code'] == 'parse.node'
    assert report['issues'][0]['protocol'] is None
    assert 'PRIVATE_CANARY' not in captured.out + captured.err
    assert not (tmp_path / 'dist').exists()


@pytest.mark.parametrize("command", [["check"], ["inspect", "artifacts"]])
@pytest.mark.parametrize("output_format", ["json", "text"])
@pytest.mark.parametrize("output_file", [False, True])
def test_real_reports_redact_template_default_errors(tmp_path, monkeypatch, capsys,
                                                   command, output_format, output_file):
    (tmp_path / "nodes.yaml").write_text("proxies: [{name: good, type: direct}]")
    (tmp_path / "client.j2").write_text("{{ {}[params.secret] }}")
    config = tmp_path / "config.json"
    config.write_text(json.dumps({"provider": [{"name": "source", "type": "mihomo", "file": "nodes.yaml"}],
        "artifact": [{"name": "out.yaml", "type": "mihomo", "providers": ["source"],
                      "template": "client.j2", "params": {"secret": {"default": CANARY}}}]}))
    report = tmp_path / "report.txt"
    args = ["subio", *command, str(config), "--format", output_format]
    if output_file:
        args.extend(["--output", str(report)])
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", args)
    assert main() == 1
    captured = capsys.readouterr()
    text = report.read_text() if output_file else captured.out
    if output_format == "json":
        assert json.loads(text)["status"] == "error"
    assert "PRIVATE_CANARY" not in text + captured.out + captured.err
    assert "<redacted>" in text
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize("secret_kind", ["uploader", "global-age", "provider-age"])
@pytest.mark.parametrize("command", [["check"], ["inspect", "artifacts"]])
def test_reports_and_logs_share_known_secret_redaction(tmp_path, monkeypatch, capsys,
                                                      secret_kind, command):
    secret = CANARY if secret_kind == "uploader" else age.generate_x25519_keypair()[0]
    (tmp_path / "nodes.yaml").write_text("proxies: [{name: good, type: direct}]")
    (tmp_path / "client.j2").write_text("unused")
    data = {"provider": [{"name": "source", "type": "mihomo", "file": "nodes.yaml"}],
            "artifact": [{"name": "out.yaml", "type": "mihomo", "providers": ["source"],
                          "template": "client.j2"}]}
    if secret_kind == "uploader":
        data["uploader"] = [{"name": "gist", "type": "gist", "id": "synthetic", "token": secret}]
    elif secret_kind == "global-age":
        data["age_secret_key"] = secret
    else:
        data["provider"][0]["age_secret_key"] = secret
    config = tmp_path / "config.json"
    config.write_text(json.dumps(data))

    def fail(*args, **kwargs):
        detail = f"{secret!r} / {json.dumps(secret, ensure_ascii=True)}"
        logger.warning(detail)
        raise TemplateRenderError(detail)

    monkeypatch.setattr("subio_v2.workflow.template.TemplateRenderer.render_result", fail)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["subio", *command, str(config)])
    assert main() == 1
    output = capsys.readouterr()
    assert secret not in output.out + output.err
    assert "PRIVATE_CANARY" not in output.out + output.err
    assert "<redacted>" in output.out
    logger.info("LOGGER_RESTORED")
    assert "LOGGER_RESTORED" in capsys.readouterr().out


def test_integer_and_boolean_param_defaults_do_not_corrupt_report_digests(tmp_path, monkeypatch, capsys):
    (tmp_path / "nodes.yaml").write_text(
        "proxies:\n  - {name: n1, type: socks5, server: example.test, port: 1080}\n",
        encoding="utf-8",
    )
    config = tmp_path / "config.toml"
    config.write_text(
        """
[[provider]]
name = "p"
type = "mihomo"
file = "nodes.yaml"

[[artifact]]
name = "out.yaml"
type = "mihomo"
providers = ["p"]
[artifact.params.count]
type = "integer"
default = 1
[artifact.params.flag]
type = "boolean"
default = false
""",
        encoding="utf-8",
    )
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["subio", "check", str(config), "--format", "json"])
    assert main() == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "ok"
    assert "<redacted>" not in payload["artifacts"][0]["sha256"]
    assert len(payload["artifacts"][0]["sha256"]) == 64


def test_template_to_yaml_uses_safe_dump_and_dist_status_rejects_symlinks(tmp_path):
    from subio_v2.core.errors import ArtifactGenerationError, TemplateRenderError
    from subio_v2.workflow.report import _dist_status
    from subio_v2.workflow.template import TemplateRenderer

    (tmp_path / "t.j2").write_text("{{ obj | to_yaml }}", encoding="utf-8")
    renderer = TemplateRenderer(str(tmp_path))

    class CustomObj:
        pass

    with pytest.raises(TemplateRenderError):
        renderer.render_result("t.j2", {"obj": CustomObj()})

    outside = tmp_path / "outside.txt"
    outside.write_text("secret", encoding="utf-8")
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "link.yaml").symlink_to(outside)
    with pytest.raises(ArtifactGenerationError, match="symbolic link"):
        _dist_status(dist, "link.yaml", "0" * 64)


def test_structured_logger_methods_redact_secrets_and_keep_markup_literal():
    import io

    from rich.console import Console

    from subio_v2.infrastructure.logging import Logger

    stream = io.StringIO()
    log = Logger(timestamps=False)
    log.console = Console(file=stream, force_terminal=False, width=120, soft_wrap=True)
    secret = "top-secret-token"
    literal = "[bold red]node[/bold red]"
    with log.redacting([secret]):
        log.header(f"SubIO {literal}", f"path/{secret}.toml", badge="dry-run")
        log.section(f"Providers {literal}", 2)
        log.item("✓", "success", f"{literal}-{secret}", [("mihomo", "badge"), (secret, "dim")], label_width=24)
        log.tree_line("├─", "warn", "warning", f"{literal} {secret}", extra=f"({secret})")
        log.diff_file_line("╰─", "M", f"{literal}-{secret}.yml", 12, 3, name_width=24, add_width=3, del_width=2)
        log.summary(True, f"Finished {literal}", [(secret, "dim")])

    output = stream.getvalue()
    assert secret not in output
    assert "<redacted>" in output
    assert literal in output
