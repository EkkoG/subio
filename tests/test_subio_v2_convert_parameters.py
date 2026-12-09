from collections import Counter
import hashlib
import json
import re
import stat
import subprocess
import sys

import pytest
import toml
import yaml

from subio_v2 import main as main_mod
from subio_v2.adapters.catalog import get_emitter
from subio_v2.adapters.clash_family.parser import ClashParser
from subio_v2.core.errors import ArtifactGenerationError, ConfigError, UploadError
from subio_v2.core.parameters import MissingParameterError
from subio_v2.infrastructure import age
from subio_v2.infrastructure.logging import logger
from subio_v2.workflow.artifacts import ArtifactGenerationService
from subio_v2.workflow.config import ConfigLoader
from subio_v2.workflow.engine import WorkflowEngine
from subio_v2.workflow.providers import PreparedProvider, ProviderLoaderService
from subio_v2.workflow.publish import MANIFEST_NAME, build_manifest
from subio_v2.workflow.template import TemplateRenderer


CANARY = "SYNTHETIC-CLI-PRIVATE-CANARY"


def _fixture(tmp_path, family="mihomo", serialization="yaml", *, defaults=False):
    node = {
        "name": "{{ params.name }}", "type": "socks5", "server": "{{ params.host }}",
        "port": "{{ params.port }}", "username": "{{ params.username }}",
        "password": "{{ params.credential }}",
    }
    document = {"version": 2, "nodes": [node]} if family == "subio" else {"proxies": [node]}
    source = tmp_path / ("nodes." + serialization)
    if serialization == "toml":
        source.write_text(toml.dumps(document))
    elif serialization == "json5":
        source.write_text("// synthetic JSON5\n" + json.dumps(document))
    elif serialization == "json":
        source.write_text(json.dumps(document))
    else:
        source.write_text(yaml.safe_dump(document))
    (tmp_path / "client.j2").write_text(
        "proxies:\n{{ nodes.render() | indent(2, true) }}\nvalues: {{ params | tojson }}\n"
    )
    params = {
        "name": {"default": "route-" + CANARY},
        "host": {"default": "proxy.example.test"},
        "port": {"type": "integer", "default": 1080, "min": 1, "max": 65535},
        "username": {"default": "synthetic-user"},
        "enabled": {"type": "boolean", "default": False},
    }
    if defaults:
        params["credential"] = {"default": CANARY}
    data = {
        "provider": [{"name": "source", "type": family, "file": source.name, "parameterized": True}],
        "artifact": [{"name": "out.yaml", "type": "mihomo", "providers": ["source"],
                      "template": "client.j2", "params": params}],
    }
    path = tmp_path / "config.json"
    _save(path, data)
    return path, data


def _artifact_fixture(tmp_path):
    document = {"proxies": [
        {
            "name": "{{ params.label }}", "type": "socks5",
            "server": "example.test", "port": "{{ params.port }}",
            "password": "{{ params.credential }}",
        },
        {"name": "keep-static", "type": "socks5", "server": "example.test", "port": 1080},
    ]}
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))
    (tmp_path / "ordinary.yaml").write_text("proxies: [{name: ordinary, type: direct}]\n")
    (tmp_path / "client.j2").write_text(
        "proxies:\n{{ nodes.render() | indent(2, true) }}\nvalues: {{ params | tojson }}\n"
    )
    data = {
        "provider": [
            {"name": "source", "type": "mihomo", "file": "nodes.yaml",
             "parameterized": True, "filters": {"include": "^keep-"}},
            {"name": "ordinary", "type": "mihomo", "file": "ordinary.yaml"},
        ],
        "artifact": [
            {
                "name": name, "type": "mihomo", "providers": ["source", "ordinary"],
                "template": "client.j2",
                "params": {
                    "label": {"default": label},
                    "port": {"type": port_type, "default": port},
                    "credential": {"default": "synthetic-default"},
                },
            }
            for name, label, port_type, port in (
                ("first.yaml", "keep-first", "integer", 1081),
                ("second.yaml", "drop-second", "string", "1082"),
            )
        ],
    }
    return tmp_path / "config.json", data


def _save(path, data):
    path.write_text(json.dumps(data))


def _main(monkeypatch, path, *arguments):
    monkeypatch.chdir(path.parent)
    monkeypatch.setattr(sys, "argv", ["subio", "convert", str(path), *arguments])
    return main_mod.main()


# --- CLI convert parameters ---


@pytest.mark.parametrize("family,serialization", [("mihomo", "yaml"), ("subio", "toml")])
def test_actual_cli_keeps_literal_values_and_source_serializations(tmp_path, family, serialization):
    path, _ = _fixture(tmp_path, family, serialization)
    literal = ' leading = + %2B & \u96ea {{ 7 * 7 }} {{ params.host }} ' + CANARY
    result = subprocess.run(
        [sys.executable, "-m", "subio_v2.main", "convert", str(path), "--dry-run", "--write-manifest",
         "--param=name=" + literal, "--param", "credential=" + literal,
         "--param", "username=", "--param", "port=+1081", "--param", "enabled=true"],
        cwd=tmp_path, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 0, result.stderr
    assert CANARY not in result.stdout + result.stderr
    assert "out.yaml" in result.stdout and "Done in" in result.stdout
    assert "Traceback" not in result.stderr
    target = tmp_path / "dist" / "out.yaml"
    output = yaml.safe_load(target.read_text())
    assert output["proxies"][0]["name"] == output["proxies"][0]["password"] == literal
    assert output["values"]["name"] == output["values"]["credential"] == literal
    assert output["values"]["username"] == ""
    assert output["values"]["port"] == 1081 and output["values"]["enabled"] is True
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    manifest = (tmp_path / "dist" / MANIFEST_NAME).read_text()
    assert CANARY not in manifest and literal not in manifest
    source = json.loads(manifest)["artifacts"]["out.yaml"]["parameterized_providers"]["source"]
    assert source["parsed_nodes"] == source["selected_nodes"] == 1


def test_defaults_only_convert_loads_config_once_and_redacts_live_diagnostics(
    tmp_path, monkeypatch, capsys
):
    path, _ = _fixture(tmp_path, "clash-meta", defaults=True)
    calls = []
    load = ConfigLoader.load
    commit = WorkflowEngine._commit_artifacts

    def counted_load(config_path):
        config = load(config_path)
        calls.append(config)
        return config

    def constructor_diagnostic(config):
        assert config is calls[0]
        logger.warning("constructor " + CANARY)

    def run_diagnostic(engine, drafts):
        assert engine.config is calls[0]
        logger.info("run " + CANARY)
        return commit(engine, drafts)

    monkeypatch.setattr(ConfigLoader, "load", counted_load)
    monkeypatch.setattr("subio_v2.workflow.engine.warn_platform_replacements", constructor_diagnostic)
    monkeypatch.setattr(WorkflowEngine, "_commit_artifacts", run_diagnostic)
    assert _main(monkeypatch, path) == 0
    assert len(calls) == 1
    output = capsys.readouterr()
    assert CANARY not in output.out + output.err
    assert "constructor <redacted>" in output.out and "run <redacted>" in output.out
    assert "out.yaml" in output.out and "Done in" in output.out
    assert yaml.safe_load((tmp_path / "dist" / "out.yaml").read_text())["values"]["credential"] == CANARY
    logger.info("LOGGER-RESTORED")
    assert "LOGGER-RESTORED" in capsys.readouterr().out


def test_convert_prints_progress_before_failure_and_keeps_the_actual_reason(tmp_path, monkeypatch, capsys):
    path, _ = _fixture(tmp_path, defaults=True)

    def fail(engine, drafts):
        progress = capsys.readouterr().out
        assert "subio convert" in progress and "out.yaml" in progress
        assert CANARY not in progress
        logger.error("Publishing out.yaml failed: permission denied; credential=" + CANARY)
        raise PermissionError(13, "Permission denied", CANARY)

    monkeypatch.setattr(WorkflowEngine, "_commit_artifacts", fail)
    assert _main(monkeypatch, path) == 1
    output = capsys.readouterr()
    assert "Publishing out.yaml failed: permission denied" in output.out
    assert "PermissionError" in output.out and "Permission denied" in output.out
    assert CANARY not in output.out + output.err
    assert "Conversion failed: io_error" not in output.out
    assert not (tmp_path / "dist").exists()
    logger.error("after run " + CANARY)
    assert CANARY in capsys.readouterr().out


@pytest.mark.parametrize("parameterized", [False, True])
def test_undeclared_strings_and_empty_values_work_for_both_source_modes(
    tmp_path, monkeypatch, capsys, parameterized
):
    path, data = _fixture(tmp_path)
    data["provider"][0]["parameterized"] = parameterized
    data["artifact"][0]["params"] = {}
    document = yaml.safe_load((tmp_path / "nodes.yaml").read_text())
    document["proxies"][0]["port"] = 1080
    if not parameterized:
        document = {"proxies": [{"name": "ordinary", "type": "direct"}]}
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))
    _save(path, data)
    assert _main(
        monkeypatch, path, "--param", "name=" + CANARY, "--param", "host=example.test",
        "--param", "username=", "--param", "credential=", "--param", "unused= %2B+&= ",
    ) == 0
    output = yaml.safe_load((tmp_path / "dist" / "out.yaml").read_text())
    assert output["values"] == {
        "name": CANARY, "host": "example.test", "username": "", "credential": "", "unused": " %2B+&= "
    }
    if parameterized:
        assert output["proxies"][0]["name"] == CANARY
    captured = capsys.readouterr()
    assert CANARY not in captured.out + captured.err
    assert "out.yaml" in captured.out and "Artifacts (1)" in captured.out


@pytest.mark.parametrize("arguments,reason", [
    (["--param", CANARY], "must use NAME=VALUE"),
    (["--param", "port=" + CANARY], "signed decimal syntax"),
    ([argument for i in range(33) for argument in ("--param", f"p{i}=" + CANARY)], "Too many rendering parameter fields"),
])
def test_cli_rejects_invalid_parameters_safely(tmp_path, monkeypatch, capsys, arguments, reason):
    path, _ = _fixture(tmp_path)
    assert _main(monkeypatch, path, *arguments) == 1
    output = capsys.readouterr()
    assert CANARY not in output.out + output.err and "Traceback" not in output.err
    assert reason in output.out
    assert not (tmp_path / "dist").exists()
    logger.info("LOGGER-RESTORED")
    assert "LOGGER-RESTORED" in capsys.readouterr().out


@pytest.mark.parametrize("arguments", [
    ["--param", "token=" + CANARY],
    ["--param", CANARY],
    ["--param", "same=" + CANARY, "--param", "same=duplicate"],
    [argument for i in range(33) for argument in ("--param", f"p{i}=" + CANARY)],
])
def test_parameter_validation_is_not_skipped_without_artifacts(tmp_path, monkeypatch, capsys, arguments):
    path = tmp_path / "config.json"
    path.write_text("{}")
    assert _main(monkeypatch, path, *arguments) == 1
    assert CANARY not in capsys.readouterr().out


@pytest.mark.parametrize("arguments", [
    ["--param"], ["--param", "--unknown=" + CANARY],
    ["--param", "credential=" + CANARY, "trailing-" + CANARY],
    ["--param=credential=" + CANARY, "--unknown=" + CANARY],
    ["--param=credential=" + CANARY, "--unexpected", CANARY],
    ["--unknown=" + CANARY],
])
def test_cli_convert_errors_never_echo_values(tmp_path, arguments):
    path, _ = _fixture(tmp_path)
    result = subprocess.run(
        [sys.executable, "-m", "subio_v2.main", "convert", str(path), *arguments],
        cwd=tmp_path, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 2
    assert CANARY not in result.stdout + result.stderr
    if arguments[0] == "--param" and (
        len(arguments) == 1 or arguments[1].startswith("--")
    ):
        reason = "Option '--param' requires an argument"
    elif any(argument.startswith(("--unknown", "--unexpected")) for argument in arguments):
        reason = "No such option"
    else:
        reason = "Got unexpected extra argument"
    assert reason in result.stderr and "Traceback" not in result.stderr
    assert not (tmp_path / "dist").exists()


def test_explicit_parameters_hide_config_load_failure(tmp_path, monkeypatch, capsys):
    path = tmp_path / "config.json"
    path.write_text('{"invalid ' + CANARY)
    assert _main(monkeypatch, path, "--param", "credential=" + CANARY) == 1
    output = capsys.readouterr()
    assert CANARY not in output.out + output.err
    assert "Config syntax error (JSONDecodeError): Unterminated string" in " ".join(output.out.split())


@pytest.mark.parametrize("explicit", [False, True])
def test_malformed_yaml_defaults_fail_safely_before_engine(
    tmp_path, monkeypatch, capsys, explicit
):
    path = tmp_path / "config.yaml"
    path.write_text(
        "provider: [{name: source, type: mihomo, file: nodes.yaml, parameterized: true}]\n"
        "artifact:\n"
        "  - name: out.yaml\n"
        "    type: mihomo\n"
        "    providers: [source]\n"
        "    params:\n"
        "      credential:\n"
        '        default: "' + CANARY
    )

    def denied(*args, **kwargs):
        pytest.fail("Malformed config reached engine or publication")

    monkeypatch.setattr(main_mod, "WorkflowEngine", denied)
    for target in ("queue_upload_requests", "apply_manifest"):
        monkeypatch.setattr("subio_v2.workflow.engine." + target, denied)
    arguments = ("--param", "unused=" + CANARY) if explicit else ()
    assert _main(monkeypatch, path, *arguments) == 1
    captured = capsys.readouterr()
    assert CANARY not in captured.out + captured.err
    assert "Config syntax error (ScannerError): found unexpected end of stream" in " ".join(captured.out.split())
    assert "line=8" in captured.out
    assert re.search(r"column=[1-9][0-9]*", captured.out)
    assert "Traceback" not in captured.out + captured.err
    assert "default:" not in captured.out + captured.err
    assert not (tmp_path / "dist").exists()
    logger.info("LOGGER-RESTORED")
    assert "LOGGER-RESTORED" in capsys.readouterr().out


@pytest.mark.parametrize("extension,source,diagnostic", [
    ("yaml", 'credential: "' + CANARY + '\\q"', "ScannerError): found unknown escape character"),
    ("toml", 'credential = "' + CANARY + '\\q"', "TomlDecodeError): Reserved escape sequence used"),
    ("json", '{"credential": "' + CANARY + '\\q"}', r"JSONDecodeError): Invalid \escape"),
    ("json5", '{"credential": ' + CANARY + '}', "ValueError)"),
    ("yaml", "credential: !" + CANARY + " value", "ConstructorError); line=1"),
    ("yaml", "credential: *" + CANARY, "ComposerError); line=1"),
    ("toml", "credential = 1\n[" + CANARY + "]\n[" + CANARY + "]", "TomlDecodeError); line=3"),
])
def test_actual_cli_parse_errors_never_print_config_source(tmp_path, extension, source, diagnostic):
    path = tmp_path / ("config." + extension)
    path.write_text(source)
    result = subprocess.run(
        [sys.executable, "-m", "subio_v2.main", "convert", str(path)],
        cwd=tmp_path, capture_output=True, text=True, timeout=10,
    )
    assert result.returncode == 1
    assert CANARY not in result.stdout + result.stderr
    assert "Config syntax error (" + diagnostic in " ".join(result.stdout.split())
    assert "credential:" not in result.stdout + result.stderr
    if extension == "yaml" and "\\q" in source:
        column = source.index("\\q") + 2
        assert "line=1" in result.stdout
        assert f"column={column}" in result.stdout
    assert "Traceback" not in result.stdout + result.stderr
    assert not (tmp_path / "dist").exists()


def test_valid_yaml_default_with_literal_escape_still_generates(tmp_path, monkeypatch, capsys):
    path, data = _fixture(tmp_path, defaults=True)
    data["artifact"][0]["params"]["credential"]["default"] = CANARY + "\\q"
    path = path.with_suffix(".yaml")
    path.write_text(yaml.safe_dump(data))
    assert _main(monkeypatch, path) == 0
    output = yaml.safe_load((tmp_path / "dist" / "out.yaml").read_text())
    assert output["proxies"][0]["password"] == output["values"]["credential"] == CANARY + "\\q"
    captured = capsys.readouterr()
    assert CANARY not in captured.out + captured.err
    assert "Done in" in captured.out


def test_missing_final_template_parameter_is_safe_and_blocks_publication(tmp_path, monkeypatch, capsys):
    path, _ = _fixture(tmp_path, defaults=True)
    (tmp_path / "client.j2").write_text("{{ params.absent | default('fallback') }}")
    assert _main(monkeypatch, path) == 1
    captured = capsys.readouterr()
    assert "Error rendering template 'client.j2': Missing rendering parameter" in " ".join(captured.out.split())
    assert CANARY not in captured.out + captured.err
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize("command", [["check"], ["inspect", "providers"], ["inspect", "artifacts"]])
def test_diagnostic_commands_do_not_accept_param(tmp_path, monkeypatch, capsys, command):
    path, _ = _fixture(tmp_path, defaults=True)
    monkeypatch.setattr(sys, "argv", ["subio", *command, str(path), "--param", "name=synthetic"])
    with pytest.raises(SystemExit) as caught:
        main_mod.main()
    assert caught.value.code == 2
    assert "No such option '--param'" in capsys.readouterr().err
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize("stage,error_type", [
    ("emitter", "ArtifactGenerationError"), ("template", "TemplateRenderError"),
    ("publisher", "OSError"), ("upload", "UploadError"),
])
def test_downstream_failures_hide_values_and_restore_logger(
    tmp_path, monkeypatch, capsys, stage, error_type
):
    path, data = _fixture(tmp_path)

    def fail(*args, **kwargs):
        logger.error(CANARY)
        raise OSError(CANARY)

    if stage == "emitter":
        emitter = get_emitter("mihomo")
        monkeypatch.setattr(emitter, "emit_result", fail)
        monkeypatch.setattr("subio_v2.workflow.artifacts.get_emitter", lambda _: emitter)
    elif stage == "template":
        register = TemplateRenderer._register_base_filters

        def add_filter(renderer):
            register(renderer)
            renderer.env.filters["fail"] = fail

        monkeypatch.setattr(TemplateRenderer, "_register_base_filters", add_filter)
        (tmp_path / "client.j2").write_text("{{ params.credential | fail }}")
    elif stage == "publisher":
        monkeypatch.setattr("subio_v2.workflow.publish.ArtifactPublisher.commit", fail)
    else:
        data["uploader"] = [{"name": "gist", "type": "gist", "id": "synthetic", "token": "synthetic"}]
        data["artifact"][0]["upload"] = [{"to": "gist"}]
        _save(path, data)

        def fail_upload(*args, **kwargs):
            logger.warning(CANARY)
            raise UploadError(CANARY)

        monkeypatch.setattr("subio_v2.workflow.uploader.GistBatchUploader._upload_batch", fail_upload)
    assert _main(monkeypatch, path, "--param", "credential=" + CANARY) == 1
    output = capsys.readouterr()
    assert CANARY not in output.out + output.err and "Traceback" not in output.err
    assert error_type in output.out and "<redacted>" in output.out
    logger.info("LOGGER-RESTORED")
    assert "LOGGER-RESTORED" in capsys.readouterr().out


@pytest.mark.parametrize("allow_errors", [False, True])
def test_parameterized_parse_issues_print_details_and_preserve_existing_policy(
    tmp_path, monkeypatch, capsys, allow_errors
):
    path, data = _fixture(tmp_path, defaults=True)
    data["artifact"][0]["params"]["port"] = {"type": "string"}
    data["artifact"][0].update(allow_conversion_errors=allow_errors, allow_empty=True)
    _save(path, data)
    assert _main(monkeypatch, path, "--param", "port=" + CANARY) == (0 if allow_errors else 1)
    output = capsys.readouterr()
    assert CANARY not in output.out + output.err
    assert "port must be an integer or integer text" in " ".join(output.out.split())
    if allow_errors:
        assert "1 error (ignored)" in output.out
        assert yaml.safe_load((tmp_path / "dist" / "out.yaml").read_text())["proxies"] == []
    else:
        assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize("target,template", [
    ("surge", "{{ proxies }}"),
    ("sing-box", '{"outbounds":{{ nodes.outbounds() }},"values":{{ params | tojson }}}'),
])
def test_convert_parameters_use_existing_output_formats(tmp_path, monkeypatch, capsys, target, template):
    path, data = _fixture(tmp_path, defaults=True)
    data["artifact"][0].update(type=target)
    (tmp_path / "client.j2").write_text(template)
    _save(path, data)
    assert _main(monkeypatch, path, "--dry-run") == 0
    content = (tmp_path / "dist" / "out.yaml").read_text()
    if target == "sing-box":
        output = json.loads(content)
        assert output["outbounds"][0]["password"] == output["values"]["credential"] == CANARY
    else:
        assert CANARY in content and "socks5" in content
    assert CANARY not in capsys.readouterr().out


# --- Artifact-scoped parameter binding & publication ---


@pytest.mark.parametrize("override", [False, True])
def test_artifacts_bind_independent_typed_defaults_once_prepared_with_safe_provenance(
    tmp_path, monkeypatch, override
):
    path, data = _artifact_fixture(tmp_path)
    _save(path, data)
    calls = Counter()
    fetch = ProviderLoaderService._fetch_content
    decode = ProviderLoaderService._decode_content
    decode_source = ClashParser.decode_source
    bind = PreparedProvider.bind
    render = TemplateRenderer.render_result
    bound_parameters = []
    template_parameters = []

    def counted_fetch(service, config, loader):
        calls[("fetch", config.name)] += 1
        return fetch(service, config, loader)

    def counted_decode(service, content, config):
        calls[("decode", config.name)] += 1
        return decode(service, content, config)

    def counted_source(content, **kwargs):
        calls[("source", "parameterized" if "params." in content else "ordinary")] += 1
        return decode_source(content, **kwargs)

    def capture_bind(prepared, parameters):
        bound_parameters.append(parameters)
        with pytest.raises(TypeError):
            parameters["credential"] = "changed"
        return bind(prepared, parameters)

    def capture_render(renderer, template, context, *args):
        template_parameters.append(context["params"])
        return render(renderer, template, context, *args)

    monkeypatch.setattr(ProviderLoaderService, "_fetch_content", counted_fetch)
    monkeypatch.setattr(ProviderLoaderService, "_decode_content", counted_decode)
    monkeypatch.setattr(ClashParser, "decode_source", staticmethod(counted_source))
    monkeypatch.setattr(PreparedProvider, "bind", capture_bind)
    monkeypatch.setattr(TemplateRenderer, "render_result", capture_render)
    credential = "literal {{ 7 * 7 }} & + = PRIVATE-PARAMETER-CANARY"
    pairs = (("port", "1083"), ("credential", credential)) if override else ()
    result = WorkflowEngine(str(path), parameter_pairs=pairs).prepare()

    assert calls == Counter({
        ("fetch", "source"): 1, ("fetch", "ordinary"): 1,
        ("decode", "source"): 1, ("decode", "ordinary"): 1,
        ("source", "parameterized"): 1, ("source", "ordinary"): 1,
    })
    assert len(bound_parameters) == 2
    assert all(bound is template for bound, template in zip(bound_parameters, template_parameters))
    assert bound_parameters[0] is not bound_parameters[1]
    outputs = [yaml.safe_load(draft.content) for draft in result.artifact_result.drafts]
    first, second = outputs
    assert [node["name"] for node in first["proxies"]] == ["keep-first", "keep-static", "ordinary"]
    assert [node["name"] for node in second["proxies"]] == ["keep-static", "ordinary"]
    assert first["values"]["port"] == (1083 if override else 1081)
    assert second["values"]["port"] == ("1083" if override else "1082")
    assert first["proxies"][0]["port"] == first["values"]["port"]
    assert first["proxies"][0]["password"] == (
        credential if override else "synthetic-default"
    )
    assert set(result.provider_result.providers) == {"ordinary"}
    assert set(result.provider_result.summaries) == {"ordinary"}
    assert result.provider_result.summaries["ordinary"].parsed_nodes == 1
    summaries = result.artifact_result.summaries
    assert [summary.input_nodes for summary in summaries] == [3, 2]
    assert [summary.parameterized_providers[0].selected_nodes for summary in summaries] == [2, 1]
    manifest = build_manifest(str(path), summaries, result.provider_result.summaries)
    digest = hashlib.sha256((tmp_path / "nodes.yaml").read_bytes()).hexdigest()
    for name, selected in (("first.yaml", 2), ("second.yaml", 1)):
        assert manifest["artifacts"][name]["parameterized_providers"] == {
            "source": {"content_sha256": digest, "parsed_nodes": 2, "selected_nodes": selected}
        }
    assert set(manifest["providers"]) == {"ordinary"}
    serialized = json.dumps(manifest)
    for private in (credential, "synthetic-default", "keep-first", "drop-second", "params", "password"):
        assert private not in serialized
    assert not (tmp_path / "dist").exists()


def test_late_missing_binding_prevents_all_publication_and_cleanup(tmp_path, monkeypatch):
    path, data = _artifact_fixture(tmp_path)
    data["artifact"][1]["params"].pop("credential")
    data["uploader"] = [{"name": "gist", "type": "gist", "id": "unused"}]
    for artifact in data["artifact"]:
        artifact["upload"] = [{"to": "gist"}]
    _save(path, data)
    monkeypatch.chdir(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "old.yaml").write_text("previous artifact")
    manifest = '{"version": 1, "artifacts": {"old.yaml": {}}}'
    (dist / MANIFEST_NAME).write_text(manifest)
    staged = []
    stage = ArtifactGenerationService._stage

    def capture_stage(service, filename, *args):
        staged.append(filename)
        return stage(service, filename, *args)

    def denied(*args, **kwargs):
        pytest.fail("Late binding failure reached publication")

    monkeypatch.setattr(ArtifactGenerationService, "_stage", capture_stage)
    for target in ("queue_upload_requests", "apply_manifest"):
        monkeypatch.setattr("subio_v2.workflow.engine." + target, denied)
    monkeypatch.setattr("subio_v2.workflow.publish.ArtifactPublisher.commit", denied)
    monkeypatch.setattr("subio_v2.workflow.uploader.GistBatchUploader.flush", denied)
    engine = WorkflowEngine(str(path), clean_dist=True, parameter_pairs=())
    with pytest.raises(MissingParameterError, match="Missing rendering parameter"):
        engine.run()
    assert staged == ["first.yaml"]
    assert engine.batch_uploader.pending_uploads() == []
    assert (dist / "old.yaml").read_text() == "previous artifact"
    assert (dist / MANIFEST_NAME).read_text() == manifest
    assert {item.name for item in dist.iterdir()} == {"old.yaml", MANIFEST_NAME}


@pytest.mark.parametrize("dry_run", [False, True])
def test_success_publishes_all_drafts_manifest_and_only_configured_uploads(
    tmp_path, monkeypatch, dry_run
):
    path, data = _artifact_fixture(tmp_path)
    data["uploader"] = [
        {"name": "gist", "type": "gist", "id": "synthetic", "token": "synthetic"}
    ]
    for artifact in data["artifact"]:
        artifact["upload"] = [{"to": "gist"}]
    _save(path, data)
    monkeypatch.chdir(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    (dist / "old.yaml").write_text("old")
    (dist / "manual.txt").write_text("manual")
    (dist / MANIFEST_NAME).write_text('{"version": 1, "artifacts": {"old.yaml": {}}}')
    engine = WorkflowEngine(str(path), dry_run=dry_run, clean_dist=True, parameter_pairs=())
    staged = []
    uploaded = []
    stage = ArtifactGenerationService._stage
    add = engine.batch_uploader.add

    def capture_stage(service, filename, *args):
        staged.append(filename)
        return stage(service, filename, *args)

    def capture_add(*args):
        assert staged == ["first.yaml", "second.yaml"]
        return add(*args)

    monkeypatch.setattr(ArtifactGenerationService, "_stage", capture_stage)
    monkeypatch.setattr(engine.batch_uploader, "add", capture_add)
    monkeypatch.setattr(
        engine.batch_uploader, "_upload_batch",
        lambda gist, token, files, clean, **_: uploaded.append(dict(files)),
    )
    result = engine.run()
    assert result.generated == ["first.yaml", "second.yaml"]
    assert result.uploaded == ([] if dry_run else ["synthetic:first.yaml", "synthetic:second.yaml"])
    assert len(uploaded) == (0 if dry_run else 1)
    manifest = json.loads((dist / MANIFEST_NAME).read_text())
    for filename, selected in (("first.yaml", 2), ("second.yaml", 1)):
        content = (dist / filename).read_text()
        assert yaml.safe_load(content)["values"]["credential"] == "synthetic-default"
        assert manifest["artifacts"][filename]["parameterized_providers"]["source"]["selected_nodes"] == selected
        if not dry_run:
            assert uploaded[0][filename] == content
    assert not (dist / "old.yaml").exists()
    assert (dist / "manual.txt").read_text() == "manual"
    assert engine.batch_uploader.pending_uploads() == []


def test_explicit_context_preserves_ordinary_outputs_and_manifest_shape(tmp_path):
    path, data = _artifact_fixture(tmp_path)
    data["provider"] = data["provider"][1:]
    data["artifact"] = [data["artifact"][0]]
    data["artifact"][0]["providers"] = ["ordinary"]
    _save(path, data)
    ordinary = WorkflowEngine(str(path)).prepare()
    contextual = WorkflowEngine(str(path), parameter_pairs=()).prepare()
    assert ordinary == contextual
    manifest = build_manifest(str(path), contextual.artifact_result.summaries)
    assert "parameterized_providers" not in manifest["artifacts"]["first.yaml"]


def test_unscoped_engine_rejects_parameterized_sources_before_input_io(tmp_path, monkeypatch):
    path, data = _artifact_fixture(tmp_path)
    _save(path, data)
    (tmp_path / "snippet").mkdir()

    def denied(*args, **kwargs):
        pytest.fail("Unscoped diagnostics reached input I/O")

    for target in ("load_snippets", "load_rulesets", "RunRemoteLoader"):
        monkeypatch.setattr("subio_v2.workflow.engine." + target, denied)
    monkeypatch.setattr(ProviderLoaderService, "_fetch_content", denied)
    with pytest.raises(ConfigError, match="scoped rendering"):
        WorkflowEngine(str(path))


def test_native_bindings_keep_batch_users_selector_and_age_path(tmp_path):
    path, data = _artifact_fixture(tmp_path)
    node = {
        "name": "keep-user", "type": "socks5", "server": "example.test", "port": 1080,
        "users": {
            "alice": {"password": "alice-{{ params.credential }}"},
            "bob": {"password": "bob-{{ params.credential }}"},
        },
    }
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump({"version": 2, "nodes": [node]}))
    data["provider"][0].update(type="subio")
    secret, public = age.generate_x25519_keypair()
    data["artifact"] = [data["artifact"][0]]
    data["artifact"][0].update(
        name="{user}.yaml", users=["alice", "bob"], selector="selected", age_public_key=public
    )
    data["selectors"] = {"selected": {"name_regex": "^keep-"}}
    _save(path, data)
    result = WorkflowEngine(str(path), parameter_pairs=(("credential", "bound-value"),)).prepare()
    for user, draft, summary in zip(("alice", "bob"), result.artifact_result.drafts, result.artifact_result.summaries):
        assert draft.filename == f"{user}.yaml"
        assert age.is_age_encrypted(draft.content)
        output = yaml.safe_load(age.decrypt_bytes(draft.content.encode(), secret))
        assert len(output["proxies"]) == 1
        assert output["proxies"][0]["password"] == f"{user}-bound-value"
        assert output["values"]["credential"] == "bound-value"
        assert summary.user == user
        assert summary.parameterized_providers[0].selected_nodes == 1


@pytest.mark.parametrize("allow_errors", [False, True])
def test_bound_provider_parse_errors_keep_conversion_gate_and_actual_counts(
    tmp_path, allow_errors
):
    path, data = _artifact_fixture(tmp_path)
    data["artifact"] = [data["artifact"][1]]
    data["artifact"][0]["allow_conversion_errors"] = allow_errors
    _save(path, data)
    engine = WorkflowEngine(str(path), parameter_pairs=(("port", "invalid"),))
    if not allow_errors:
        with pytest.raises(ArtifactGenerationError, match="conversion error"):
            engine.prepare()
    else:
        result = engine.prepare().artifact_result
        assert result.summaries[0].parameterized_providers[0].parsed_nodes == 1
        assert result.summaries[0].parameterized_providers[0].selected_nodes == 1
        assert "parse.node" in result.summaries[0].issue_codes
        assert all(issue.artifact == "second.yaml" for issue in result.issues)
