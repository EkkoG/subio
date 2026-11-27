import json
import sys
from types import MappingProxyType

import pytest
import yaml

from subio_v2.core.errors import ArtifactGenerationError, TemplateRenderError
from subio_v2.core.parameters import MissingParameterError
from subio_v2.adapters.catalog import get_parser
from subio_v2.infrastructure.remote import RunRemoteLoader
from subio_v2.main import main
from subio_v2.workflow.config import ConfigLoader
from subio_v2.workflow.engine import WorkflowEngine
from subio_v2.workflow.parameters import normalize_parameters
from subio_v2.workflow.template import TemplateRenderer
from subio_v2.workflow.rendering import prepare_resources


def _fixture(tmp_path, *, native=False, parameterized=True):
    node = {
        "name": "{{ params.name }}",
        "type": "socks5",
        "server": "{{ params.host }}",
        "port": "{{ params.port }}",
        "password": "{{ params.credential }}",
    }
    if not parameterized:
        node = {
            "name": "static",
            "type": "socks5",
            "server": "example.test",
            "port": 1080,
        }
    document = {"version": 2, "nodes": [node]} if native else {"proxies": [node]}
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))
    (tmp_path / "client.j2").write_text(
        "proxies:\n{{ nodes.render() | indent(2, true) }}\nvalues: {{ params | tojson }}\n"
    )
    params = {
        "name": {"type": "string", "default": "route-a"},
        "host": {"type": "string", "default": "example.test"},
        "port": {"type": "integer", "default": 80, "min": 1, "max": 100},
        "credential": {"type": "string", "default": "synthetic"},
    }
    data = {
        "provider": [
            {
                "name": "source",
                "type": "subio" if native else "mihomo",
                "file": "nodes.yaml",
                "parameterized": parameterized,
            }
        ],
        "artifact": [
            {
                "name": "out.yaml",
                "type": "mihomo",
                "providers": ["source"],
                "template": "client.j2",
                "params": params,
            }
        ],
    }
    path = tmp_path / "config.json"
    return path, data


def _snapshot(path, data):
    path.write_text(json.dumps(data))
    return ConfigLoader.load(str(path))


def _render(path, config, file_name="out.yaml", pairs=()):
    artifact = next(
        item for item in config.artifacts
        if any(name == file_name for name, _ in item.output_names())
    )
    parameters = normalize_parameters(artifact.params, pairs)
    return prepare_resources(str(path), config).candidates[file_name].render(file_name, parameters)


@pytest.mark.parametrize("native", [False, True])
def test_selected_render_uses_snapshot_and_only_referenced_providers(
    tmp_path, monkeypatch, native
):
    path, data = _fixture(tmp_path, native=native)
    data["provider"].append(
        {"name": "unrelated", "type": "mihomo", "file": "missing.yaml"}
    )
    data["artifact"].append(
        {
            "name": "unrelated.yaml",
            "type": "mihomo",
            "providers": ["unrelated"],
            "template": "missing.j2",
        }
    )
    data["filters"] = {"include": "route-a"}
    data["selectors"] = {"chosen": {"name_regex": "route-a", "limit": 1}}
    data["artifact"][0]["selector"] = "chosen"
    config = _snapshot(path, data)
    path.write_text("invalid new config is not the startup snapshot")
    monkeypatch.setattr(
        ConfigLoader, "load", lambda *_: pytest.fail("Snapshot was reread")
    )
    result = _render(
        path, config, pairs=[("credential", "literal {{ 7 * 7 }} & + = #")]
    )
    assert list(result.provider_result.providers) == ["source"]
    assert len(result.artifact_result.drafts) == 1
    output = yaml.safe_load(result.artifact_result.drafts[0].content)
    assert output["proxies"][0]["port"] == 80
    assert output["proxies"][0]["password"] == "literal {{ 7 * 7 }} & + = #"
    assert output["values"]["credential"] == output["proxies"][0]["password"]
    assert len(config.providers) == len(config.artifacts) == 2


@pytest.mark.parametrize(
    "arguments",
    [["check"], ["inspect", "providers"], ["inspect", "artifacts"]],
)
def test_diagnostic_cli_rejects_parameterized_sources_before_any_input_io(
    tmp_path, monkeypatch, capsys, arguments
):
    path, data = _fixture(tmp_path)
    _snapshot(path, data)
    (tmp_path / "snippet").mkdir()
    (tmp_path / "snippet" / "bad").write_text("would fail if loaded")

    def denied(*args, **kwargs):
        pytest.fail("Input I/O occurred before static rejection")

    for target in ("load_snippets", "load_rulesets", "RunRemoteLoader"):
        monkeypatch.setattr("subio_v2.workflow.engine." + target, denied)
    monkeypatch.setattr(
        "subio_v2.workflow.providers.ProviderLoaderService._fetch_content", denied
    )
    monkeypatch.setattr(sys, "argv", ["subio", *arguments, str(path)])
    assert main() == 1
    assert "scoped rendering" in capsys.readouterr().out


def test_static_template_defaults_work_and_missing_values_block_publication(
    tmp_path, monkeypatch
):
    path, data = _fixture(tmp_path, parameterized=False)
    config = _snapshot(path, data)
    output = WorkflowEngine(str(path)).prepare().artifact_result.drafts[0].content
    assert yaml.safe_load(output)["values"]["port"] == 80
    assert config.artifacts[0].params["port"].default == 80
    data["artifact"][0]["params"].pop("credential")
    _snapshot(path, data)
    (tmp_path / "client.j2").write_text('credential: {{ params.credential | tojson }}')
    monkeypatch.setattr(
        "subio_v2.workflow.publication.ArtifactPublisher.commit",
        lambda *_: pytest.fail("Published"),
    )
    monkeypatch.setattr(
        "subio_v2.workflow.engine.queue_upload_requests",
        lambda *_: pytest.fail("Queued uploads"),
    )
    with pytest.raises(TemplateRenderError, match=r"Error rendering template 'client.j2': Missing rendering parameter"):
        WorkflowEngine(str(path)).run()
    assert not (tmp_path / "dist").exists()


def test_params_namespace_is_nested_immutable_and_always_present(
    tmp_path, monkeypatch
):
    path, data = _fixture(tmp_path, parameterized=False)
    data["artifact"][0]["params"].update(
        {
            "self": {"type": "string", "default": "self-value"},
            "items": {"type": "string", "default": "items-value"},
        }
    )
    (tmp_path / "client.j2").write_text(
        '{{ params["self"] }}|{{ params["items"] }}|{{ credential is undefined }}'
    )
    config = _snapshot(path, data)
    runtime = dict(normalize_parameters(config.artifacts[0].params, ()))
    prepared = prepare_resources(str(path), config).candidates["out.yaml"]
    render_result = TemplateRenderer.render_result
    contexts = []

    def capture(renderer, template, context, *args):
        contexts.append(context)
        with pytest.raises(TypeError):
            context["params"]["credential"] = "changed"
        runtime["self"] = "changed after render started"
        return render_result(renderer, template, context, *args)

    monkeypatch.setattr(TemplateRenderer, "render_result", capture)
    assert prepared.render("out.yaml", runtime).artifact_result.drafts[0].content == "self-value|items-value|True"
    assert "self" not in contexts[0] and "credential" not in contexts[0]
    monkeypatch.setattr(TemplateRenderer, "render_result", render_result)
    data["artifact"][0].pop("params")
    _snapshot(path, data)
    (tmp_path / "client.j2").write_text("{{ params is undefined }}")
    assert (
        WorkflowEngine(str(path)).prepare().artifact_result.drafts[0].content == "False"
    )


def test_immutable_params_use_yaml_and_builtin_json_serialization_policies(tmp_path):
    (tmp_path / "json.j2").write_text("{{ params | tojson(indent=2) }}")
    (tmp_path / "yaml.j2").write_text("{{ params | to_yaml }}")
    renderer = TemplateRenderer(str(tmp_path))
    parameters = MappingProxyType(
        {"text": "\"'&<> {{ 7 * 7 }}", "port": 1080, "tls": True}
    )
    calls = []

    def dumps(value, **kwargs):
        calls.append((value, kwargs))
        return json.dumps(value, **kwargs)

    renderer.env.policies["json.dumps_function"] = dumps
    renderer.env.policies["json.dumps_kwargs"] = {"sort_keys": False}
    output = renderer.render("json.j2", {"params": parameters})
    assert json.loads(output) == dict(parameters)
    assert "\\u003c" in output and "\\u0026" in output
    assert calls == [(dict(parameters), {"sort_keys": False, "indent": 2})]
    assert yaml.safe_load(renderer.render("yaml.j2", {"params": parameters})) == dict(
        parameters
    )


@pytest.mark.parametrize("expression", [
    "params.missing", 'params["missing"]', 'params["items"]',
    'params.missing | tojson', 'params.missing | default("fallback")',
    "params.missing is defined", "params.token",
])
def test_missing_params_fail_on_direct_template_access_before_filters(tmp_path, expression):
    (tmp_path / "client.j2").write_text("{{ " + expression + " }}")
    renderer = TemplateRenderer(str(tmp_path))
    with pytest.raises(TemplateRenderError) as error:
        renderer.render("client.j2", {"params": {}})
    assert isinstance(error.value.__cause__, MissingParameterError)


def test_ruleset_callable_params_collision_fails_without_shadowing(tmp_path):
    path, data = _fixture(tmp_path, parameterized=False)
    (tmp_path / "snippet").mkdir()
    (tmp_path / "snippet" / "params").write_text("policy\nDOMAIN,example.test")
    config = _snapshot(path, data)
    with pytest.raises(TemplateRenderError, match="conflicts.*params"):
        _render(path, config)


@pytest.mark.parametrize("failure", ["parse", "emit", "ruleset"])
@pytest.mark.parametrize("global_allow,artifact_allow", [(False, False), (True, False), (False, True)])
def test_scoped_conversion_errors_follow_static_policy(
    tmp_path, monkeypatch, failure, global_allow, artifact_allow
):
    path, data = _fixture(tmp_path, parameterized=False)
    data["allow_conversion_errors"] = global_allow
    data["artifact"][0]["allow_conversion_errors"] = artifact_allow
    document = yaml.safe_load((tmp_path / "nodes.yaml").read_text())
    if failure == "parse":
        document["proxies"].append("invalid entry")
    elif failure == "emit":
        data["artifact"][0]["type"] = "v2rayn"
        document["proxies"].append(
            {
                "name": "unsupported",
                "type": "hysteria2",
                "server": "example.test",
                "port": 443,
                "password": "synthetic",
            }
        )
        (tmp_path / "client.j2").write_text("{{ nodes.render() }}")
    else:
        data["ruleset"] = [
            {"name": "bad", "url": "https://unused.test/rules", "type": "surge"}
        ]
        monkeypatch.setattr(
            RunRemoteLoader, "fetch", lambda *args, **kwargs: b"USER-AGENT,*Safari*"
        )
        (tmp_path / "client.j2").write_text('{{ remote_bad("DIRECT") }}')
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))
    config = _snapshot(path, data)
    if not (global_allow or artifact_allow):
        for generate in (lambda: WorkflowEngine(str(path)).prepare(), lambda: _render(path, config)):
            with pytest.raises(ArtifactGenerationError) as error:
                generate()
            assert any(issue.severity == "error" for issue in error.value.issues)
        assert not (tmp_path / "dist").exists()
        return
    static_result = WorkflowEngine(str(path)).prepare().artifact_result
    assert static_result.drafts and any(
        issue.severity == "error" for issue in static_result.issues
    )
    result = _render(path, config).artifact_result
    assert result.drafts == static_result.drafts
    assert result.issues == static_result.issues
    assert config.allow_conversion_errors == global_allow
    assert config.artifacts[0].allow_conversion_errors == artifact_allow
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize(
    "target, field, parameter, value",
    [
        ("dae", "name", "name", "x': 'malformed"),
        ("dae", "server", "host", "good.example#fragment"),
        ("v2rayn", "server", "host", "good.example#fragment"),
    ],
)
def test_scoped_parameterized_encoding_errors_skip_unsafe_nodes_like_static(
    tmp_path, target, field, parameter, value
):
    path, data = _fixture(tmp_path, parameterized=False)
    data["allow_conversion_errors"] = True
    data["artifact"][0].update({"type": target, "allow_conversion_errors": True})
    (tmp_path / "client.j2").write_text("{{ nodes.render() }}")
    document = yaml.safe_load((tmp_path / "nodes.yaml").read_text())
    document["proxies"].append(
        {"name": "safe", "type": "socks5", "server": "example.test", "port": 1080}
    )
    document["proxies"][0][field] = value
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))
    _snapshot(path, data)
    static_result = WorkflowEngine(str(path)).prepare().artifact_result
    assert static_result.drafts
    assert any(
        issue.field == field and issue.code == "conversion.invalid-value"
        for issue in static_result.issues
    )

    data["provider"][0]["parameterized"] = True
    document["proxies"][0][field] = "{{ params." + parameter + " }}"
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))
    config = _snapshot(path, data)
    result = _render(path, config, pairs=[(parameter, value)]).artifact_result
    assert result.drafts == static_result.drafts
    assert value not in result.drafts[0].content
    assert any(
        issue.field == field
        and issue.code == "conversion.invalid-value"
        and issue.stage == "emit"
        and issue.severity == "error"
        for issue in result.issues
    )
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize("native", [False, True])
@pytest.mark.parametrize("field, value, protocol", [
    ("name", "#hidden", "socks5"),
    ("server", "host=value", "socks5"),
])
def test_scoped_surge_parameter_errors_skip_unsafe_nodes_like_static(
    tmp_path, native, field, value, protocol
):
    path, data = _fixture(tmp_path, native=native, parameterized=False)
    data["allow_conversion_errors"] = True
    data["artifact"][0].update({"type": "surge", "allow_conversion_errors": True})
    (tmp_path / "client.j2").write_text("{{ nodes.render() }}")
    document = yaml.safe_load((tmp_path / "nodes.yaml").read_text())
    key = "nodes" if native else "proxies"
    node = document[key][0]
    node.update({
        "type": "shadowsocks" if native and protocol == "ss" else protocol,
        "password": "synthetic",
    })
    if protocol == "ss":
        node["cipher"] = "aes-256-gcm"
    if protocol == "trojan" and native:
        node["tls"] = {"enabled": True}
    document[key].append({**node, "name": "safe", "server": "example.test"})
    node[field] = value
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))
    _snapshot(path, data)
    static = WorkflowEngine(str(path)).prepare().artifact_result
    assert static.drafts

    def expected_issue(issue):
        if field == "name" and not value.strip():
            return issue.stage == "parse" and issue.severity == "error"
        return issue.field == field and issue.code == "conversion.invalid-value"

    assert any(
        expected_issue(issue)
        for issue in static.issues
    )

    parameter = "name" if field == "name" else "host"
    data["provider"][0]["parameterized"] = True
    node[field] = "{{ params." + parameter + " }}"
    (tmp_path / "nodes.yaml").write_text(yaml.safe_dump(document))
    config = _snapshot(path, data)
    result = _render(path, config, pairs=[(parameter, value)]).artifact_result
    assert result.drafts == static.drafts
    parsed = get_parser("surge").parse_result(result.drafts[0].content)
    assert not parsed.issues and [node.name for node in parsed.nodes] == ["safe"]
    assert any(
        expected_issue(issue)
        and issue.severity == "error"
        for issue in result.issues
    )
    assert config.allow_conversion_errors and config.artifacts[0].allow_conversion_errors
    assert not (tmp_path / "dist").exists()


@pytest.mark.parametrize("native", [False, True])
@pytest.mark.parametrize("parameter, value", [
    ("name", "foo#bar"), ("host", 'quoted"host'),
])
def test_scoped_surge_parameter_neighbors_round_trip_exactly(tmp_path, native, parameter, value):
    path, data = _fixture(tmp_path, native=native)
    data["artifact"][0]["type"] = "surge"
    (tmp_path / "client.j2").write_text("{{ nodes.render() }}")
    config = _snapshot(path, data)
    result = _render(path, config, pairs=[
        (parameter, value), ("credential", 'pass=word, with "quotes"'),
    ])
    assert not result.artifact_result.issues
    output = result.artifact_result.drafts[0].content
    parsed = get_parser("surge").parse_result(output)
    assert parsed.issues == [] and len(parsed.nodes) == 1
    node = parsed.nodes[0]
    assert (node.name if parameter == "name" else node.server) == value
    assert node.password == 'pass=word, with "quotes"'


@pytest.mark.parametrize("native", [False, True])
@pytest.mark.parametrize("tag", ["!!pairs", "!!omap"])
@pytest.mark.parametrize("position", ["field"])
def test_scoped_tuple_tags_fail_before_staging_despite_static_opt_out(
    tmp_path, monkeypatch, native, tag, position
):
    path, data = _fixture(tmp_path, native=native)
    data["allow_conversion_errors"] = True
    data["artifact"][0]["allow_conversion_errors"] = True
    key = "nodes" if native else "proxies"
    tagged = tag + ' [{static: "{{ params.name }}"}]'
    source = {
        "field": f"{key}: [{{password: {tagged}}}]",
        "outside": f"{key}: []\nother: {tagged}",
        "cycle": f"{key}: &cycle {tag} [{{again: *cycle}}]",
    }[position]
    if native:
        source = "version: 2\n" + source
    (tmp_path / "nodes.yaml").write_text(source)
    config = _snapshot(path, data)
    monkeypatch.setattr(
        "subio_v2.workflow.artifacts.ArtifactGenerationService._stage",
        lambda *args: pytest.fail("Staged an unsupported tuple document"),
    )
    with pytest.raises(ValueError, match="Unsupported tuple"):
        _render(path, config)
    assert not (tmp_path / "dist").exists()
