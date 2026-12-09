import copy
import json

import json5
import pytest
import toml
import yaml

from subio_v2.adapters.catalog import get_emitter, get_parser
from subio_v2.core import parameters as core_parameters
from subio_v2.core.errors import ConfigError, ProviderLoadError
from subio_v2.core.nodes import SourcePassthroughNode
from subio_v2.core.parameters import bind_document_parameters
from subio_v2.workflow.config import ArtifactConfig, ConfigLoader, RunConfig
from subio_v2.workflow.parameters import (
    ParameterError,
    ParameterLimitError,
    ParameterSpec,
    normalize_parameters,
    parse_parameter_specs,
)
from subio_v2.workflow.providers import ProviderLoaderService


PAYLOAD = "literal \"' &:[]=+#% {{ params.host }} {{ 7 * 7 }} {% include 'x' %}"


def _bind(document, values=None):
    return core_parameters.bind_document_parameters(document, "nodes", values or {})


def _values():
    params = parse_parameter_specs({
        "host": {"type": "string"},
        "port": {"type": "integer"},
        "tls": {"type": "boolean"},
        "credential": {"type": "string"},
        "node_token": {"type": "string"},
    })
    return normalize_parameters(params, [
        ("host", "proxy.example.test"), ("port", "1080"), ("tls", "true"),
        ("credential", PAYLOAD), ("node_token", "synthetic-token"),
    ])


def _parser(fmt, values=None):
    return get_parser(
        fmt, source_kind="local", parameterized=True,
        parameters=_values() if values is None else values,
    )


def _node(native):
    node = {
        "name": "proxy-{{ params.host }}", "type": "socks5",
        "server": "{{ params.host }}", "port": "{{ params.port }}",
        "username": "{{ params.credential }}", "password": "prefix-{{params.credential}}",
        "users": {"alice": {"password": "{{ params.credential }}", "port": "{{ params.port }}"}},
    }
    if native:
        node["tls"] = {"enabled": "{{ params.tls }}", "server_name": "{{ params.host }}", "alpn": ["h2", "{{ params.credential }}"]}
    else:
        node.update({"tls": "{{ params.tls }}", "sni": "{{ params.host }}", "alpn": ["h2", "{{ params.credential }}"]})
    return node


# --- Declarations & runtime normalization ---


def test_artifact_params_load_typed_declarations(tmp_path):
    path = tmp_path / "config.json"
    path.write_text(json.dumps({
        "provider": [{"name": "p", "type": "clash-meta", "file": "p.yaml", "parameterized": True}],
        "artifact": [{
            "name": "a.yaml", "type": "mihomo", "providers": ["p"], "user": "alice",
            "params": {
                "host": {"type": "string", "default": "example.test"},
                "port": {"type": "integer", "default": 1080, "min": 1, "max": 65535},
                "tls": {"type": "boolean", "default": False},
            },
        }],
    }))
    config = ConfigLoader.load(str(path))
    assert config.providers[0].parameterized is True
    params = config.artifacts[0].params
    assert params["port"].default == 1080
    assert params["tls"].default is False
    with pytest.raises(TypeError):
        params["added"] = params["host"]


@pytest.mark.parametrize("declaration", [
    None, [], {"type": "object"}, {"type": None},
    {"type": "integer", "default": "CANARY"},
    {"type": "integer", "default": True},
    {"type": "boolean", "default": 1},
    {"type": "string", "default": None},
    {"type": "string", "default": []},
    {"type": "string", "default": {}},
    {"type": "string", "default": "CANARY\n"},
    {"type": "string", "default": "CANARY" * 200},
    {"type": "string", "choices": [1]},
    {"type": "string", "default": "CANARY", "choices": ["other"]},
    {"type": "string", "choices": []},
    {"type": "string", "choices": "CANARY"},
    {"type": "string", "min": 1},
    {"type": "integer", "default": 1, "min": True},
    {"type": "integer", "default": 1, "min": 2},
    {"type": "integer", "default": 1, "max": 0},
    {"type": "integer", "min": 2, "max": 1},
    {"type": "string", "required": True},
    {"type": "string", "allow_empty": True},
    {"type": "string", "default": "CANARY", "unknown": True},
])
def test_invalid_parameter_declarations_fail_without_values(declaration):
    with pytest.raises(ConfigError) as error:
        ParameterSpec.from_mapping(declaration)
    assert "CANARY" not in str(error.value)


@pytest.mark.parametrize("params", [
    None, [],
    {"token": {"type": "string"}},
    {"bad-name": {"type": "string"}},
    {"x" * 65: {"type": "string"}},
    {"\u540d": {"type": "string"}},
    {f"p{i}": {"type": "string"} for i in range(33)},
])
def test_parameter_declaration_shape_and_names_are_validated(params):
    with pytest.raises(ConfigError):
        RunConfig.from_mapping({"artifact": [{"name": "a", "type": "mihomo", "params": params}]})


@pytest.mark.parametrize("field", ["render", "route", "unknown"])
def test_artifact_rejects_unsupported_fields(field):
    with pytest.raises(ConfigError, match="Extra inputs are not permitted"):
        RunConfig.from_mapping({"artifact": [{"name": "a", "type": "mihomo", field: {}}]})


def test_parameters_share_existing_output_filename_collision_validation():
    artifact = {"name": "{user}.yaml", "type": "mihomo", "users": ["alice", "bob"], "params": {}}
    RunConfig.from_mapping({"artifact": [artifact]})
    with pytest.raises(ConfigError, match="Duplicate artifact output name"):
        RunConfig.from_mapping({"artifact": [artifact, {"name": "alice.yaml", "type": "mihomo"}]})


@pytest.mark.parametrize("provider", [
    {"type": "mihomo", "file": "p.yaml", "parameterized": "true"},
    {"type": "mihomo", "url": "https://unused.test/p", "parameterized": True},
    {"type": "mihomo", "file": None, "parameterized": True},
    *({"type": fmt, "file": "p", "parameterized": True} for fmt in ("stash", "surge", "sing-box", "v2rayn", "unknown")),
])
def test_parameterized_provider_requires_supported_local_opt_in(provider):
    with pytest.raises(ConfigError):
        RunConfig.from_mapping({"provider": [{"name": "p", **provider}]})


def test_normalization_preserves_types_unicode_spaces_and_defaults():
    params = parse_parameter_specs({
        "name": {"type": "string"},
        "port": {"type": "integer", "min": -10, "max": 100},
        "tls": {"type": "boolean", "default": True, "choices": [True, False]},
        "self": {"default": ""},
    })
    values = normalize_parameters(params, [("name", " \u540d+&=%# "), ("port", "+0010"), ("tls", "false")])
    assert dict(values) == {"name": " \u540d+&=%# ", "port": 10, "tls": False, "self": ""}
    assert type(values["port"]) is int
    assert type(values["tls"]) is bool
    with pytest.raises(TypeError):
        values["name"] = "other"


@pytest.mark.parametrize(("declaration", "raw"), [
    ({"type": "integer"}, value)
    for value in ("1.0", "1e2", " 1", "1 ", "0x10", "\uff11", "--1", "", "true")
] + [
    ({"type": "boolean"}, value)
    for value in ("True", "FALSE", "1", "0", " true", "")
] + [
    ({"type": "string"}, value)
    for value in ("CANARY\n", "CANARY\x00", "CANARY\x7f", "CANARY\x85", "CANARY\u2028", "CANARY\u2029", "CANARY\ud800")
] + [
    ({"type": "integer", "min": 1, "max": 10}, "11"),
    ({"type": "integer", "min": 1, "max": 10}, "0"),
    ({"type": "string", "choices": ["allowed"]}, "CANARY"),
])
def test_invalid_runtime_values_fail_without_echoing_input(declaration, raw):
    with pytest.raises(ParameterError) as error:
        normalize_parameters({"value": ParameterSpec.from_mapping(declaration)}, [("value", raw)])
    assert "CANARY" not in str(error.value)


def test_normalization_rejects_duplicate_reserved_and_size_limits():
    declaration = ParameterSpec.from_mapping({"type": "string"})
    for pairs in ([("value", "x"), ("value", "y")], [("token", "CANARY")], [("value", [])]):
        with pytest.raises(ParameterError):
            normalize_parameters({"value": declaration}, pairs)
    assert normalize_parameters({"value": declaration}, [("value", "\u540d" * 341)])["value"] == "\u540d" * 341
    with pytest.raises(ParameterLimitError):
        normalize_parameters({"value": declaration}, [("value", "\u540d" * 342)])
    declarations = {f"p{i}": declaration for i in range(33)}
    with pytest.raises(ParameterLimitError):
        normalize_parameters(declarations, [(name, "x") for name in declarations])


def test_undeclared_values_are_literal_strings_including_empty_and_numeric_text():
    raw = {"name": ' \u540d+&=%# {{ params.other }} {{ 7 * 7 }} ', "port": "+0010", "tls": "false", "empty": ""}
    values = normalize_parameters({}, raw.items())
    assert dict(values) == raw
    assert all(type(value) is str for value in values.values())
    with pytest.raises(TypeError):
        values["name"] = "other"


def test_optional_declarations_can_specify_only_type_or_default():
    declarations = parse_parameter_specs({
        "port": {"type": "integer"}, "tls": {"type": "boolean"},
        "region": {"default": "hk"}, "unused": {},
    })
    assert dict(normalize_parameters(declarations, [])) == {"region": "hk"}
    values = normalize_parameters(declarations, [("port", "1080"), ("tls", "false"), ("password", "synthetic")])
    assert dict(values) == {"region": "hk", "port": 1080, "tls": False, "password": "synthetic"}
    assert type(values["port"]) is int and type(values["tls"]) is bool


@pytest.mark.parametrize("declarations", [{}, {"value": {"type": "string"}}, {"value": {"choices": [""]}}])
def test_empty_strings_follow_the_same_rules_with_or_without_declarations(declarations):
    assert normalize_parameters(parse_parameter_specs(declarations), [("value", "")])["value"] == ""


@pytest.mark.parametrize("name", ["", "token", "bad-name", "\u540d", "x" * 65, "value[]", "value[0]", "x\n", None])
def test_undeclared_parameter_names_still_obey_boundary_rules(name):
    with pytest.raises(ParameterError):
        normalize_parameters({}, [(name, "CANARY")])


@pytest.mark.parametrize("raw", ["CANARY\n", "CANARY\x00", "CANARY\x7f", "CANARY\u2028", "CANARY\u2029", "CANARY\ud800", "x" * 1025, 1, []])
def test_undeclared_parameter_values_still_obey_boundary_rules(raw):
    with pytest.raises(ParameterError) as error:
        normalize_parameters({}, [("value", raw)])
    assert "CANARY" not in str(error.value)


def test_undeclared_duplicates_and_field_limits_are_rejected():
    with pytest.raises(ParameterError):
        normalize_parameters({}, [("value", "first"), ("value", "second")])
    values = [("p" + str(index), "x") for index in range(32)]
    assert len(normalize_parameters({}, values)) == 32
    with pytest.raises(ParameterLimitError):
        normalize_parameters({}, values + [("extra", "x")])


def test_artifact_parameters_have_independent_defaults_and_constraints():
    a = parse_parameter_specs({"port": {"type": "integer", "default": 80, "max": 100}})
    b = parse_parameter_specs({"port": {"type": "integer", "default": 443, "min": 101}})
    assert normalize_parameters(a, [])["port"] == 80
    assert normalize_parameters(b, [])["port"] == 443
    with pytest.raises(ParameterError):
        normalize_parameters(a, [("port", "443")])
    assert normalize_parameters(b, [("port", "443")])["port"] == 443


def test_config_reprs_do_not_include_parameter_defaults_or_choices():
    artifact = {"name": "a", "type": "mihomo", "params": {
        "credential": {"type": "string", "default": "CANARY", "choices": ["CANARY"]},
    }}
    config = ArtifactConfig.from_mapping(artifact)
    assert "CANARY" not in repr(config)
    assert "CANARY" not in repr(config.params["credential"])


# --- Document parameter binding budgets ---


def test_container_depth_accepts_64_and_rejects_65_without_recursion_error():
    value = 0
    for _ in range(64):
        value = [value]
    assert _bind(value) == value
    with pytest.raises(ValueError, match="depth limit"):
        _bind([value])


def test_expanded_visits_accept_100000_and_reject_100001():
    assert len(_bind([None] * 99999)) == 99999
    with pytest.raises(ValueError, match="visit limit"):
        _bind([None] * 100000)


def test_small_yaml_alias_graph_cannot_expand_past_the_visit_limit(monkeypatch):
    monkeypatch.setattr(core_parameters, "MAX_DOCUMENT_VISITS", 40, raising=False)
    document = yaml.safe_load("a: &a [x, x]\nb: &b [*a, *a]\nnodes: [*b, *b, *b, *b, *b]\n")
    with pytest.raises(ValueError, match="visit limit"):
        _bind(document)
    assert document["nodes"][0] is document["b"]


def test_string_budget_is_utf8_bytes_and_covers_keys_and_non_node_values(monkeypatch):
    monkeypatch.setattr(core_parameters, "MAX_DOCUMENT_STRING_BYTES", 6, raising=False)
    assert _bind({"meta": "\u00e9"}) == {"meta": "\u00e9"}
    with pytest.raises(ValueError, match="string byte limit"):
        _bind({"meta": "\u00e9x"})


@pytest.mark.parametrize("value", ["{{ params.value }}", "{{ params.value }}{{ params.value }}"])
def test_replaced_strings_are_charged_before_output_is_built(monkeypatch, value):
    monkeypatch.setattr(core_parameters, "MAX_DOCUMENT_STRING_BYTES", 12, raising=False)
    document = {"nodes": [{"name": value}]}
    with pytest.raises(ValueError, match="string byte limit"):
        _bind(document, {"value": "\u00e9\u00e9"})
    assert document["nodes"][0]["name"] == value


def test_aliases_charge_each_visible_string_copy(monkeypatch):
    monkeypatch.setattr(core_parameters, "MAX_DOCUMENT_STRING_BYTES", 12, raising=False)
    node = {"name": "x"}
    assert _bind({"nodes": [node]}) == {"nodes": [node]}
    with pytest.raises(ValueError, match="string byte limit"):
        _bind({"nodes": [node, node]})


# --- Parameterized parsers & document binding safety ---


@pytest.mark.parametrize("fmt", ["mihomo", "clash", "clash-meta"])
def test_yaml_binding_reaches_existing_codec_with_typed_nested_and_user_values(fmt):
    source = {"proxies": [_node(False)], "dns": {"enable": True}}
    result = _parser(fmt).parse_result(yaml.safe_dump(source))
    assert result.issues == []
    node = result.nodes[0]
    assert node.name == "proxy-proxy.example.test"
    assert node.server == "proxy.example.test"
    assert node.port == 1080 and type(node.port) is int
    assert node.tls.enabled is True
    assert node.tls.server_name == "proxy.example.test"
    assert node.tls.alpn == ["h2", PAYLOAD]
    assert node.username == PAYLOAD and node.password == "prefix-" + PAYLOAD
    assert node.users["alice"] == {"password": PAYLOAD, "port": 1080}
    assert source["proxies"][0]["port"] == "{{ params.port }}"


@pytest.mark.parametrize(("serialization", "encode"), [
    ("toml", toml.dumps), ("json", json.dumps),
    ("json5", lambda value: "// native fixture\n" + json5.dumps(value)),
    ("yaml", yaml.safe_dump),
])
def test_native_all_serializations_bind_before_strict_codec(serialization, encode):
    source = {"version": 2, "nodes": [_node(True)]}
    result = _parser("subio").parse_result(encode(source))
    assert result.issues == []
    node = result.nodes[0]
    assert node.source_context.format == serialization
    assert node.name == "proxy-proxy.example.test"
    assert node.port == 1080 and type(node.port) is int
    assert node.tls.enabled is True
    assert node.tls.server_name == "proxy.example.test"
    assert node.tls.alpn == ["h2", PAYLOAD]
    assert node.username == PAYLOAD and node.password == "prefix-" + PAYLOAD
    assert node.users["alice"] == {"password": PAYLOAD, "port": 1080}


def test_shared_binder_expands_acyclic_aliases_per_path_without_mutating_source():
    source = yaml.safe_load("""
proxies:
  - &node
    name: "{{ params.host }}"
    options: &options
      values: ["{{ params.credential }}", "{{ params.port }}", "{{ params.tls }}"]
    copy: *options
  - *node
""")
    before = copy.deepcopy(source)
    bound = bind_document_parameters(source, "proxies", _values())
    assert source == before
    assert bound["proxies"][0] == bound["proxies"][1]
    assert bound["proxies"][0] is not bound["proxies"][1]
    assert bound["proxies"][0]["options"] is not bound["proxies"][0]["copy"]
    assert bound["proxies"][0]["options"]["values"] == [PAYLOAD, 1080, True]


@pytest.mark.parametrize("fmt", ["mihomo", "subio"])
def test_actual_yaml_parser_handles_aliases_once_per_visible_path_and_rejects_cycles(fmt):
    native = fmt == "subio"
    key = "nodes" if native else "proxies"
    header = "version: 2\n" if native else ""
    source = header + key + """:
  - &node
    name: example
    type: socks5
    server: "{{ params.host }}"
    port: "{{ params.port }}"
    password: "{{ params.credential }}"
  - *node
"""
    nodes = _parser(fmt).parse_result(source).nodes
    assert len(nodes) == 2
    assert [node.password for node in nodes] == [PAYLOAD, PAYLOAD]
    assert nodes[0] is not nodes[1]
    for cycle in (header + key + ": &cycle [*cycle]", header + key + ": [{name: x, extra: &cycle {again: *cycle}}]"):
        with pytest.raises(ValueError, match="Cyclic"):
            _parser(fmt).parse_result(cycle)


@pytest.mark.parametrize("value", [
    "{{ params.missing }}", "{{ params.host | upper }}", "{{ params['host'] }}",
    "{{ params.host", "{{ params. }}", "{{ params }}",
    "prefix-{{ params.port }}", "prefix-{{ params.tls }}",
])
@pytest.mark.parametrize("fmt", ["mihomo", "subio"])
def test_unknown_malformed_or_embedded_nonstring_bindings_fail_closed(fmt, value):
    native = fmt == "subio"
    source = {"nodes" if native else "proxies": [{**_node(native), "password": value}]}
    if native:
        source["version"] = 2
    with pytest.raises(ValueError):
        _parser(fmt).parse_result(yaml.safe_dump(source))


@pytest.mark.parametrize("source", [
    {"proxies": [], "dns": {"server": "{{ params.host }}"}},
    {"{{ params.host }}": [], "proxies": []},
    {"proxies": [{"{{ params.host }}": "x"}]},
    {"proxies": [{"users": {"{{ params.host }}": {"password": "x"}}}]},
    {"proxies": "{{ params.host }}"},
])
def test_yaml_placeholders_cannot_change_keys_envelope_or_unrelated_sections(source):
    with pytest.raises(ValueError):
        _parser("mihomo").parse_result(yaml.safe_dump(source))


@pytest.mark.parametrize("source", [
    {"version": "{{ params.port }}", "nodes": []},
    {"version": 2, "nodes": [], "other": "{{ params.host }}"},
    {"version": 2, "nodes": [{"users": {"{{ params.host }}": {}}}]},
    {"version": 2, "nodes": "{{ params.host }}"},
])
def test_native_envelope_version_keys_and_structure_stay_static(source):
    with pytest.raises(ValueError):
        _parser("subio").parse_result(json.dumps(source))


def test_safe_unknown_yaml_scalars_keep_existing_same_dialect_semantics():
    source = {"proxies": [{**_node(False), "future-options": {"token": "{{ params.node_token }}", "nested": ["{{ params.credential }}"], "static": [None, 1.5, False]}}]}
    node = _parser("mihomo").parse_result(yaml.safe_dump(source)).nodes[0]
    assert node.extra["future-options"] == {"token": "synthetic-token", "nested": [PAYLOAD], "static": [None, 1.5, False]}
    emitted = get_emitter("mihomo").emit_result([node])
    assert emitted.content["proxies"][0]["future-options"] == node.extra["future-options"]
    unknown = _parser("mihomo").parse_result(yaml.safe_dump({"proxies": [{"type": "future-type", "name": "x", "token": "{{ params.node_token }}"}]})).nodes[0]
    assert isinstance(unknown, SourcePassthroughNode)
    assert unknown.raw["token"] == "synthetic-token"


def test_yaml_set_members_are_static_keys_and_alias_copies_are_independent():
    for source in (
        'proxies: []\nother: !!set {"{{ params.host }}": null}',
        'proxies: [{options: !!set {"{{ params.host }}": null}}]',
    ):
        with pytest.raises(ValueError):
            _parser("mihomo").parse_result(source)
    source = yaml.safe_load("proxies: [{options: &options !!set {static: null}}, {options: *options}]")
    bound = bind_document_parameters(source, "proxies", _values())
    assert bound["proxies"][0]["options"] == {"static"}
    assert bound["proxies"][0]["options"] is not bound["proxies"][1]["options"]


@pytest.mark.parametrize(
    "tag,fmt,position",
    [
        ("!!pairs", "mihomo", "root"),
        ("!!pairs", "mihomo", "field"),
        ("!!omap", "subio", "root"),
        ("!!omap", "subio", "field"),
        ("!!pairs", "subio", "outside"),
        ("!!omap", "mihomo", "outside"),
    ],
)
def test_parameterized_yaml_rejects_tuple_tags_in_every_document_position(
    tag, fmt, position
):
    key = "nodes" if fmt == "subio" else "proxies"
    tagged = f"{tag} [{{static: {json.dumps('static')}}}]"
    document = {
        "root": tagged,
        "nodes": f"{key}: {tagged}",
        "field": f"{key}: [{{password: {tagged}}}]",
        "nested": f"{key}: [{{options: {{nested: {tagged}}}}}]",
        "outside": f"{key}: []\nother: {tagged}",
        "key": f"{key}: [{{options: {tagged}}}]",
    }[position]
    if fmt == "subio" and position != "root":
        document = "version: 2\n" + document
    with pytest.raises(ValueError, match="Unsupported tuple") as error:
        _parser(fmt).parse_result(document)
    assert "static" not in str(error.value)


@pytest.mark.parametrize("tag", ["!!pairs", "!!omap"])
@pytest.mark.parametrize("fmt", ["mihomo", "subio"])
def test_parameterized_yaml_rejects_tuple_edge_aliases_and_cycles_without_mutation(tag, fmt):
    key = "nodes" if fmt == "subio" else "proxies"
    aliases = yaml.safe_load(f"""
{key}:
  - options: &options {tag} [{{static: "{{{{ params.host }}}}"}}]
    copy: *options
""")
    before = copy.deepcopy(aliases)
    with pytest.raises(ValueError, match="Unsupported tuple"):
        bind_document_parameters(aliases, key, _values())
    assert aliases == before
    assert aliases[key][0]["options"] is aliases[key][0]["copy"]
    cycle = yaml.safe_load(f"{key}: &cycle {tag} [{{again: *cycle}}]")
    assert cycle[key][0][1] is cycle[key]
    with pytest.raises(ValueError, match="Unsupported tuple"):
        bind_document_parameters(cycle, key, _values())
    assert cycle[key][0][1] is cycle[key]


@pytest.mark.parametrize("source", [
    {("{{ params.host }}",): "static", "proxies": []},
    {"proxies": [{("{{ params.host }}",): "static"}]},
    {"proxies": [{"options": {("{{ params.host }}",)}}]},
])
def test_shared_binder_rejects_tuple_mapping_keys_and_set_members(source):
    with pytest.raises(ValueError, match="Unsupported tuple"):
        bind_document_parameters(source, "proxies", _values())


@pytest.mark.parametrize("tag", ["!!pairs", "!!omap"])
def test_ordinary_yaml_provider_retains_tuple_tag_values_and_literals(tag):
    source = f"""
proxies:
  - name: ordinary
    type: socks5
    server: example.test
    port: 1080
    future-options: {tag} [{{static: "{{{{ params.host }}}}"}}]
"""
    result = get_parser("mihomo").parse_result(source)
    assert result.issues == []
    assert result.nodes[0].extra["future-options"] == [("static", "{{ params.host }}")]


@pytest.mark.parametrize("fmt", ["mihomo", "subio"])
def test_generic_type_and_known_token_fields_can_bind_without_field_allowlists(fmt):
    native = fmt == "subio"
    source = {"nodes" if native else "proxies": [{
        "name": "tuic", "type": "{{ params.protocol }}", "server": "{{ params.host }}",
        "port": "{{ params.port }}", "token": "{{ params.node_token }}",
    }]}
    if native:
        source["version"] = 2
    values = {**_values(), "protocol": "tuic"}
    result = _parser(fmt, values).parse_result(yaml.safe_dump(source))
    assert result.issues == []
    assert result.nodes[0].token == "synthetic-token"


def test_native_unknown_fields_and_bound_types_still_use_existing_validation():
    source = {"version": 2, "nodes": [{**_node(True), "future": "{{ params.host }}"}]}
    result = _parser("subio").parse_result(json.dumps(source))
    assert not result.nodes
    assert any(issue.code == "parse.subio.unknown-field" for issue in result.issues)
    source["nodes"][0].pop("future")
    result = _parser("subio", {**_values(), "port": "1080"}).parse_result(json.dumps(source))
    assert not result.nodes
    assert any(issue.field == "nodes[0].port" for issue in result.issues)


@pytest.mark.parametrize("fmt", ["stash", "surge", "sing-box", "v2rayn", "unknown"])
def test_catalog_rejects_unsupported_parameterization(fmt):
    with pytest.raises(ValueError):
        _parser(fmt)


@pytest.mark.parametrize("source_kind", ["remote", "unknown"])
def test_catalog_rejects_remote_or_unknown_source_authority(source_kind):
    with pytest.raises(ValueError):
        get_parser("mihomo", source_kind=source_kind, parameterized=True, parameters=_values())


def test_catalog_requires_explicit_opt_in_and_runtime_bindings():
    with pytest.raises(ValueError):
        get_parser("mihomo", source_kind="local", parameters=_values())
    with pytest.raises(ValueError):
        get_parser("mihomo", source_kind="local", parameterized=True)


@pytest.mark.parametrize("fmt", ["mihomo", "subio"])
def test_ordinary_parsers_keep_literals_and_new_parsers_do_not_share_bindings(fmt):
    native = fmt == "subio"
    source = {"nodes" if native else "proxies": [{"name": "x", "type": "socks5", "server": "s", "port": 1080, "password": "{{ params.host }}"}]}
    if native:
        source["version"] = 2
    content = yaml.safe_dump(source)
    assert get_parser(fmt).parse_result(content).nodes[0].password == "{{ params.host }}"
    values = dict(_values())
    parser = _parser(fmt, values)
    values["host"] = "changed"
    assert parser.parse_result(content).nodes[0].password == "proxy.example.test"
    other = _parser(fmt, {**values, "host": "other"})
    assert other is not parser
    assert other.parse_result(content).nodes[0].password == "other"
    assert parser.parse_result(content).nodes[0].password == "proxy.example.test"


def test_provider_loader_requires_bindings_before_any_provider_io(tmp_path, monkeypatch):
    config = RunConfig.from_mapping({"provider": [
        {"name": "static", "type": "mihomo", "file": "static.yaml"},
        {"name": "dynamic", "type": "mihomo", "file": "p.yaml", "parameterized": True},
    ]})
    service = ProviderLoaderService(str(tmp_path / "config.toml"))
    monkeypatch.setattr(service, "_fetch_content", lambda *args: pytest.fail("Provider I/O occurred"))
    with pytest.raises(ProviderLoadError, match="runtime bindings"):
        service.load(config, object())


@pytest.mark.parametrize("fmt", ["mihomo", "subio"])
def test_provider_loader_passes_explicit_bindings_through_catalog(tmp_path, fmt):
    native = fmt == "subio"
    document = {"nodes" if native else "proxies": [_node(native)]}
    if native:
        document["version"] = 2
    (tmp_path / "p.yaml").write_text(yaml.safe_dump(document))
    config = RunConfig.from_mapping({"provider": [{"name": "p", "type": fmt, "file": "p.yaml", "parameterized": True}]})
    result = ProviderLoaderService(str(tmp_path / "config.toml")).load(config, object(), parameters=_values())
    assert result.issues["p"] == []
    assert result.providers["p"][0].username == PAYLOAD
    assert result.providers["p"][0].source_provider == "p"
