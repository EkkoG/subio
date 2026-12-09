import io
import json
import os
from types import MappingProxyType

import pytest
import yaml

from subio_v2.adapters.clash_family.emitter import ClashEmitter
from subio_v2.core.dialect import DialectContext
from subio_v2.core.errors import TemplateRenderError
from subio_v2.core.nodes import Protocol, ShadowsocksNode
from subio_v2.core.results import EmissionFragments
from subio_v2.core.rule_model import (
    BoundRule,
    DefaultParameter,
    LogicalExpression,
    ParameterizedRuleSet,
    Predicate,
    RuleComment,
)
from subio_v2.rules.runtime import RuleSet, RuleSetStore
from subio_v2.workflow.selectors import SelectorEngine
from subio_v2.workflow.template import TemplateRenderer, build_template_context


def make_ruleset(name, entries):
    return RuleSet(
        ParameterizedRuleSet(
            name=name,
            parameters=("rule",),
            entries=tuple(entries),
            source_context=DialectContext("mihomo", "text"),
        )
    )


def bound(rule_type, matcher="", options=()):
    return BoundRule(
        Predicate(rule_type, matcher, tuple(options)),
        DefaultParameter(),
    )


def test_template_renderer_renders_with_macros(tmp_path):
    # Create a template file
    tpl_dir = tmp_path / "tpl"
    tpl_dir.mkdir()
    (tpl_dir / "base.j2").write_text(
        "Name: {{ options.name }}\nProxies:\n{{ proxies }}\nRules:\n{% for n in proxies_names %}- {{ n }}\n{% endfor %}"
    )

    # Prepare ruleset store with a simple ruleset
    ruleset = make_ruleset(
        "rs1",
        [RuleComment("# comment"), bound("DOMAIN", "google.com"), bound("MATCH")],
    )
    store = RuleSetStore()
    store.register("rs1", ruleset)

    renderer = TemplateRenderer(str(tpl_dir))

    context = {
        "proxies": "- name: A\n- name: B",
        "options": {"name": "test"},
        "user": None,
        "proxies_names": ["A", "B"],
    }
    out = renderer.render(
        "base.j2", context, artifact_type="mihomo", rulesets=store
    )
    assert "Name: test" in out
    assert "- name: A" in out and "- name: B" in out
    rendered_rules = store.get_callables("mihomo")["rs1"]("DIRECT")
    assert "# comment" in rendered_rules
    assert "- DOMAIN,google.com,DIRECT" in rendered_rules


def test_template_missing_file_fails(tmp_path):
    renderer = TemplateRenderer(str(tmp_path))
    with pytest.raises(TemplateRenderError, match="missing.j2"):
        renderer.render("missing.j2", {}, artifact_type="clash")


def test_template_missing_variable_fails(tmp_path):
    (tmp_path / "strict.j2").write_text("{{ missing_value }}")
    renderer = TemplateRenderer(str(tmp_path))

    with pytest.raises(TemplateRenderError, match="missing_value"):
        renderer.render("strict.j2", {}, artifact_type="clash")


def test_template_include_and_extends_use_the_configured_loader(tmp_path):
    (tmp_path / "base.j2").write_text("base:{% block body %}{% endblock %}")
    (tmp_path / "fragment.j2").write_text("{{ value }}")
    (tmp_path / "child.j2").write_text(
        '{% extends "base.j2" %}{% block body %}{% include "fragment.j2" %}{% endblock %}'
    )

    renderer = TemplateRenderer(str(tmp_path))

    assert renderer.render("child.j2", {"value": "ok"}) == "base:ok"


@pytest.mark.parametrize("template_name", ["../outside.j2", "/outside.j2"])
def test_template_loader_rejects_paths_outside_template_dir(
    tmp_path, template_name
):
    template_dir = tmp_path / "templates"
    template_dir.mkdir()
    (tmp_path / "outside.j2").write_text("secret")
    renderer = TemplateRenderer(str(template_dir))

    with pytest.raises(TemplateRenderError, match="outside.j2"):
        renderer.render(template_name, {})


def test_ruleset_ssti_payload_is_plain_data(tmp_path, monkeypatch):
    (tmp_path / "safe.j2").write_text("{{ remote_evil('DIRECT') }}")
    payload = "{{ cycler.__init__.__globals__.os.popen('id').read() }}"
    ruleset = make_ruleset("remote_evil", [bound("DOMAIN", payload)])
    store = RuleSetStore()
    store.register("remote_evil", ruleset)

    calls = []

    def fake_popen(command):
        calls.append(command)
        return io.StringIO("EXECUTED")

    monkeypatch.setattr(os, "popen", fake_popen)
    renderer = TemplateRenderer(str(tmp_path))
    output = renderer.render("safe.j2", {}, artifact_type="clash", rulesets=store)

    assert payload in output
    assert calls == []


def test_ruleset_callable_context_conflict_fails(tmp_path):
    (tmp_path / "conflict.j2").write_text("{{ rules('DIRECT') }}")
    store = RuleSetStore()
    store.register("rules", make_ruleset("rules", []))
    renderer = TemplateRenderer(str(tmp_path))

    with pytest.raises(TemplateRenderError, match="conflicts"):
        renderer.render(
            "conflict.j2",
            {"rules": "context value"},
            artifact_type="clash",
            rulesets=store,
        )


def test_singbox_ruleset_callable_renders_client_route_rule_json(tmp_path):
    (tmp_path / "rules.json.j2").write_text(
        '{"route":{"rules":{{ rs1("proxy") }}}}'
    )
    ruleset = make_ruleset(
        "rs1",
        [
            RuleComment("# ignored in JSON"),
            bound("DOMAIN-SUFFIX", "example.test"),
            BoundRule(
                LogicalExpression(
                    "AND",
                    (
                        Predicate("DOMAIN-KEYWORD", "video"),
                        Predicate("DST-PORT", "443"),
                    ),
                ),
                DefaultParameter(),
            ),
            bound("MATCH"),
        ],
    )
    store = RuleSetStore()
    store.register("rs1", ruleset)

    rendered = TemplateRenderer(str(tmp_path)).render(
        "rules.json.j2", {}, artifact_type="sing-box", rulesets=store
    )

    rules = json.loads(rendered)["route"]["rules"]
    assert rules == [
        {
            "domain_suffix": "example.test",
            "action": "route",
            "outbound": "proxy",
        },
        {
            "type": "logical",
            "mode": "and",
            "rules": [{"domain_keyword": "video"}, {"port": 443}],
            "action": "route",
            "outbound": "proxy",
        },
        {"action": "route", "outbound": "proxy"},
    ]


def test_singbox_ruleset_callable_keeps_unsupported_rules_fail_closed():
    ruleset = make_ruleset(
        "rs1",
        [bound("IP-CIDR", "192.0.2.0/24", ("no-resolve",))],
    )

    result = ruleset.render_result("sing-box", "proxy")

    assert json.loads(result.content) == []
    assert [issue.code for issue in result.issues] == [
        "ruleset.unsupported-target-option"
    ]


def test_template_render_result_collects_ruleset_issues(tmp_path):
    (tmp_path / "rules.j2").write_text("{{ rs1('Proxy') }}")
    store = RuleSetStore()
    store.register("rs1", make_ruleset("rs1", [bound("USER-AGENT", "*Safari*")]))

    renderer = TemplateRenderer(str(tmp_path))
    result = renderer.render_result(
        "rules.j2",
        {},
        artifact_type="mihomo",
        rulesets=store,
    )
    alias_result = renderer.render_result(
        "rules.j2",
        {},
        artifact_type="clash-meta",
        rulesets=store,
    )

    assert result.content == ""
    assert [issue.code for issue in result.issues] == [
        "ruleset.unsupported-target-rule"
    ]
    assert alias_result == result
    assert alias_result.issues[0].target == "mihomo"


def test_template_alias_uses_canonical_representation():
    context = build_template_context(
        platform="clash-meta",
        rendered="rendered",
        nodes=[ShadowsocksNode(name="node")],
        fragments=EmissionFragments(),
        selector_engine=SelectorEngine({}),
    )
    assert context["proxies_names"] == ["node"]
    with pytest.raises(ValueError, match="nodes.endpoints"):
        context["nodes"].endpoints()


def test_template_node_api_is_consistent_and_secret_safe(tmp_path):
    (tmp_path / "nodes.j2").write_text(
        "{{ nodes.names() | join(',') }}|{{ nodes.count() }}|"
        "{{ nodes.exists() }}|{{ nodes.summaries is undefined }}"
    )
    node = ShadowsocksNode(
        name="proxy",
        type=Protocol.SHADOWSOCKS,
        server="example.com",
        port=8388,
        cipher="aes-256-gcm",
        password="secret",
    )
    fragments = ClashEmitter().emit_result([node]).fragments
    values = build_template_context(
        platform="mihomo",
        rendered="- name: proxy",
        nodes=[node],
        fragments=fragments,
        selector_engine=SelectorEngine(),
    )
    output = TemplateRenderer(str(tmp_path)).render("nodes.j2", values)
    assert output == "proxy|1|True|True"
    assert "secret" not in output


@pytest.mark.parametrize(
    "expression",
    [
        '{"settings": params} | tojson',
        '{"settings": [params]} | to_yaml',
        "[params]",
        '[{"settings": params}] | to_yaml',
    ],
)
def test_nested_readonly_params_are_plain_serializable_data(tmp_path, expression):
    params = MappingProxyType(
        {"credential": "synthetic", "nested": MappingProxyType({"n": 1})}
    )
    (tmp_path / "client.j2").write_text("{{ " + expression + " }}")
    output = TemplateRenderer(str(tmp_path)).render("client.j2", {"params": params})
    assert "mappingproxy" not in output and "python/" not in output
    value = json.loads(output) if "tojson" in expression else yaml.safe_load(output)
    assert "synthetic" in str(value)
    assert params["nested"]["n"] == 1
    with pytest.raises(TypeError):
        params["nested"]["n"] = 2
