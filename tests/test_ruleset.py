import json
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

from subio_v2.core.dialect import DialectContext
from subio_v2.core.errors import ConfigError
from subio_v2.core.rule_model import (
    BoundRule,
    DefaultParameter,
    LiteralPolicy,
    ParameterizedRuleSet,
    ParameterReference,
    Predicate,
    RuleComment,
)
from subio_v2.rules.codecs import (
    DEFAULT_RULESET_CODEC_REGISTRY,
    RuleSetInputSelection,
)
from subio_v2.rules.output import RULE_OUTPUT_DIALECTS
from subio_v2.rules.parser import (
    MIHOMO_CLASSICAL_PARSER,
    STASH_CLASSICAL_PARSER,
    SURGE_CLASSICAL_PARSER,
    split_rule_tokens,
)
from subio_v2.rules.runtime import (
    RuleIssueCollector,
    RuleSet,
    RuleSetStore,
    load_rulesets,
    load_snippets,
    merge_stores,
)

FIXTURES = Path(__file__).parent / "fixtures/rulesets"

EXPECTED_SELF_CONTAINED_RULES = {
    "mihomo": {
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-WILDCARD",
        "DOMAIN-REGEX",
        "GEOSITE",
        "IP-CIDR",
        "IP-CIDR6",
        "IP-SUFFIX",
        "IP-ASN",
        "GEOIP",
        "SRC-GEOIP",
        "SRC-IP-ASN",
        "SRC-IP-CIDR",
        "SRC-IP-SUFFIX",
        "DST-PORT",
        "SRC-PORT",
        "IN-PORT",
        "IN-TYPE",
        "IN-USER",
        "IN-NAME",
        "REMATCH-NAME",
        "PROCESS-PATH",
        "PROCESS-PATH-WILDCARD",
        "PROCESS-PATH-REGEX",
        "PROCESS-NAME",
        "PROCESS-NAME-WILDCARD",
        "PROCESS-NAME-REGEX",
        "UID",
        "NETWORK",
        "DSCP",
        "MATCH",
    },
    "stash": {
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-WILDCARD",
        "DOMAIN-REGEX",
        "GEOSITE",
        "IP-CIDR",
        "IP-CIDR6",
        "IP-ASN",
        "GEOIP",
        "SRC-IP",
        "SRC-IP-CIDR",
        "DST-PORT",
        "SRC-PORT",
        "PROCESS-NAME",
        "PROCESS-PATH",
        "USER-AGENT",
        "URL-REGEX",
        "NETWORK",
        "PROTOCOL",
        "MATCH",
    },
    "surge": {
        "DOMAIN",
        "DOMAIN-SUFFIX",
        "DOMAIN-KEYWORD",
        "DOMAIN-WILDCARD",
        "IP-CIDR",
        "IP-CIDR6",
        "IP-ASN",
        "GEOIP",
        "SRC-IP",
        "SRC-PORT",
        "DEST-PORT",
        "IN-PORT",
        "PROCESS-NAME",
        "USER-AGENT",
        "URL-REGEX",
        "PROTOCOL",
        "DEVICE-NAME",
        "MAC-ADDRESS",
        "HOSTNAME-TYPE",
        "SUBNET",
        "CELLULAR-RADIO",
        "CELLULAR-CARRIER",
    },
}


def make_ruleset(
    entries,
    *,
    name="test",
    parameters=("rule",),
    issues=(),
    dialect="mihomo",
):
    return RuleSet(
        ParameterizedRuleSet(
            name=name,
            parameters=parameters,
            entries=tuple(entries),
            source_context=DialectContext(dialect, "text"),
            issues=tuple(issues),
        )
    )


def bind(expression, binding=None):
    return BoundRule(expression, binding or DefaultParameter())


def parameterize(parsed):
    return make_ruleset(
        [
            entry if isinstance(entry, RuleComment) else bind(entry)
            for entry in parsed.ruleset.entries
        ],
        name=parsed.ruleset.name,
        issues=parsed.issues,
        dialect=parsed.ruleset.source_context.dialect,
    )


def parse_codec(dialect, behavior, format_name, content, *, name="test"):
    codec = DEFAULT_RULESET_CODEC_REGISTRY.get(
        RuleSetInputSelection(dialect, behavior, format_name)
    )
    return codec.parse(
        name=name, content=content, context=DialectContext(dialect, format_name)
    )


def snippet(content, parameters=("rule",), parser=MIHOMO_CLASSICAL_PARSER):
    parsed = parser.parse_snippet(
        name="test",
        parameter_names=parameters,
        content=content,
        source_context=DialectContext(parser.spec.dialect, "text"),
    )
    return make_ruleset(
        parsed.entries,
        parameters=parameters,
        dialect=parser.spec.dialect,
    )


def nested_rule(depth):
    value = "DOMAIN,example.test"
    for _ in range(depth):
        value = f"NOT,(({value}))"
    return value


@pytest.mark.parametrize(
    ("dialect", "platform", "rule_type"),
    [
        (dialect, dialect, rule_type)
        for dialect, rule_types in EXPECTED_SELF_CONTAINED_RULES.items()
        for rule_type in sorted(rule_types)
    ],
)
def test_every_self_contained_predicate_has_same_dialect_lowering(
    dialect, platform, rule_type
):
    matcher = "" if rule_type == "MATCH" else "value"
    if rule_type in {"DST-PORT", "SRC-PORT", "DEST-PORT", "IN-PORT"}:
        matcher = "443"
    elif rule_type == "PROTOCOL":
        matcher = "TCP"
    ruleset = make_ruleset(
        [bind(Predicate(rule_type, matcher))],
        dialect=dialect,
    )

    result = ruleset.render_result(platform, "Proxy")

    assert result.content
    assert result.issues == ()


@pytest.mark.parametrize(
    ("dialect", "behavior", "format_name"),
    [
        (dialect, behavior, format_name)
        for dialect in ("mihomo", "stash")
        for behavior in ("classical", "domain", "ipcidr")
        for format_name in ("text", "yaml")
    ]
    + [
        (dialect, behavior, "mrs")
        for dialect in ("mihomo", "stash")
        for behavior in ("domain", "ipcidr")
    ]
    + [
        ("surge", "classical", "text"),
        ("surge", "domain", "text"),
        ("sing-box", "classical", "source"),
    ],
)
def test_registry_parses_every_supported_combination(dialect, behavior, format_name):
    if dialect == "sing-box":
        content = b'{"version":1,"rules":[{"domain":"example.com"}]}'
    elif format_name == "mrs":
        fixture = FIXTURES / "mrs" / f"{behavior}.mrs"
        content = fixture.read_bytes()
    elif dialect == "surge":
        fixture = FIXTURES / dialect / (
            "rule-set.list" if behavior == "classical" else "domain-set.list"
        )
        content = fixture.read_bytes()
    else:
        suffix = "yaml" if format_name == "yaml" else "list"
        fixture = FIXTURES / dialect / f"{behavior}-{format_name}.{suffix}"
        content = fixture.read_bytes()
    selection = RuleSetInputSelection(dialect, behavior, format_name)
    parsed = DEFAULT_RULESET_CODEC_REGISTRY.get(selection).parse(
        name="fixture",
        content=content,
        context=DialectContext(dialect, format_name),
    )

    assert parsed.ruleset.behavior == behavior
    assert parsed.ruleset.entries or parsed.issues


@pytest.mark.parametrize(
    "selection",
    [
        RuleSetInputSelection("surge", "classical", "yaml"),
        RuleSetInputSelection("surge", "ipcidr", "text"),
        RuleSetInputSelection("mihomo", "classical", "mrs"),
        RuleSetInputSelection("stash", "classical", "mrs"),
        RuleSetInputSelection("surge", "domain", "mrs"),
        RuleSetInputSelection("sing-box", "domain", "source"),
        RuleSetInputSelection("sing-box", "classical", "text"),
    ],
)
def test_registry_rejects_illegal_combinations(selection):
    with pytest.raises(ConfigError, match="Unsupported ruleset input combination"):
        DEFAULT_RULESET_CODEC_REGISTRY.get(selection)


def test_untyped_remote_is_exactly_mihomo_classical_text(monkeypatch):
    content = (FIXTURES / "mihomo/classical-text.list").read_bytes()
    monkeypatch.setattr(
        "subio_v2.rules.runtime.load_remote_resource",
        lambda *args, **kwargs: content,
    )

    store = load_rulesets([{"name": "default", "url": "https://example.test/rules"}])
    ruleset = store.get("remote_default")

    assert ruleset is not None
    assert ruleset.model.source_context == DialectContext("mihomo", "text")
    assert "- IP-CIDR,192.0.2.0/24,Proxy,src,no-resolve" in ruleset.render(
        "mihomo", "Proxy"
    )


def test_untyped_remote_does_not_sniff_mihomo_yaml(monkeypatch):
    content = (FIXTURES / "mihomo/classical-yaml.yaml").read_bytes()
    monkeypatch.setattr(
        "subio_v2.rules.runtime.load_remote_resource",
        lambda *args, **kwargs: content,
    )

    with pytest.raises(ConfigError, match="invalid rule type"):
        load_rulesets([{"name": "default", "url": "https://example.test/rules"}])


def test_text_codecs_require_utf8():
    parsed = parse_codec(
        "mihomo", "classical", "text", b"\xef\xbb\xbfDOMAIN,example.com", name="bom"
    )
    assert parsed.ruleset.entries
    with pytest.raises(ConfigError, match="valid UTF-8"):
        parse_codec("mihomo", "classical", "text", b"\xff", name="bad")


@pytest.mark.parametrize(
    "payload",
    [
        b"rules: []\n",
        b"payload: value\n",
        b"payload:\n  - DOMAIN,example.com\npayload: []\n",
        b"payload:\n  - !!python/object/apply:os.system ['id']\n",
    ],
)
def test_yaml_codec_rejects_noncanonical_or_unsafe_documents(payload):
    with pytest.raises(ConfigError):
        parse_codec("mihomo", "classical", "yaml", payload, name="bad")


def test_domain_semantics_are_dialect_specific():
    mihomo = parameterize(
        parse_codec("mihomo", "domain", "text", b".example.com\n", name="mihomo_domain")
    )
    surge = parameterize(
        parse_codec("surge", "domain", "text", b".example.com\n", name="surge_domain")
    )

    assert mihomo.render("mihomo", "Proxy") == (
        "- AND,((DOMAIN-SUFFIX,example.com),"
        "(NOT,((DOMAIN,example.com)))),Proxy"
    )
    assert surge.render("surge", "Proxy") == "DOMAIN-SUFFIX,example.com,Proxy"


def test_label_wildcard_lowers_to_exact_regex_or_issue():
    ruleset = parameterize(
        parse_codec("mihomo", "domain", "text", b"*.cdn.example.net\n", name="wildcard")
    )

    assert ruleset.render("mihomo", "Proxy") == (
        r"- DOMAIN-REGEX,^[^.]*\.cdn\.example\.net$,Proxy"
    )
    result = ruleset.render_result("surge", "Proxy")
    assert result.content == ""
    assert [issue.code for issue in result.issues] == [
        "ruleset.unsupported-target-rule"
    ]


def test_tokenizer_preserves_quoted_commas_and_regex_backslashes():
    tokens = split_rule_tokens(
        r'URL-REGEX,"^https://example\.com/a,b$",notification-text="Hit,Now"'
    )
    assert tokens == (
        "URL-REGEX",
        r"^https://example\.com/a,b$",
        'notification-text="Hit,Now"',
    )


def test_surge_quoted_matcher_and_key_value_options_round_trip():
    parsed = parse_codec(
        "surge",
        "classical",
        "text",
        (
            r'URL-REGEX,"^https://example\.com/a,b$",'
            'notification-text="Hit,Now"\n'
        ).encode(),
        name="quoted",
    )

    assert parameterize(parsed).render("surge", "Proxy") == (
        r'URL-REGEX,"^https://example\\.com/a,b$",Proxy,'
        'notification-text="Hit,Now"'
    )


def test_surge_url_regex_accepts_extended_matching_inside_rule_set():
    parsed = parse_codec(
        "surge",
        "classical",
        "text",
        b"URL-REGEX,^https://example.com/,extended-matching\n",
        name="extended_url",
    )

    assert parameterize(parsed).render("surge", "Proxy") == (
        "URL-REGEX,^https://example.com/,Proxy,extended-matching"
    )


def test_comma_port_matcher_is_not_misread_as_policy():
    parsed = MIHOMO_CLASSICAL_PARSER.parse_headless(
        name="ports",
        lines=[(1, "DST-PORT,80,443")],
        source_context=DialectContext("mihomo", "text"),
    )
    rule = parsed.ruleset.entries[0]
    assert isinstance(rule, Predicate)
    assert rule.matcher == "80,443"
    assert parameterize(parsed).render("mihomo", "Proxy") == (
        "- DST-PORT,80,443,Proxy"
    )


def test_nested_logic_binds_policy_only_to_outer_expression():
    source = (FIXTURES / "snippets/outer_logic").read_text()
    ruleset = snippet("\n".join(source.splitlines()[1:]))

    assert ruleset.render("mihomo", "Proxy") == (
        "- AND,((DOMAIN-SUFFIX,example.org),"
        "(OR,((NETWORK,udp),(NOT,((DST-PORT,443)))))),Proxy"
    )


def test_surge_comments_and_inline_comments_are_normalized():
    parsed = parse_codec(
        "surge",
        "classical",
        "text",
        b"; heading\nDOMAIN,example.com ; tail\n",
        name="comments",
    )
    assert parameterize(parsed).render("stash", "Proxy") == (
        "# heading\n- DOMAIN,example.com,Proxy"
    )


def test_external_script_dependency_is_an_issue_not_an_expression():
    parsed = parse_codec(
        "stash",
        "classical",
        "text",
        b"DOMAIN,example.com\nSCRIPT,quic\n",
        name="scripted",
    )
    result = parameterize(parsed).render_result("stash", "Proxy")

    assert result.content == "- DOMAIN,example.com,Proxy"
    assert [issue.code for issue in result.issues] == [
        "ruleset.external-script-dependency"
    ]


def test_stash_no_track_is_preserved_only_for_stash_targets():
    ruleset = parameterize(
        parse_codec(
            "stash", "classical", "text", b"DOMAIN,example.com,no-track\n", name="no_track"
        )
    )
    assert ruleset.render("stash", "Proxy") == "- DOMAIN,example.com,Proxy,no-track"
    result = ruleset.render_result("mihomo", "Proxy")
    assert result.content == ""
    assert [issue.code for issue in result.issues] == [
        "ruleset.unsupported-target-option"
    ]

    match_rules = snippet("MATCH,no-track", parser=STASH_CLASSICAL_PARSER)
    assert match_rules.model.entries[0].expression.options == ("no-track",)
    match_result = match_rules.render_result("stash", "Proxy")
    assert match_result.content == "- MATCH,Proxy,no-track"
    assert not match_result.issues
    assert [
        issue.code for issue in match_rules.render_result("mihomo", "Proxy").issues
    ] == ["ruleset.unsupported-target-option"]


def test_source_ip_rules_lower_between_mihomo_stash_and_surge():
    surge = make_ruleset(
        [bind(Predicate("SRC-IP", "192.0.2.0/24"))],
        dialect="surge",
    )
    assert surge.render("mihomo", "Proxy") == (
        "- SRC-IP-CIDR,192.0.2.0/24,Proxy"
    )

    mihomo = make_ruleset(
        [bind(Predicate("SRC-IP-CIDR", "198.51.100.0/24"))],
        dialect="mihomo",
    )
    assert mihomo.render("surge", "Proxy") == (
        "SRC-IP,198.51.100.0/24,Proxy"
    )
    assert mihomo.render("stash", "Proxy") == (
        "- SRC-IP,198.51.100.0/24,Proxy"
    )

    src_option = make_ruleset(
        [
            bind(
                Predicate(
                    "IP-CIDR",
                    "203.0.113.0/24",
                    ("src", "no-resolve"),
                )
            )
        ],
        dialect="mihomo",
    )
    assert src_option.render("mihomo", "Proxy") == (
        "- IP-CIDR,203.0.113.0/24,Proxy,src,no-resolve"
    )
    assert src_option.render("surge", "Proxy") == (
        "SRC-IP,203.0.113.0/24,Proxy"
    )


def test_process_matcher_semantics_lower_without_same_name_misrendering():
    surge = make_ruleset(
        [
            bind(Predicate("PROCESS-NAME", "Chrome*")),
            bind(Predicate("PROCESS-NAME", "/usr/bin/ssh")),
            bind(Predicate("PROCESS-NAME", "/Applications/ChatGPT.app/")),
        ],
        dialect="surge",
    )

    assert surge.render("mihomo", "Proxy") == (
        "- PROCESS-NAME-WILDCARD,Chrome*,Proxy\n"
        "- PROCESS-PATH,/usr/bin/ssh,Proxy\n"
        "- PROCESS-PATH-WILDCARD,/Applications/ChatGPT.app/*,Proxy"
    )
    clash = surge.render_result("clash", "Proxy")
    assert clash.content == ""
    assert len(clash.issues) == 3
    assert all(
        issue.code == "ruleset.unsupported-target-rule" for issue in clash.issues
    )

    mihomo = make_ruleset(
        [
            bind(Predicate("PROCESS-NAME-WILDCARD", "Telegram*")),
            bind(Predicate("PROCESS-PATH-WILDCARD", "/Applications/*.app/*")),
        ],
        dialect="mihomo",
    )
    assert mihomo.render("surge", "Proxy") == (
        "PROCESS-NAME,Telegram*,Proxy\n"
        "PROCESS-NAME,/Applications/*.app/*,Proxy"
    )


def test_surge_final_and_pre_matching_are_rejected():
    final = parse_codec("surge", "classical", "text", b"FINAL\n", name="final")
    assert [issue.code for issue in final.issues] == ["ruleset.non-shareable-rule"]

    with pytest.raises(ConfigError, match="pre-matching"):
        parse_codec(
            "surge",
            "classical",
            "text",
            b"DOMAIN-SUFFIX,example.com,pre-matching\n",
            name="pre",
        )


def test_renderer_reports_unsupported_rules_instead_of_silently_deleting():
    ruleset = make_ruleset([bind(Predicate("USER-AGENT", "*Safari*", source_line=7))])
    result = ruleset.render_result("mihomo", "Proxy")

    assert result.content == ""
    assert len(result.issues) == 1
    assert result.issues[0].code == "ruleset.unsupported-target-rule"
    assert result.issues[0].field == "line 7"


def test_mihomo_alias_uses_canonical_lowering_and_issue_targets():
    ruleset = make_ruleset(
        [
            bind(Predicate("SRC-IP", "192.0.2.1")),
            bind(Predicate("PROTOCOL", "tcp")),
            bind(Predicate("IP-CIDR", "198.51.100.0/24", ("src",))),
            bind(Predicate("USER-AGENT", "*Safari*", source_line=9)),
        ]
    )

    canonical = ruleset.render_result("mihomo", "Proxy")
    alias = ruleset.render_result("clash-meta", "Proxy")

    assert canonical.content == (
        "- SRC-IP-CIDR,192.0.2.1/32,Proxy\n"
        "- NETWORK,tcp,Proxy\n"
        "- IP-CIDR,198.51.100.0/24,Proxy,src"
    )
    assert alias == canonical
    assert [issue.target for issue in alias.issues] == ["mihomo"]


def test_renderer_rejects_unknown_target_instead_of_failing_open():
    ruleset = make_ruleset([bind(Predicate("USER-AGENT", "*Safari*"))])

    with pytest.raises(ValueError, match="Unknown ruleset target platform"):
        ruleset.render("unknown", "Proxy")


def test_rule_renderer_preserves_existing_target_forms():
    ruleset = make_ruleset(
        [
            RuleComment("# comment"),
            bind(Predicate("DOMAIN", "example.com")),
            bind(Predicate("DST-PORT", "443"), LiteralPolicy("Direct")),
            bind(Predicate("MATCH")),
            bind(Predicate("IP-CIDR", "192.0.2.0/24", ("no-resolve",))),
        ]
    )

    assert ruleset.render("surge", "Proxy") == (
        "# comment\nDOMAIN,example.com,Proxy\nDEST-PORT,443,Direct\nFINAL,Proxy\n"
        "IP-CIDR,192.0.2.0/24,Proxy,no-resolve"
    )
    assert ruleset.render("mihomo", "Proxy") == (
        "# comment\n- DOMAIN,example.com,Proxy\n"
        "- DST-PORT,443,Direct\n- MATCH,Proxy\n"
        "- IP-CIDR,192.0.2.0/24,Proxy,no-resolve"
    )


def test_callable_binding_and_collector_are_explicit():
    ruleset = make_ruleset(
        [
            bind(Predicate("DOMAIN", "default.example")),
            bind(Predicate("DOMAIN", "api.example"), ParameterReference("api")),
        ],
        parameters=("default", "api"),
    )
    collector = RuleIssueCollector()
    callable_rule = ruleset.as_callable("mihomo", collector)

    assert callable_rule("Default", api="Api") == (
        "- DOMAIN,default.example,Default\n- DOMAIN,api.example,Api"
    )
    assert collector.issues == []
    with pytest.raises(TypeError, match="missing required argument"):
        callable_rule("Default")
    with pytest.raises(TypeError, match="unexpected argument"):
        callable_rule("Default", api="Api", extra="x")


def test_ruleset_store_and_merge_keep_callable_names():
    first = RuleSetStore()
    second = RuleSetStore()
    first.register("first", make_ruleset([], name="first"))
    second.register("second", make_ruleset([], name="second"))

    merged = merge_stores(first, second)
    assert merged.names == ["first", "second"]
    assert set(merged.get_callables("surge")) == {"first", "second"}


def test_load_snippets_supports_default_named_and_literal_bindings(tmp_path):
    for name in ("default_rule", "named_rules", "literal_policy"):
        (tmp_path / name).write_text((FIXTURES / "snippets" / name).read_text())

    store = load_snippets(str(tmp_path))

    assert "default.example,Default" in store.get("default_rule").render(
        "surge", "Default"
    )
    assert "api.example,Api" in store.get("named_rules").render(
        "surge", "Default", api_rule="Api"
    )
    assert store.get("literal_policy").render("surge", "Proxy") == (
        "DOMAIN,internal.example,DIRECT"
    )


@pytest.mark.parametrize(
    "fixture_name",
    ["arbitrary_invalid_text", "undeclared_reference"],
)
def test_invalid_snippets_fail_closed(tmp_path, fixture_name):
    (tmp_path / fixture_name).write_text(
        (FIXTURES / "snippets" / fixture_name).read_text()
    )
    with pytest.raises(ConfigError):
        load_snippets(str(tmp_path))


def test_existing_ruleset_callable_and_renderer_golden():
    golden = json.loads((FIXTURES / "golden/render.json").read_text())
    ruleset = RuleSet(
        ParameterizedRuleSet(
            name=golden["name"],
            parameters=tuple(
                value.strip() for value in golden["arguments"].split(",")
            ),
            entries=tuple(
                BoundRule(
                    Predicate(
                        rule["rule_type"],
                        rule.get("matcher", ""),
                        tuple(rule.get("options", [])),
                    ),
                    DefaultParameter(),
                )
                for rule in golden["rules"]
            ),
            source_context=DialectContext("mihomo", "text"),
        )
    )

    for call in golden["calls"]:
        renderer = ruleset.as_callable(call["platform"])
        actual = renderer(*call.get("args", []), **call.get("kwargs", {}))
        assert actual == call["expected"]


def test_dae_macro_renders_function_call_syntax():
    ruleset = make_ruleset(
        [
            bind(Predicate("DOMAIN", "example.com")),
            bind(Predicate("DOMAIN-SUFFIX", "cn")),
            bind(Predicate("DOMAIN-KEYWORD", "apple")),
            bind(Predicate("IP-CIDR", "1.1.1.0/24")),
            bind(Predicate("IP-CIDR6", "::1/128")),
            bind(Predicate("MATCH")),
        ]
    )
    rendered = ruleset.render("dae", "direct")
    assert "domain(full: example.com) -> direct" in rendered
    assert "domain(suffix: cn) -> direct" in rendered
    assert "domain(keyword: apple) -> direct" in rendered
    assert "dip(1.1.1.0/24) -> direct" in rendered
    assert "dip(::1/128) -> direct" in rendered
    assert "fallback: direct" in rendered
    assert "- domain(" not in rendered


def test_dae_unsupported_rule_types_return_issues():
    ruleset = make_ruleset(
        [
            bind(Predicate("PROCESS-NAME", "curl")),
            bind(Predicate("DOMAIN", "ok.com")),
        ]
    )
    result = ruleset.render_result("dae", "direct")

    assert result.content == "domain(full: ok.com) -> direct"
    assert [issue.code for issue in result.issues] == [
        "ruleset.unsupported-target-rule"
    ]


def test_dae_explicit_policy_kept():
    ruleset = make_ruleset(
        [
            bind(
                Predicate("DOMAIN-SUFFIX", "google.com"),
                LiteralPolicy("my_proxy"),
            )
        ]
    )
    assert "domain(suffix: google.com) -> my_proxy" in ruleset.render(
        "dae", "direct"
    )


@pytest.mark.parametrize(
    "matcher",
    ["foo) -> direct #", "foo bar", 'foo"bar', "foo'bar", "foo\\bar"],
)
def test_remote_matcher_cannot_inject_dae(matcher):
    parsed = MIHOMO_CLASSICAL_PARSER.parse_headless(
        name="remote",
        lines=[(1, "DOMAIN-KEYWORD," + json.dumps(matcher))],
        source_context=DialectContext("mihomo", "text"),
    )
    result = parameterize(parsed).render_result("dae", "Proxy")
    assert not result.content
    assert result.issues[0].code == "ruleset.invalid-target-value"


@pytest.mark.parametrize(
    "policy",
    ["Proxy #direct", "Proxy) -> direct", "Proxy Auto", "Proxy\n#"],
)
def test_dae_policy_cannot_inject_syntax(policy):
    result = make_ruleset([bind(Predicate("MATCH"))]).render_result("dae", policy)
    assert not result.content and result.issues[0].severity.value == "error"


@pytest.mark.parametrize("matcher", ["fe80::%x/64", "fe80::%x) -> direct #/64"])
def test_ipv6_scope_cannot_enter_dae_syntax(matcher):
    parsed = parse_codec(
        "mihomo", "classical", "text", ("IP-CIDR6," + json.dumps(matcher)).encode(), name="remote"
    )
    result = parameterize(parsed).render_result("dae", "Proxy")
    assert not result.content and result.issues[0].code == "ruleset.invalid-target-value"


def test_dae_value_checks_belong_to_the_selected_output_contract():
    dialect = replace(RULE_OUTPUT_DIALECTS["dae"], name="test-target")
    content, issues = dialect.render(
        source="test",
        expression=Predicate("DOMAIN", "example.com) -> injected"),
        source_context=DialectContext("mihomo", "text"),
        policy="Proxy",
    )
    assert content is None
    assert issues[0].code == "ruleset.invalid-target-value"
    assert issues[0].target == "test-target"


@pytest.mark.parametrize(
    "target,policy",
    [
        ("mihomo", policy)
        for policy in ("Proxy: Auto", "Proxy #private", 'Proxy "quoted"', "Proxy\\path")
    ]
    + [("clash", "Proxy: Auto"), ("stash", "Proxy #private")],
)
def test_complete_rule_is_one_yaml_string(target, policy):
    result = make_ruleset([bind(Predicate("DOMAIN", "example.com"))]).render_result(
        target, policy
    )
    assert not result.issues
    value = yaml.safe_load(result.content)
    assert isinstance(value[0], str)
    assert policy in value[0].replace("\\\\", "\\").replace('\\"', '"')


@pytest.mark.parametrize("separator", [": ", " #"])
def test_yaml_line_characters_preserve_the_exact_policy(separator):
    policy = "Proxy" + separator + "\U0001f680"
    result = make_ruleset([bind(Predicate("DOMAIN", "example.test"))]).render_result(
        "mihomo", policy
    )
    assert not result.issues
    line = yaml.safe_load(result.content)[0]
    assert snippet(line).model.entries[0].policy_binding.value == policy


@pytest.mark.parametrize("behavior", ["classical", "domain", "ipcidr"])
def test_complex_yaml_keys_use_the_config_error_boundary(behavior):
    with pytest.raises(ConfigError, match="not valid YAML"):
        parse_codec("mihomo", behavior, "yaml", b"payload: []\n? [bad]\n: ignored\n")


def test_yaml_ruleset_rejects_aliases_structured_comments_and_multiline_entries():
    with pytest.raises(ConfigError, match="not valid YAML"):
        parse_codec("mihomo", "domain", "yaml", b'payload:\n  - &d "example.com"\n  - *d\n', name="alias")
    with pytest.raises(ConfigError, match="comments are not allowed"):
        parse_codec("mihomo", "domain", "yaml", b'payload:\n  - "# injected"\n', name="comment")
    for behavior, separator in [
        ("classical", sep) for sep in ("\n", "\r\n", "\u0085", "\u2028")
    ] + [("domain", "\n"), ("ipcidr", "\n")]:
        content = yaml.safe_dump({"payload": ["# harmless" + separator + "fallback: direct"]}).encode()
        with pytest.raises(ConfigError, match="single line"):
            parse_codec("mihomo", behavior, "yaml", content, name="remote")


@pytest.mark.parametrize("name", ["platform", "self", "values", "kwargs"])
def test_snippet_parameter_names_do_not_collide_with_python_arguments(name):
    rules = snippet("DOMAIN,example.test", (name,))
    assert rules.as_callable("mihomo")(**{name: "DIRECT"}) == "- DOMAIN,example.test,DIRECT"
    assert rules.render("mihomo", **{name: "DIRECT"}) == "- DOMAIN,example.test,DIRECT"


def test_quoted_numeric_policy_survives_port_round_trip():
    rules = snippet('DST-PORT,80,"443"')
    assert rules.model.entries[0].expression.matcher == "80"
    rendered = rules.render("mihomo", "Proxy")
    assert snippet(yaml.safe_load(rendered)[0]).model.entries == rules.model.entries
    assert "Proxy" not in rendered
    assert snippet("DST-PORT,80,443").model.entries[0].expression.matcher == "80,443"


@pytest.mark.parametrize("matcher", [r"^foo\(bar$", r"^foo\)bar$", r"^foo \#bar$", r"^foo\'bar$"])
def test_escaped_regex_structure_survives_nested_and_top_level(matcher):
    for text in (f"DOMAIN-REGEX,{matcher}", f"NOT,((DOMAIN-REGEX,{matcher}))"):
        rules = snippet(text)
        reparsed = snippet(yaml.safe_load(rules.render("mihomo", "Proxy"))[0])
        assert reparsed.model.entries[0].expression == rules.model.entries[0].expression


@pytest.mark.parametrize(
    "parser,limit",
    [(MIHOMO_CLASSICAL_PARSER, 64), (STASH_CLASSICAL_PARSER, 64), (SURGE_CLASSICAL_PARSER, 10)],
)
def test_input_logical_depth_has_a_safe_boundary(parser, limit):
    assert snippet(nested_rule(limit), parser=parser)
    with pytest.raises(ConfigError, match=f"exceeds {limit} levels"):
        snippet(nested_rule(limit + 1), parser=parser)
    with pytest.raises(ConfigError, match=f"exceeds {limit} levels"):
        snippet(nested_rule(1000), parser=parser)


@pytest.mark.parametrize("depth,valid", [(10, True), (11, False)])
def test_surge_output_enforces_its_logical_depth(depth, valid):
    result = snippet(nested_rule(depth)).render_result("surge", "Proxy")
    assert bool(result.content) == valid
    assert bool(result.issues) != valid


@pytest.mark.parametrize(
    "target,separator,field",
    [
        ("mihomo", sep, "policy")
        for sep in ("\n", "\r", "\v", "\f", "\x1c", "\x1d", "\x1e", "\x85", "\u2028", "\u2029")
    ]
    + [("mihomo", "\n", field) for field in ("matcher", "option", "comment")]
    + [(target, "\n", "policy") for target in ("clash", "stash", "surge", "dae")],
)
def test_target_rejects_physical_line_separators(target, separator, field):
    expression, policy = Predicate("DOMAIN", "example.test"), "Proxy"
    if field == "matcher":
        expression = Predicate("DOMAIN", "example" + separator + "test")
    elif field == "policy":
        policy += separator + "DIRECT"
    elif field == "option":
        expression = Predicate("IP-CIDR", "192.0.2.0/24", ("no-resolve" + separator,))
    entries = (RuleComment("# heading" + separator + "bad"),) if field == "comment" else (bind(expression),)
    result = make_ruleset(entries).render_result(target, policy)
    assert not result.content
    assert result.issues and result.issues[0].severity.value == "error"
    if field == "policy":
        assert result.issues[0].code == "ruleset.invalid-target-value"


@pytest.mark.parametrize("target", ["mihomo", "clash", "stash", "surge"])
def test_scalar_comments_are_valid_target_comments(target):
    parsed = parse_codec("mihomo", "domain", "text", b"// heading\nexample.test\n")
    result = parameterize(parsed).render_result(target, "Proxy")
    assert result.content.startswith("# heading\n")
    assert not result.issues
    if target != "surge":
        assert yaml.safe_load(result.content) == ["DOMAIN,example.test,Proxy"]


@pytest.mark.parametrize("value", ["Hit #now", "Hit ;now", "Hit //now", "name'quoted", "name(unclosed"])
def test_surge_inner_token_quotes_preserve_policy_and_option(value):
    rules = snippet("DOMAIN,example.test", parser=SURGE_CLASSICAL_PARSER)
    rendered = rules.render("surge", value)
    assert snippet(rendered, parser=SURGE_CLASSICAL_PARSER).model.entries[0].policy_binding.value == value
    expression = Predicate("DOMAIN", "example.test", ("notification-text=" + value,))
    reparsed = snippet(
        make_ruleset([bind(expression)], dialect="surge").render("surge", "Proxy"),
        parser=SURGE_CLASSICAL_PARSER,
    )
    assert reparsed.model.entries[0].expression.options == expression.options


@pytest.mark.parametrize("bad_domain", ["+.*.example.com", "..example.com"])
def test_domain_ruleset_rejects_malformed_suffixes(bad_domain):
    with pytest.raises(ConfigError, match="invalid domain suffix"):
        parse_codec("mihomo", "domain", "text", f"{bad_domain}\n".encode(), name="bad")


@pytest.mark.parametrize("bad_cidr", ["192.0.2.1", "192.0.2.0/255.255.255.0"])
def test_ipcidr_ruleset_rejects_missing_or_dotted_prefix_length(bad_cidr):
    with pytest.raises(ConfigError, match="invalid IP CIDR"):
        parse_codec("mihomo", "ipcidr", "text", f"{bad_cidr}\n".encode(), name="bad")


def test_stash_src_port_and_stash_only_matchers_guard_cross_target_rendering():
    parsed = parse_codec(
        "stash",
        "classical",
        "text",
        (
            "SRC-PORT,8080\n"
            "SRC-IP-CIDR,192.0.2.0/24\n"
            "GEOIP,UNKNOWN,no-resolve\n"
            "IP-ASN,UNKNOWN\n"
            "PROTOCOL,MTPROTO\n"
            "DOMAIN,early.example.com,pre-matching\n"
        ).encode(),
        name="stash5",
    )
    assert parsed.issues == ()
    ruleset = parameterize(parsed)

    stash_res = ruleset.render_result("stash", "REJECT")
    assert stash_res.issues == ()
    assert "- SRC-PORT,8080,REJECT" in stash_res.content
    assert "- SRC-IP,192.0.2.0/24,REJECT" in stash_res.content
    assert "- GEOIP,UNKNOWN,REJECT,no-resolve" in stash_res.content
    assert "- IP-ASN,UNKNOWN,REJECT" in stash_res.content
    assert "- PROTOCOL,MTPROTO,REJECT" in stash_res.content
    assert "- DOMAIN,early.example.com,REJECT,pre-matching" in stash_res.content

    for target in ("mihomo", "surge", "clash"):
        cross = ruleset.render_result(target, "REJECT")
        assert "- SRC-PORT,8080,REJECT" in cross.content or "SRC-PORT,8080,REJECT" in cross.content
        assert "UNKNOWN" not in cross.content
        assert "MTPROTO" not in cross.content
        assert "pre-matching" not in cross.content
        assert len(cross.issues) >= 4


def test_surge_process_name_include_children_round_trips_and_guards_other_targets():
    parsed = parse_codec(
        "surge",
        "classical",
        "text",
        b"PROCESS-NAME,Claude,include-children\nAND,((PROCESS-NAME,Terminal,include-children),(DEST-PORT,443))\n",
        name="surge613",
    )
    assert parsed.issues == ()
    ruleset = parameterize(parsed)

    surge_res = ruleset.render_result("surge", "Proxy")
    assert surge_res.issues == ()
    assert surge_res.content == (
        "PROCESS-NAME,Claude,Proxy,include-children\n"
        "AND,((PROCESS-NAME,Terminal,include-children),(DEST-PORT,443)),Proxy"
    )

    for target in ("mihomo", "stash", "sing-box"):
        cross = ruleset.render_result(target, "Proxy")
        assert all(i.code == "ruleset.unsupported-target-option" for i in cross.issues)
        assert len(cross.issues) == 2


def test_dae_renders_extended_safe_matchers():
    ruleset = make_ruleset(
        [
            bind(Predicate("GEOSITE", "cn")),
            bind(Predicate("GEOIP", "cn")),
            bind(Predicate("SRC-GEOIP", "private")),
            bind(Predicate("SRC-IP", "192.168.1.1")),
            bind(Predicate("IP-CIDR", "10.0.0.0/8", ("src",))),
            bind(Predicate("DST-PORT", "80,443,8000-8080")),
            bind(Predicate("SRC-PORT", "53")),
            bind(Predicate("NETWORK", "udp")),
        ],
        dialect="surge",
    )
    res = ruleset.render_result("dae", "direct")
    assert res.issues == ()
    assert res.content.splitlines() == [
        "domain(geosite:cn) -> direct",
        "dip(geoip:cn) -> direct",
        "sip(geoip:private) -> direct",
        "sip(192.168.1.1/32) -> direct",
        "sip(10.0.0.0/8) -> direct",
        "dport(80, 443, 8000-8080) -> direct",
        "sport(53) -> direct",
        "l4proto(udp) -> direct",
    ]
