"""Immutable output dialects for shareable rule sets."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import TypeAlias

import yaml

from subio_v2.adapters.catalog import normalize_format
from subio_v2.core.dialect import DialectContext
from subio_v2.core.results import ConversionIssue, IssueSeverity
from subio_v2.core.rule_model import (
    BoundRule, LogicalExpression, ParameterizedRuleSet, Predicate,
    RuleComment, RuleExpression, RuleRenderResult,
)
from subio_v2.rules._lowering import (
    LINE_BREAKS,
    canonical_source_form as _canonical_source_form,
    lower_src_ip_option as _lower_src_ip_option,
)
from subio_v2.rules.parser import (
    MAX_LOGIC_DEPTH,
    MIHOMO_PREDICATES,
    PORT_FRAGMENT_RE,
    PORT_RULE_TYPES,
    STASH_PREDICATES,
    SURGE_CLASSICAL_SPEC,
    SURGE_PREDICATES,
)
from subio_v2.rules.singbox import render_singbox_ruleset

LowerPredicate: TypeAlias = Callable[[Predicate, DialectContext], tuple[str, str, tuple[str, ...]]]
SerializePredicate: TypeAlias = Callable[[Predicate, str, str, tuple[str, ...], str | None], str]

_STASH_RENAMES = {
    "SRC-IP-CIDR": "SRC-IP",
    "PROCESS-NAME-WILDCARD": "PROCESS-NAME",
    "PROCESS-PATH-WILDCARD": "PROCESS-NAME",
}
_SURGE_RENAMES = {
    "MATCH": "FINAL",
    "DST-PORT": "DEST-PORT",
    "NETWORK": "PROTOCOL",
    "SRC-IP-CIDR": "SRC-IP",
    "PROCESS-NAME-WILDCARD": "PROCESS-NAME",
    "PROCESS-PATH": "PROCESS-NAME",
    "PROCESS-PATH-WILDCARD": "PROCESS-NAME",
}
_DAE_DOMAIN_MODES = {"DOMAIN": "full", "DOMAIN-SUFFIX": "suffix", "DOMAIN-KEYWORD": "keyword"}
_DAE_POLICY_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*")
_DAE_CIDR_RE = re.compile(r"[0-9A-Fa-f:./]+")
_DAE_MATCHER_RE = re.compile(r"[A-Za-z0-9_.-]+")
_DAE_GEO_RE = re.compile(r"[A-Za-z0-9_-]+")
_SURGE_PROTOCOLS = frozenset({"HTTP", "HTTPS", "TCP", "UDP", "QUIC", "STUN"})


@dataclass(frozen=True)
class RuleOutputDialect:
    """Executable output contract for one rule target dialect."""

    name: str
    rule_types: frozenset[str]
    option_names: frozenset[str]
    lower_predicate: LowerPredicate
    serialize_predicate: SerializePredicate
    option_prefixes: tuple[str, ...] = ()
    line_prefix: str = ""
    max_logic_depth: int = MAX_LOGIC_DEPTH
    unsupported_predicate: Callable[[str, str], str | None] | None = None
    validate_values: Callable[[str, str, str | None], str | None] | None = None

    def render_ruleset(
        self, ruleset: ParameterizedRuleSet, resolve_policy: Callable[[BoundRule], str],
    ) -> RuleRenderResult:
        issues = [replace(issue, target=self.name) for issue in ruleset.issues]
        lines: list[str] = []
        for entry in ruleset.entries:
            if isinstance(entry, RuleComment):
                if any(c in LINE_BREAKS or (not c.isprintable() and c != "\t") for c in entry.content):
                    issues.append(_issue(
                        ruleset.name, entry, self.name, "ruleset.invalid-target-value",
                        "Rule comments must contain a single printable line",
                    ))
                    continue
                lines.append(entry.content)
                continue
            rendered, expr_issues = self.render(
                source=ruleset.name, expression=entry.expression,
                source_context=ruleset.source_context, policy=resolve_policy(entry),
            )
            issues.extend(expr_issues)
            if rendered is not None:
                lines.append(rendered)
        return RuleRenderResult(content="\n".join(lines), issues=tuple(issues))

    def supports_rule(self, rule_type: str) -> bool:
        return rule_type in self.rule_types

    def supports_option(self, option: str) -> bool:
        return option in self.option_names or option.startswith(self.option_prefixes)

    def _check_common(
        self,
        source: str,
        expression: RuleExpression,
        rule_type: str,
        matcher: str,
        options: tuple[str, ...],
        policy: str | None,
    ) -> ConversionIssue | None:
        if any(c in LINE_BREAKS for value in (matcher, policy or "", *options) for c in value):
            return _issue(source, expression, self.name, "ruleset.invalid-target-value", "Rule values cannot contain line breaks")
        if not self.supports_rule(rule_type):
            return _issue(source, expression, self.name, "ruleset.unsupported-target-rule", f"Unsupported rule {rule_type} for {self.name}")
        if self.unsupported_predicate is not None and (reason := self.unsupported_predicate(rule_type, matcher)) is not None:
            return _issue(source, expression, self.name, "ruleset.unsupported-target-rule", reason)
        for option in options:
            if not self.supports_option(option) or (option == "include-children" and rule_type != "PROCESS-NAME"):
                return _issue(source, expression, self.name, "ruleset.unsupported-target-option", f"Unsupported rule option {option!r} for {self.name}")
        if self.validate_values is not None and (error := self.validate_values(rule_type, matcher, policy)) is not None:
            return _issue(source, expression, self.name, "ruleset.invalid-target-value", error)
        return None

    def _format_top_level(self, content: str, nested: bool) -> str:
        if nested:
            return content
        if self.line_prefix == "- " and (
            re.search(r":(?:\s|$)|\s#", content)
            or any(not c.isprintable() for c in content)
            or content != content.rstrip()
        ):
            content = yaml.safe_dump(content, default_style='"', allow_unicode=True, width=2**31 - 1).rstrip("\n")
        return f"{self.line_prefix}{content}"

    def render(
        self,
        *,
        source: str,
        expression: RuleExpression,
        source_context: DialectContext,
        policy: str | None,
        nested: bool = False,
        logic_depth: int = 0,
    ) -> tuple[str | None, tuple[ConversionIssue, ...]]:
        if isinstance(expression, LogicalExpression):
            return self._render_logical(
                source=source, expression=expression, source_context=source_context,
                policy=policy, nested=nested, logic_depth=logic_depth + 1,
            )
        return self._render_predicate(
            source=source, predicate=expression, source_context=source_context,
            policy=policy, nested=nested,
        )

    def _render_logical(
        self,
        *,
        source: str,
        expression: LogicalExpression,
        source_context: DialectContext,
        policy: str | None,
        nested: bool,
        logic_depth: int,
    ) -> tuple[str | None, tuple[ConversionIssue, ...]]:
        if logic_depth > self.max_logic_depth:
            return None, (_issue(
                source, expression, self.name, "ruleset.unsupported-target-rule",
                f"Logical rule exceeds {self.name}'s max nesting depth ({self.max_logic_depth})",
            ),)
        if (err := self._check_common(source, expression, expression.operator, "", expression.options, policy)) is not None:
            return None, (err,)

        operands: list[str] = []
        issues: list[ConversionIssue] = []
        for operand in expression.operands:
            rendered, op_issues = self.render(
                source=source, expression=operand, source_context=source_context,
                policy=None, nested=True, logic_depth=logic_depth,
            )
            issues.extend(op_issues)
            if rendered is None:
                return None, tuple(issues)
            operands.append(f"({rendered})")

        content = _format_rule_fields([expression.operator, f"({','.join(operands)})"], policy, expression.options)
        return self._format_top_level(content, nested), tuple(issues)

    def _render_predicate(
        self,
        *,
        source: str,
        predicate: Predicate,
        source_context: DialectContext,
        policy: str | None,
        nested: bool,
    ) -> tuple[str | None, tuple[ConversionIssue, ...]]:
        rule_type, matcher, options = self.lower_predicate(predicate, source_context)
        if (err := self._check_common(source, predicate, rule_type, matcher, options, policy)) is not None:
            return None, (err,)
        content = self.serialize_predicate(predicate, rule_type, matcher, options, policy)
        return self._format_top_level(content, nested), ()


def _lower_mihomo(predicate: Predicate, source_context: DialectContext) -> tuple[str, str, tuple[str, ...]]:
    rule_type, matcher = _canonical_source_form(predicate, source_context, allow_cross_dialect_aliases=True)
    return rule_type, matcher, predicate.options


def _lower_dae(predicate: Predicate, source_context: DialectContext) -> tuple[str, str, tuple[str, ...]]:
    rule_type, matcher = _canonical_source_form(predicate, source_context, allow_cross_dialect_aliases=True)
    options = predicate.options
    if rule_type in {"IP-CIDR", "IP-CIDR6"} and "src" in options:
        rule_type = "SRC-IP-CIDR"
        options = tuple(o for o in options if o != "src")
    return rule_type, matcher, options


def _lower_with_renames(renames: dict[str, str]) -> LowerPredicate:
    def _lower(predicate: Predicate, source_context: DialectContext) -> tuple[str, str, tuple[str, ...]]:
        rule_type, matcher = _canonical_source_form(predicate, source_context)
        rule_type, options = _lower_src_ip_option(rule_type, predicate.options)
        return renames.get(rule_type, rule_type), matcher, options

    return _lower


def _reject_unknown_geo_or_asn(target: str) -> Callable[[str, str], str | None]:
    def _check(rule_type: str, matcher: str) -> str | None:
        upper = matcher.strip().upper()
        if rule_type in {"GEOIP", "SRC-GEOIP", "IP-ASN", "SRC-IP-ASN"} and upper == "UNKNOWN":
            return f"Unsupported {rule_type} matcher {matcher!r} for {target}"
        if target == "surge" and rule_type == "PROTOCOL" and upper not in _SURGE_PROTOCOLS:
            return f"Unsupported PROTOCOL matcher {matcher!r} for surge"
        return None

    return _check


def _valid_port_list(matcher: str) -> bool:
    parts = [p.strip() for p in matcher.split(",")]
    if not parts or any(not PORT_FRAGMENT_RE.fullmatch(p) for p in parts):
        return False
    for part in parts:
        start_s, _, end_s = part.partition("-")
        start = int(start_s)
        end = int(end_s) if end_s else start
        if not (0 <= start <= end <= 65535):
            return False
    return True


def _validate_dae_values(rule_type: str, matcher: str, policy: str | None) -> str | None:
    err = "Rule matcher or policy cannot be represented safely in dae"
    if policy is None or not _DAE_POLICY_RE.fullmatch(policy):
        return err
    if rule_type == "MATCH":
        return None
    if rule_type in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
        _, sep, prefix = matcher.rpartition("/")
        if sep and prefix.isascii() and prefix.isdigit() and _DAE_CIDR_RE.fullmatch(matcher):
            try:
                ipaddress.ip_network(matcher, strict=False)
                return None
            except ValueError:
                pass
        return err
    if rule_type in {"GEOSITE", "GEOIP", "SRC-GEOIP"}:
        return None if _DAE_GEO_RE.fullmatch(matcher) else err
    if rule_type in {"DST-PORT", "SRC-PORT"}:
        return None if _valid_port_list(matcher) else err
    if rule_type == "NETWORK":
        return None if matcher.lower() in {"tcp", "udp"} else err
    return None if _DAE_MATCHER_RE.fullmatch(matcher) else err


def _format_rule_fields(fields: list[str], policy: str | None, options: tuple[str, ...]) -> str:
    if policy is not None:
        fields.append(_serialize_token(policy, force_quote=bool(PORT_FRAGMENT_RE.fullmatch(policy))))
    fields.extend(_serialize_option(opt) for opt in options)
    return ",".join(fields)


def _serialize_predicate(
    _predicate: Predicate, rule_type: str, matcher: str, options: tuple[str, ...], policy: str | None,
) -> str:
    fields = [rule_type, *([_serialize_matcher(rule_type, matcher)] if matcher else [])]
    return _format_rule_fields(fields, policy, options)


def _serialize_dae(
    _predicate: Predicate, rule_type: str, matcher: str, _opts: tuple[str, ...], policy: str | None,
) -> str:
    assert policy is not None
    if rule_type in {"MATCH", "FINAL"}:
        return f"fallback: {policy}"
    if (mode := _DAE_DOMAIN_MODES.get(rule_type)) is not None:
        return f"domain({mode}: {matcher}) -> {policy}"
    if rule_type == "GEOSITE":
        return f"domain(geosite:{matcher}) -> {policy}"
    if rule_type == "GEOIP":
        return f"dip(geoip:{matcher}) -> {policy}"
    if rule_type == "SRC-GEOIP":
        return f"sip(geoip:{matcher}) -> {policy}"
    if rule_type == "SRC-IP-CIDR":
        return f"sip({matcher}) -> {policy}"
    if rule_type in {"DST-PORT", "SRC-PORT"}:
        fn = "dport" if rule_type == "DST-PORT" else "sport"
        formatted = ", ".join(p.strip() for p in matcher.split(","))
        return f"{fn}({formatted}) -> {policy}"
    if rule_type == "NETWORK":
        return f"l4proto({matcher.lower()}) -> {policy}"
    return f"dip({matcher}) -> {policy}"


def _serialize_token(value: str, *, force_quote: bool = False) -> str:
    if not force_quote and not (
        any(c in value for c in (",", '"', "'", "(", ")"))
        or value.endswith("\\")
        or re.search(r"(?:^|\s)(?:#|;|//)", value)
        or value != value.strip()
    ):
        return value
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _serialize_matcher(rule_type: str, matcher: str) -> str:
    if rule_type in PORT_RULE_TYPES:
        fragments = matcher.split(",")
        if fragments and all(PORT_FRAGMENT_RE.fullmatch(f) for f in fragments):
            return matcher
    return _serialize_token(matcher)


def _serialize_option(option: str) -> str:
    if "=" not in option:
        return option
    name, value = option.split("=", 1)
    return f"{name}={_serialize_token(value)}"


def _issue(source: str, expression: RuleExpression | RuleComment, target: str, code: str, message: str) -> ConversionIssue:
    return ConversionIssue(
        severity=IssueSeverity.ERROR, node=None, protocol=None, source=source, target=target,
        field=f"line {expression.source_line}" if expression.source_line is not None else None,
        message=message, stage="render", code=code,
    )


_CLASH_RULE_TYPES = frozenset({
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6",
    "GEOIP", "DST-PORT", "SRC-PORT", "PROCESS-NAME", "MATCH",
})
_DAE_RULE_TYPES = frozenset({
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
    "GEOSITE", "GEOIP", "SRC-GEOIP",
    "IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR",
    "DST-PORT", "SRC-PORT", "NETWORK",
    "MATCH",
})

RULE_OUTPUT_DIALECTS: Mapping[str, RuleOutputDialect] = MappingProxyType({
    "mihomo": RuleOutputDialect(
        name="mihomo", rule_types=MIHOMO_PREDICATES | {"MATCH", "AND", "OR", "NOT"},
        option_names=frozenset({"src", "no-resolve"}), line_prefix="- ",
        lower_predicate=_lower_mihomo, serialize_predicate=_serialize_predicate,
        unsupported_predicate=_reject_unknown_geo_or_asn("mihomo"),
    ),
    "clash": RuleOutputDialect(
        name="clash", rule_types=_CLASH_RULE_TYPES,
        option_names=frozenset({"no-resolve"}), line_prefix="- ",
        lower_predicate=_lower_mihomo, serialize_predicate=_serialize_predicate,
        unsupported_predicate=_reject_unknown_geo_or_asn("clash"),
    ),
    "stash": RuleOutputDialect(
        name="stash", rule_types=(STASH_PREDICATES - {"SCRIPT"}) | {"MATCH", "AND", "OR", "NOT"},
        option_names=frozenset({"no-resolve", "no-track", "pre-matching"}), line_prefix="- ",
        lower_predicate=_lower_with_renames(_STASH_RENAMES), serialize_predicate=_serialize_predicate,
    ),
    "surge": RuleOutputDialect(
        name="surge", rule_types=(SURGE_PREDICATES - {"SCRIPT"}) | {"FINAL", "AND", "OR", "NOT"},
        option_names=frozenset({"no-resolve", "extended-matching", "include-children", "requires-resolve"}),
        option_prefixes=SURGE_CLASSICAL_SPEC.option_prefixes,
        max_logic_depth=SURGE_CLASSICAL_SPEC.max_logic_depth or MAX_LOGIC_DEPTH,
        lower_predicate=_lower_with_renames(_SURGE_RENAMES), serialize_predicate=_serialize_predicate,
        unsupported_predicate=_reject_unknown_geo_or_asn("surge"),
    ),
    "dae": RuleOutputDialect(
        name="dae", rule_types=_DAE_RULE_TYPES,
        option_names=frozenset({"no-resolve"}),
        lower_predicate=_lower_dae, serialize_predicate=_serialize_dae,
        unsupported_predicate=_reject_unknown_geo_or_asn("dae"),
        validate_values=_validate_dae_values,
    ),
})


def render_ruleset_for_target(
    platform: str, ruleset: ParameterizedRuleSet, resolve_policy: Callable[[BoundRule], str],
) -> RuleRenderResult:
    normalized = normalize_format(platform)
    if normalized == "sing-box":
        return render_singbox_ruleset(ruleset, resolve_policy)
    dialect = RULE_OUTPUT_DIALECTS.get(normalized)
    if dialect is None:
        raise ValueError(f"Unknown ruleset target platform: {normalized}")
    return dialect.render_ruleset(ruleset, resolve_policy)
