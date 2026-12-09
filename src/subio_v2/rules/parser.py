from __future__ import annotations

import re
from dataclasses import dataclass, field

from subio_v2.core.dialect import DialectContext
from subio_v2.core.errors import ConfigError
from subio_v2.core.results import ConversionIssue, IssueSeverity
from subio_v2.core.rule_model import (
    BoundRule,
    DefaultParameter,
    HeadlessRuleSet,
    LiteralPolicy,
    LogicalExpression,
    ParameterizedEntry,
    ParameterizedRuleSet,
    ParameterReference,
    Predicate,
    RuleComment,
    RuleExpression,
    RuleSetEntry,
    RuleSetParseResult,
)

IDENTIFIER_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
POLICY_PLACEHOLDER_RE = re.compile(r"^\{\{\s*([A-Za-z][A-Za-z0-9_]*)\s*\}\}$")
RULE_TYPE_RE = re.compile(r"^[A-Z][A-Z0-9-]*$")
_PORT_FRAGMENT_RE = re.compile(r"\d+(?:-\d+)?")
_PORT_RULE_TYPES = frozenset({"DST-PORT", "SRC-PORT", "DEST-PORT", "IN-PORT"})
LOGICAL_RULES = frozenset({"AND", "OR", "NOT"})
MAX_LOGIC_DEPTH = 64

MIHOMO_PREDICATES = frozenset({
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
    "GEOSITE", "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "IP-ASN", "GEOIP",
    "SRC-GEOIP", "SRC-IP-ASN", "SRC-IP-CIDR", "SRC-IP-SUFFIX",
    "DST-PORT", "SRC-PORT", "IN-PORT", "IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME",
    "PROCESS-PATH", "PROCESS-PATH-WILDCARD", "PROCESS-PATH-REGEX",
    "PROCESS-NAME", "PROCESS-NAME-WILDCARD", "PROCESS-NAME-REGEX",
    "UID", "NETWORK", "DSCP",
})

STASH_PREDICATES = frozenset({
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "DOMAIN-REGEX",
    "GEOSITE", "IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP", "SRC-IP", "DST-PORT",
    "PROCESS-NAME", "PROCESS-PATH", "USER-AGENT", "URL-REGEX", "NETWORK", "PROTOCOL", "SCRIPT",
})

SURGE_PREDICATES = frozenset({
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
    "IP-CIDR", "IP-CIDR6", "IP-ASN", "GEOIP", "SRC-IP", "SRC-PORT", "DEST-PORT", "IN-PORT",
    "PROCESS-NAME", "USER-AGENT", "URL-REGEX", "PROTOCOL", "DEVICE-NAME", "MAC-ADDRESS",
    "HOSTNAME-TYPE", "SUBNET", "CELLULAR-RADIO", "CELLULAR-CARRIER", "SCRIPT",
})


@dataclass(frozen=True)
class ClassicalDialectSpec:
    dialect: str
    predicates: frozenset[str]
    allowed_options: dict[str, frozenset[str]] = field(default_factory=dict)
    non_shareable_rules: frozenset[str] = frozenset()
    external_dependency_rules: frozenset[str] = frozenset()
    external_ruleset_rules: frozenset[str] = frozenset()
    catch_all_rules: frozenset[str] = frozenset()
    global_options: frozenset[str] = frozenset()
    option_prefixes: tuple[str, ...] = ()
    comment_prefixes: tuple[str, ...] = ("#", "//")
    max_logic_depth: int | None = None


_NO_RESOLVE = frozenset({"no-resolve"})
_EXTENDED_MATCHING = frozenset({"extended-matching"})
_IP_OPTION_RULES = ("GEOIP", "IP-ASN", "IP-CIDR", "IP-CIDR6")

MIHOMO_CLASSICAL_SPEC = ClassicalDialectSpec(
    dialect="mihomo",
    predicates=MIHOMO_PREDICATES,
    allowed_options=dict.fromkeys((*_IP_OPTION_RULES, "IP-SUFFIX"), frozenset({"no-resolve", "src"})),
    non_shareable_rules=frozenset({"RULE-SET", "SUB-RULE"}),
    catch_all_rules=frozenset({"MATCH"}),
)

STASH_CLASSICAL_SPEC = ClassicalDialectSpec(
    dialect="stash",
    predicates=STASH_PREDICATES,
    allowed_options=dict.fromkeys(_IP_OPTION_RULES, _NO_RESOLVE),
    non_shareable_rules=frozenset({"FINAL"}),
    external_dependency_rules=frozenset({"SCRIPT"}),
    external_ruleset_rules=frozenset({"RULE-SET"}),
    catch_all_rules=frozenset({"MATCH"}),
    global_options=frozenset({"no-track"}),
)

SURGE_CLASSICAL_SPEC = ClassicalDialectSpec(
    dialect="surge",
    predicates=SURGE_PREDICATES,
    allowed_options={
        **dict.fromkeys(("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD", "URL-REGEX"), _EXTENDED_MATCHING),
        **dict.fromkeys(_IP_OPTION_RULES, _NO_RESOLVE),
        "SCRIPT": frozenset({"requires-resolve"}),
    },
    non_shareable_rules=frozenset({"MATCH", "FINAL"}),
    external_dependency_rules=frozenset({"SCRIPT"}),
    external_ruleset_rules=frozenset({"RULE-SET", "DOMAIN-SET"}),
    option_prefixes=("notification-text=", "notification-interval=", "always-capture="),
    comment_prefixes=("#", "//", ";"),
    max_logic_depth=10,
)


def validate_identifier(value: str, kind: str) -> str:
    if not isinstance(value, str) or not IDENTIFIER_RE.fullmatch(value):
        raise ValueError(f"Invalid ruleset {kind} {value!r}: expected an ASCII identifier starting with a letter")
    return value


def parse_argument_names(args: str) -> tuple[str, ...]:
    if not isinstance(args, str):
        raise ValueError("Invalid ruleset arguments: expected a comma-separated string")
    parts = tuple(part.strip() for part in args.split(","))
    if not parts or any(not part for part in parts):
        raise ValueError("Invalid ruleset arguments: argument names cannot be empty")
    seen: set[str] = set()
    for name in parts:
        validate_identifier(name, "argument")
        if name in seen:
            raise ValueError(f"Duplicate ruleset argument: {name}")
        seen.add(name)
    return parts


def _iter_unquoted_chars(value: str, *, strict: bool = False):
    """Yield (index, char, depth) for characters outside quotes/escapes."""
    depth = 0
    quote: str | None = None
    escaped = False
    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if quote is not None:
            if char == quote:
                quote = None
            continue
        if char in {'"', "'"}:
            quote = char
            continue
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if strict and depth < 0:
                raise ValueError("unbalanced closing parenthesis")
        yield index, char, depth
    if strict:
        if quote is not None:
            raise ValueError("unterminated quoted value")
        if depth != 0:
            raise ValueError("unbalanced parentheses")


def split_rule_tokens(value: str, *, decode: bool = True) -> tuple[str, ...]:
    """Split on top-level commas without truncating logical expressions."""
    tokens: list[str] = []
    start = 0
    for index, char, depth in _iter_unquoted_chars(value, strict=True):
        if char == "," and depth == 0:
            tokens.append(value[start:index].strip())
            start = index + 1
    tokens.append(value[start:].strip())
    return tuple(_decode_token(token) for token in tokens) if decode else tuple(tokens)


def _decode_token(token: str) -> str:
    if len(token) < 2 or token[0] not in {'"', "'"} or token[-1] != token[0]:
        return token
    result: list[str] = []
    escaped = False
    quote = token[0]
    for char in token[1:-1]:
        if escaped:
            result.extend((char,) if char in {quote, "\\"} else ("\\", char))
            escaped = False
        elif char == "\\":
            escaped = True
        else:
            result.append(char)
    if escaped:
        result.append("\\")
    return "".join(result)


@dataclass
class _ParseCtx:
    source: str
    line_number: int
    parameter_names: tuple[str, ...]
    parameterized: bool
    issues: list[ConversionIssue]

    def fail(self, message: str) -> None:
        raise ConfigError(f"Invalid ruleset {self.source!r} at line {self.line_number}: {message}")

    def add_issue(self, code: str, message: str) -> None:
        self.issues.append(ConversionIssue(
            severity=IssueSeverity.ERROR, node=None, protocol=None,
            source=self.source, target=None, field=f"line {self.line_number}",
            message=message, stage="parse", code=code,
        ))


class ClassicalRuleParser:
    def __init__(self, spec: ClassicalDialectSpec):
        self.spec = spec

    def parse_headless(
        self, *, name: str, lines: list[tuple[int, str]], source_context: DialectContext,
    ) -> RuleSetParseResult:
        entries: list[RuleSetEntry] = []
        issues: list[ConversionIssue] = []
        for line_number, raw_line in lines:
            parsed = self._parse_line(raw_line, _ParseCtx(name, line_number, (), False, issues))
            if parsed is not None:
                assert not isinstance(parsed, BoundRule)
                entries.append(parsed)
        if not entries and not issues:
            raise ConfigError(f"Ruleset {name!r} contains no rules or comments")
        return RuleSetParseResult(
            ruleset=HeadlessRuleSet(name=name, source_context=source_context, behavior="classical", entries=tuple(entries)),
            issues=tuple(issues),
        )

    def parse_snippet(
        self, *, name: str, parameter_names: tuple[str, ...], content: str, source_context: DialectContext,
    ) -> ParameterizedRuleSet:
        entries: list[ParameterizedEntry] = []
        issues: list[ConversionIssue] = []
        for line_number, raw_line in enumerate(content.splitlines(), start=2):
            parsed = self._parse_line(raw_line, _ParseCtx(name, line_number, parameter_names, True, issues))
            if parsed is not None:
                entries.append(parsed)
        if not any(isinstance(entry, BoundRule) for entry in entries):
            raise ConfigError(f"Snippet {name!r} contains no Mihomo classical rules")
        return ParameterizedRuleSet(
            name=name, parameters=parameter_names, entries=tuple(entries),
            source_context=source_context, issues=tuple(issues),
        )

    def _parse_line(self, raw_line: str, ctx: _ParseCtx) -> RuleSetEntry | BoundRule | None:
        line = raw_line.strip()
        if not line:
            return None
        for prefix in self.spec.comment_prefixes:
            if line.startswith(prefix):
                return RuleComment(content=f"# {line[len(prefix):].strip()}".rstrip(), source_line=ctx.line_number)
        line = self._strip_inline_comment(line)
        if not line:
            return None
        if line.startswith("- "):
            ctx.fail("YAML list syntax is not valid text format")
        try:
            tokens = split_rule_tokens(line, decode=False)
        except ValueError as exc:
            ctx.fail(str(exc))

        expression, binding = self._parse_tokens(tokens, ctx, subrule=False, logic_depth=0)
        if expression is None:
            return None
        if ctx.parameterized:
            assert binding is not None
            return BoundRule(expression=expression, policy_binding=binding)
        return expression

    def _reject_or_record(self, ctx: _ParseCtx, snippet_msg: str, code: str, issue_msg: str) -> tuple[None, None]:
        if ctx.parameterized:
            ctx.fail(snippet_msg)
        ctx.add_issue(code, issue_msg)
        return None, None

    def _parse_tokens(
        self, tokens: tuple[str, ...], ctx: _ParseCtx, *, subrule: bool, logic_depth: int,
    ) -> tuple[RuleExpression | None, object | None]:
        if not tokens or not tokens[0]:
            ctx.fail("missing rule type")

        rule_type = _decode_token(tokens[0]).upper()
        if not RULE_TYPE_RE.fullmatch(rule_type):
            ctx.fail(f"invalid rule type {tokens[0]!r}")

        if rule_type in self.spec.external_dependency_rules:
            return self._reject_or_record(
                ctx, f"{rule_type} is not self-contained",
                "ruleset.external-script-dependency",
                f"{rule_type} depends on a script defined outside the shareable ruleset",
            )
        if rule_type in self.spec.external_ruleset_rules:
            return self._reject_or_record(
                ctx, f"{rule_type} is not self-contained",
                "ruleset.external-ruleset-dependency",
                f"{rule_type} depends on another resource outside this ruleset",
            )
        if rule_type in self.spec.non_shareable_rules:
            return self._reject_or_record(
                ctx, f"{rule_type} is not allowed in a Mihomo classical snippet",
                "ruleset.non-shareable-rule",
                f"{rule_type} is not valid in a shareable {self.spec.dialect} ruleset",
            )
        if rule_type in LOGICAL_RULES:
            return self._parse_logical(rule_type, tokens, ctx, subrule=subrule, logic_depth=logic_depth)

        bind_policy = ctx.parameterized and not subrule
        if rule_type in self.spec.catch_all_rules:
            binding, options = self._binding_and_options(rule_type, tokens[1:], ctx, bind_policy)
            if subrule:
                ctx.fail(f"{rule_type} cannot be a logical sub-rule")
            self._validate_options(rule_type, options, ctx)
            return Predicate(rule_type=rule_type, options=options, source_line=ctx.line_number), binding

        if rule_type not in self.spec.predicates:
            return self._reject_or_record(
                ctx, f"unknown Mihomo rule type {rule_type}",
                "ruleset.unknown-rule",
                f"Unknown {self.spec.dialect} ruleset rule type: {rule_type}",
            )

        matcher, suffix = self._matcher_and_suffix(rule_type, tokens[1:])
        if not matcher:
            ctx.fail(f"{rule_type} requires a matcher")
        binding, options = self._binding_and_options(rule_type, suffix, ctx, bind_policy)
        self._validate_options(rule_type, options, ctx)
        return Predicate(rule_type=rule_type, matcher=matcher, options=options, source_line=ctx.line_number), binding

    def _parse_logical(
        self, rule_type: str, tokens: tuple[str, ...], ctx: _ParseCtx, *, subrule: bool, logic_depth: int,
    ) -> tuple[LogicalExpression | None, object | None]:
        next_depth = logic_depth + 1
        limit = min(self.spec.max_logic_depth or MAX_LOGIC_DEPTH, MAX_LOGIC_DEPTH)
        if next_depth > limit:
            ctx.fail(f"logical nesting exceeds {limit} levels")
        if len(tokens) < 2:
            ctx.fail(f"{rule_type} requires sub-rules")

        child_values = self._logical_children(tokens[1], ctx)
        if rule_type == "NOT" and len(child_values) != 1:
            ctx.fail("NOT requires exactly one sub-rule")
        if rule_type in {"AND", "OR"} and len(child_values) < 2:
            ctx.fail(f"{rule_type} requires at least two sub-rules")

        child_ctx = _ParseCtx(ctx.source, ctx.line_number, ctx.parameter_names, False, ctx.issues)
        operands: list[RuleExpression] = []
        for child in child_values:
            try:
                child_tokens = split_rule_tokens(child, decode=False)
            except ValueError as exc:
                ctx.fail(str(exc))
            expression, binding = self._parse_tokens(child_tokens, child_ctx, subrule=True, logic_depth=next_depth)
            if binding is not None:
                ctx.fail("logical sub-rules cannot bind a policy")
            if expression is None:
                return None, None
            operands.append(expression)

        binding, options = self._binding_and_options(rule_type, tokens[2:], ctx, ctx.parameterized and not subrule)
        self._validate_options(rule_type, options, ctx)
        return LogicalExpression(operator=rule_type, operands=tuple(operands), options=options, source_line=ctx.line_number), binding

    @staticmethod
    def _matcher_and_suffix(rule_type: str, values: tuple[str, ...]) -> tuple[str, tuple[str, ...]]:
        if not values:
            return "", ()
        remaining = list(values)
        if rule_type in _PORT_RULE_TYPES:
            parts = [_decode_token(remaining.pop(0))]
            while remaining and _PORT_FRAGMENT_RE.fullmatch(remaining[0]):
                parts.append(remaining.pop(0))
            return ",".join(parts).strip(), tuple(remaining)
        return _decode_token(remaining.pop(0)), tuple(remaining)

    def _logical_children(self, value: str, ctx: _ParseCtx) -> tuple[str, ...]:
        outer = self._strip_wrapping_parentheses(value, ctx)
        try:
            parts = split_rule_tokens(outer, decode=False)
        except ValueError as exc:
            ctx.fail(str(exc))
        return tuple(self._strip_wrapping_parentheses(part, ctx) for part in parts)

    @staticmethod
    def _strip_wrapping_parentheses(value: str, ctx: _ParseCtx) -> str:
        if len(value) < 2 or value[0] != "(" or value[-1] != ")":
            ctx.fail("logical sub-rules must be parenthesized")
        try:
            for index, char, depth in _iter_unquoted_chars(value, strict=True):
                if char == ")" and depth == 0 and index != len(value) - 1:
                    ctx.fail("logical parentheses do not wrap the entire value")
        except ValueError:
            ctx.fail("unbalanced logical expression")
        return value[1:-1].strip()

    def _binding_and_options(
        self, rule_type: str, suffix: tuple[str, ...], ctx: _ParseCtx, bind_policy: bool,
    ) -> tuple[object | None, tuple[str, ...]]:
        decoded = tuple(_decode_token(value) for value in suffix)
        if not bind_policy:
            return None, tuple(self._normalize_option(v) for v in decoded)

        if not decoded or self._is_option(rule_type, decoded[0].lower()):
            binding: object = DefaultParameter()
            options = decoded
        else:
            policy, options = decoded[0], decoded[1:]
            placeholder = POLICY_PLACEHOLDER_RE.fullmatch(policy)
            if placeholder:
                name = placeholder.group(1)
                if name not in ctx.parameter_names:
                    ctx.fail(f"references undeclared argument {name!r}")
                binding = ParameterReference(name)
            elif "{{" in policy or "}}" in policy:
                ctx.fail("invalid policy parameter reference")
            elif not policy:
                ctx.fail("policy cannot be empty")
            else:
                binding = LiteralPolicy(policy)
        return binding, tuple(self._normalize_option(v) for v in options)

    @staticmethod
    def _normalize_option(value: str) -> str:
        if "=" not in value:
            return value.lower()
        name, option_value = value.split("=", 1)
        return f"{name.lower()}={_decode_token(option_value.strip())}"

    def _validate_options(self, rule_type: str, options: tuple[str, ...], ctx: _ParseCtx) -> None:
        for option in options:
            if option == "pre-matching" and self.spec.dialect == "surge":
                ctx.fail("pre-matching is not valid inside a Surge Rule Set")
            if not self._is_option(rule_type, option):
                ctx.fail(f"unsupported {self.spec.dialect} option {option!r} for {rule_type}")

    def _is_option(self, rule_type: str, value: str) -> bool:
        allowed = self.spec.allowed_options.get(rule_type, frozenset())
        return value in allowed or value in self.spec.global_options or value.startswith(self.spec.option_prefixes)

    def _strip_inline_comment(self, value: str) -> str:
        for index, char, depth in _iter_unquoted_chars(value):
            if char in {"(", ")"} or depth or (index and not value[index - 1].isspace()):
                continue
            if char in {"#", ";"} and char in self.spec.comment_prefixes:
                return value[:index].rstrip()
            if value.startswith("//", index) and "//" in self.spec.comment_prefixes:
                return value[:index].rstrip()
        return value


MIHOMO_CLASSICAL_PARSER = ClassicalRuleParser(MIHOMO_CLASSICAL_SPEC)
STASH_CLASSICAL_PARSER = ClassicalRuleParser(STASH_CLASSICAL_SPEC)
SURGE_CLASSICAL_PARSER = ClassicalRuleParser(SURGE_CLASSICAL_SPEC)
