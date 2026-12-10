from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, replace
from typing import Annotated, Any, Callable, Literal

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    ValidationInfo,
    field_validator,
    model_validator,
)

from subio_v2.core.dialect import DialectContext
from subio_v2.core.errors import ConfigError
from subio_v2.core.results import ConversionIssue, IssueSeverity
from subio_v2.core.rule_model import (
    BoundRule,
    HeadlessRuleSet,
    LogicalExpression,
    ParameterizedRuleSet,
    Predicate,
    RuleComment,
    RuleExpression,
    RuleRenderResult,
    RuleSetParseResult,
)
from subio_v2.rules._lowering import (
    canonical_source_form as _canonical_source_form,
    decode_ruleset_utf8,
    leading_dot_domain_suffix,
)
from subio_v2.rules.parser import MAX_LOGIC_DEPTH
from subio_v2.rules.singbox_regex import (
    UnsupportedRegexError,
    validate_re2_subset as _validate_re2_subset_impl,
)

_DEFAULT_FIELDS = frozenset({
    "type", "query_type", "network", "domain", "domain_suffix", "domain_keyword", "domain_regex",
    "source_ip_cidr", "ip_cidr", "source_port", "source_port_range", "port", "port_range",
    "process_name", "process_path", "process_path_regex", "package_name", "package_name_regex",
    "network_type", "network_is_expensive", "network_is_constrained", "wifi_ssid", "wifi_bssid",
    "network_interface_address", "default_interface_address", "invert",
})
_LOGICAL_FIELDS = frozenset({"type", "mode", "rules", "invert"})
_UNREPRESENTABLE_FIELDS = frozenset({
    "query_type", "package_name", "package_name_regex", "network_type",
    "network_is_expensive", "network_is_constrained", "wifi_ssid", "wifi_bssid",
    "network_interface_address", "default_interface_address",
})
_FIELD_BY_TYPE = {
    "DOMAIN": "domain",
    "DOMAIN-SUFFIX": "domain_suffix",
    "DOMAIN-KEYWORD": "domain_keyword",
    "DOMAIN-REGEX": "domain_regex",
    "IP-CIDR": "ip_cidr",
    "IP-CIDR6": "ip_cidr",
    "SRC-IP-CIDR": "source_ip_cidr",
    "NETWORK": "network",
    "PROCESS-NAME": "process_name",
    "PROCESS-PATH": "process_path",
    "PROCESS-PATH-REGEX": "process_path_regex",
}
_PORT_RANGE_RE = re.compile(r"^(\d*):(\d*)$")
_HYPHEN_PORT_RE = re.compile(r"(\d+)-(\d+)")


class _DuplicateJsonKey(ValueError):
    pass


@dataclass(frozen=True)
class _UnsupportedRule(Exception):
    field: str
    message: str


@dataclass(frozen=True)
class _UnsupportedTargetRule(Exception):
    code: str
    message: str


def render_singbox_ruleset(
    ruleset: ParameterizedRuleSet,
    resolve_policy: Callable[[BoundRule], str],
) -> RuleRenderResult:
    """Render bound rule IR as sing-box client route-rule JSON fragments."""
    issues = [replace(issue, target="sing-box") for issue in ruleset.issues]
    rules: list[dict[str, Any]] = []
    for entry in ruleset.entries:
        if isinstance(entry, RuleComment):
            continue
        try:
            encoded = _encode_source_rule(entry.expression, ruleset.source_context)
            outbound = resolve_policy(entry)
            if not isinstance(outbound, str) or not outbound or not outbound.isprintable():
                raise _UnsupportedTargetRule(
                    "ruleset.invalid-target-value",
                    "Outbound tag must be a non-empty printable string",
                )
            encoded["action"] = "route"
            encoded["outbound"] = outbound
            rules.append(encoded)
        except _UnsupportedTargetRule as exc:
            line = entry.expression.source_line
            issues.append(ConversionIssue(
                severity=IssueSeverity.ERROR, node=None, protocol=None,
                source=ruleset.name, target="sing-box",
                field=f"line {line}" if line is not None else None,
                message=exc.message, stage="render", code=exc.code,
            ))
    return RuleRenderResult(content=json.dumps(rules, ensure_ascii=False, indent=2), issues=tuple(issues))


def _coerce_items(value: Any, info: ValidationInfo) -> list[Any]:
    if isinstance(value, list):
        if not value:
            path = info.context["path"]
            raise _UnsupportedRule(
                f"{path}.{info.field_name}",
                f"Sing-box Source {path}.{info.field_name} must not be an empty array",
            )
        return value
    return [value]


_NonEmptyStr = Annotated[StrictStr, Field(min_length=1)]
_StrItems = Annotated[tuple[_NonEmptyStr, ...], BeforeValidator(_coerce_items)]
_PortItems = Annotated[tuple[Annotated[StrictInt, Field(ge=0, le=65535)], ...], BeforeValidator(_coerce_items)]


class _SingboxSourceDoc(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: StrictInt
    rules: list[dict[str, Any]]

    @field_validator("version", mode="before")
    @classmethod
    def _valid_version(cls, value: Any) -> int:
        if type(value) is not int or value not in range(1, 6):
            raise ValueError("Source version must be an integer from 1 to 5")
        return value


class _LogicalRuleInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: Literal["logical"]
    mode: StrictStr
    rules: list[dict[str, Any]]
    invert: StrictBool = False

    @model_validator(mode="before")
    @classmethod
    def _check_fields(cls, data: Any, info: ValidationInfo) -> Any:
        if isinstance(data, dict):
            _reject_unknown_fields(data, _LOGICAL_FIELDS, info.context["path"])
        return data

    @field_validator("mode", mode="before")
    @classmethod
    def _valid_mode(cls, value: Any, info: ValidationInfo) -> str:
        if not isinstance(value, str) or value not in {"and", "or"}:
            raise ValueError(f"{info.context['path']}.mode must be 'and' or 'or'")
        return value


class _DefaultRuleInput(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: StrictStr = "default"
    invert: StrictBool = False
    domain: _StrItems = ()
    domain_suffix: _StrItems = ()
    domain_keyword: _StrItems = ()
    domain_regex: _StrItems = ()
    ip_cidr: _StrItems = ()
    source_ip_cidr: _StrItems = ()
    port: _PortItems = ()
    port_range: _StrItems = ()
    source_port: _PortItems = ()
    source_port_range: _StrItems = ()
    network: _StrItems = ()
    process_name: _StrItems = ()
    process_path: _StrItems = ()
    process_path_regex: _StrItems = ()

    @model_validator(mode="before")
    @classmethod
    def _check_fields(cls, data: Any, info: ValidationInfo) -> Any:
        if isinstance(data, dict):
            path = info.context["path"]
            _reject_unknown_fields(data, _DEFAULT_FIELDS, path)
            for field in sorted(_UNREPRESENTABLE_FIELDS):
                if field in data:
                    raise _UnsupportedRule(
                        f"{path}.{field}",
                        f"Sing-box Source field {field!r} cannot be represented by the rule IR",
                    )
        return data


def _raise_rule_config_error(prefix: str, exc: ValidationError) -> None:
    first = exc.errors()[0]
    msg = first["msg"].removeprefix("Value error, ")
    loc = ".".join(str(p) for p in first["loc"])
    raise ConfigError(f"{prefix} ({loc}): {msg}" if loc else f"{prefix}: {msg}") from None


def parse_singbox_source(*, name: str, content: bytes, context: DialectContext) -> RuleSetParseResult:
    """Decode official sing-box Source JSON without broadening rule matches."""
    document = _load_source_document(content, name)
    entries: list[RuleExpression] = []
    issues: list[ConversionIssue] = []
    for index, rule in enumerate(document.rules, start=1):
        path = f"rule {index}"
        try:
            entries.append(_parse_rule(rule, path, source_line=index))
        except _UnsupportedRule as exc:
            issues.append(ConversionIssue(
                severity=IssueSeverity.ERROR, node=None, protocol=None,
                source=name, target=None, field=exc.field, message=exc.message,
                stage="parse", code="ruleset.unsupported-source-rule",
            ))
    return RuleSetParseResult(
        ruleset=HeadlessRuleSet(name=name, source_context=context, behavior="classical", entries=tuple(entries)),
        issues=tuple(issues),
    )


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise _DuplicateJsonKey(key)
        result[key] = value
    return result


def _load_source_document(content: bytes, name: str) -> _SingboxSourceDoc:
    text = decode_ruleset_utf8(content, name)
    try:
        document = json.loads(
            text,
            object_pairs_hook=_unique_json_object,
            parse_constant=lambda v: (_ for _ in ()).throw(ValueError(f"invalid JSON constant {v}")),
        )
    except _DuplicateJsonKey as exc:
        raise ConfigError(f"Ruleset {name!r} contains a duplicate JSON key") from exc
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ConfigError(f"Ruleset {name!r} is not valid JSON") from exc

    try:
        return _SingboxSourceDoc.model_validate(document)
    except ValidationError as exc:
        _raise_rule_config_error(f"Ruleset {name!r} Source", exc)
        raise  # pragma: no cover


def _parse_rule(rule: dict[str, Any], path: str, *, source_line: int, logic_depth: int = 0) -> RuleExpression:
    rule_type = rule.get("type", "default")
    if not isinstance(rule_type, str):
        raise ConfigError(f"Sing-box Source {path}.type must be a string")
    if rule_type == "logical":
        return _parse_logical_rule(rule, path, source_line=source_line, logic_depth=logic_depth)
    if rule_type not in {"", "default"}:
        raise _UnsupportedRule(f"{path}.type", f"Sing-box Source {path} uses unsupported rule type {rule_type!r}")
    return _parse_default_rule(rule, path, source_line=source_line)


def _parse_logical_rule(
    rule: dict[str, Any], path: str, *, source_line: int, logic_depth: int = 0,
) -> RuleExpression:
    logic_depth += 1
    if logic_depth > MAX_LOGIC_DEPTH:
        raise ConfigError(f"Sing-box Source {path} logical nesting exceeds {MAX_LOGIC_DEPTH} levels")
    try:
        parsed = _LogicalRuleInput.model_validate(rule, context={"path": path})
    except ValidationError as exc:
        _raise_rule_config_error(f"Sing-box Source {path}", exc)
        raise  # pragma: no cover
    if not parsed.rules:
        raise _UnsupportedRule(f"{path}.rules", f"Sing-box Source {path} logical rule has no conditions")

    operands = [
        _parse_rule(child, f"{path}.rules[{index}]", source_line=source_line, logic_depth=logic_depth)
        for index, child in enumerate(parsed.rules, start=1)
    ]
    expression = operands[0] if len(operands) == 1 else LogicalExpression(parsed.mode.upper(), tuple(operands), source_line=source_line)
    return _apply_invert(expression, parsed.invert, source_line)


def _parse_default_rule(rule: dict[str, Any], path: str, *, source_line: int) -> RuleExpression:
    try:
        parsed = _DefaultRuleInput.model_validate(rule, context={"path": path})
    except ValidationError as exc:
        _raise_rule_config_error(f"Sing-box Source {path}", exc)
        raise  # pragma: no cover
    groups: list[RuleExpression] = []

    destination: list[RuleExpression] = [
        *(Predicate("DOMAIN", v, source_line=source_line) for v in parsed.domain),
        *_domain_suffix_predicates(parsed.domain_suffix, path, source_line),
        *(Predicate("DOMAIN-KEYWORD", v, source_line=source_line) for v in parsed.domain_keyword),
        *_regex_predicates(parsed.domain_regex, isinstance(rule.get("domain_regex"), list), "domain_regex", "DOMAIN-REGEX", path, source_line),
        *_ip_predicates(parsed.ip_cidr, "ip_cidr", False, path, source_line),
    ]
    _append_group(groups, destination, "OR", source_line)
    _append_group(groups, _port_predicates(parsed.port, parsed.port_range, "port_range", "DST-PORT", path, source_line), "OR", source_line)
    _append_group(groups, _port_predicates(parsed.source_port, parsed.source_port_range, "source_port_range", "SRC-PORT", path, source_line), "OR", source_line)
    _append_group(groups, _network_predicates(parsed.network, path, source_line), "OR", source_line)
    _append_group(groups, _ip_predicates(parsed.source_ip_cidr, "source_ip_cidr", True, path, source_line), "OR", source_line)
    _append_group(groups, [Predicate("PROCESS-NAME", v, source_line=source_line) for v in parsed.process_name], "OR", source_line)
    _append_group(groups, [Predicate("PROCESS-PATH", v, source_line=source_line) for v in parsed.process_path], "OR", source_line)
    _append_group(
        groups,
        _regex_predicates(parsed.process_path_regex, isinstance(rule.get("process_path_regex"), list), "process_path_regex", "PROCESS-PATH-REGEX", path, source_line),
        "OR",
        source_line,
    )

    if not groups:
        raise _UnsupportedRule(path, f"Sing-box Source {path} has no supported match conditions")
    expression = groups[0] if len(groups) == 1 else LogicalExpression("AND", tuple(groups), source_line=source_line)
    return _apply_invert(expression, parsed.invert, source_line)


def _reject_unknown_fields(rule: dict[str, Any], allowed: frozenset[str], path: str) -> None:
    unknown = sorted(set(rule) - allowed)
    if unknown:
        raise _UnsupportedRule(f"{path}.{unknown[0]}", f"Sing-box Source {path} contains unknown field {unknown[0]!r}")


def _domain_suffix_predicates(values: tuple[str, ...], path: str, source_line: int) -> list[RuleExpression]:
    predicates: list[RuleExpression] = []
    for value in values:
        if value.startswith("..") or value == ".":
            raise _UnsupportedRule(f"{path}.domain_suffix", "Sing-box Source leading-dot domain suffix must name a domain")
        if value.startswith("."):
            predicates.append(leading_dot_domain_suffix(value[1:], source_line=source_line))
        else:
            predicates.append(Predicate("DOMAIN-SUFFIX", value, source_line=source_line))
    return predicates


def _regex_predicates(
    values: tuple[str, ...], is_list: bool, field: str, rule_type: str, path: str, source_line: int,
) -> list[Predicate]:
    predicates: list[Predicate] = []
    for index, value in enumerate(values, start=1):
        value_path = f"{path}.{field}[{index}]" if is_list else f"{path}.{field}"
        try:
            _validate_re2_subset_impl(value, value_path)
        except UnsupportedRegexError as exc:
            raise _UnsupportedRule(exc.field, exc.message) from exc
        predicates.append(Predicate(rule_type, value, source_line=source_line))
    return predicates


def _ip_predicates(values: tuple[str, ...], field: str, source: bool, path: str, source_line: int) -> list[Predicate]:
    predicates: list[Predicate] = []
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError as exc:
            raise ConfigError(f"Sing-box Source {path}.{field} contains an invalid IP CIDR") from exc
        rule_type = "SRC-IP-CIDR" if source else ("IP-CIDR" if network.version == 4 else "IP-CIDR6")
        predicates.append(Predicate(rule_type, str(network), source_line=source_line))
    return predicates


def _port_predicates(
    ports: tuple[int, ...], ranges: tuple[str, ...], range_field: str, rule_type: str, path: str, source_line: int,
) -> list[Predicate]:
    return [
        *(Predicate(rule_type, str(v), source_line=source_line) for v in ports),
        *(Predicate(rule_type, _normalize_port_range(v, path, range_field), source_line=source_line) for v in ranges),
    ]


def _normalize_port_range(value: str, path: str, field: str) -> str:
    match = _PORT_RANGE_RE.fullmatch(value)
    if match is None or not any(match.groups()):
        raise ConfigError(f"Sing-box Source {path}.{field} contains an invalid port range")
    start = int(match.group(1)) if match.group(1) else 0
    end = int(match.group(2)) if match.group(2) else 65535
    if start > end or not 0 <= start <= 65535 or not 0 <= end <= 65535:
        raise ConfigError(f"Sing-box Source {path}.{field} contains an invalid port range")
    return f"{start}-{end}"


def _network_predicates(values: tuple[str, ...], path: str, source_line: int) -> list[Predicate]:
    predicates: list[Predicate] = []
    for value in values:
        if value not in {"tcp", "udp", "icmp"}:
            raise ConfigError(f"Sing-box Source {path}.network contains an invalid network")
        if value == "icmp":
            raise _UnsupportedRule(f"{path}.network", "Sing-box Source network 'icmp' cannot be represented by the rule IR")
        predicates.append(Predicate("NETWORK", value, source_line=source_line))
    return predicates


def _append_group(groups: list[RuleExpression], operands: list[RuleExpression], operator: str, source_line: int) -> None:
    if len(operands) == 1:
        groups.append(operands[0])
    elif operands:
        groups.append(LogicalExpression(operator, tuple(operands), source_line=source_line))


def _apply_invert(expression: RuleExpression, invert: bool, source_line: int) -> RuleExpression:
    return LogicalExpression("NOT", (expression,), source_line=source_line) if invert else expression


def _encode_source_rule(
    expression: RuleExpression, source_context: DialectContext, *, logic_depth: int = 0,
) -> dict[str, Any]:
    if isinstance(expression, Predicate):
        return _encode_source_predicate(expression, source_context)
    logic_depth += 1
    if logic_depth > MAX_LOGIC_DEPTH:
        raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", f"Logical nesting exceeds {MAX_LOGIC_DEPTH} levels for sing-box")
    if expression.options:
        raise _UnsupportedTargetRule("ruleset.unsupported-target-option", f"Unsupported rule option {expression.options[0]!r} for sing-box")

    operator = expression.operator.upper()
    if operator == "NOT":
        if len(expression.operands) != 1:
            raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", "Logical NOT requires exactly one operand for sing-box")
        encoded = _encode_source_rule(expression.operands[0], source_context, logic_depth=logic_depth)
        if encoded.get("invert") is True:
            encoded.pop("invert")
        else:
            encoded["invert"] = True
        return encoded
    if operator not in {"AND", "OR"}:
        raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", f"Unsupported logical rule {expression.operator} for sing-box")
    if not expression.operands:
        raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", f"Logical {operator} has no operands")

    if (leading_dot := _leading_dot_domain_suffix(expression)) is not None:
        return {"domain_suffix": f".{leading_dot}"}
    rules = [_encode_source_rule(op, source_context, logic_depth=logic_depth) for op in expression.operands]
    return rules[0] if len(rules) == 1 else {"type": "logical", "mode": operator.lower(), "rules": rules}


def _encode_source_predicate(predicate: Predicate, source_context: DialectContext) -> dict[str, Any]:
    normalized = Predicate(predicate.rule_type.upper(), predicate.matcher, predicate.options, predicate.source_line)
    rule_type, matcher = _canonical_source_form(normalized, source_context)
    options = predicate.options
    if source_context.dialect == "mihomo" and rule_type in {"IP-CIDR", "IP-CIDR6"} and "src" in options:
        rule_type, options = "SRC-IP-CIDR", tuple(o for o in options if o != "src")
    if options:
        raise _UnsupportedTargetRule("ruleset.unsupported-target-option", f"Unsupported rule option {options[0]!r} for sing-box")
    if rule_type in {"MATCH", "FINAL"}:
        return {}
    if rule_type in {"DST-PORT", "SRC-PORT"}:
        return _encode_source_port(predicate.matcher, source=rule_type == "SRC-PORT")

    field = _FIELD_BY_TYPE.get(rule_type)
    if field is None:
        raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", f"Unsupported rule {rule_type} for sing-box")
    if not matcher:
        raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", f"Rule {predicate.rule_type} is missing a matcher")
    if rule_type in {"IP-CIDR", "IP-CIDR6", "SRC-IP-CIDR"}:
        try:
            matcher = str(ipaddress.ip_network(matcher, strict=False))
        except ValueError as exc:
            raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", f"Invalid IP CIDR in {predicate.rule_type} rule") from exc
    elif rule_type == "NETWORK":
        matcher = matcher.lower()
        if matcher not in {"tcp", "udp"}:
            raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", f"Unsupported network {predicate.matcher!r} for sing-box")
    elif rule_type in {"DOMAIN-REGEX", "PROCESS-PATH-REGEX"}:
        try:
            _validate_re2_subset_impl(matcher, predicate.rule_type)
        except UnsupportedRegexError as exc:
            raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", exc.message) from exc
    return {field: matcher}


def _encode_source_port(matcher: str, *, source: bool) -> dict[str, Any]:
    parts = [part.strip() for part in matcher.split(",")]
    if any(not part for part in parts):
        raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", f"Unsupported port matcher {matcher!r} for sing-box")
    rules = [_encode_source_port_part(part, source=source) for part in parts]
    return rules[0] if len(rules) == 1 else {"type": "logical", "mode": "or", "rules": rules}


def _encode_source_port_part(value: str, *, source: bool) -> dict[str, Any]:
    value_field = "source_port" if source else "port"
    range_field = "source_port_range" if source else "port_range"
    if value.isdigit() and 0 <= (port := int(value)) <= 65535:
        return {value_field: port}
    if (match := _HYPHEN_PORT_RE.fullmatch(value)) is not None:
        start, end = int(match.group(1)), int(match.group(2))
        if 0 <= start <= end <= 65535:
            formatted = "0:65535" if (start, end) == (0, 65535) else f"{start or ''}:{'' if end == 65535 else end}"
            return {range_field: formatted}
    raise _UnsupportedTargetRule("ruleset.unsupported-target-rule", f"Unsupported port matcher {value!r} for sing-box")


def _leading_dot_domain_suffix(expression: LogicalExpression) -> str | None:
    match expression:
        case LogicalExpression(
            operator=op,
            operands=(
                Predicate(rule_type="DOMAIN-SUFFIX", matcher=suffix, options=()),
                LogicalExpression(
                    operator=neg_op,
                    operands=(Predicate(rule_type="DOMAIN", matcher=domain, options=()),),
                    options=(),
                ),
            ),
        ) if op.upper() == "AND" and neg_op.upper() == "NOT" and suffix and domain == suffix:
            return suffix
    return None
