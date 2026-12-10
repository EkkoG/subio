"""Shared dialect-lowering helpers used across rule output renderers."""

from __future__ import annotations

import ipaddress

from subio_v2.core.dialect import DialectContext
from subio_v2.core.errors import ConfigError
from subio_v2.core.rule_model import LogicalExpression, Predicate, RuleExpression

LINE_BREAKS = frozenset("\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029")


def decode_ruleset_utf8(content: bytes, name: str) -> str:
    """Decode raw ruleset bytes as UTF-8 (accepting a BOM)."""
    if not isinstance(content, bytes):
        raise ConfigError(f"Ruleset {name!r} loader must return bytes")
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"Ruleset {name!r} is not valid UTF-8") from exc


def leading_dot_domain_suffix(matcher: str, *, source_line: int) -> LogicalExpression:
    """Expand a leading-dot domain suffix (.example.com) into subdomains-only AST."""
    return LogicalExpression(
        operator="AND",
        operands=(
            Predicate("DOMAIN-SUFFIX", matcher, source_line=source_line),
            LogicalExpression("NOT", (Predicate("DOMAIN", matcher, source_line=source_line),), source_line=source_line),
        ),
        source_line=source_line,
    )


def canonical_process_matcher(matcher: str) -> tuple[str, str]:
    """Lower Surge/Stash PROCESS-NAME syntax into canonical Mihomo/sing-box form."""
    has_wildcard = "*" in matcher or "?" in matcher
    if matcher.startswith("/"):
        if matcher.endswith("/"):
            return "PROCESS-PATH-WILDCARD", f"{matcher}*"
        if has_wildcard:
            return "PROCESS-PATH-WILDCARD", matcher
        return "PROCESS-PATH", matcher
    if has_wildcard:
        return "PROCESS-NAME-WILDCARD", matcher
    return "PROCESS-NAME", matcher


def canonical_source_form(
    expression: RuleExpression,
    source_context: DialectContext,
    *,
    allow_cross_dialect_aliases: bool = False,
) -> tuple[str, str]:
    """Lower source-dialect rule names/matchers into canonical Mihomo-compatible form."""
    if isinstance(expression, LogicalExpression):
        return expression.operator, ""

    rule_type = expression.rule_type
    matcher = expression.matcher

    if rule_type == "FINAL":
        rule_type = "MATCH"
    elif rule_type == "DEST-PORT":
        rule_type = "DST-PORT"

    is_surge_family = source_context.dialect in {"stash", "surge"}
    if is_surge_family or allow_cross_dialect_aliases:
        if rule_type == "SRC-IP":
            try:
                network = ipaddress.ip_network(matcher, strict=False)
            except ValueError:
                pass
            else:
                rule_type = "SRC-IP-CIDR"
                if "/" not in matcher:
                    matcher = f"{matcher}/{network.max_prefixlen}"
        elif rule_type == "PROTOCOL" and matcher.lower() in {"tcp", "udp"}:
            rule_type = "NETWORK"
    if is_surge_family and rule_type == "PROCESS-NAME":
        rule_type, matcher = canonical_process_matcher(matcher)
    return rule_type, matcher


def lower_src_ip_option(
    expression: RuleExpression,
    rule_type: str,
    options: tuple[str, ...],
) -> tuple[str, tuple[str, ...]]:
    """Lower Mihomo IP-CIDR/IP-CIDR6 + src into Stash/Surge SRC-IP."""
    if (
        isinstance(expression, Predicate)
        and rule_type in {"IP-CIDR", "IP-CIDR6"}
        and "src" in options
    ):
        return (
            "SRC-IP",
            tuple(option for option in options if option not in {"src", "no-resolve"}),
        )
    return rule_type, options
