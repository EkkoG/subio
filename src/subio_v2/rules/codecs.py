from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from types import MappingProxyType
from typing import Protocol

import yaml

from subio_v2.core.dialect import DialectContext
from subio_v2.core.errors import ConfigError
from subio_v2.core.rule_model import (
    HeadlessRuleSet,
    LogicalExpression,
    Predicate,
    RuleComment,
    RuleExpression,
    RuleSetEntry,
    RuleSetParseResult,
)
from subio_v2.rules.mrs import decode_mrs
from subio_v2.rules.parser import (
    MIHOMO_CLASSICAL_PARSER,
    STASH_CLASSICAL_PARSER,
    SURGE_CLASSICAL_PARSER,
    ClassicalRuleParser,
)
from subio_v2.rules.singbox import parse_singbox_source

SUPPORTED_RULESET_DIALECTS = frozenset({"mihomo", "sing-box", "stash", "surge"})
_LINE_BREAKS = frozenset("\r\n\v\f\x1c\x1d\x1e\x85\u2028\u2029")


class _UniqueKeySafeLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            event = self.get_event()
            raise yaml.composer.ComposerError(
                None, None, "YAML aliases are not allowed in ruleset payloads", event.start_mark,
            )
        return super().compose_node(parent, index)


def _construct_unique_mapping(loader, node, deep=False):
    mapping = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        try:
            hash(key)
        except TypeError as exc:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark, "found unhashable key", key_node.start_mark,
            ) from exc
        if key in mapping:
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping", node.start_mark, f"found duplicate key {key!r}", key_node.start_mark,
            )
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeySafeLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_unique_mapping)


@dataclass(frozen=True)
class RuleSetInputSelection:
    dialect: str
    behavior: str
    format: str

    @classmethod
    def from_config(cls, config: dict[str, object]) -> RuleSetInputSelection:
        dialect = config.get("type", "mihomo")
        behavior = config.get("behavior", "classical")
        format_name = config.get("format", "text")
        for field_name, value in (("type", dialect), ("behavior", behavior), ("format", format_name)):
            if not isinstance(value, str) or not value:
                raise ConfigError(f"Ruleset {field_name!r} must be a non-empty string")
        if dialect not in SUPPORTED_RULESET_DIALECTS:
            raise ConfigError(f"Unsupported ruleset input type: {dialect!r}")
        return cls(dialect=dialect, behavior=behavior, format=format_name)


class RuleSetInputCodec(Protocol):
    def parse(self, *, name: str, content: bytes, context: DialectContext) -> RuleSetParseResult: ...


@dataclass(frozen=True)
class RuleSetInputCodecCatalog:
    codecs: MappingProxyType

    def get(self, selection: RuleSetInputSelection) -> RuleSetInputCodec:
        codec = self.codecs.get((selection.dialect, selection.behavior, selection.format))
        if codec is None:
            raise ConfigError(
                f"Unsupported ruleset input combination: type={selection.dialect!r}, "
                f"behavior={selection.behavior!r}, format={selection.format!r}"
            )
        return codec


@dataclass(frozen=True)
class _FunctionCodec:
    _parse: Callable[[str, bytes, DialectContext], RuleSetParseResult]

    def parse(self, *, name: str, content: bytes, context: DialectContext) -> RuleSetParseResult:
        return self._parse(name, content, context)


def _classical_codec(parser: ClassicalRuleParser, format_name: str) -> RuleSetInputCodec:
    def parse(name: str, content: bytes, context: DialectContext) -> RuleSetParseResult:
        lines = _load_yaml_payload(content, name) if format_name == "yaml" else _decode_utf8(content, name).splitlines()
        return parser.parse_headless(name=name, lines=list(enumerate(lines, start=1)), source_context=context)

    return _FunctionCodec(parse)


def _scalar_codec(behavior: str, format_name: str) -> RuleSetInputCodec:
    def parse(name: str, content: bytes, context: DialectContext) -> RuleSetParseResult:
        if format_name == "mrs":
            values = decode_mrs(content, behavior)
        elif format_name == "yaml":
            values = _load_yaml_payload(content, name)
        else:
            values = _decode_utf8(content, name).splitlines()
        return _parse_scalar_values(
            name=name, values=list(enumerate(values, start=1)),
            context=context, behavior=behavior, allow_comments=format_name == "text",
        )

    return _FunctionCodec(parse)


def _parse_scalar_values(
    *, name: str, values: list[tuple[int, str]], context: DialectContext, behavior: str, allow_comments: bool = True,
) -> RuleSetParseResult:
    entries: list[RuleSetEntry] = []
    for line_no, raw_value in values:
        value = raw_value.strip()
        if not value:
            if not allow_comments:
                raise ConfigError(f"Invalid ruleset {name!r} at line {line_no}: empty rule entry")
            continue
        if value.startswith(("#", "//")):
            if not allow_comments:
                raise ConfigError(f"Invalid ruleset {name!r} at line {line_no}: comments are not allowed in structured ruleset entries")
            prefix_len = 2 if value.startswith("//") else 1
            entries.append(RuleComment(f"# {value[prefix_len:].strip()}".rstrip(), line_no))
            continue
        entries.append(
            _parse_domain(value, context.dialect, name, line_no)
            if behavior == "domain"
            else _parse_ipcidr(value, name, line_no)
        )
    if not entries:
        raise ConfigError(f"Ruleset {name!r} contains no rules or comments")
    return RuleSetParseResult(
        ruleset=HeadlessRuleSet(name=name, source_context=context, behavior=behavior, entries=tuple(entries))
    )


def _decode_utf8(content: bytes, name: str) -> str:
    if not isinstance(content, bytes):
        raise ConfigError(f"Ruleset {name!r} loader must return bytes")
    try:
        return content.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ConfigError(f"Ruleset {name!r} is not valid UTF-8") from exc


def _load_yaml_payload(content: bytes, name: str) -> list[str]:
    try:
        document = yaml.load(_decode_utf8(content, name), Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Ruleset {name!r} is not valid YAML") from exc
    if not isinstance(document, dict) or set(document) != {"payload"}:
        raise ConfigError(f"Ruleset {name!r} YAML must contain exactly one 'payload' field")
    payload = document["payload"]
    if not isinstance(payload, list) or not payload:
        raise ConfigError(f"Ruleset {name!r} YAML payload must be a non-empty list")
    if any(not isinstance(v, str) for v in payload):
        raise ConfigError(f"Ruleset {name!r} YAML payload items must be strings")
    for idx, value in enumerate(payload, start=1):
        if any(c in _LINE_BREAKS for c in value):
            raise ConfigError(f"Ruleset {name!r} YAML payload item {idx} must be a single line")
    return payload


def _parse_domain(value: str, dialect: str, source: str, line_no: int) -> RuleExpression:
    if "," in value or any(c.isspace() or not c.isprintable() for c in value):
        raise ConfigError(f"Invalid ruleset {source!r} at line {line_no}: invalid domain entry")
    if value.startswith("+.") or value.startswith("."):
        matcher = value[2:] if value.startswith("+.") else value[1:]
        if not matcher or matcher.startswith(".") or "*" in matcher:
            raise ConfigError(f"Invalid ruleset {source!r} at line {line_no}: invalid domain suffix")
        if value.startswith(".") and dialect in {"mihomo", "stash"}:
            return LogicalExpression(
                operator="AND",
                operands=(
                    Predicate("DOMAIN-SUFFIX", matcher, source_line=line_no),
                    LogicalExpression("NOT", (Predicate("DOMAIN", matcher, source_line=line_no),), source_line=line_no),
                ),
                source_line=line_no,
            )
        rule_type = "DOMAIN-SUFFIX"
    elif "*" in value:
        matcher = "^" + r"\.".join(re.escape(lbl).replace(r"\*", "[^.]*") for lbl in value.split(".")) + "$"
        rule_type = "DOMAIN-REGEX"
    else:
        rule_type, matcher = "DOMAIN", value
    if not matcher:
        raise ConfigError(f"Invalid ruleset {source!r} at line {line_no}: empty domain entry")
    return Predicate(rule_type=rule_type, matcher=matcher, source_line=line_no)


def _parse_ipcidr(value: str, source: str, line_no: int) -> Predicate:
    _, sep, prefix = value.rpartition("/")
    if not sep or not prefix.isascii() or not prefix.isdigit():
        raise ConfigError(f"Invalid ruleset {source!r} at line {line_no}: invalid IP CIDR")
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ConfigError(f"Invalid ruleset {source!r} at line {line_no}: invalid IP CIDR") from exc
    return Predicate(rule_type="IP-CIDR" if network.version == 4 else "IP-CIDR6", matcher=value, source_line=line_no)


def create_default_ruleset_codec_registry() -> RuleSetInputCodecCatalog:
    codecs: dict[tuple[str, str, str], RuleSetInputCodec] = {}
    for dialect, parser in (("mihomo", MIHOMO_CLASSICAL_PARSER), ("stash", STASH_CLASSICAL_PARSER)):
        for fmt in ("text", "yaml"):
            codecs[(dialect, "classical", fmt)] = _classical_codec(parser, fmt)
        for behavior in ("domain", "ipcidr"):
            for fmt in ("text", "yaml", "mrs"):
                codecs[(dialect, behavior, fmt)] = _scalar_codec(behavior, fmt)
    codecs[("surge", "classical", "text")] = _classical_codec(SURGE_CLASSICAL_PARSER, "text")
    codecs[("surge", "domain", "text")] = _scalar_codec("domain", "text")
    codecs[("sing-box", "classical", "source")] = _FunctionCodec(
        lambda name, content, context: parse_singbox_source(name=name, content=content, context=context)
    )
    return RuleSetInputCodecCatalog(MappingProxyType(codecs))


DEFAULT_RULESET_CODEC_REGISTRY = create_default_ruleset_codec_registry()
