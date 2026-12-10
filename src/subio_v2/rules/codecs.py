from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated, Protocol

import yaml
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictStr, ValidationError

from subio_v2.core.dialect import DialectContext
from subio_v2.core.errors import ConfigError
from subio_v2.core.rule_model import (
    HeadlessRuleSet,
    Predicate,
    RuleComment,
    RuleExpression,
    RuleSetEntry,
    RuleSetParseResult,
)
from subio_v2.rules._lowering import (
    LINE_BREAKS,
    decode_ruleset_utf8,
    leading_dot_domain_suffix,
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


def _text_lines(content: bytes, name: str) -> list[str]:
    return decode_ruleset_utf8(content, name).splitlines()


def _classical_codec(parser: ClassicalRuleParser, format_name: str) -> RuleSetInputCodec:
    load_lines = _load_yaml_payload if format_name == "yaml" else _text_lines

    def parse(name: str, content: bytes, context: DialectContext) -> RuleSetParseResult:
        return parser.parse_headless(
            name=name, lines=list(enumerate(load_lines(content, name), start=1)), source_context=context
        )

    return _FunctionCodec(parse)


def _scalar_codec(behavior: str, format_name: str) -> RuleSetInputCodec:
    load_values: Callable[[bytes, str], list[str]] = {
        "mrs": lambda content, _name: decode_mrs(content, behavior),
        "yaml": _load_yaml_payload,
        "text": _text_lines,
    }[format_name]
    parse_item: Callable[[str, str, str, int], RuleExpression] = (
        _parse_domain if behavior == "domain" else lambda value, _dialect, src, ln: _parse_ipcidr(value, src, ln)
    )
    allow_comments = format_name == "text"

    def parse(name: str, content: bytes, context: DialectContext) -> RuleSetParseResult:
        return _parse_scalar_values(
            name=name,
            values=list(enumerate(load_values(content, name), start=1)),
            context=context,
            behavior=behavior,
            parse_item=parse_item,
            allow_comments=allow_comments,
        )

    return _FunctionCodec(parse)


def _parse_scalar_values(
    *,
    name: str,
    values: list[tuple[int, str]],
    context: DialectContext,
    behavior: str,
    parse_item: Callable[[str, str, str, int], RuleExpression],
    allow_comments: bool = True,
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
        entries.append(parse_item(value, context.dialect, name, line_no))
    if not entries:
        raise ConfigError(f"Ruleset {name!r} contains no rules or comments")
    return RuleSetParseResult(
        ruleset=HeadlessRuleSet(name=name, source_context=context, behavior=behavior, entries=tuple(entries))
    )


def _single_line(value: str) -> str:
    if any(c in LINE_BREAKS for c in value):
        raise ValueError("must be a single line")
    return value


class _YamlPayloadDoc(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: list[Annotated[StrictStr, AfterValidator(_single_line)]] = Field(min_length=1)


def _load_yaml_payload(content: bytes, name: str) -> list[str]:
    try:
        document = yaml.load(decode_ruleset_utf8(content, name), Loader=_UniqueKeySafeLoader)
    except yaml.YAMLError as exc:
        raise ConfigError(f"Ruleset {name!r} is not valid YAML") from exc
    try:
        return _YamlPayloadDoc.model_validate(document).payload
    except ValidationError as exc:
        first = exc.errors()[0]
        raise ConfigError(f"Ruleset {name!r} invalid YAML payload: {first['msg']}") from None


def _parse_domain(value: str, dialect: str, source: str, line_no: int) -> RuleExpression:
    if "," in value or any(c.isspace() or not c.isprintable() for c in value):
        raise ConfigError(f"Invalid ruleset {source!r} at line {line_no}: invalid domain entry")
    if value.startswith("+.") or value.startswith("."):
        matcher = value[2:] if value.startswith("+.") else value[1:]
        if not matcher or matcher.startswith(".") or "*" in matcher:
            raise ConfigError(f"Invalid ruleset {source!r} at line {line_no}: invalid domain suffix")
        if value.startswith(".") and dialect in {"mihomo", "stash"}:
            return leading_dot_domain_suffix(matcher, source_line=line_no)
        rule_type = "DOMAIN-SUFFIX"
    elif "*" in value:
        matcher = "^" + r"\.".join(re.escape(lbl).replace(r"\*", "[^.]*") for lbl in value.split(".")) + "$"
        rule_type = "DOMAIN-REGEX"
    else:
        rule_type, matcher = "DOMAIN", value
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
