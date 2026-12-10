from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Literal, TypeAlias

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StrictStr

from subio_v2.core.dialect import DialectContext
from subio_v2.core.results import ConversionIssue


def _non_blank_str(value: str) -> str:
    if not value.strip():
        raise ValueError("must be a non-empty string")
    return value


_NonEmptyStr = Annotated[StrictStr, Field(min_length=1)]
_NonBlankStr = Annotated[StrictStr, AfterValidator(_non_blank_str)]


class RuleSetConfig(BaseModel):
    model_config = ConfigDict(frozen=True, populate_by_name=True)

    name: _NonEmptyStr
    url: _NonBlankStr
    dialect: Literal["mihomo", "sing-box", "stash", "surge"] = Field(default="mihomo", alias="type")
    behavior: _NonEmptyStr = "classical"
    format: _NonEmptyStr = "text"
    user_agent: _NonBlankStr | None = None


@dataclass(frozen=True)
class Predicate:
    rule_type: str
    matcher: str = ""
    options: tuple[str, ...] = ()
    source_line: int | None = None


@dataclass(frozen=True)
class LogicalExpression:
    operator: str
    operands: tuple[RuleExpression, ...]
    options: tuple[str, ...] = ()
    source_line: int | None = None


RuleExpression: TypeAlias = Predicate | LogicalExpression


@dataclass(frozen=True)
class RuleComment:
    content: str
    source_line: int | None = None


RuleSetEntry: TypeAlias = RuleExpression | RuleComment


@dataclass(frozen=True)
class HeadlessRuleSet:
    name: str
    source_context: DialectContext
    behavior: str
    entries: tuple[RuleSetEntry, ...]


@dataclass(frozen=True)
class DefaultParameter:
    def resolve(self, default_name: str, arguments: Mapping[str, Any]) -> Any:
        return arguments[default_name]


@dataclass(frozen=True)
class ParameterReference:
    name: str

    def resolve(self, _default_name: str, arguments: Mapping[str, Any]) -> Any:
        return arguments[self.name]


@dataclass(frozen=True)
class LiteralPolicy:
    value: str

    def resolve(self, _default_name: str, _arguments: Mapping[str, Any]) -> Any:
        return self.value


PolicyBinding: TypeAlias = DefaultParameter | ParameterReference | LiteralPolicy


@dataclass(frozen=True)
class BoundRule:
    expression: RuleExpression
    policy_binding: PolicyBinding


ParameterizedEntry: TypeAlias = BoundRule | RuleComment


@dataclass(frozen=True)
class ParameterizedRuleSet:
    name: str
    parameters: tuple[str, ...]
    entries: tuple[ParameterizedEntry, ...]
    source_context: DialectContext
    issues: tuple[ConversionIssue, ...] = ()


@dataclass(frozen=True)
class RuleSetParseResult:
    ruleset: HeadlessRuleSet
    issues: tuple[ConversionIssue, ...] = ()


@dataclass(frozen=True)
class RuleRenderResult:
    content: str
    issues: tuple[ConversionIssue, ...] = ()
