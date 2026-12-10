"""Deterministic, data-only node selectors shared by workflow and templates."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
)

from subio_v2.core.errors import ConfigError

SortField = Literal["source_order", "name", "protocol", "source_provider"]
_NonEmptyStr = Annotated[StrictStr, Field(min_length=1)]


def _coerce_str_or_tuple(value: Any) -> Any:
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple)):
        return tuple(value)
    return value


StringTuple = Annotated[tuple[_NonEmptyStr, ...], BeforeValidator(_coerce_str_or_tuple)]
SortFieldTuple = Annotated[tuple[SortField, ...], BeforeValidator(_coerce_str_or_tuple)]


def compile_regex(pattern: str, message: str = "not a valid regex", *, flags: int = 0) -> re.Pattern[str]:
    try:
        return re.compile(pattern, flags)
    except (re.error, OverflowError, RecursionError) as exc:
        raise ValueError(message) from exc


def _compile_regexes(patterns: Sequence[str], label: str, *, flags: int = 0) -> tuple[re.Pattern[str], ...]:
    try:
        return tuple(compile_regex(p, flags=flags) for p in patterns)
    except ValueError as exc:
        raise ConfigError(f"{label} contains an invalid regex") from exc


class SelectorSpec(BaseModel):
    model_config = ConfigDict(frozen=True, populate_by_name=True)

    name_regex: StringTuple = ()
    exclude_name_regex: StringTuple = ()
    protocols: StringTuple = ()
    providers: StringTuple = ()
    all_of: StringTuple = ()
    any_of: StringTuple = ()
    not_of: StringTuple = Field(default=(), alias="not")
    sort_by: SortFieldTuple = ()
    limit: Annotated[StrictInt, Field(gt=0)] | None = None
    match_original_name: StrictBool = False

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any], *, name: str | None = None) -> SelectorSpec:
        prefix = f"Selector '{name}'" if name is not None else "Selector"
        if not isinstance(value, Mapping):
            raise ConfigError(f"{prefix} must be an object")
        try:
            spec = cls.model_validate(value)
        except ValidationError as exc:
            first = exc.errors()[0]
            loc = ".".join(str(part) for part in first["loc"])
            msg = first["msg"].removeprefix("Value error, ")
            raise ConfigError(f"{prefix} {loc}: {msg}" if loc else f"{prefix}: {msg}") from None
        for key in ("name_regex", "exclude_name_regex"):
            _compile_regexes(getattr(spec, key), f"{prefix} {key}")
        return spec


def _value(item: Any, field: str) -> str | None:
    val = getattr(item, field, None)
    return val if isinstance(val, str) else None


def validate_selector_graph(references: Mapping[str, Sequence[str]]) -> None:
    active: set[str] = set()
    finished: set[str] = set()
    for root in references:
        if root in finished:
            continue
        active.add(root)
        stack = [(root, iter(references[root]))]
        while stack:
            name, children = stack[-1]
            try:
                ref = next(children)
            except StopIteration:
                active.remove(name)
                finished.add(name)
                stack.pop()
                continue
            if ref not in references:
                raise ConfigError(f"Selector {name!r} references unknown selector {ref!r}")
            if ref in active:
                raise ConfigError(f"Selector reference cycle includes {ref!r}")
            if ref not in finished:
                active.add(ref)
                stack.append((ref, iter(references[ref])))


def validate_selector_specs(selectors: Mapping[str, SelectorSpec]) -> None:
    validate_selector_graph({n: (*s.all_of, *s.any_of, *s.not_of) for n, s in selectors.items()})


class SelectorEngine:
    def __init__(self, selectors: Mapping[str, SelectorSpec] | None = None):
        self._selectors = dict(selectors or {})
        self._compiled: dict[str, tuple[re.Pattern[str], ...]] = {}
        self._compiled_exclude: dict[str, tuple[re.Pattern[str], ...]] = {}
        for name, spec in self._selectors.items():
            self._compiled[name], self._compiled_exclude[name] = self._compile_patterns(spec, f"Selector {name!r}")
        validate_selector_specs(self._selectors)

    def select(
        self, items: Sequence[Any], selector: str | None = None, *,
        include: str | None = None, exclude: str | None = None,
        protocols: Sequence[str] | None = None, providers: Sequence[str] | None = None,
    ) -> list[Any]:
        if selector is not None and selector not in self._selectors:
            raise ConfigError(f"Selector references unknown selector {selector!r}")
        inline = SelectorSpec(
            name_regex=(include,) if include else (),
            exclude_name_regex=(exclude,) if exclude else (),
            protocols=tuple(protocols or ()),
            providers=tuple(providers or ()),
        )
        inc_re, exc_re = self._compile_patterns(inline, "Inline selector")
        selected = [
            item for item in items
            if (selector is None or self._matches_named(item, selector))
            and self._matches_atomic(item, inline, inc_re, exc_re)
        ]
        if selector:
            spec = self._selectors[selector]
            selected = self._sort(selected, spec.sort_by)
            if spec.limit is not None:
                selected = selected[: spec.limit]
        return selected

    def _matches_named(self, item: Any, name: str) -> bool:
        spec = self._selectors[name]
        if not self._matches_atomic(item, spec, self._compiled[name], self._compiled_exclude[name]):
            return False
        if any(not self._matches_named(item, ref) for ref in spec.all_of):
            return False
        if spec.any_of and not any(self._matches_named(item, ref) for ref in spec.any_of):
            return False
        return not any(self._matches_named(item, ref) for ref in spec.not_of)

    @staticmethod
    def _matches_atomic(
        item: Any, spec: SelectorSpec,
        include: tuple[re.Pattern[str], ...], exclude: tuple[re.Pattern[str], ...],
    ) -> bool:
        name = (_value(item, "original_name") if spec.match_original_name else None) or _value(item, "name") or ""
        if include and not any(p.search(name) for p in include):
            return False
        if exclude and any(p.search(name) for p in exclude):
            return False
        if spec.protocols and _value(item, "protocol") not in spec.protocols:
            return False
        return not spec.providers or _value(item, "source_provider") in spec.providers

    @staticmethod
    def _compile_patterns(spec: SelectorSpec, label: str):
        return (
            _compile_regexes(spec.name_regex, label, flags=re.IGNORECASE),
            _compile_regexes(spec.exclude_name_regex, label, flags=re.IGNORECASE),
        )

    @staticmethod
    def _sort(items: list[Any], fields: Sequence[str]) -> list[Any]:
        result = list(enumerate(items))
        for field in reversed(tuple(fields)):
            if field == "source_order":
                result.sort(key=lambda pair: pair[0])
            else:
                result.sort(key=lambda pair: (_value(pair[1], field) or "").casefold())
        return [item for _, item in result]


def resolve_duplicate_names(items: Sequence[Any], policy: str) -> tuple[list[Any], tuple[str, ...]]:
    seen: set[str] = set()
    duplicates: list[str] = []
    selected: list[Any] = []
    for item in items:
        name = _value(item, "name") or ""
        if name in seen:
            if name not in duplicates:
                duplicates.append(name)
            if policy == "keep_first":
                continue
        seen.add(name)
        selected.append(item)
    return selected, tuple(duplicates)
