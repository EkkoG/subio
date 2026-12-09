"""Load shareable rulesets and expose data-only template callables."""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from subio_v2.core.dialect import DialectContext
from subio_v2.core.errors import ConfigError
from subio_v2.core.results import ConversionIssue
from subio_v2.core.rule_model import (
    BoundRule,
    DefaultParameter,
    HeadlessRuleSet,
    LiteralPolicy,
    ParameterizedRuleSet,
    ParameterReference,
    RuleComment,
    RuleRenderResult,
    RuleSetConfig,
)
from subio_v2.infrastructure.logging import (
    compute_column_width,
    format_bytes,
    format_count,
    format_duration,
    friendly_error_reason,
    logger,
    pad_display,
)
from subio_v2.infrastructure.remote import RemoteLoadError, RemoteMetadata, RunRemoteLoader
from subio_v2.rules.codecs import (
    DEFAULT_RULESET_CODEC_REGISTRY,
    RuleSetInputCodecCatalog,
    RuleSetInputSelection,
)
from subio_v2.rules.output import render_ruleset_for_target
from subio_v2.rules.parser import (
    MIHOMO_CLASSICAL_PARSER,
    parse_argument_names,
    validate_identifier,
)

_STATE_TAGS = {
    "memory": "reused",
    "cache": "cached",
    "not-modified": "cached (304)",
    "stale": "stale cache",
}


@dataclass
class RuleIssueCollector:
    issues: list[ConversionIssue] = field(default_factory=list)
    _seen: set[ConversionIssue] = field(default_factory=set, init=False, repr=False)

    def add(self, issue: ConversionIssue) -> None:
        if issue not in self._seen:
            self._seen.add(issue)
            self.issues.append(issue)

    def extend(self, issues: tuple[ConversionIssue, ...] | list[ConversionIssue]) -> None:
        for issue in issues:
            self.add(issue)


def _resolve_policy(entry: BoundRule, ruleset: ParameterizedRuleSet, arguments: Mapping[str, Any]) -> str:
    binding = entry.policy_binding
    if isinstance(binding, DefaultParameter):
        value = arguments[ruleset.parameters[0]]
    elif isinstance(binding, ParameterReference):
        value = arguments[binding.name]
    elif isinstance(binding, LiteralPolicy):
        return binding.value
    else:
        raise TypeError(f"Unsupported policy binding: {type(binding).__name__}")
    if not isinstance(value, str):
        raise ValueError(f"Ruleset {ruleset.name!r} policy argument must be a string")
    return value


def render_ruleset(ruleset: ParameterizedRuleSet, platform: str, arguments: Mapping[str, Any]) -> RuleRenderResult:
    return render_ruleset_for_target(platform, ruleset, lambda entry: _resolve_policy(entry, ruleset, arguments))


class RuleSet:
    """Runtime facade for a parameterized, data-only ruleset."""

    def __init__(self, model: ParameterizedRuleSet):
        validate_identifier(model.name, "name")
        if not model.parameters:
            raise ValueError("Ruleset must declare at least one argument")
        for name in model.parameters:
            validate_identifier(name, "argument")
        self.model = model

    @property
    def name(self) -> str:
        return self.model.name

    @property
    def argument_names(self) -> tuple[str, ...]:
        return self.model.parameters

    def _bind_arguments(self, values: tuple[Any, ...], kwargs: dict[str, Any]) -> dict[str, Any]:
        names = self.argument_names
        if len(values) > len(names):
            raise TypeError(f"Ruleset {self.name!r} expected at most {len(names)} argument(s), got {len(values)}")
        bound = dict(zip(names, values))
        for name, value in kwargs.items():
            if name not in names:
                raise TypeError(f"Ruleset {self.name!r} got an unexpected argument {name!r}")
            if name in bound:
                raise TypeError(f"Ruleset {self.name!r} got multiple values for argument {name!r}")
            bound[name] = value
        missing = [n for n in names if n not in bound]
        if missing:
            raise TypeError(f"Ruleset {self.name!r} missing required argument(s): {', '.join(missing)}")
        return bound

    def render_result(self, platform: str, /, *values: Any, **kwargs: Any) -> RuleRenderResult:
        return render_ruleset(self.model, platform, self._bind_arguments(values, kwargs))

    def render(self, platform: str, /, *values: Any, **kwargs: Any) -> str:
        return self.render_result(platform, *values, **kwargs).content

    def as_callable(self, platform: str, collector: RuleIssueCollector | None = None) -> Callable[..., str]:
        def render_fn(*values: Any, **kwargs: Any) -> str:
            result = self.render_result(platform, *values, **kwargs)
            if collector is not None:
                collector.extend(result.issues)
            return result.content

        render_fn.__name__ = self.name
        return render_fn


class RuleSetStore:
    def __init__(self) -> None:
        self._items: dict[str, RuleSet] = {}

    def register(self, name: str, item: RuleSet) -> None:
        validate_identifier(name, "name")
        if name != item.name:
            raise ValueError(f"Ruleset registration name {name!r} does not match item name {item.name!r}")
        if name in self._items:
            raise ValueError(f"Duplicate ruleset name: {name}")
        self._items[name] = item

    def get(self, name: str) -> RuleSet | None:
        return self._items.get(name)

    def __contains__(self, name: str) -> bool:
        return name in self._items

    @property
    def names(self) -> list[str]:
        return list(self._items)

    def get_callables(self, platform: str, collector: RuleIssueCollector | None = None) -> dict[str, Callable[..., str]]:
        return {name: item.as_callable(platform, collector) for name, item in self._items.items()}


def load_remote_resource(
    url: str,
    user_agent: str | None = None,
    *,
    loader: RunRemoteLoader | None = None,
    metadata_sink: dict[str, RemoteMetadata] | None = None,
    resource_name: str | None = None,
) -> bytes:
    """Load remote ruleset bytes without text decoding or content sniffing."""
    headers = {"User-Agent": user_agent} if user_agent else {}
    owned_loader = loader is None
    active_loader = loader or RunRemoteLoader()
    try:
        content = active_loader.fetch(url, headers=headers)
        if metadata_sink is not None and active_loader.last_result is not None:
            metadata_sink[resource_name or "remote"] = active_loader.last_result.metadata
        return content
    except RemoteLoadError as exc:
        raise ConfigError(str(exc).replace("remote resource", "remote ruleset")) from exc
    finally:
        if owned_loader:
            active_loader.close()


def _normalize_ruleset_entry(config: RuleSetConfig | dict[str, Any]) -> tuple[str, str, str | None, RuleSetInputSelection]:
    if isinstance(config, RuleSetConfig):
        name, url, user_agent = config.name, config.url, config.user_agent
        selection = RuleSetInputSelection(config.dialect, config.behavior, config.format)
    else:
        if not isinstance(config, dict):
            raise ConfigError("Entries in 'ruleset' must be objects")
        name, url, user_agent = config.get("name"), config.get("url"), config.get("user_agent")
        selection = RuleSetInputSelection.from_config(config)
    if not isinstance(name, str) or not name:
        raise ConfigError("Every remote ruleset must define a name")
    if not isinstance(url, str) or not url:
        raise ConfigError(f"Ruleset {name!r} must define a URL")
    if user_agent is not None and not isinstance(user_agent, str):
        raise ConfigError(f"Ruleset {name!r} user_agent must be a string")
    return name, url, user_agent, selection


def load_rulesets(
    ruleset_configs: list[RuleSetConfig] | tuple[RuleSetConfig, ...] | list[dict[str, Any]],
    registry: RuleSetInputCodecCatalog = DEFAULT_RULESET_CODEC_REGISTRY,
    *,
    loader: RunRemoteLoader | None = None,
    metadata_sink: dict[str, RemoteMetadata] | None = None,
) -> RuleSetStore:
    store = RuleSetStore()
    if not isinstance(ruleset_configs, (list, tuple)):
        raise ConfigError("Config section 'ruleset' must be a list")
    if not ruleset_configs:
        return store

    raw_names = [
        c.name if isinstance(c, RuleSetConfig) else c.get("name", "") if isinstance(c, dict) else ""
        for c in ruleset_configs
    ]
    name_width = compute_column_width((n for n in raw_names if isinstance(n, str) and n), min_width=14, max_width=28)
    total = len(ruleset_configs)
    logger.section("Rulesets", total)

    with logger.status("Loading rulesets...") as status:
        for index, config in enumerate(ruleset_configs, start=1):
            name, url, user_agent, selection = _normalize_ruleset_entry(config)
            callable_name = f"remote_{name}"
            try:
                validate_identifier(callable_name, "name")
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc

            codec = registry.get(selection)
            status.update(f"Loading ruleset {index}/{total}: {name}")
            started_at = time.monotonic()
            try:
                content = load_remote_resource(
                    url, user_agent, loader=loader, metadata_sink=metadata_sink, resource_name=name,
                )
                if not content:
                    raise ConfigError(f"Ruleset {name!r} is empty")
                parsed = codec.parse(
                    name=callable_name, content=content,
                    context=DialectContext(selection.dialect, selection.format),
                )
                model = _parameterize_headless(parsed.ruleset, parsed.issues)
            except Exception as exc:
                logger.item("✗", "error", name, [(friendly_error_reason(exc), "error")], label_width=name_width, level="error")
                raise

            elapsed = time.monotonic() - started_at
            rule_count = sum(1 for entry in model.entries if isinstance(entry, BoundRule))
            meta = metadata_sink.get(name) if metadata_sink is not None else None
            state_label = _STATE_TAGS.get(meta.state if meta is not None else "network") or format_duration(elapsed)
            logger.item(
                "✓", "success", name,
                [
                    (pad_display(format_count(rule_count, "rule"), 11, align="right"), "dim"),
                    (f"{format_bytes(len(content))} · {state_label}", "dim"),
                ],
                label_width=name_width,
            )
            store.register(callable_name, RuleSet(model))
    return store


def load_snippets(snippet_dir: str) -> RuleSetStore:
    store = RuleSetStore()
    if not os.path.exists(snippet_dir):
        return store
    for snippet_file in sorted(os.listdir(snippet_dir)):
        snippet_path = os.path.join(snippet_dir, snippet_file)
        if snippet_file.startswith(".") or not os.path.isfile(snippet_path):
            continue
        try:
            validate_identifier(snippet_file, "name")
            if os.path.getsize(snippet_path) > 16 * 1024 * 1024:
                raise ValueError("snippet exceeds maximum size limit")
            with open(snippet_path, "r", encoding="utf-8-sig") as file:
                lines = file.read().splitlines()
            if not lines:
                raise ValueError("file is empty")
            model = MIHOMO_CLASSICAL_PARSER.parse_snippet(
                name=snippet_file,
                parameter_names=parse_argument_names(lines[0].strip()),
                content="\n".join(lines[1:]),
                source_context=DialectContext("mihomo", "text"),
            )
            store.register(snippet_file, RuleSet(model))
        except ConfigError:
            raise
        except (OSError, UnicodeError, ValueError) as exc:
            raise ConfigError(f"Invalid snippet {snippet_file!r}: {exc}") from exc
    return store


def _parameterize_headless(ruleset: HeadlessRuleSet, issues: tuple[ConversionIssue, ...]) -> ParameterizedRuleSet:
    return ParameterizedRuleSet(
        name=ruleset.name,
        parameters=("rule",),
        entries=tuple(e if isinstance(e, RuleComment) else BoundRule(e, DefaultParameter()) for e in ruleset.entries),
        source_context=ruleset.source_context,
        issues=issues,
    )


def merge_stores(*stores: RuleSetStore) -> RuleSetStore:
    merged = RuleSetStore()
    for store in stores:
        for name in store.names:
            if (item := store.get(name)) is not None:
                try:
                    merged.register(name, item)
                except ValueError as exc:
                    raise ConfigError(f"Ambiguous ruleset name {name!r}: defined more than once") from exc
    return merged
