"""Load shareable rulesets and expose data-only template callables."""

from __future__ import annotations

import os
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

from subio_v2.adapters.catalog import normalize_format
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
    logger,
    pad_display,
)
from subio_v2.infrastructure.remote import (
    RemoteLoadError,
    RemoteMetadata,
    RunRemoteLoader,
)
from subio_v2.rules.codecs import (
    DEFAULT_RULESET_CODEC_REGISTRY,
    RuleSetInputCodecCatalog,
    RuleSetInputSelection,
)
from subio_v2.rules.output import get_rule_output_target
from subio_v2.rules.parser import (
    MIHOMO_CLASSICAL_PARSER,
    parse_argument_names,
    validate_identifier,
)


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


class RuleSetRenderer:
    def render(
        self,
        ruleset: ParameterizedRuleSet,
        platform: str,
        arguments: Mapping[str, Any],
    ) -> RuleRenderResult:
        platform = normalize_format(platform)
        target = get_rule_output_target(platform)
        if target is None:
            raise ValueError(f"Unknown ruleset target platform: {platform}")
        return target.render_ruleset(
            ruleset, lambda entry: self._resolve_policy(entry, ruleset, arguments)
        )

    def _resolve_policy(
        self,
        entry: BoundRule,
        ruleset: ParameterizedRuleSet,
        arguments: Mapping[str, Any],
    ) -> str:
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
            raise ValueError(
                f"Ruleset {ruleset.name!r} policy argument must be a string"
            )
        return value


RULESET_RENDERER = RuleSetRenderer()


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

    def _bind_arguments(
        self, values: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> dict[str, Any]:
        names = self.argument_names
        if len(values) > len(names):
            raise TypeError(
                f"Ruleset {self.name!r} expected at most {len(names)} argument(s), "
                f"got {len(values)}"
            )

        bound = dict(zip(names, values))
        for name, value in kwargs.items():
            if name not in names:
                raise TypeError(
                    f"Ruleset {self.name!r} got an unexpected argument {name!r}"
                )
            if name in bound:
                raise TypeError(
                    f"Ruleset {self.name!r} got multiple values for argument {name!r}"
                )
            bound[name] = value

        missing = [name for name in names if name not in bound]
        if missing:
            raise TypeError(
                f"Ruleset {self.name!r} missing required argument(s): "
                f"{', '.join(missing)}"
            )
        return bound

    def render_result(
        self, platform: str, /, *values: Any, **kwargs: Any
    ) -> RuleRenderResult:
        arguments = self._bind_arguments(values, kwargs)
        return RULESET_RENDERER.render(self.model, platform, arguments)

    def render(self, platform: str, /, *values: Any, **kwargs: Any) -> str:
        return self.render_result(platform, *values, **kwargs).content

    def as_callable(
        self, platform: str, collector: RuleIssueCollector | None = None
    ) -> Callable[..., str]:
        def render_ruleset(*values: Any, **kwargs: Any) -> str:
            result = self.render_result(platform, *values, **kwargs)
            if collector is not None:
                collector.extend(result.issues)
            return result.content

        render_ruleset.__name__ = self.name
        return render_ruleset


class RuleSetStore:
    def __init__(self) -> None:
        self._items: dict[str, RuleSet] = {}

    def register(self, name: str, item: RuleSet) -> None:
        validate_identifier(name, "name")
        if name != item.name:
            raise ValueError(
                f"Ruleset registration name {name!r} does not match item name "
                f"{item.name!r}"
            )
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

    def get_callables(
        self, platform: str, collector: RuleIssueCollector | None = None
    ) -> dict[str, Callable[..., str]]:
        return {
            name: item.as_callable(platform, collector)
            for name, item in self._items.items()
        }


def load_remote_resource(
    url: str,
    user_agent: str | None = None,
    debug: bool = False,
    *,
    loader: RunRemoteLoader | None = None,
    metadata_sink: dict[str, RemoteMetadata] | None = None,
    resource_name: str | None = None,
) -> bytes:
    """Load remote ruleset bytes without text decoding or content sniffing."""
    del debug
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

    ruleset_names = [
        config.name
        if isinstance(config, RuleSetConfig)
        else config.get("name", "")
        if isinstance(config, dict)
        else ""
        for config in ruleset_configs
    ]
    name_width = compute_column_width(
        (name for name in ruleset_names if isinstance(name, str) and name),
        min_width=14,
        max_width=28,
    )
    total = len(ruleset_configs)
    logger.section("Rulesets", total)

    with logger.status("Loading rulesets...") as status:
        for index, config in enumerate(ruleset_configs, start=1):
            if isinstance(config, RuleSetConfig):
                name = config.name
                url = config.url
                user_agent = config.user_agent
                selection = RuleSetInputSelection(
                    dialect=config.dialect,
                    behavior=config.behavior,
                    format=config.format,
                )
            else:
                if not isinstance(config, dict):
                    raise ConfigError("Entries in 'ruleset' must be objects")
                name = config.get("name")
                url = config.get("url")
                user_agent = config.get("user_agent")
                selection = RuleSetInputSelection.from_config(config)
            if not isinstance(name, str) or not name:
                raise ConfigError("Every remote ruleset must define a name")
            if not isinstance(url, str) or not url:
                raise ConfigError(f"Ruleset {name!r} must define a URL")
            if user_agent is not None and not isinstance(user_agent, str):
                raise ConfigError(f"Ruleset {name!r} user_agent must be a string")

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
                    url,
                    user_agent,
                    loader=loader,
                    metadata_sink=metadata_sink,
                    resource_name=name,
                )
                if not content:
                    raise ConfigError(f"Ruleset {name!r} is empty")

                context = DialectContext(
                    dialect=selection.dialect,
                    format=selection.format,
                )
                parsed = codec.parse(name=callable_name, content=content, context=context)
                model = _parameterize_headless(parsed.ruleset, parsed.issues)
            except Exception as exc:
                cause = type(exc.__cause__).__name__ if exc.__cause__ else type(exc).__name__
                logger.item(
                    "✗",
                    "error",
                    name,
                    [(cause, "error")],
                    label_width=name_width,
                    level="error",
                )
                raise

            elapsed = time.monotonic() - started_at
            rule_count = sum(1 for entry in model.entries if isinstance(entry, BoundRule))
            meta = metadata_sink.get(name) if metadata_sink is not None else None
            state = meta.state if meta is not None else "network"
            state_tag = {
                "memory": "dedup",
                "cache": "cached",
                "not-modified": "304",
                "stale": "stale",
            }.get(state)
            details = [format_bytes(len(content))]
            details.append(state_tag or format_duration(elapsed))
            logger.item(
                "✓",
                "success",
                name,
                [
                    (pad_display(format_count(rule_count, "rule"), 11, align="right"), "dim"),
                    (" · ".join(details), "dim"),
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
        if snippet_file.startswith("."):
            continue
        snippet_path = os.path.join(snippet_dir, snippet_file)
        if not os.path.isfile(snippet_path):
            continue

        try:
            validate_identifier(snippet_file, "name")
            if os.path.getsize(snippet_path) > 16 * 1024 * 1024:
                raise ValueError("snippet exceeds maximum size limit")
            with open(snippet_path, "r", encoding="utf-8-sig") as file:
                text = file.read()
            lines = text.splitlines()
            if not lines:
                raise ValueError("file is empty")
            parameters = parse_argument_names(lines[0].strip())
            parsed = MIHOMO_CLASSICAL_PARSER.parse_snippet(
                name=snippet_file,
                parameter_names=parameters,
                content="\n".join(lines[1:]),
                source_context=DialectContext("mihomo", "text"),
            )
            model = ParameterizedRuleSet(
                name=snippet_file,
                parameters=parameters,
                entries=parsed.entries,
                source_context=DialectContext("mihomo", "text"),
                issues=parsed.issues,
            )
            store.register(snippet_file, RuleSet(model))
        except ConfigError:
            raise
        except (OSError, UnicodeError, ValueError) as exc:
            raise ConfigError(f"Invalid snippet {snippet_file!r}: {exc}") from exc

    return store


def _parameterize_headless(
    ruleset: HeadlessRuleSet,
    issues: tuple[ConversionIssue, ...],
) -> ParameterizedRuleSet:
    entries = tuple(
        entry
        if isinstance(entry, RuleComment)
        else BoundRule(entry, DefaultParameter())
        for entry in ruleset.entries
    )
    return ParameterizedRuleSet(
        name=ruleset.name,
        parameters=("rule",),
        entries=entries,
        source_context=ruleset.source_context,
        issues=issues,
    )


def merge_stores(*stores: RuleSetStore) -> RuleSetStore:
    merged = RuleSetStore()
    for store in stores:
        for name in store.names:
            item = store.get(name)
            if item is not None:
                try:
                    merged.register(name, item)
                except ValueError as exc:
                    raise ConfigError(
                        f"Ambiguous ruleset name {name!r}: defined more than once"
                    ) from exc
    return merged
