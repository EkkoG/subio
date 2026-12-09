from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

import json5
import toml
import yaml

from subio_v2.adapters.catalog import get_format, resolve_format
from subio_v2.core.errors import ConfigError, ConfigParseError
from subio_v2.core.rule_model import RuleSetConfig
from subio_v2.infrastructure import age
from subio_v2.infrastructure.files import validate_safe_filename
from subio_v2.infrastructure.logging import logger, summarize_names
from subio_v2.workflow.parameters import ParameterSpec, parse_parameter_specs
from subio_v2.workflow.selectors import SelectorSpec, validate_selector_graph

_ARTIFACT_FIELDS = frozenset(
    {
        "name",
        "type",
        "template",
        "providers",
        "users",
        "user",
        "options",
        "allow_conversion_errors",
        "allow_empty",
        "age_public_key",
        "upload",
        "selector",
        "on_duplicate_name",
        "params",
    }
)
_TOP_LEVEL_KEYS = frozenset(
    {
        "provider",
        "artifact",
        "uploader",
        "ruleset",
        "selectors",
        "remote",
        "options",
        "filters",
        "allow_conversion_errors",
        "age_secret_key",
        "age_public_key",
        "log_level",
    }
)


def _freeze_mapping(value: Mapping[str, Any] | None) -> Mapping[str, Any]:
    return MappingProxyType(dict(value or {}))


def _require_positive_int(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ConfigError(f"{label} must be a positive integer")
    return value


def _validate_age_key(value: Any, *, field_name: str, is_secret: bool) -> str:
    if value is None:
        raise ConfigError(f"{field_name} must be a string, not null")
    if not isinstance(value, str):
        raise ConfigError(f"{field_name} must be a string")
    if not value:
        return ""
    err = age.verify_secret_key(value) if is_secret else age.verify_public_key(value)
    if err:
        raise ConfigError(f"Invalid {field_name}: {err}")
    return value


def _require_non_null(entry: Mapping[str, Any], keys: tuple[str, ...], prefix: str) -> None:
    for key in keys:
        if key in entry and entry[key] is None:
            raise ConfigError(f"{prefix} {key} must not be null")


def _require_options(value: Any, label: str) -> Mapping[str, Any]:
    if value is not None and not isinstance(value, dict):
        raise ConfigError(f"{label} must be an object")
    return _freeze_mapping(value)


def _record_unique_name(
    section: str, name: str, position: int, positions: dict[str, int]
) -> None:
    first = positions.get(name)
    if first is not None:
        raise ConfigError(
            f"Duplicate {section} name {name!r}: {section} entry "
            f"#{position} duplicates {section} entry #{first}"
        )
    positions[name] = position


@dataclass(frozen=True)
class FilterConfig:
    include: str | None = None
    exclude: str | None = None

    @classmethod
    def from_mapping(
        cls, value: Mapping[str, Any] | None, *, label: str = "Config filters"
    ) -> FilterConfig | None:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ConfigError(f"{label} must be an object")
        for key in ("include", "exclude"):
            pattern = value.get(key)
            if pattern is not None and not isinstance(pattern, str):
                raise ConfigError(f"{label} {key} must be a string")
            if pattern:
                try:
                    re.compile(pattern)
                except (re.error, OverflowError, RecursionError) as exc:
                    raise ConfigError(f"{label} {key} is not a valid regex") from exc
        return cls(include=value.get("include"), exclude=value.get("exclude"))


@dataclass(frozen=True)
class RenameRule:
    old: str
    new: str
    regex: bool = False


@dataclass(frozen=True)
class RenameConfig:
    add_prefix: str = ""
    suffix: str = ""
    replace: tuple[RenameRule, ...] = ()

    @classmethod
    def from_mapping(
        cls, value: Mapping[str, Any] | None, *, label: str = "Rename"
    ) -> RenameConfig | None:
        if value is None:
            return None
        if not isinstance(value, dict):
            raise ConfigError(f"{label} must be an object")
        for key in ("add_prefix", "suffix"):
            if not isinstance(value.get(key, ""), str):
                raise ConfigError(f"{label} {key} must be a string")
        replacements = value.get("replace", [])
        if not isinstance(replacements, list):
            raise ConfigError(f"{label} replace must be a list")
        rules: list[RenameRule] = []
        for item in replacements:
            if not isinstance(item, dict):
                raise ConfigError(f"{label} replace entries must be objects")
            old, new = item.get("old"), item.get("new")
            if not isinstance(old, str) or not isinstance(new, str):
                raise ConfigError(f"{label} replace entries need string old/new")
            regex = item.get("regex", False)
            if not isinstance(regex, bool):
                raise ConfigError(f"{label} replace regex must be a boolean")
            if regex:
                try:
                    re.compile(old).sub(new, "")
                except (re.error, IndexError, OverflowError, RecursionError) as exc:
                    raise ConfigError(
                        f"{label} contains an invalid regex or replacement"
                    ) from exc
            rules.append(RenameRule(old, new, regex))
        return cls(
            add_prefix=value.get("add_prefix", ""),
            suffix=value.get("suffix", ""),
            replace=tuple(rules),
        )


@dataclass(frozen=True)
class UploadConfig:
    target: str
    file_name: str | None = None


@dataclass(frozen=True)
class ProviderConfig:
    name: str
    provider_type: str
    url: str | None = field(default=None, repr=False)
    file: str | None = None
    user_agent: str | None = None
    age_secret_key: str | None = field(default=None, repr=False)
    filters: FilterConfig | None = None
    rename: RenameConfig | None = None
    dialer_proxy: str | None = None
    parameterized: bool = False

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ProviderConfig:
        if not isinstance(value, dict):
            raise ConfigError("Entries in 'provider' must be objects")
        name = value.get("name")
        if not isinstance(name, str) or not name:
            raise ConfigError("Every 'provider' entry must have a name")
        _require_non_null(value, ("filters", "rename"), f"Provider '{name}'")
        provider_type = value.get("type")
        if not isinstance(provider_type, str) or not provider_type:
            raise ConfigError(f"Provider '{name}' type must be a non-empty string")
        has_url, has_file = "url" in value, "file" in value
        if has_url == has_file:
            raise ConfigError(
                f"Provider '{name}' must define exactly one of 'url' or 'file'"
            )
        if has_url and (not isinstance(value["url"], str) or not value["url"].strip()):
            raise ConfigError(f"Provider '{name}' url must be a non-empty string")
        if has_file and (not isinstance(value["file"], str) or not value["file"].strip()):
            raise ConfigError(f"Provider '{name}' file must be a non-empty string")
        for key in ("user_agent", "dialer_proxy"):
            item = value.get(key)
            if item is not None and (not isinstance(item, str) or not item.strip()):
                raise ConfigError(f"Provider '{name}' {key} must be a non-empty string")
        age_secret_key = (
            _validate_age_key(
                value["age_secret_key"],
                field_name=f"provider '{name}' age_secret_key",
                is_secret=True,
            )
            if "age_secret_key" in value
            else None
        )
        parameterized = value.get("parameterized", False)
        if type(parameterized) is not bool:
            raise ConfigError("Provider parameterized must be a boolean")
        if parameterized:
            spec = get_format(provider_type)
            if not has_file or spec is None or not spec.parameterized_input:
                raise ConfigError(
                    "Parameterized providers require a supported local file format"
                )
        if "allow_unsafe_external" in value:
            raise ConfigError(
                f"Provider '{name}' uses unsupported option 'allow_unsafe_external'"
            )
        return cls(
            name=name,
            provider_type=provider_type,
            url=value.get("url"),
            file=value.get("file"),
            user_agent=value.get("user_agent"),
            age_secret_key=age_secret_key,
            filters=FilterConfig.from_mapping(
                value.get("filters"), label=f"Provider '{name}' filters"
            ),
            rename=RenameConfig.from_mapping(
                value.get("rename"), label=f"Provider '{name}' rename"
            ),
            dialer_proxy=value.get("dialer_proxy"),
            parameterized=parameterized,
        )


@dataclass(frozen=True)
class ArtifactConfig:
    name: str
    artifact_type: str
    template: str | None = None
    providers: tuple[str, ...] = ()
    users: tuple[str, ...] = ()
    user: str | None = None
    options: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    allow_conversion_errors: bool = False
    allow_empty: bool = False
    age_public_key: str | None = None
    upload: tuple[UploadConfig, ...] = ()
    selector: str | None = None
    on_duplicate_name: str = "error"
    params: Mapping[str, ParameterSpec] = field(
        default_factory=lambda: MappingProxyType({}), repr=False
    )

    def output_names(self) -> tuple[tuple[str, str | None], ...]:
        """Pair each configured output filename with its fixed user context."""
        return tuple(
            (self.name.replace("{user}", user) if user is not None else self.name, user)
            for user in self.users or (self.user,)
        )

    @classmethod
    def from_mapping(
        cls, value: Mapping[str, Any], *, position: int = 1
    ) -> ArtifactConfig:
        if not isinstance(value, dict):
            raise ConfigError("Entries in 'artifact' must be objects")
        name = value.get("name")
        if not isinstance(name, str) or not name:
            raise ConfigError("Every 'artifact' entry must have a name")
        _require_non_null(
            value, ("options", "params", "providers", "users", "upload"), f"Artifact '{name}'"
        )
        artifact_type = value.get("type")
        if not isinstance(artifact_type, str) or not artifact_type:
            raise ConfigError(f"Artifact '{name}' type must be a non-empty string")
        template = value.get("template")
        if template is not None and not isinstance(template, str):
            raise ConfigError(f"Artifact '{name}' template must be a string")
        if artifact_type == "sing-box-ruleset":
            raise ConfigError(
                f"Artifact '{name}' type 'sing-box-ruleset' was removed; "
                "use type 'sing-box' with a JSON template"
            )
        artifact_spec = get_format(artifact_type)
        if artifact_spec is not None and artifact_spec.emitter_factory is None:
            raise ConfigError(
                f"Artifact '{name}' has unsupported output type '{artifact_type}'"
            )
        age_public_key = (
            _validate_age_key(
                value["age_public_key"],
                field_name=f"artifact '{name}' age_public_key",
                is_secret=False,
            )
            if "age_public_key" in value
            else None
        )
        if artifact_type == "sing-box" and not template:
            raise ConfigError(
                f"Artifact '{name}' type 'sing-box' requires a JSON template; "
                "standalone node output is not supported"
            )
        if "ruleset" in value:
            raise ConfigError(
                f"Artifact '{name}' ruleset is not supported; use a template ruleset callable"
            )
        for key in ("allow_conversion_errors", "allow_empty"):
            if not isinstance(value.get(key, False), bool):
                raise ConfigError(f"Artifact '{name}' {key} must be a boolean")
        selector = value.get("selector")
        if selector is not None and (not isinstance(selector, str) or not selector):
            raise ConfigError(f"Artifact '{name}' selector must be a non-empty string")
        duplicate_policy = value.get("on_duplicate_name", "error")
        if not isinstance(duplicate_policy, str) or duplicate_policy not in {
            "error",
            "keep_first",
        }:
            raise ConfigError(
                f"Artifact '{name}' on_duplicate_name must be 'error' or 'keep_first'"
            )
        providers = value.get("providers", [])
        if not isinstance(providers, list) or any(
            not isinstance(provider, str) or not provider for provider in providers
        ):
            raise ConfigError(f"Artifact '{name}' providers must be a list of names")
        options = _require_options(value.get("options"), f"Artifact '{name}' options")
        user = value.get("user")
        users = value.get("users", [])
        if user is not None and (not isinstance(user, str) or not user):
            raise ConfigError(f"Artifact '{name}' user must be a non-empty string")
        if not isinstance(users, list) or any(
            not isinstance(item, str) or not item for item in users
        ):
            raise ConfigError(f"Artifact '{name}' users must be a list of names")
        if user is not None and users:
            raise ConfigError(f"Artifact '{name}' cannot define both user and users")
        if set(value) - _ARTIFACT_FIELDS:
            raise ConfigError("Artifact contains unsupported fields")
        params = parse_parameter_specs(value.get("params", {}))
        if users and "{user}" not in name:
            raise ConfigError(
                f"Artifact entry #{position} {name!r} defines users, "
                "so its name must contain '{user}'"
            )
        uploads_raw = value.get("upload")
        uploads: list[UploadConfig] = []
        if uploads_raw is not None:
            if not isinstance(uploads_raw, list):
                raise ConfigError(f"Artifact '{name}' upload must be a list")
            for item in uploads_raw:
                if not isinstance(item, dict):
                    raise ConfigError(f"Artifact '{name}' upload entries must be objects")
                target = item.get("to")
                if not isinstance(target, str) or not target:
                    raise ConfigError(
                        f"Artifact '{name}' upload target must be a non-empty string"
                    )
                file_name = item.get("file_name")
                if file_name is not None and (
                    not isinstance(file_name, str) or not file_name
                ):
                    raise ConfigError(
                        f"Artifact '{name}' upload file_name must be a non-empty string"
                    )
                uploads.append(UploadConfig(target=target, file_name=file_name))
        artifact = cls(
            name=name,
            artifact_type=artifact_type,
            template=template,
            providers=tuple(providers),
            users=tuple(users),
            user=user,
            options=options,
            allow_conversion_errors=value.get("allow_conversion_errors", False),
            allow_empty=value.get("allow_empty", False),
            age_public_key=age_public_key,
            upload=tuple(uploads),
            selector=selector,
            on_duplicate_name=duplicate_policy,
            params=params,
        )
        for output_name, _ in artifact.output_names():
            try:
                validate_safe_filename(output_name)
            except ValueError as exc:
                raise ConfigError(
                    f"Invalid artifact filename {output_name!r}: {exc}"
                ) from exc
        return artifact


@dataclass(frozen=True)
class UploaderConfig:
    name: str
    uploader_type: str
    id: str | None = None
    token: str = field(default="", repr=False)
    clean: bool = False

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> UploaderConfig:
        if not isinstance(value, dict):
            raise ConfigError("Entries in 'uploader' must be objects")
        name = value.get("name")
        if not isinstance(name, str) or not name:
            raise ConfigError("Every 'uploader' entry must have a name")
        uploader_type = value.get("type")
        if not isinstance(uploader_type, str) or not uploader_type:
            raise ConfigError(f"Uploader '{name}' type must be a non-empty string")
        if uploader_type == "gist" and (
            not isinstance(value.get("id"), str) or not value["id"]
        ):
            raise ConfigError(f"Uploader '{name}' id must be a non-empty string")
        if not isinstance(value.get("token", ""), str):
            raise ConfigError(f"Uploader '{name}' token must be a string")
        if not isinstance(value.get("clean", False), bool):
            raise ConfigError(f"Uploader '{name}' clean must be a boolean")
        return cls(
            name=name,
            uploader_type=uploader_type,
            id=value.get("id"),
            token=value.get("token", ""),
            clean=value.get("clean", False),
        )


@dataclass(frozen=True)
class RemoteCacheConfig:
    enabled: bool = False
    ttl_seconds: int = 21600
    stale_if_error: bool = False


@dataclass(frozen=True)
class RemoteConfig:
    timeout_seconds: int = 10
    max_bytes: int = 16 * 1024 * 1024
    cache: RemoteCacheConfig = RemoteCacheConfig()

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None) -> RemoteConfig:
        if value is None:
            return cls()
        if not isinstance(value, dict):
            raise ConfigError("Config section 'remote' must be an object")
        timeout = _require_positive_int(
            value.get("timeout_seconds", 10), "remote timeout_seconds"
        )
        max_bytes = _require_positive_int(
            value.get("max_bytes", 16 * 1024 * 1024), "remote max_bytes"
        )
        cache = value.get("cache", {})
        if not isinstance(cache, dict):
            raise ConfigError("remote cache must be an object")
        if not isinstance(cache.get("enabled", False), bool):
            raise ConfigError("remote cache enabled must be a boolean")
        ttl = _require_positive_int(
            cache.get("ttl_seconds", 21600), "remote cache ttl_seconds"
        )
        if not isinstance(cache.get("stale_if_error", False), bool):
            raise ConfigError("remote cache stale_if_error must be a boolean")
        return cls(
            timeout_seconds=timeout,
            max_bytes=max_bytes,
            cache=RemoteCacheConfig(
                enabled=cache.get("enabled", False),
                ttl_seconds=ttl,
                stale_if_error=cache.get("stale_if_error", False),
            ),
        )


def _parse_rulesets(entries: Any) -> tuple[RuleSetConfig, ...]:
    if not isinstance(entries, list):
        raise ConfigError("Config section 'ruleset' must be a list")
    positions: dict[str, int] = {}
    rulesets: list[RuleSetConfig] = []
    for position, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise ConfigError("Entries in 'ruleset' must be objects")
        name = entry.get("name")
        if not isinstance(name, str) or not name:
            raise ConfigError("Every 'ruleset' entry must have a name")
        _record_unique_name("ruleset", name, position, positions)
        url = entry.get("url")
        if not isinstance(url, str) or not url.strip():
            raise ConfigError(f"Ruleset '{name}' must define a URL")
        for key in ("type", "behavior", "format", "user_agent"):
            item = entry.get(key)
            if key not in entry or (key == "user_agent" and item is None):
                continue
            if not isinstance(item, str):
                raise ConfigError(f"Ruleset '{name}' {key} must be a string")
            if key == "user_agent" and not item.strip():
                raise ConfigError(f"Ruleset '{name}' {key} must be a non-empty string")
        rulesets.append(
            RuleSetConfig(
                name=name,
                url=url,
                dialect=entry.get("type", "mihomo"),
                behavior=entry.get("behavior", "classical"),
                format=entry.get("format", "text"),
                user_agent=entry.get("user_agent"),
            )
        )
    return tuple(rulesets)


def _parse_selectors(value: Any) -> Mapping[str, SelectorSpec]:
    if value is None:
        return MappingProxyType({})
    if not isinstance(value, dict):
        raise ConfigError("Config section 'selectors' must be an object")
    selectors: dict[str, SelectorSpec] = {}
    for name, entry in value.items():
        if not isinstance(name, str) or not name:
            raise ConfigError("Selector names must be non-empty strings")
        selectors[name] = SelectorSpec.from_mapping(entry, name=name)
    validate_selector_graph(
        {
            name: (*spec.all_of, *spec.any_of, *spec.not_of)
            for name, spec in selectors.items()
        }
    )
    return MappingProxyType(selectors)


@dataclass(frozen=True)
class RunConfig:
    providers: tuple[ProviderConfig, ...]
    artifacts: tuple[ArtifactConfig, ...]
    uploaders: tuple[UploaderConfig, ...]
    rulesets: tuple[RuleSetConfig, ...]
    selectors: Mapping[str, SelectorSpec]
    remote: RemoteConfig
    options: Mapping[str, Any]
    filters: FilterConfig | None
    allow_conversion_errors: bool
    age_secret_key: str = field(repr=False)
    age_public_key: str
    log_level: str | None
    extra: Mapping[str, Any]

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> RunConfig:
        if not isinstance(data, Mapping):
            raise ConfigError("Config root must be an object")
        for key in (
            "options",
            "filters",
            "selectors",
            "remote",
            "provider",
            "artifact",
            "uploader",
            "ruleset",
        ):
            if key in data and data[key] is None:
                raise ConfigError(f"Config section '{key}' must not be null")
        allow_conversion_errors = data.get("allow_conversion_errors", False)
        if not isinstance(allow_conversion_errors, bool):
            raise ConfigError("'allow_conversion_errors' must be a boolean")
        age_secret_key = (
            _validate_age_key(
                data["age_secret_key"],
                field_name="global age_secret_key",
                is_secret=True,
            )
            if "age_secret_key" in data
            else ""
        )
        age_public_key = (
            _validate_age_key(
                data["age_public_key"],
                field_name="global age_public_key",
                is_secret=False,
            )
            if "age_public_key" in data
            else ""
        )
        options = _require_options(data.get("options"), "Config options")
        filters = FilterConfig.from_mapping(data.get("filters"), label="Config filters")
        selectors = _parse_selectors(data.get("selectors"))
        remote = RemoteConfig.from_mapping(data.get("remote"))
        rulesets = _parse_rulesets(data.get("ruleset", []))

        raw_providers = data.get("provider", [])
        if not isinstance(raw_providers, list):
            raise ConfigError("Config section 'provider' must be a list")
        provider_positions: dict[str, int] = {}
        providers: list[ProviderConfig] = []
        for position, entry in enumerate(raw_providers, start=1):
            provider = ProviderConfig.from_mapping(entry)
            _record_unique_name("provider", provider.name, position, provider_positions)
            providers.append(provider)

        raw_artifacts = data.get("artifact", [])
        if not isinstance(raw_artifacts, list):
            raise ConfigError("Config section 'artifact' must be a list")
        artifact_outputs: dict[str, tuple[int, str | None]] = {}
        artifacts: list[ArtifactConfig] = []
        for position, entry in enumerate(raw_artifacts, start=1):
            artifact = ArtifactConfig.from_mapping(entry, position=position)
            for output_name, username in artifact.output_names():
                previous = artifact_outputs.get(output_name)
                if previous is not None:
                    first_position, first_user = previous
                    current = f"artifact entry #{position}"
                    first = f"artifact entry #{first_position}"
                    if username is not None:
                        current += f" (user {username!r})"
                    if first_user is not None:
                        first += f" (user {first_user!r})"
                    if username is None and first_user is None:
                        raise ConfigError(
                            f"Duplicate artifact name {output_name!r}: artifact entry "
                            f"#{position} duplicates artifact entry #{first_position}"
                        )
                    raise ConfigError(
                        f"Duplicate artifact output name {output_name!r}: "
                        f"{current} duplicates {first}"
                    )
                artifact_outputs[output_name] = (position, username)
            artifacts.append(artifact)

        raw_uploaders = data.get("uploader", [])
        if not isinstance(raw_uploaders, list):
            raise ConfigError("Config section 'uploader' must be a list")
        uploader_positions: dict[str, int] = {}
        uploaders: list[UploaderConfig] = []
        for position, entry in enumerate(raw_uploaders, start=1):
            uploader = UploaderConfig.from_mapping(entry)
            _record_unique_name("uploader", uploader.name, position, uploader_positions)
            uploaders.append(uploader)

        provider_names = set(provider_positions)
        uploader_names = set(uploader_positions)
        selector_names = set(selectors)
        for artifact in artifacts:
            if artifact.selector is not None and artifact.selector not in selector_names:
                raise ConfigError(
                    f"Artifact '{artifact.name}' references missing selector: "
                    f"{artifact.selector}"
                )
            missing_providers = [
                name for name in artifact.providers if name not in provider_names
            ]
            if missing_providers:
                raise ConfigError(
                    f"Artifact '{artifact.name}' references missing provider(s): "
                    f"{', '.join(missing_providers)}"
                )
            missing_uploaders = [
                item.target
                for item in artifact.upload
                if item.target not in uploader_names
            ]
            if missing_uploaders:
                raise ConfigError(
                    f"Artifact '{artifact.name}' references missing uploader(s): "
                    f"{', '.join(missing_uploaders)}"
                )

        return cls(
            providers=tuple(providers),
            artifacts=tuple(artifacts),
            uploaders=tuple(uploaders),
            rulesets=rulesets,
            selectors=selectors,
            remote=remote,
            options=options,
            filters=filters,
            allow_conversion_errors=allow_conversion_errors,
            age_secret_key=age_secret_key,
            age_public_key=age_public_key,
            log_level=data.get("log_level"),
            extra=_freeze_mapping(
                {key: value for key, value in data.items() if key not in _TOP_LEVEL_KEYS}
            ),
        )


def warn_platform_replacements(config: RunConfig) -> None:
    entries = [
        ("Provider", item.name, item.provider_type) for item in config.providers
    ] + [
        ("Artifact", item.name, item.artifact_type) for item in config.artifacts
    ]
    groups: dict[tuple[str, str, bool, str], list[str]] = {}
    for section, name, platform in entries:
        resolution = resolve_format(platform)
        if resolution is None or not (resolution.deprecated or resolution.alias):
            continue
        key = (section, platform, resolution.deprecated, resolution.replacement)
        groups.setdefault(key, []).append(name)

    for (section, platform, deprecated, replacement), names in groups.items():
        if len(names) == 1:
            if deprecated:
                logger.warning(
                    f"{section} {names[0]!r} uses deprecated type {platform!r} "
                    f"— use {replacement!r} for Mihomo configs"
                )
            else:
                logger.warning(
                    f"{section} {names[0]!r} uses alias {platform!r} "
                    f"— use {replacement!r} instead"
                )
            continue
        preview = summarize_names(names, limit=0 if logger.is_verbose else 3)
        plural = f"{section.lower()}s"
        if deprecated:
            logger.warning(
                f"{len(names)} {plural} use deprecated type {platform!r} "
                f"— use {replacement!r} for Mihomo configs ({preview})"
            )
        else:
            logger.warning(
                f"{len(names)} {plural} use alias {platform!r} "
                f"— use {replacement!r} instead ({preview})"
            )


def _syntax_reason(exc: Exception) -> str:
    if isinstance(exc, json.JSONDecodeError):
        return exc.msg if exc.msg.strip() and exc.msg.isprintable() else ""
    if isinstance(exc, yaml.MarkedYAMLError):
        reason = exc.problem
        if isinstance(reason, str) and reason.isprintable():
            if reason.startswith("found unknown escape character "):
                return "found unknown escape character"
            if reason in {
                "found unexpected end of stream",
                "could not find expected ':'",
                "mapping values are not allowed here",
                "sequence entries are not allowed here",
            }:
                return reason
    if isinstance(exc, toml.TomlDecodeError):
        if exc.msg.strip() in {
            "Unbalanced quotes",
            "Reserved escape sequence used",
            "Invalid date or number",
            "Key name found without value.",
            "Unterminated string found.",
            "Found empty keyname.",
        }:
            return exc.msg.strip()
    return ""


class ConfigLoader:
    @staticmethod
    def load(path: str) -> RunConfig:
        try:
            with open(path, "r", encoding="utf-8") as file:
                content = file.read()
        except FileNotFoundError as exc:
            raise ConfigError(f"Config file not found: {path}") from exc
        except Exception as exc:
            raise ConfigError(f"Error reading config file: {exc}") from exc

        extension = os.path.splitext(path)[1].lower()
        try:
            if extension == ".toml":
                data = toml.loads(content)
            elif extension in (".yaml", ".yml"):
                data = yaml.safe_load(content)
            elif extension == ".json":
                data = json.loads(content)
            elif extension == ".json5":
                data = json5.loads(content)
            else:
                data = ConfigLoader._parse_auto(content)
        except ConfigError:
            raise
        except Exception as exc:
            line = getattr(exc, "lineno", None)
            column = getattr(exc, "colno", None)
            if isinstance(exc, yaml.MarkedYAMLError) and exc.problem_mark is not None:
                line = exc.problem_mark.line + 1
                column = exc.problem_mark.column + 1
            location = f"; line={line}" if line is not None else ""
            if column is not None:
                location += f"; column={column}"
            detail = _syntax_reason(exc)
            message = f"Config syntax error ({type(exc).__name__})"
            if detail:
                message += f": {detail}"
            message += location
            raise ConfigParseError(
                message, line=line, column=column
            ) from exc

        if not isinstance(data, dict):
            raise ConfigError("Config root must be an object")
        return RunConfig.from_mapping(data)

    @staticmethod
    def _parse_auto(content: str) -> dict[str, Any]:
        parsers = (
            (toml.loads, (toml.TomlDecodeError,)),
            (json.loads, (json.JSONDecodeError,)),
            (json5.loads, (ValueError,)),
            (yaml.safe_load, (yaml.YAMLError,)),
        )
        for parser, errors in parsers:
            try:
                data = parser(content)
            except errors:
                continue
            if isinstance(data, dict):
                return data
        raise ConfigError("Unknown config format (tried toml, json, json5, yaml)")
