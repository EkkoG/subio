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
from subio_v2.infrastructure.logging import logger
from subio_v2.workflow.parameters import ParameterSpec, parse_parameter_specs
from subio_v2.workflow.selectors import SelectorSpec, validate_selector_graph

_ARTIFACT_FIELDS = frozenset({
    "name", "type", "template", "providers", "users", "user", "options",
    "allow_conversion_errors", "allow_empty", "age_public_key", "upload",
    "selector", "on_duplicate_name", "params",
})
_TOP_LEVEL_KEYS = frozenset({
    "provider", "artifact", "uploader", "ruleset", "selectors", "remote",
    "options", "filters", "allow_conversion_errors", "age_secret_key",
    "age_public_key", "log_level",
})
_NON_NULL_SECTIONS = ("options", "filters", "selectors", "remote", "provider", "artifact", "uploader", "ruleset")
_YAML_REASONS = frozenset({
    "found unexpected end of stream", "could not find expected ':'",
    "mapping values are not allowed here", "sequence entries are not allowed here",
})
_TOML_REASONS = frozenset({
    "Unbalanced quotes", "Reserved escape sequence used", "Invalid date or number",
    "Key name found without value.", "Unterminated string found.", "Found empty keyname.",
})


def _freeze_mapping(value: Mapping[str, Any] | None) -> Mapping[str, Any]:
    return MappingProxyType(dict(value or {}))


def _require_dict(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ConfigError(f"{label} must be an object")
    return value


def _require_list(value: Any, label: str) -> list[Any]:
    if not isinstance(value, list):
        raise ConfigError(f"{label} must be a list")
    return value


def _require_bool(value: Any, label: str, *, strict: bool = False) -> bool:
    if (type(value) is not bool) if strict else (not isinstance(value, bool)):
        raise ConfigError(f"{label} must be a boolean")
    return value


def _require_positive_int(value: Any, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ConfigError(f"{label} must be a positive integer")
    return value


def _require_non_empty_str(value: Any, label: str, *, strip: bool = False) -> str:
    if not isinstance(value, str) or not (value.strip() if strip else value):
        raise ConfigError(f"{label} must be a non-empty string")
    return value


def _require_str_list(value: Any, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise ConfigError(f"{label} must be a list of names")
    return tuple(value)


def _require_non_null(entry: Mapping[str, Any], keys: tuple[str, ...], prefix: str) -> None:
    for key in keys:
        if key in entry and entry[key] is None:
            raise ConfigError(f"{prefix} {key} must not be null")


def _validate_age_key(value: Any, *, field_name: str, is_secret: bool) -> str:
    if value is None:
        raise ConfigError(f"{field_name} must be a string, not null")
    if not isinstance(value, str):
        raise ConfigError(f"{field_name} must be a string")
    if value:
        err = age.verify_secret_key(value) if is_secret else age.verify_public_key(value)
        if err:
            raise ConfigError(f"Invalid {field_name}: {err}")
    return value


def _record_unique_name(section: str, name: str, position: int, positions: dict[str, int]) -> None:
    if (first := positions.get(name)) is not None:
        raise ConfigError(
            f"Duplicate {section} name {name!r}: {section} entry #{position} duplicates {section} entry #{first}"
        )
    positions[name] = position


@dataclass(frozen=True)
class FilterConfig:
    include: str | None = None
    exclude: str | None = None

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any] | None, *, label: str = "Config filters") -> FilterConfig | None:
        if value is None:
            return None
        _require_dict(value, label)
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
    def from_mapping(cls, value: Mapping[str, Any] | None, *, label: str = "Rename") -> RenameConfig | None:
        if value is None:
            return None
        _require_dict(value, label)
        for key in ("add_prefix", "suffix"):
            if not isinstance(value.get(key, ""), str):
                raise ConfigError(f"{label} {key} must be a string")
        rules: list[RenameRule] = []
        for item in _require_list(value.get("replace", []), f"{label} replace"):
            if not isinstance(item, dict):
                raise ConfigError(f"{label} replace entries must be objects")
            old, new = item.get("old"), item.get("new")
            if not isinstance(old, str) or not isinstance(new, str):
                raise ConfigError(f"{label} replace entries need string old/new")
            regex = _require_bool(item.get("regex", False), f"{label} replace regex")
            if regex:
                try:
                    re.compile(old).sub(new, "")
                except (re.error, IndexError, OverflowError, RecursionError) as exc:
                    raise ConfigError(f"{label} contains an invalid regex or replacement") from exc
            rules.append(RenameRule(old, new, regex))
        return cls(add_prefix=value.get("add_prefix", ""), suffix=value.get("suffix", ""), replace=tuple(rules))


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
        provider_type = _require_non_empty_str(value.get("type"), f"Provider '{name}' type")
        has_url, has_file = "url" in value, "file" in value
        if has_url == has_file:
            raise ConfigError(f"Provider '{name}' must define exactly one of 'url' or 'file'")
        if has_url:
            _require_non_empty_str(value["url"], f"Provider '{name}' url", strip=True)
        if has_file:
            _require_non_empty_str(value["file"], f"Provider '{name}' file", strip=True)
        for key in ("user_agent", "dialer_proxy"):
            if (item := value.get(key)) is not None:
                _require_non_empty_str(item, f"Provider '{name}' {key}", strip=True)
        age_secret_key = (
            _validate_age_key(value["age_secret_key"], field_name=f"provider '{name}' age_secret_key", is_secret=True)
            if "age_secret_key" in value else None
        )
        parameterized = _require_bool(value.get("parameterized", False), "Provider parameterized", strict=True)
        if parameterized:
            spec = get_format(provider_type)
            if not has_file or spec is None or not spec.parameterized_input:
                raise ConfigError("Parameterized providers require a supported local file format")
        if "allow_unsafe_external" in value:
            raise ConfigError(f"Provider '{name}' uses unsupported option 'allow_unsafe_external'")
        return cls(
            name=name, provider_type=provider_type, url=value.get("url"), file=value.get("file"),
            user_agent=value.get("user_agent"), age_secret_key=age_secret_key,
            filters=FilterConfig.from_mapping(value.get("filters"), label=f"Provider '{name}' filters"),
            rename=RenameConfig.from_mapping(value.get("rename"), label=f"Provider '{name}' rename"),
            dialer_proxy=value.get("dialer_proxy"), parameterized=parameterized,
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
    params: Mapping[str, ParameterSpec] = field(default_factory=lambda: MappingProxyType({}), repr=False)

    def output_names(self) -> tuple[tuple[str, str | None], ...]:
        """Pair each configured output filename with its fixed user context."""
        return tuple(
            (self.name.replace("{user}", user) if user is not None else self.name, user)
            for user in self.users or (self.user,)
        )

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any], *, position: int = 1) -> ArtifactConfig:
        if not isinstance(value, dict):
            raise ConfigError("Entries in 'artifact' must be objects")
        name = value.get("name")
        if not isinstance(name, str) or not name:
            raise ConfigError("Every 'artifact' entry must have a name")
        _require_non_null(value, ("options", "params", "providers", "users", "upload"), f"Artifact '{name}'")
        artifact_type = _require_non_empty_str(value.get("type"), f"Artifact '{name}' type")
        template = value.get("template")
        if template is not None and not isinstance(template, str):
            raise ConfigError(f"Artifact '{name}' template must be a string")
        if artifact_type == "sing-box-ruleset":
            raise ConfigError(f"Artifact '{name}' type 'sing-box-ruleset' was removed; use type 'sing-box' with a JSON template")
        if (spec := get_format(artifact_type)) is not None and spec.emitter_factory is None:
            raise ConfigError(f"Artifact '{name}' has unsupported output type '{artifact_type}'")
        age_public_key = (
            _validate_age_key(value["age_public_key"], field_name=f"artifact '{name}' age_public_key", is_secret=False)
            if "age_public_key" in value else None
        )
        if artifact_type == "sing-box" and not template:
            raise ConfigError(f"Artifact '{name}' type 'sing-box' requires a JSON template; standalone node output is not supported")
        if "ruleset" in value:
            raise ConfigError(f"Artifact '{name}' ruleset is not supported; use a template ruleset callable")
        allow_errors = _require_bool(value.get("allow_conversion_errors", False), f"Artifact '{name}' allow_conversion_errors")
        allow_empty = _require_bool(value.get("allow_empty", False), f"Artifact '{name}' allow_empty")
        selector = value.get("selector")
        if selector is not None:
            _require_non_empty_str(selector, f"Artifact '{name}' selector")
        duplicate_policy = value.get("on_duplicate_name", "error")
        if not isinstance(duplicate_policy, str) or duplicate_policy not in {"error", "keep_first"}:
            raise ConfigError(f"Artifact '{name}' on_duplicate_name must be 'error' or 'keep_first'")
        providers = _require_str_list(value.get("providers", []), f"Artifact '{name}' providers")
        options = _freeze_mapping(_require_dict(value["options"], f"Artifact '{name}' options") if "options" in value else None)
        user = value.get("user")
        if user is not None:
            _require_non_empty_str(user, f"Artifact '{name}' user")
        users = _require_str_list(value.get("users", []), f"Artifact '{name}' users")
        if user is not None and users:
            raise ConfigError(f"Artifact '{name}' cannot define both user and users")
        if set(value) - _ARTIFACT_FIELDS:
            raise ConfigError("Artifact contains unsupported fields")
        params = parse_parameter_specs(value.get("params", {}))
        if users and "{user}" not in name:
            raise ConfigError(f"Artifact entry #{position} {name!r} defines users, so its name must contain '{{user}}'")
        uploads: list[UploadConfig] = []
        if (uploads_raw := value.get("upload")) is not None:
            for item in _require_list(uploads_raw, f"Artifact '{name}' upload"):
                if not isinstance(item, dict):
                    raise ConfigError(f"Artifact '{name}' upload entries must be objects")
                target = _require_non_empty_str(item.get("to"), f"Artifact '{name}' upload target")
                file_name = item.get("file_name")
                if file_name is not None:
                    _require_non_empty_str(file_name, f"Artifact '{name}' upload file_name")
                uploads.append(UploadConfig(target=target, file_name=file_name))
        artifact = cls(
            name=name, artifact_type=artifact_type, template=template, providers=providers,
            users=users, user=user, options=options, allow_conversion_errors=allow_errors,
            allow_empty=allow_empty, age_public_key=age_public_key, upload=tuple(uploads),
            selector=selector, on_duplicate_name=duplicate_policy, params=params,
        )
        for output_name, _ in artifact.output_names():
            try:
                validate_safe_filename(output_name)
            except ValueError as exc:
                raise ConfigError(f"Invalid artifact filename {output_name!r}: {exc}") from exc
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
        uploader_type = _require_non_empty_str(value.get("type"), f"Uploader '{name}' type")
        if uploader_type == "gist":
            _require_non_empty_str(value.get("id"), f"Uploader '{name}' id")
        token = value.get("token", "")
        if not isinstance(token, str):
            raise ConfigError(f"Uploader '{name}' token must be a string")
        clean = _require_bool(value.get("clean", False), f"Uploader '{name}' clean")
        return cls(name=name, uploader_type=uploader_type, id=value.get("id"), token=token, clean=clean)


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
        _require_dict(value, "Config section 'remote'")
        cache = _require_dict(value.get("cache", {}), "remote cache")
        return cls(
            timeout_seconds=_require_positive_int(value.get("timeout_seconds", 10), "remote timeout_seconds"),
            max_bytes=_require_positive_int(value.get("max_bytes", 16 * 1024 * 1024), "remote max_bytes"),
            cache=RemoteCacheConfig(
                enabled=_require_bool(cache.get("enabled", False), "remote cache enabled"),
                ttl_seconds=_require_positive_int(cache.get("ttl_seconds", 21600), "remote cache ttl_seconds"),
                stale_if_error=_require_bool(cache.get("stale_if_error", False), "remote cache stale_if_error"),
            ),
        )


def _parse_rulesets(entries: Any) -> tuple[RuleSetConfig, ...]:
    positions: dict[str, int] = {}
    rulesets: list[RuleSetConfig] = []
    for position, entry in enumerate(_require_list(entries, "Config section 'ruleset'"), start=1):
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
            if key not in entry or (key == "user_agent" and entry[key] is None):
                continue
            item = entry[key]
            if not isinstance(item, str):
                raise ConfigError(f"Ruleset '{name}' {key} must be a string")
            if key == "user_agent" and not item.strip():
                raise ConfigError(f"Ruleset '{name}' {key} must be a non-empty string")
        rulesets.append(RuleSetConfig(
            name=name, url=url, dialect=entry.get("type", "mihomo"),
            behavior=entry.get("behavior", "classical"), format=entry.get("format", "text"),
            user_agent=entry.get("user_agent"),
        ))
    return tuple(rulesets)


def _parse_selectors(value: Any) -> Mapping[str, SelectorSpec]:
    if value is None:
        return MappingProxyType({})
    _require_dict(value, "Config section 'selectors'")
    selectors: dict[str, SelectorSpec] = {}
    for name, entry in value.items():
        if not isinstance(name, str) or not name:
            raise ConfigError("Selector names must be non-empty strings")
        selectors[name] = SelectorSpec.from_mapping(entry, name=name)
    validate_selector_graph({n: (*s.all_of, *s.any_of, *s.not_of) for n, s in selectors.items()})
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
        for key in _NON_NULL_SECTIONS:
            if key in data and data[key] is None:
                raise ConfigError(f"Config section '{key}' must not be null")
        allow_conversion_errors = _require_bool(data.get("allow_conversion_errors", False), "'allow_conversion_errors'")
        age_secret_key = _validate_age_key(data["age_secret_key"], field_name="global age_secret_key", is_secret=True) if "age_secret_key" in data else ""
        age_public_key = _validate_age_key(data["age_public_key"], field_name="global age_public_key", is_secret=False) if "age_public_key" in data else ""
        options = _freeze_mapping(_require_dict(data["options"], "Config options") if "options" in data else None)
        filters = FilterConfig.from_mapping(data.get("filters"), label="Config filters")
        selectors = _parse_selectors(data.get("selectors"))
        remote = RemoteConfig.from_mapping(data.get("remote"))
        rulesets = _parse_rulesets(data.get("ruleset", []))

        provider_positions: dict[str, int] = {}
        providers = tuple(
            (p := ProviderConfig.from_mapping(entry), _record_unique_name("provider", p.name, pos, provider_positions))[0]
            for pos, entry in enumerate(_require_list(data.get("provider", []), "Config section 'provider'"), start=1)
        )

        artifact_outputs: dict[str, tuple[int, str | None]] = {}
        artifacts: list[ArtifactConfig] = []
        for pos, entry in enumerate(_require_list(data.get("artifact", []), "Config section 'artifact'"), start=1):
            artifact = ArtifactConfig.from_mapping(entry, position=pos)
            for output_name, username in artifact.output_names():
                if (prev := artifact_outputs.get(output_name)) is not None:
                    first_pos, first_user = prev
                    if username is None and first_user is None:
                        raise ConfigError(f"Duplicate artifact name {output_name!r}: artifact entry #{pos} duplicates artifact entry #{first_pos}")
                    cur = f"artifact entry #{pos}" + (f" (user {username!r})" if username is not None else "")
                    fst = f"artifact entry #{first_pos}" + (f" (user {first_user!r})" if first_user is not None else "")
                    raise ConfigError(f"Duplicate artifact output name {output_name!r}: {cur} duplicates {fst}")
                artifact_outputs[output_name] = (pos, username)
            artifacts.append(artifact)

        uploader_positions: dict[str, int] = {}
        uploaders = tuple(
            (u := UploaderConfig.from_mapping(entry), _record_unique_name("uploader", u.name, pos, uploader_positions))[0]
            for pos, entry in enumerate(_require_list(data.get("uploader", []), "Config section 'uploader'"), start=1)
        )

        for artifact in artifacts:
            if artifact.selector is not None and artifact.selector not in selectors:
                raise ConfigError(f"Artifact '{artifact.name}' references missing selector: {artifact.selector}")
            if missing := [n for n in artifact.providers if n not in provider_positions]:
                raise ConfigError(f"Artifact '{artifact.name}' references missing provider(s): {', '.join(missing)}")
            if missing_up := [u.target for u in artifact.upload if u.target not in uploader_positions]:
                raise ConfigError(f"Artifact '{artifact.name}' references missing uploader(s): {', '.join(missing_up)}")

        return cls(
            providers=providers, artifacts=tuple(artifacts), uploaders=uploaders, rulesets=rulesets,
            selectors=selectors, remote=remote, options=options, filters=filters,
            allow_conversion_errors=allow_conversion_errors, age_secret_key=age_secret_key,
            age_public_key=age_public_key, log_level=data.get("log_level"),
            extra=_freeze_mapping({k: v for k, v in data.items() if k not in _TOP_LEVEL_KEYS}),
        )


def warn_platform_replacements(config: RunConfig) -> None:
    entries = [("Provider", p.name, p.provider_type) for p in config.providers] + [
        ("Artifact", a.name, a.artifact_type) for a in config.artifacts
    ]
    groups: dict[tuple[str, str, bool, str], list[str]] = {}
    for section, name, platform in entries:
        res = resolve_format(platform)
        if res is not None and (res.deprecated or res.alias):
            groups.setdefault((section, platform, res.deprecated, res.replacement), []).append(name)
    for (section, platform, deprecated, replacement), names in groups.items():
        tail = f"deprecated type {platform!r} — use {replacement!r} for Mihomo configs" if deprecated else f"alias {platform!r} — use {replacement!r} instead"
        if len(names) == 1:
            logger.warning(f"{section} {names[0]!r} uses {tail}")
        else:
            preview = ", ".join(names[:3]) + (f", +{len(names) - 3} more" if len(names) > 3 else "")
            logger.warning(f"{len(names)} {section.lower()}s use {tail} ({preview})")


def _syntax_reason(exc: Exception) -> str:
    if isinstance(exc, json.JSONDecodeError):
        return exc.msg if exc.msg.strip() and exc.msg.isprintable() else ""
    if isinstance(exc, yaml.MarkedYAMLError) and isinstance(exc.problem, str) and exc.problem.isprintable():
        if exc.problem.startswith("found unknown escape character "):
            return "found unknown escape character"
        if exc.problem in _YAML_REASONS:
            return exc.problem
    if isinstance(exc, toml.TomlDecodeError) and exc.msg.strip() in _TOML_REASONS:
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

        ext = os.path.splitext(path)[1].lower()
        parsers = {".toml": toml.loads, ".yaml": yaml.safe_load, ".yml": yaml.safe_load, ".json": json.loads, ".json5": json5.loads}
        try:
            data = parsers[ext](content) if ext in parsers else ConfigLoader._parse_auto(content)
        except ConfigError:
            raise
        except Exception as exc:
            line, column = getattr(exc, "lineno", None), getattr(exc, "colno", None)
            if isinstance(exc, yaml.MarkedYAMLError) and exc.problem_mark is not None:
                line, column = exc.problem_mark.line + 1, exc.problem_mark.column + 1
            location = (f"; line={line}" if line is not None else "") + (f"; column={column}" if column is not None else "")
            detail = _syntax_reason(exc)
            message = f"Config syntax error ({type(exc).__name__})" + (f": {detail}" if detail else "") + location
            raise ConfigParseError(message, line=line, column=column) from exc

        if not isinstance(data, dict):
            raise ConfigError("Config root must be an object")
        return RunConfig.from_mapping(data)

    @staticmethod
    def _parse_auto(content: str) -> dict[str, Any]:
        for parser, errors in (
            (toml.loads, (toml.TomlDecodeError,)),
            (json.loads, (json.JSONDecodeError,)),
            (json5.loads, (ValueError,)),
            (yaml.safe_load, (yaml.YAMLError,)),
        ):
            try:
                data = parser(content)
            except errors:
                continue
            if isinstance(data, dict):
                return data
        raise ConfigError("Unknown config format (tried toml, json, json5, yaml)")
