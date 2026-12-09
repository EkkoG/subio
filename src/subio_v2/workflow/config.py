from __future__ import annotations

import json
import os
import re
from collections.abc import Mapping
from types import MappingProxyType
from typing import Annotated, Any, Literal

import json5
import toml
import yaml
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
    field_validator,
    model_validator,
)

from subio_v2.adapters.catalog import get_format, resolve_format
from subio_v2.core.errors import ConfigError, ConfigParseError
from subio_v2.core.rule_model import RuleSetConfig
from subio_v2.infrastructure import age
from subio_v2.infrastructure.files import validate_safe_filename
from subio_v2.infrastructure.logging import logger
from subio_v2.workflow.parameters import ParameterSpec, parse_parameter_specs
from subio_v2.workflow.selectors import SelectorSpec, validate_selector_graph

_TOP_LEVEL_KEYS = frozenset({
    "provider", "artifact", "uploader", "ruleset", "selectors", "remote",
    "options", "filters", "allow_conversion_errors", "age_secret_key",
    "age_public_key", "log_level",
})
_NON_NULL_SECTIONS = ("options", "filters", "selectors", "remote", "provider", "artifact", "uploader", "ruleset")


def _non_blank(value: str) -> str:
    if not value.strip():
        raise ValueError("must be a non-empty string")
    return value


def _freeze_dict(value: Mapping[str, Any]) -> Mapping[str, Any]:
    return MappingProxyType(dict(value))


def _check_age_key(value: str, *, is_secret: bool) -> str:
    if value and (err := (age.verify_secret_key(value) if is_secret else age.verify_public_key(value))):
        raise ValueError(f"Invalid age key: {err}")
    return value


NonEmptyStr = Annotated[StrictStr, Field(min_length=1)]
NonBlankStr = Annotated[StrictStr, AfterValidator(_non_blank)]
PositiveInt = Annotated[StrictInt, Field(gt=0)]
FrozenDict = Annotated[Mapping[str, Any], AfterValidator(_freeze_dict)]
AgeSecretStr = Annotated[StrictStr, AfterValidator(lambda v: _check_age_key(v, is_secret=True))]
AgePublicStr = Annotated[StrictStr, AfterValidator(lambda v: _check_age_key(v, is_secret=False))]


def _raise_config_error(exc: ValidationError) -> None:
    first = exc.errors()[0]
    loc = ".".join(str(part) for part in first["loc"])
    msg = first["msg"].removeprefix("Value error, ")
    raise ConfigError(f"{loc}: {msg}" if loc else msg) from None


def _reject_null_keys(data: Any, keys: tuple[str, ...]) -> Any:
    if isinstance(data, Mapping):
        for key in keys:
            if key in data and data[key] is None:
                raise ValueError(f"'{key}' must not be null")
    return data


def _record_unique(section: str, name: str, pos: int, seen: dict[str, int]) -> None:
    if (first := seen.get(name)) is not None:
        raise ValueError(f"Duplicate {section} name {name!r}: {section} entry #{pos} duplicates {section} entry #{first}")
    seen[name] = pos


class _ConfigModel(BaseModel):
    model_config = ConfigDict(frozen=True, populate_by_name=True, arbitrary_types_allowed=True)


class FilterConfig(_ConfigModel):
    include: StrictStr | None = None
    exclude: StrictStr | None = None

    @field_validator("include", "exclude")
    @classmethod
    def _valid_regex(cls, value: str | None) -> str | None:
        if value:
            try:
                re.compile(value)
            except (re.error, OverflowError, RecursionError) as exc:
                raise ValueError("not a valid regex") from exc
        return value


class RenameRule(_ConfigModel):
    old: StrictStr
    new: StrictStr
    regex: StrictBool = False

    @model_validator(mode="after")
    def _valid_regex_rule(self) -> RenameRule:
        if self.regex:
            try:
                re.compile(self.old).sub(self.new, "")
            except (re.error, IndexError, OverflowError, RecursionError) as exc:
                raise ValueError("invalid regex or replacement") from exc
        return self


class RenameConfig(_ConfigModel):
    add_prefix: StrictStr = ""
    suffix: StrictStr = ""
    replace: tuple[RenameRule, ...] = ()


class UploadConfig(_ConfigModel):
    target: NonEmptyStr = Field(alias="to")
    file_name: NonEmptyStr | None = None


class ProviderConfig(_ConfigModel):
    name: NonEmptyStr
    provider_type: NonEmptyStr = Field(alias="type")
    url: NonBlankStr | None = Field(default=None, repr=False)
    file: NonBlankStr | None = None
    user_agent: NonBlankStr | None = None
    age_secret_key: AgeSecretStr | None = Field(default=None, repr=False)
    filters: FilterConfig | None = None
    rename: RenameConfig | None = None
    dialer_proxy: NonBlankStr | None = None
    parameterized: StrictBool = False

    @model_validator(mode="before")
    @classmethod
    def _check_raw(cls, data: Any) -> Any:
        if isinstance(data, Mapping):
            _reject_null_keys(data, ("filters", "rename", "age_secret_key"))
            if "allow_unsafe_external" in data:
                raise ValueError("unsupported option 'allow_unsafe_external'")
        return data

    @model_validator(mode="after")
    def _check_parameterized(self) -> ProviderConfig:
        if self.parameterized and (
            self.file is None or not getattr(get_format(self.provider_type), "parameterized_input", False)
        ):
            raise ValueError("Parameterized providers require a supported local file format")
        return self

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> ProviderConfig:
        if not isinstance(value, Mapping):
            raise ConfigError("Entries in 'provider' must be objects")
        if ("url" in value) == ("file" in value):
            raise ConfigError(f"Provider {value.get('name', '')!r} must define exactly one of 'url' or 'file'")
        try:
            return cls.model_validate(value)
        except ValidationError as exc:
            _raise_config_error(exc)


class ArtifactConfig(_ConfigModel):
    model_config = ConfigDict(frozen=True, populate_by_name=True, arbitrary_types_allowed=True, extra="forbid")

    name: NonEmptyStr
    artifact_type: NonEmptyStr = Field(alias="type")
    template: StrictStr | None = None
    providers: tuple[NonEmptyStr, ...] = ()
    users: tuple[NonEmptyStr, ...] = ()
    user: NonEmptyStr | None = None
    options: FrozenDict = Field(default_factory=lambda: MappingProxyType({}))
    allow_conversion_errors: StrictBool = False
    allow_empty: StrictBool = False
    age_public_key: AgePublicStr | None = None
    upload: tuple[UploadConfig, ...] = ()
    selector: NonEmptyStr | None = None
    on_duplicate_name: Literal["error", "keep_first"] = "error"
    params: Annotated[Mapping[str, ParameterSpec], AfterValidator(_freeze_dict)] = Field(
        default_factory=lambda: MappingProxyType({}), repr=False
    )

    def output_names(self) -> tuple[tuple[str, str | None], ...]:
        """Pair each configured output filename with its fixed user context."""
        return tuple(
            (self.name.replace("{user}", user) if user is not None else self.name, user)
            for user in self.users or (self.user,)
        )

    @model_validator(mode="before")
    @classmethod
    def _check_raw(cls, data: Any) -> Any:
        if not isinstance(data, Mapping):
            raise ValueError("Entries in 'artifact' must be objects")
        _reject_null_keys(data, ("options", "params", "providers", "users", "upload", "age_public_key"))
        if data.get("type") == "sing-box-ruleset":
            raise ValueError("type 'sing-box-ruleset' was removed; use type 'sing-box' with a JSON template")
        if "ruleset" in data:
            raise ValueError("Artifact ruleset is not supported; use a template ruleset callable")
        if "params" in data and not isinstance(data["params"], MappingProxyType):
            data = {**data, "params": parse_parameter_specs(data["params"])}
        return data

    @model_validator(mode="after")
    def _check_semantics(self) -> ArtifactConfig:
        if self.artifact_type == "sing-box-ruleset":
            raise ValueError("type 'sing-box-ruleset' was removed; use type 'sing-box' with a JSON template")
        if (spec := get_format(self.artifact_type)) is not None and spec.emitter_factory is None:
            raise ValueError(f"unsupported output type '{self.artifact_type}'")
        if self.artifact_type == "sing-box" and not self.template:
            raise ValueError("type 'sing-box' requires a JSON template; standalone node output is not supported")
        if self.user is not None and self.users:
            raise ValueError("cannot define both user and users")
        if self.users and "{user}" not in self.name:
            raise ValueError("defines users, so its name must contain '{user}'")
        for output_name, _ in self.output_names():
            try:
                validate_safe_filename(output_name)
            except ValueError as exc:
                raise ValueError(f"Invalid artifact filename {output_name!r}: {exc}") from exc
        return self

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any], *, position: int = 1) -> ArtifactConfig:
        try:
            artifact = cls.model_validate(value)
        except ValidationError as exc:
            _raise_config_error(exc)
        return artifact


class UploaderConfig(_ConfigModel):
    name: NonEmptyStr
    uploader_type: NonEmptyStr = Field(alias="type")
    id: NonEmptyStr | None = None
    token: StrictStr = Field(default="", repr=False)
    clean: StrictBool = False

    @model_validator(mode="after")
    def _check_gist_id(self) -> UploaderConfig:
        if self.uploader_type == "gist" and not self.id:
            raise ValueError("gist uploader requires a non-empty id")
        return self


class RemoteCacheConfig(_ConfigModel):
    enabled: StrictBool = False
    ttl_seconds: PositiveInt = 21600
    stale_if_error: StrictBool = False


class RemoteConfig(_ConfigModel):
    timeout_seconds: PositiveInt = 10
    max_bytes: PositiveInt = 16 * 1024 * 1024
    cache: RemoteCacheConfig = Field(default_factory=RemoteCacheConfig)


class _RulesetEntry(_ConfigModel):
    name: NonEmptyStr
    url: NonBlankStr
    type: StrictStr = "mihomo"
    behavior: StrictStr = "classical"
    format: StrictStr = "text"
    user_agent: NonBlankStr | None = None


def _parse_rulesets(entries: Any) -> tuple[RuleSetConfig, ...]:
    if not isinstance(entries, list):
        raise ConfigError("Config section 'ruleset' must be a list")
    seen: dict[str, int] = {}
    out: list[RuleSetConfig] = []
    for pos, raw in enumerate(entries, start=1):
        try:
            entry = _RulesetEntry.model_validate(raw)
        except ValidationError as exc:
            _raise_config_error(exc)
        _record_unique("ruleset", entry.name, pos, seen)
        out.append(RuleSetConfig(
            name=entry.name, url=entry.url, dialect=entry.type,
            behavior=entry.behavior, format=entry.format, user_agent=entry.user_agent,
        ))
    return tuple(out)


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
    validate_selector_graph({n: (*s.all_of, *s.any_of, *s.not_of) for n, s in selectors.items()})
    return MappingProxyType(selectors)


class RunConfig(_ConfigModel):
    providers: tuple[ProviderConfig, ...] = ()
    artifacts: tuple[ArtifactConfig, ...] = ()
    uploaders: tuple[UploaderConfig, ...] = ()
    rulesets: tuple[RuleSetConfig, ...] = ()
    selectors: Annotated[Mapping[str, SelectorSpec], AfterValidator(_freeze_dict)] = Field(
        default_factory=lambda: MappingProxyType({})
    )
    remote: RemoteConfig = Field(default_factory=RemoteConfig)
    options: FrozenDict = Field(default_factory=lambda: MappingProxyType({}))
    filters: FilterConfig | None = None
    allow_conversion_errors: StrictBool = False
    age_secret_key: AgeSecretStr = Field(default="", repr=False)
    age_public_key: AgePublicStr = ""
    log_level: StrictStr | None = None
    extra: FrozenDict = Field(default_factory=lambda: MappingProxyType({}))

    @classmethod
    def from_mapping(cls, data: Mapping[str, Any]) -> RunConfig:
        if not isinstance(data, Mapping):
            raise ConfigError("Config root must be an object")
        for key in (*_NON_NULL_SECTIONS, "age_secret_key", "age_public_key"):
            if key in data and data[key] is None:
                raise ConfigError(f"Config section '{key}' must not be null")

        try:
            raw_providers = data.get("provider", [])
            if not isinstance(raw_providers, list):
                raise ConfigError("Config section 'provider' must be a list")
            provider_pos: dict[str, int] = {}
            providers = []
            for pos, entry in enumerate(raw_providers, start=1):
                p = ProviderConfig.from_mapping(entry)
                _record_unique("provider", p.name, pos, provider_pos)
                providers.append(p)

            raw_artifacts = data.get("artifact", [])
            if not isinstance(raw_artifacts, list):
                raise ConfigError("Config section 'artifact' must be a list")
            artifact_outputs: dict[str, tuple[int, str | None]] = {}
            artifacts = []
            for pos, entry in enumerate(raw_artifacts, start=1):
                a = ArtifactConfig.from_mapping(entry, position=pos)
                for out_name, username in a.output_names():
                    if (prev := artifact_outputs.get(out_name)) is not None:
                        first_pos, first_user = prev
                        if username is None and first_user is None:
                            raise ConfigError(f"Duplicate artifact name {out_name!r}: artifact entry #{pos} duplicates artifact entry #{first_pos}")
                        cur = f"artifact entry #{pos}" + (f" (user {username!r})" if username is not None else "")
                        fst = f"artifact entry #{first_pos}" + (f" (user {first_user!r})" if first_user is not None else "")
                        raise ConfigError(f"Duplicate artifact output name {out_name!r}: {cur} duplicates {fst}")
                    artifact_outputs[out_name] = (pos, username)
                artifacts.append(a)

            raw_uploaders = data.get("uploader", [])
            if not isinstance(raw_uploaders, list):
                raise ConfigError("Config section 'uploader' must be a list")
            uploader_pos: dict[str, int] = {}
            uploaders = []
            for pos, entry in enumerate(raw_uploaders, start=1):
                u = UploaderConfig.model_validate(entry)
                _record_unique("uploader", u.name, pos, uploader_pos)
                uploaders.append(u)

            selectors = _parse_selectors(data.get("selectors"))
            rulesets = _parse_rulesets(data.get("ruleset", []))

            for a in artifacts:
                if a.selector is not None and a.selector not in selectors:
                    raise ConfigError(f"Artifact '{a.name}' references missing selector: {a.selector}")
                if missing := [n for n in a.providers if n not in provider_pos]:
                    raise ConfigError(f"Artifact '{a.name}' references missing provider(s): {', '.join(missing)}")
                if missing_up := [u.target for u in a.upload if u.target not in uploader_pos]:
                    raise ConfigError(f"Artifact '{a.name}' references missing uploader(s): {', '.join(missing_up)}")

            return cls.model_validate({
                "providers": tuple(providers),
                "artifacts": tuple(artifacts),
                "uploaders": tuple(uploaders),
                "rulesets": rulesets,
                "selectors": selectors,
                "remote": data.get("remote", {}),
                "options": data.get("options", {}),
                "filters": data.get("filters"),
                "allow_conversion_errors": data.get("allow_conversion_errors", False),
                "age_secret_key": data.get("age_secret_key", ""),
                "age_public_key": data.get("age_public_key", ""),
                "log_level": data.get("log_level"),
                "extra": {k: v for k, v in data.items() if k not in _TOP_LEVEL_KEYS},
            })
        except ValidationError as exc:
            _raise_config_error(exc)
        except ValueError as exc:
            if isinstance(exc, ConfigError):
                raise
            raise ConfigError(str(exc)) from None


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
            loc = (f"; line={line}" if line is not None else "") + (f"; column={column}" if column is not None else "")
            raise ConfigParseError(f"Config syntax error ({type(exc).__name__}){loc}", line=line, column=column) from exc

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
