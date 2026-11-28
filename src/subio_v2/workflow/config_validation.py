import re
from collections.abc import Mapping
from typing import Any

from subio_v2.adapters.catalog import get_format, resolve_format
from subio_v2.core.errors import ConfigError
from subio_v2.infrastructure import age
from subio_v2.infrastructure.files import validate_safe_filename
from subio_v2.infrastructure.logging import logger, summarize_names
from subio_v2.workflow.parameters import parse_parameter_specs
from subio_v2.workflow.selectors import validate_selector_graph


def _validate_age_key(value: Any, *, field_name: str, is_secret: bool) -> None:
    if value is None:
        raise ConfigError(f"{field_name} must be a string, not null")
    if not isinstance(value, str):
        raise ConfigError(f"{field_name} must be a string")
    if not value:
        return
    err = age.verify_secret_key(value) if is_secret else age.verify_public_key(value)
    if err:
        raise ConfigError(f"Invalid {field_name}: {err}")


class ConfigValidator:
    @classmethod
    def validate(cls, config: Mapping[str, Any]) -> None:
        if not isinstance(config, Mapping):
            raise ConfigError("Config root must be an object")
        for key in ("options", "filters", "selectors", "remote", "provider", "artifact", "uploader", "ruleset"):
            if key in config and config[key] is None:
                raise ConfigError(f"Config section '{key}' must not be null")
        if not isinstance(config.get("allow_conversion_errors", False), bool):
            raise ConfigError("'allow_conversion_errors' must be a boolean")
        if "age_secret_key" in config:
            _validate_age_key(
                config["age_secret_key"],
                field_name="global age_secret_key",
                is_secret=True,
            )
        if "age_public_key" in config:
            _validate_age_key(
                config["age_public_key"],
                field_name="global age_public_key",
                is_secret=False,
            )
        cls._validate_options(config.get("options"), "Config options")
        cls._validate_filters(config.get("filters"), "Config filters")
        cls._validate_selectors(config.get("selectors"))
        cls._validate_remote(config.get("remote"))

        rulesets = config.get("ruleset", [])
        if not isinstance(rulesets, list):
            raise ConfigError("Config section 'ruleset' must be a list")
        ruleset_positions: dict[str, int] = {}
        for position, entry in enumerate(rulesets, start=1):
            if not isinstance(entry, dict):
                raise ConfigError("Entries in 'ruleset' must be objects")
            name = entry.get("name")
            if not isinstance(name, str) or not name:
                raise ConfigError("Every 'ruleset' entry must have a name")
            cls._record_unique_name("ruleset", name, position, ruleset_positions)
            url = entry.get("url")
            if not isinstance(url, str) or not url.strip():
                raise ConfigError(f"Ruleset '{name}' must define a URL")
            for key in ("type", "behavior", "format", "user_agent"):
                value = entry.get(key)
                if key not in entry or (key == "user_agent" and value is None):
                    continue
                if not isinstance(value, str):
                    raise ConfigError(f"Ruleset '{name}' {key} must be a string")
                if key == "user_agent" and not value.strip():
                    raise ConfigError(f"Ruleset '{name}' {key} must be a non-empty string")

        for section in ("provider", "artifact", "uploader"):
            entries = config.get(section, [])
            if not isinstance(entries, list):
                raise ConfigError(f"Config section '{section}' must be a list")
            name_positions: dict[str, int] = {}
            artifact_outputs: dict[str, tuple[int, str | None]] = {}
            for position, entry in enumerate(entries, start=1):
                if not isinstance(entry, dict):
                    raise ConfigError(f"Entries in '{section}' must be objects")
                name = entry.get("name")
                if not isinstance(name, str) or not name:
                    raise ConfigError(f"Every '{section}' entry must have a name")
                if section != "artifact":
                    cls._record_unique_name(section, name, position, name_positions)
                if section == "provider":
                    cls._validate_provider(entry, name)
                elif section == "artifact":
                    cls._validate_artifact(
                        entry, name, position, artifact_outputs
                    )
                else:
                    cls._validate_uploader(entry, name)

        cls._validate_references(config)

    @staticmethod
    def warn_platform_replacements(config: Mapping[str, Any]) -> None:
        if hasattr(config, "providers") and hasattr(config, "artifacts"):
            entries = [
                ("Provider", item.name, item.provider_type)
                for item in config.providers
            ] + [
                ("Artifact", item.name, item.artifact_type)
                for item in config.artifacts
            ]
        else:
            entries = [
                (section.title(), entry["name"], entry.get("type"))
                for section in ("provider", "artifact")
                for entry in config.get(section, [])
            ]

        groups: dict[tuple[str, str, bool, str], list[str]] = {}
        for section, name, platform in entries:
            resolution = (
                resolve_format(platform) if isinstance(platform, str) else None
            )
            if resolution is None or not (resolution.deprecated or resolution.alias):
                continue
            key = (section, platform, resolution.deprecated, resolution.replacement)
            groups.setdefault(key, []).append(name)

        for (section, platform, deprecated, replacement), names in groups.items():
            if len(names) == 1:
                if deprecated:
                    logger.warning(
                        f"{section} {names[0]!r} uses deprecated platform type {platform!r}; "
                        f"use {replacement!r} for modern Mihomo configurations"
                    )
                else:
                    logger.warning(
                        f"{section} {names[0]!r} uses platform type alias {platform!r}; "
                        f"use {replacement!r} instead"
                    )
                continue
            preview = summarize_names(names, limit=0 if logger.is_verbose else 3)
            plural = f"{section.lower()}s"
            if deprecated:
                logger.warning(
                    f"{len(names)} {plural} use deprecated platform type {platform!r}; "
                    f"use {replacement!r} for modern Mihomo configurations ({preview})"
                )
            else:
                logger.warning(
                    f"{len(names)} {plural} use platform type alias {platform!r}; "
                    f"use {replacement!r} instead ({preview})"
                )

    @staticmethod
    def _record_unique_name(
        section: str, name: str, position: int, positions: dict[str, int]
    ) -> None:
        first_position = positions.get(name)
        if first_position is not None:
            raise ConfigError(
                f"Duplicate {section} name {name!r}: {section} entry "
                f"#{position} duplicates {section} entry #{first_position}"
            )
        positions[name] = position

    @classmethod
    def _validate_provider(cls, entry: dict[str, Any], name: str) -> None:
        for key in ("filters", "rename"):
            if key in entry and entry[key] is None:
                raise ConfigError(f"Provider '{name}' {key} must not be null")
        provider_type = entry.get("type")
        if not isinstance(provider_type, str) or not provider_type:
            raise ConfigError(f"Provider '{name}' type must be a non-empty string")
        has_url = "url" in entry
        has_file = "file" in entry
        if has_url == has_file:
            raise ConfigError(
                f"Provider '{name}' must define exactly one of 'url' or 'file'"
            )
        if has_url and (not isinstance(entry["url"], str) or not entry["url"].strip()):
            raise ConfigError(f"Provider '{name}' url must be a non-empty string")
        if has_file and (not isinstance(entry["file"], str) or not entry["file"].strip()):
            raise ConfigError(f"Provider '{name}' file must be a non-empty string")
        for key in ("user_agent", "dialer_proxy"):
            value = entry.get(key)
            if value is not None and (not isinstance(value, str) or not value.strip()):
                raise ConfigError(f"Provider '{name}' {key} must be a non-empty string")
        if "age_secret_key" in entry:
            _validate_age_key(
                entry["age_secret_key"],
                field_name=f"provider '{name}' age_secret_key",
                is_secret=True,
            )
        parameterized = entry.get("parameterized", False)
        if type(parameterized) is not bool:
            raise ConfigError("Provider parameterized must be a boolean")
        if parameterized:
            spec = get_format(provider_type)
            if not has_file or spec is None or not spec.parameterized_input:
                raise ConfigError("Parameterized providers require a supported local file format")
        allow_unsafe_external = entry.get("allow_unsafe_external", False)
        if not isinstance(allow_unsafe_external, bool):
            raise ConfigError(
                f"Provider '{name}' allow_unsafe_external must be a boolean"
            )
        if allow_unsafe_external and entry.get("type") != "surge":
            raise ConfigError(
                f"Provider '{name}' can only enable allow_unsafe_external "
                "when type is 'surge'"
            )
        if allow_unsafe_external and not has_url:
            raise ConfigError(
                f"Provider '{name}' can only enable allow_unsafe_external "
                "for a remote URL source"
            )
        cls._validate_filters(entry.get("filters"), f"Provider '{name}' filters")
        cls._validate_rename(entry.get("rename"), f"Provider '{name}' rename")

    @classmethod
    def _validate_artifact(
        cls,
        entry: dict[str, Any],
        name: str,
        position: int,
        outputs: dict[str, tuple[int, str | None]],
    ) -> None:
        for key in ("options", "params", "providers", "users", "upload"):
            if key in entry and entry[key] is None:
                raise ConfigError(f"Artifact '{name}' {key} must not be null")
        artifact_type = entry.get("type")
        if not isinstance(artifact_type, str) or not artifact_type:
            raise ConfigError(f"Artifact '{name}' type must be a non-empty string")
        template = entry.get("template")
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
        if "age_public_key" in entry:
            _validate_age_key(
                entry["age_public_key"],
                field_name=f"artifact '{name}' age_public_key",
                is_secret=False,
            )
        if artifact_type == "sing-box" and not template:
            raise ConfigError(
                f"Artifact '{name}' type 'sing-box' requires a JSON template; "
                "standalone node output is not supported"
            )
        if "ruleset" in entry:
            raise ConfigError(
                f"Artifact '{name}' ruleset is not supported; use a template ruleset callable"
            )
        for key in ("allow_conversion_errors", "allow_empty"):
            if not isinstance(entry.get(key, False), bool):
                raise ConfigError(f"Artifact '{name}' {key} must be a boolean")
        selector = entry.get("selector")
        if selector is not None and (
            not isinstance(selector, str) or not selector
        ):
            raise ConfigError(f"Artifact '{name}' selector must be a non-empty string")
        duplicate_policy = entry.get("on_duplicate_name", "error")
        if not isinstance(duplicate_policy, str) or duplicate_policy not in {"error", "keep_first"}:
            raise ConfigError(
                f"Artifact '{name}' on_duplicate_name must be 'error' or 'keep_first'"
            )
        providers = entry.get("providers", [])
        if not isinstance(providers, list) or any(
            not isinstance(provider, str) or not provider for provider in providers
        ):
            raise ConfigError(f"Artifact '{name}' providers must be a list of names")
        cls._validate_options(entry.get("options"), f"Artifact '{name}' options")
        cls._validate_artifact_users(entry, name)
        if set(entry) - {
            "name", "type", "template", "providers", "users", "user", "options",
            "allow_conversion_errors", "allow_empty", "age_public_key", "upload",
            "selector", "on_duplicate_name", "params",
        }:
            raise ConfigError("Artifact contains unsupported fields")
        parse_parameter_specs(entry.get("params", {}))
        users = entry.get("users", [])
        if users and "{user}" not in name:
            raise ConfigError(
                f"Artifact entry #{position} {name!r} defines users, "
                "so its name must contain '{user}'"
            )
        usernames = users or (
            [entry["user"]] if entry.get("user") is not None else [None]
        )
        for username in usernames:
            output_name = (
                name.replace("{user}", username) if username is not None else name
            )
            try:
                validate_safe_filename(output_name)
            except ValueError as exc:
                raise ConfigError(f"Invalid artifact filename {output_name!r}: {exc}") from exc
            previous = outputs.get(output_name)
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
            outputs[output_name] = (position, username)
        cls._validate_artifact_uploads(entry.get("upload"), name)

    @staticmethod
    def _validate_uploader(entry: dict[str, Any], name: str) -> None:
        uploader_type = entry.get("type")
        if not isinstance(uploader_type, str) or not uploader_type:
            raise ConfigError(f"Uploader '{name}' type must be a non-empty string")
        if uploader_type == "gist" and (
            not isinstance(entry.get("id"), str) or not entry["id"]
        ):
            raise ConfigError(f"Uploader '{name}' id must be a non-empty string")
        if not isinstance(entry.get("token", ""), str):
            raise ConfigError(f"Uploader '{name}' token must be a string")
        if not isinstance(entry.get("clean", False), bool):
            raise ConfigError(f"Uploader '{name}' clean must be a boolean")

    @staticmethod
    def _validate_rename(value: Any, label: str) -> None:
        if value is None:
            return
        if not isinstance(value, dict):
            raise ConfigError(f"{label} must be an object")
        for key in ("add_prefix", "suffix"):
            item = value.get(key, "")
            if not isinstance(item, str):
                raise ConfigError(f"{label} {key} must be a string")
        replacements = value.get("replace", [])
        if not isinstance(replacements, list):
            raise ConfigError(f"{label} replace must be a list")
        for item in replacements:
            if not isinstance(item, dict):
                raise ConfigError(f"{label} replace entries must be objects")
            if not isinstance(item.get("old"), str) or not isinstance(
                item.get("new"), str
            ):
                raise ConfigError(f"{label} replace entries need string old/new")
            regex = item.get("regex", False)
            if not isinstance(regex, bool):
                raise ConfigError(f"{label} replace regex must be a boolean")
            if regex:
                try:
                    re.compile(item["old"]).sub(item["new"], "")
                except (re.error, IndexError, OverflowError, RecursionError) as exc:
                    raise ConfigError(f"{label} contains an invalid regex or replacement") from exc

    @staticmethod
    def _validate_references(config: Mapping[str, Any]) -> None:
        provider_names = {item["name"] for item in config.get("provider", [])}
        uploader_names = {item["name"] for item in config.get("uploader", [])}
        selector_names = set(config.get("selectors", {}))
        for artifact in config.get("artifact", []):
            selector = artifact.get("selector")
            if selector is not None and selector not in selector_names:
                raise ConfigError(
                    f"Artifact '{artifact['name']}' references missing selector: "
                    f"{selector}"
                )
            missing = [
                name
                for name in artifact.get("providers", [])
                if name not in provider_names
            ]
            if missing:
                raise ConfigError(
                    f"Artifact '{artifact['name']}' references missing provider(s): "
                    f"{', '.join(missing)}"
                )
            missing_uploaders = [
                item["to"]
                for item in artifact.get("upload", [])
                if item["to"] not in uploader_names
            ]
            if missing_uploaders:
                raise ConfigError(
                    f"Artifact '{artifact['name']}' references missing uploader(s): "
                    f"{', '.join(missing_uploaders)}"
                )

    @staticmethod
    def _validate_options(value: Any, label: str) -> None:
        if value is not None and not isinstance(value, dict):
            raise ConfigError(f"{label} must be an object")

    @staticmethod
    def _validate_filters(value: Any, label: str) -> None:
        if value is None:
            return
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

    @classmethod
    def _validate_selectors(cls, value: Any) -> None:
        if value is None:
            return
        if not isinstance(value, dict):
            raise ConfigError("Config section 'selectors' must be an object")
        selector_names = set(value)
        references = {}
        for name, selector in value.items():
            if not isinstance(name, str) or not name:
                raise ConfigError("Selector names must be non-empty strings")
            if not isinstance(selector, dict):
                raise ConfigError(f"Selector '{name}' must be an object")
            for key in (
                "name_regex",
                "exclude_name_regex",
                "protocols",
                "providers",
                "all_of",
                "any_of",
                "not",
                "sort_by",
            ):
                item = selector.get(key)
                if key in selector and item is None:
                    raise ConfigError(f"Selector '{name}' {key} must not be null")
                if item is not None and not isinstance(item, (str, list)):
                    raise ConfigError(
                        f"Selector '{name}' {key} must be a string or list"
                    )
                if isinstance(item, list) and any(
                    not isinstance(entry, str) or not entry for entry in item
                ):
                    raise ConfigError(
                        f"Selector '{name}' {key} must contain non-empty strings"
                    )
            for key in ("name_regex", "exclude_name_regex"):
                patterns = selector.get(key, [])
                if isinstance(patterns, str):
                    patterns = [patterns]
                for pattern in patterns:
                    try:
                        re.compile(pattern)
                    except (re.error, OverflowError, RecursionError) as exc:
                        raise ConfigError(
                            f"Selector '{name}' {key} contains an invalid regex"
                        ) from exc
            limit = selector.get("limit")
            if limit is not None and (
                not isinstance(limit, int) or isinstance(limit, bool) or limit <= 0
            ):
                raise ConfigError(
                    f"Selector '{name}' limit must be a positive integer"
                )
            if not isinstance(selector.get("match_original_name", False), bool):
                raise ConfigError(
                    f"Selector '{name}' match_original_name must be a boolean"
                )
            selector_refs = []
            for ref_key in ("all_of", "any_of", "not"):
                refs = selector.get(ref_key, [])
                if isinstance(refs, str):
                    refs = [refs]
                selector_refs.extend(refs)
                missing = sorted(set(refs) - selector_names)
                if missing:
                    raise ConfigError(
                        f"Selector '{name}' references unknown selector(s): "
                        + ", ".join(missing)
                    )
            references[name] = selector_refs

        validate_selector_graph(references)

    @staticmethod
    def _validate_remote(value: Any) -> None:
        if value is None:
            return
        if not isinstance(value, dict):
            raise ConfigError("Config section 'remote' must be an object")
        timeout = value.get("timeout_seconds", 10)
        max_bytes = value.get("max_bytes", 16 * 1024 * 1024)
        if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout <= 0:
            raise ConfigError("remote timeout_seconds must be a positive integer")
        if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
            raise ConfigError("remote max_bytes must be a positive integer")
        cache = value.get("cache", {})
        if not isinstance(cache, dict):
            raise ConfigError("remote cache must be an object")
        if not isinstance(cache.get("enabled", False), bool):
            raise ConfigError("remote cache enabled must be a boolean")
        ttl = cache.get("ttl_seconds", 21600)
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
            raise ConfigError("remote cache ttl_seconds must be a positive integer")
        if not isinstance(cache.get("stale_if_error", False), bool):
            raise ConfigError("remote cache stale_if_error must be a boolean")

    @staticmethod
    def _validate_artifact_users(entry: dict[str, Any], name: str) -> None:
        user = entry.get("user")
        users = entry.get("users", [])
        if user is not None and (not isinstance(user, str) or not user):
            raise ConfigError(f"Artifact '{name}' user must be a non-empty string")
        if not isinstance(users, list) or any(
            not isinstance(item, str) or not item for item in users
        ):
            raise ConfigError(f"Artifact '{name}' users must be a list of names")
        if user is not None and users:
            raise ConfigError(f"Artifact '{name}' cannot define both user and users")

    @staticmethod
    def _validate_artifact_uploads(value: Any, name: str) -> None:
        if value is None:
            return
        if not isinstance(value, list):
            raise ConfigError(f"Artifact '{name}' upload must be a list")
        for item in value:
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
