"""Prepare serving resources, then render with request-owned conversion state."""

import copy
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import TYPE_CHECKING

from subio_v2.core.errors import ConfigError
from subio_v2.core.parameters import ParameterValue
from subio_v2.infrastructure.logging import Logger
from subio_v2.infrastructure.remote import RunRemoteLoader
from subio_v2.rules.runtime import RuleSetStore, load_rulesets, load_snippets, merge_stores
from subio_v2.workflow.artifacts import ArtifactGenerationResult, ArtifactGenerationService
from subio_v2.workflow.config import RunConfig
from subio_v2.workflow.providers import PreparedProvider, ProviderLoaderService, ProviderLoadResult
from subio_v2.workflow.template import PreparedTemplates, resolve_template_dir

if TYPE_CHECKING:
    from subio_v2.workflow.selectors import SelectorEngine

_EMPTY_TEMPLATES = PreparedTemplates(MappingProxyType({}), MappingProxyType({}), frozenset())


@dataclass(frozen=True)
class PreparationFailure:
    phase: str
    category: str = "unavailable"
    detail: str = ""


@dataclass(frozen=True)
class PreparedRenderResult:
    provider_result: ProviderLoadResult
    artifact_result: ArtifactGenerationResult


@dataclass(frozen=True)
class PreparedArtifact:
    _config: RunConfig = field(repr=False)
    _providers: tuple[PreparedProvider, ...] = field(repr=False)
    _rulesets: RuleSetStore = field(repr=False)
    _templates: PreparedTemplates = field(repr=False)
    subscription_user_info: Mapping[str, int] = field(init=False)
    _selector_engine: "SelectorEngine | None" = field(init=False, repr=False)

    def __post_init__(self) -> None:
        from subio_v2.workflow.selectors import SelectorEngine

        object.__setattr__(self, "subscription_user_info", _aggregate_subscription_user_info(self._providers))
        object.__setattr__(self, "_selector_engine", SelectorEngine(self._config.selectors))

    def render(self, file_name: str, parameters: Mapping[str, ParameterValue]) -> PreparedRenderResult:
        artifact = self._config.artifacts[0]
        selected = next(((n, u) for n, u in artifact.output_names() if n == file_name), None)
        if selected is None:
            raise ConfigError("Unknown subscription filename")
        parameters = MappingProxyType(dict(parameters))
        request_artifact = artifact.model_copy(
            update={
                "users": (),
                "user": selected[1],
                "upload": (),
                "options": MappingProxyType(copy.deepcopy(dict(artifact.options))),
            }
        )
        config = self._config.model_copy(
            update={
                "artifacts": (request_artifact,),
                "uploaders": (),
                "options": MappingProxyType(copy.deepcopy(dict(self._config.options))),
            }
        )
        providers = ProviderLoadResult({}, {})
        for prepared in self._providers:
            providers.update(prepared.bind(parameters))
        result = ArtifactGenerationService(
            config,
            providers.providers,
            providers.issues,
            self._templates.renderer(),
            self._rulesets,
            config.age_public_key,
            parameters=parameters,
            provider_node_names=providers.known_node_names,
            selector_engine=self._selector_engine,
            compute_digests=False,
            emit_logs=False,
        ).generate_one(request_artifact, selected[1])
        return PreparedRenderResult(providers, result)


def _aggregate_subscription_user_info(providers: tuple[PreparedProvider, ...]) -> Mapping[str, int]:
    seen: set[tuple[str, str]] = set()
    upload = download = total = 0
    has_traffic = unlimited = False
    expire: int | None = None
    for provider in providers:
        if not provider.config.url:
            continue
        identity = (provider.config.url, provider.config.user_agent or "")
        if identity in seen:
            continue
        seen.add(identity)
        info = provider.metadata.subscription_user_info if provider.metadata else None
        if not info:
            continue
        # Incomplete counters cannot describe a consistent used/quota relationship.
        if all(key in info for key in ("upload", "download", "total")):
            has_traffic = True
            upload += info["upload"]
            download += info["download"]
            total += info["total"]
            unlimited = unlimited or info["total"] == 0
        reported_expire = info.get("expire")
        if reported_expire is not None and (expire is None or expire == 0 or 0 < reported_expire < expire):
            expire = reported_expire
    total = 0 if unlimited else total
    result: dict[str, int] = {}
    if has_traffic and max(upload, download, total) <= 2**63 - 1:
        result.update(upload=upload, download=download, total=total)
    if expire is not None:
        result["expire"] = expire
    return MappingProxyType(result)


@dataclass(frozen=True)
class PreparedRound:
    """Concrete output filenames share their configured artifact's candidate."""

    candidates: Mapping[str, PreparedArtifact]
    failures: Mapping[str, PreparationFailure]


def service_error_detail(exc: BaseException) -> str:
    """Describe failures without formatting exceptions or their source text."""
    parts: list[str] = []
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen and len(parts) < 8:
        seen.add(id(current))
        detail = type(current).__name__
        line, column = getattr(current, "lineno", None), getattr(current, "colno", None)
        if (mark := getattr(current, "problem_mark", None)) is not None:
            line, column = mark.line + 1, mark.column + 1
        if type(line) is int and line > 0:
            detail += f" at line {line}" + (f", column {column}" if type(column) is int and column > 0 else "")
        status = getattr(getattr(current, "response", None), "status_code", None)
        if type(status) is int and 100 <= status <= 599:
            detail += f" (HTTP {status})"
        parts.append(detail)
        current = current.__cause__ or current.__context__
    return " -> ".join(parts)


def prepare_resources(
    config_path: str, config: RunConfig, service_logger: Logger | None = None
) -> PreparedRound:
    """Build private per-artifact candidates; retain no loader or publication state."""
    def _log(level: str, msg: str) -> None:
        if service_logger:
            getattr(service_logger, level)(msg)

    loader = RunRemoteLoader(
        timeout=config.remote.timeout_seconds,
        max_bytes=config.remote.max_bytes,
        cache_enabled=False,
        stale_if_error=False,
    )
    candidates: dict[str, PreparedArtifact] = {}
    failures: dict[str, PreparationFailure] = {}
    try:
        resolved_config = os.path.abspath(config_path)
        config_dir, config_basename = os.path.dirname(resolved_config), os.path.basename(resolved_config)
        _log("debug", "Preparing shared rulesets and snippets")
        try:
            rulesets = merge_stores(
                load_snippets(os.path.join(config_dir, "snippet")),
                load_rulesets(config.rulesets, loader=loader),
            )
            _log("debug", f"Shared rules prepared ({len(rulesets.names)} sets)")
        except Exception as exc:
            detail = service_error_detail(exc)
            _log("error", f"Shared ruleset preparation failed: {detail}")
            return PreparedRound(
                MappingProxyType({}),
                MappingProxyType({
                    name: PreparationFailure("ruleset", detail=detail)
                    for item in config.artifacts
                    for name, _ in item.output_names()
                }),
            )

        service = ProviderLoaderService(config_path, config.age_secret_key)
        referenced = {name for item in config.artifacts for name in item.providers}
        providers: dict[str, PreparedProvider] = {}
        provider_failures: dict[str, str] = {}
        for item in config.providers:
            if item.name not in referenced:
                continue
            started = time.monotonic()
            _log("debug", f"Preparing provider {item.name!r} ({'remote' if item.url else 'local'}, {item.provider_type})")
            try:
                providers[item.name] = service.prepare(item, loader)
            except Exception as exc:
                detail = service_error_detail(exc)
                provider_failures[item.name] = detail
                _log("warning", f"Provider {item.name!r} preparation failed: {detail}")
            else:
                _log("debug", f"Provider {item.name!r} prepared ({time.monotonic() - started:.3f}s)")

        template_dir, fallback_root = resolve_template_dir(config_path)
        roots = {item.template for item in config.artifacts if item.template}
        templates: PreparedTemplates | None = _EMPTY_TEMPLATES
        template_failure = "root template could not be loaded or compiled"
        if roots:
            _log("debug", f"Capturing templates for {len(roots)} configured roots")
            try:
                templates = PreparedTemplates.capture(
                    template_dir, roots, fallback_root=fallback_root, excluded_names=frozenset({config_basename}),
                )
            except Exception as exc:
                templates = None
                template_failure = service_error_detail(exc)
                _log("error", f"Template capture failed: {template_failure}")

        for artifact in config.artifacts:
            output_names = [name for name, _ in artifact.output_names()]
            failed_provider = next((name for name in artifact.providers if name not in providers), None)
            if failed_provider is not None:
                _log("warning", f"Artifact {artifact.name!r} unavailable: provider preparation failed")
                failure = PreparationFailure("provider", detail=provider_failures.get(failed_provider, ""))
                failures.update(dict.fromkeys(output_names, failure))
            elif artifact.template and (templates is None or artifact.template in templates.failed_roots):
                _log("warning", f"Artifact {artifact.name!r} unavailable: template {artifact.template!r} preparation failed: {template_failure}")
                failures.update(dict.fromkeys(output_names, PreparationFailure("template", detail=template_failure)))
            else:
                private_artifact = artifact.model_copy(
                    update={"options": MappingProxyType(copy.deepcopy(dict(artifact.options)))}
                )
                private_config = config.model_copy(
                    update={
                        "artifacts": (private_artifact,),
                        "providers": tuple(p for p in config.providers if p.name in artifact.providers),
                        "uploaders": (),
                        "options": MappingProxyType(copy.deepcopy(dict(config.options))),
                    }
                )
                candidate = PreparedArtifact(
                    private_config,
                    tuple(providers[name] for name in artifact.providers),
                    rulesets,
                    templates or _EMPTY_TEMPLATES,
                )
                candidates.update(dict.fromkeys(output_names, candidate))
                _log("debug", f"Artifact {artifact.name!r} prepared ({len(output_names)} outputs)")
        return PreparedRound(MappingProxyType(candidates), MappingProxyType(failures))
    finally:
        loader.close()
