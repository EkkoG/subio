"""Prepare serving resources, then render with request-owned conversion state."""

import copy
import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import TYPE_CHECKING

from subio_v2.core.errors import ConfigError
from subio_v2.core.parameters import ParameterValue
from subio_v2.infrastructure.logging import Logger
from subio_v2.infrastructure.remote import RunRemoteLoader
from subio_v2.rules.runtime import (
    RuleSetStore,
    load_rulesets,
    load_snippets,
    merge_stores,
)
from subio_v2.workflow.artifacts import (
    ArtifactGenerationResult,
    ArtifactGenerationService,
)
from subio_v2.workflow.config import RunConfig
from subio_v2.workflow.providers import (
    PreparedProvider,
    ProviderLoaderService,
    ProviderLoadResult,
)
from subio_v2.workflow.template import PreparedTemplates

if TYPE_CHECKING:
    from subio_v2.workflow.selectors import SelectorEngine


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

        object.__setattr__(
            self, "subscription_user_info", _aggregate_subscription_user_info(self._providers)
        )
        object.__setattr__(
            self, "_selector_engine", SelectorEngine(self._config.selectors)
        )

    def render(
        self, file_name: str, parameters: Mapping[str, ParameterValue]
    ) -> PreparedRenderResult:
        artifact = self._config.artifacts[0]
        selected = next(
            (
                (name, user)
                for name, user in artifact.output_names()
                if name == file_name
            ),
            None,
        )
        if selected is None:
            raise ConfigError("Unknown subscription filename")
        parameters = MappingProxyType(dict(parameters))
        config = replace(
            self._config,
            artifacts=(
                replace(
                    artifact,
                    users=(),
                    user=selected[1],
                    upload=(),
                    options=MappingProxyType(copy.deepcopy(dict(artifact.options))),
                ),
            ),
            uploaders=(),
            options=MappingProxyType(copy.deepcopy(dict(self._config.options))),
        )
        providers = ProviderLoadResult({}, {})
        for prepared in self._providers:
            bound = prepared.bind(parameters)
            providers.providers.update(bound.providers)
            providers.issues.update(bound.issues)
            providers.metadata.update(bound.metadata)
            providers.summaries.update(bound.summaries)
            providers.known_node_names.update(bound.known_node_names)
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
        ).generate()
        return PreparedRenderResult(providers, result)


def _aggregate_subscription_user_info(
    providers: tuple[PreparedProvider, ...],
) -> Mapping[str, int]:
    seen: set[tuple[str, str]] = set()
    upload = download = total = 0
    has_traffic = unlimited = False
    expire = None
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
        if reported_expire is not None:
            if expire is None or expire == 0:
                expire = reported_expire
            elif 0 < reported_expire < expire:
                expire = reported_expire
    total = 0 if unlimited else total
    result = {}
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
    parts = []
    seen = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen and len(parts) < 8:
        seen.add(id(current))
        detail = type(current).__name__
        line, column = getattr(current, "lineno", None), getattr(current, "colno", None)
        mark = getattr(current, "problem_mark", None)
        if mark is not None:
            line, column = mark.line + 1, mark.column + 1
        if type(line) is int and line > 0:
            detail += f" at line {line}"
            if type(column) is int and column > 0:
                detail += f", column {column}"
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
        config_dir = os.path.dirname(resolved_config)
        config_basename = os.path.basename(resolved_config)
        if service_logger:
            service_logger.debug("Preparing shared rulesets and snippets")
        try:
            rulesets = merge_stores(
                load_snippets(os.path.join(config_dir, "snippet")),
                load_rulesets(config.rulesets, loader=loader),
            )
            if service_logger:
                service_logger.debug(f"Shared rules prepared ({len(rulesets.names)} sets)")
        except Exception as exc:
            detail = service_error_detail(exc)
            if service_logger:
                service_logger.error(
                    f"Shared ruleset preparation failed: {detail}"
                )
            return PreparedRound(
                MappingProxyType({}),
                MappingProxyType(
                    {
                        name: PreparationFailure("ruleset", detail=detail)
                        for item in config.artifacts
                        for name, _ in item.output_names()
                    }
                ),
            )
        service = ProviderLoaderService(config_path, config.age_secret_key)
        referenced = {name for item in config.artifacts for name in item.providers}
        providers = {}
        provider_failures: dict[str, str] = {}
        for item in config.providers:
            if item.name in referenced:
                started = time.monotonic()
                if service_logger:
                    source_kind = "remote" if item.url else "local"
                    service_logger.debug(f"Preparing provider {item.name!r} ({source_kind}, {item.provider_type})")
                try:
                    providers[item.name] = service.prepare(item, loader)
                except Exception as exc:
                    detail = service_error_detail(exc)
                    provider_failures[item.name] = detail
                    if service_logger:
                        service_logger.warning(
                            f"Provider {item.name!r} preparation failed: {detail}"
                        )
                else:
                    if service_logger:
                        service_logger.debug(f"Provider {item.name!r} prepared ({time.monotonic() - started:.3f}s)")
        template_dir = os.path.join(config_dir, "template")
        fallback_root = False
        if not os.path.isdir(template_dir):
            template_dir = config_dir
            fallback_root = True
        roots = {item.template for item in config.artifacts if item.template}
        templates = PreparedTemplates(
            MappingProxyType({}), MappingProxyType({}), frozenset()
        )
        template_failure = "root template could not be loaded or compiled"
        if roots:
            if service_logger:
                service_logger.debug(f"Capturing templates for {len(roots)} configured roots")
            try:
                templates = PreparedTemplates.capture(
                    template_dir,
                    roots,
                    fallback_root=fallback_root,
                    excluded_names=frozenset({config_basename}),
                )
            except Exception as exc:
                templates = None
                template_failure = service_error_detail(exc)
                if service_logger:
                    service_logger.error(
                        f"Template capture failed: {template_failure}"
                    )
        for artifact in config.artifacts:
            failed_provider = next((name for name in artifact.providers if name not in providers), None)
            if failed_provider is not None:
                if service_logger:
                    service_logger.warning(
                        f"Artifact {artifact.name!r} unavailable: provider preparation failed"
                    )
                failure = PreparationFailure("provider", detail=provider_failures.get(failed_provider, ""))
                failures.update({name: failure for name, _ in artifact.output_names()})
            elif artifact.template and (
                templates is None or artifact.template in templates.failed_roots
            ):
                if service_logger:
                    service_logger.warning(
                        f"Artifact {artifact.name!r} unavailable: "
                        f"template {artifact.template!r} preparation failed: {template_failure}"
                    )
                failures.update(
                    {
                        name: PreparationFailure("template", detail=template_failure)
                        for name, _ in artifact.output_names()
                    }
                )
            else:
                private_artifact = replace(
                    artifact,
                    options=MappingProxyType(copy.deepcopy(dict(artifact.options))),
                )
                private_config = replace(
                    config,
                    artifacts=(private_artifact,),
                    providers=tuple(
                        item
                        for item in config.providers
                        if item.name in artifact.providers
                    ),
                    uploaders=(),
                    options=MappingProxyType(copy.deepcopy(dict(config.options))),
                )
                candidate = PreparedArtifact(
                    private_config,
                    tuple(providers[name] for name in artifact.providers),
                    rulesets,
                    templates
                    or PreparedTemplates(
                        MappingProxyType({}), MappingProxyType({}), frozenset()
                    ),
                )
                candidates.update(
                    {name: candidate for name, _ in artifact.output_names()}
                )
                if service_logger:
                    service_logger.debug(f"Artifact {artifact.name!r} prepared ({len(artifact.output_names())} outputs)")
        return PreparedRound(MappingProxyType(candidates), MappingProxyType(failures))
    finally:
        loader.close()
