import os
import time
from dataclasses import dataclass, replace
from pathlib import Path

from subio_v2.core.errors import ConfigError
from subio_v2.core.results import (
    IssueSeverity,
    WorkflowResult,
)
from subio_v2.infrastructure.logging import (
    compute_column_width,
    format_count,
    format_duration,
    logger,
)
from subio_v2.infrastructure.remote import RemoteMetadata, RunRemoteLoader
from subio_v2.rules.runtime import (
    RuleSetStore,
    load_rulesets,
    load_snippets,
    merge_stores,
)
from subio_v2.workflow.artifacts import (
    ArtifactDraft,
    ArtifactGenerationResult,
    ArtifactGenerationService,
)
from subio_v2.workflow.config import ConfigLoader, RunConfig
from subio_v2.workflow.config_validation import ConfigValidator
from subio_v2.workflow.manifest import apply_manifest
from subio_v2.workflow.providers import ProviderLoaderService, ProviderLoadResult
from subio_v2.workflow.publication import ArtifactPublisher
from subio_v2.workflow.template import TemplateRenderer
from subio_v2.workflow.uploader import GistBatchUploader, queue_upload_requests


@dataclass(frozen=True)
class WorkflowPreparation:
    provider_result: ProviderLoadResult
    artifact_result: ArtifactGenerationResult
    ruleset_metadata: dict[str, RemoteMetadata]


class WorkflowEngine:
    def __init__(
        self,
        config_path: str,
        dry_run: bool = False,
        clean_gist: bool = False,
        write_manifest: bool = False,
        clean_dist: bool = False,
        *,
        parameter_pairs: tuple[tuple[str, str], ...] | None = None,
        config: RunConfig | None = None,
    ):
        self.config_path = config_path
        self.config = config if config is not None else ConfigLoader.load(config_path)
        if parameter_pairs is None and any(
            item.parameterized for item in self.config.providers
        ):
            raise ConfigError(
                "Parameterized providers are only available in scoped rendering requests"
            )
        self.parameter_pairs = parameter_pairs
        self.dry_run = dry_run
        self.clean_gist = clean_gist
        self.write_manifest = write_manifest or clean_dist
        self.clean_dist = clean_dist
        self.batch_uploader = GistBatchUploader(dry_run=dry_run, clean_gist=clean_gist)
        self.publisher = ArtifactPublisher()

        # Age encryption keys
        self.global_age_secret_key = self.config.age_secret_key
        self.global_age_public_key = self.config.age_public_key

        ConfigValidator.warn_platform_replacements(self.config)

        # Parsers and emitters are constructed by their registries.

        # Template Renderer
        config_dir = os.path.dirname(os.path.abspath(self.config_path))
        template_dir = os.path.join(config_dir, "template")
        snippet_dir = os.path.join(config_dir, "snippet")

        if not os.path.isdir(template_dir):
            # Fallback or just use config dir
            template_dir = config_dir
        self.renderer = TemplateRenderer(template_dir)

        # Local snippets are static; remote rulesets are rebuilt for every run.
        if os.path.exists(snippet_dir):
            self._local_rulesets = load_snippets(snippet_dir)
        else:
            self._local_rulesets = RuleSetStore()

    def run(self) -> WorkflowResult:
        started_at = time.monotonic()
        logger.header(
            "SubIO v2 · convert",
            self.config_path,
            badge="dry-run" if self.dry_run else None,
        )
        self.batch_uploader.begin()
        try:
            preparation = self.prepare()
            artifact_result = preparation.artifact_result
            queue_upload_requests(
                artifact_result.upload_requests,
                self.config.uploaders,
                self.batch_uploader,
            )
            generated = [draft.filename for draft in artifact_result.drafts]
            queued_uploads = self.batch_uploader.pending_uploads()
            dist_dir = Path("dist")
            if self.write_manifest and self.clean_dist:
                from subio_v2.workflow.manifest import managed_orphans, read_manifest

                managed_orphans(
                    dist_dir,
                    read_manifest(dist_dir),
                    {summary.filename for summary in artifact_result.summaries},
                )
            self._commit_artifacts(artifact_result.drafts)
            if self.write_manifest:
                apply_manifest(
                    self.config_path,
                    artifact_result.summaries,
                    preparation.provider_result.summaries,
                    dist_dir=dist_dir,
                    clean=self.clean_dist,
                )
            self.batch_uploader.flush()
        except BaseException:
            self.batch_uploader.abort()
            raise
        elapsed = format_duration(time.monotonic() - started_at)
        summary_parts: list[tuple[str, str]] = []
        if self.config.rulesets:
            summary_parts.append(
                (format_count(len(self.config.rulesets), "ruleset"), "dim")
            )
        if self.config.providers:
            summary_parts.append(
                (format_count(len(self.config.providers), "provider"), "dim")
            )
        summary_parts.append((format_count(len(generated), "artifact"), "dim"))
        if self.dry_run:
            summary_parts.append(("dry-run", "warning"))
        elif queued_uploads:
            summary_parts.append((f"{len(queued_uploads)} uploaded", "dim"))
        warning_count = sum(
            1 for issue in artifact_result.issues if issue.severity == IssueSeverity.WARNING
        )
        error_count = sum(
            1 for issue in artifact_result.issues if issue.severity == IssueSeverity.ERROR
        )
        if warning_count:
            summary_parts.append((format_count(warning_count, "warning"), "warning"))
        if error_count:
            summary_parts.append(
                (f"{format_count(error_count, 'allowed error')}", "warning")
            )
        logger.summary(True, f"Finished in {elapsed}", summary_parts)
        return WorkflowResult(
            generated=generated,
            uploaded=[] if self.dry_run else queued_uploads,
            issues=list(artifact_result.issues),
        )

    def prepare(self) -> WorkflowPreparation:
        """Run all pure/load/generate stages without writing or uploading."""

        remote_loader = self._remote_loader()
        try:
            ruleset_metadata: dict[str, RemoteMetadata] = {}
            remote_rulesets = (
                load_rulesets(
                    self.config.rulesets,
                    loader=remote_loader,
                    metadata_sink=ruleset_metadata,
                )
                if self.config.rulesets
                else RuleSetStore()
            )
            rulesets = merge_stores(self._local_rulesets, remote_rulesets)
            provider_service = ProviderLoaderService(
                self.config_path, self.global_age_secret_key
            )
            all_providers = self.config.providers
            name_width = compute_column_width(
                (item.name for item in all_providers), min_width=14, max_width=32
            )
            type_width = compute_column_width(
                (item.provider_type for item in all_providers), min_width=6, max_width=12
            )
            if all_providers:
                logger.section("Providers", len(all_providers))
            prepared_providers = {}
            for item in all_providers:
                if item.parameterized:
                    prepared = provider_service.prepare(item, remote_loader)
                    provider_service.log_prepared_provider(
                        item, prepared, name_width=name_width, type_width=type_width
                    )
                    prepared_providers[item.name] = prepared
            ordinary_config = (
                replace(
                    self.config,
                    providers=tuple(
                        item for item in all_providers if not item.parameterized
                    ),
                )
                if prepared_providers else self.config
            )
            provider_service.configure_layout(
                show_section=False,
                name_width=name_width,
                type_width=type_width,
            )
            provider_result = provider_service.load(ordinary_config, remote_loader)
            artifact_result = ArtifactGenerationService(
                self.config,
                provider_result.providers,
                provider_result.issues,
                self.renderer,
                rulesets,
                self.global_age_public_key,
                parameter_pairs=self.parameter_pairs,
                prepared_providers=prepared_providers,
                provider_node_names=provider_result.known_node_names,
            ).generate()
            return WorkflowPreparation(
                provider_result,
                artifact_result,
                ruleset_metadata,
            )
        finally:
            remote_loader.close()

    def load_providers(self) -> ProviderLoadResult:
        """Load providers for inspect without generating or publishing artifacts."""

        remote_loader = self._remote_loader()
        try:
            return ProviderLoaderService(
                self.config_path, self.global_age_secret_key
            ).load(self.config, remote_loader)
        finally:
            remote_loader.close()

    def _remote_loader(self) -> RunRemoteLoader:
        return RunRemoteLoader(
            timeout=self.config.remote.timeout_seconds,
            max_bytes=self.config.remote.max_bytes,
            cache_enabled=self.config.remote.cache.enabled,
            cache_ttl=self.config.remote.cache.ttl_seconds,
            stale_if_error=self.config.remote.cache.stale_if_error,
        )

    def _commit_artifacts(self, drafts: tuple[ArtifactDraft, ...]) -> None:
        self.publisher.commit(drafts)
