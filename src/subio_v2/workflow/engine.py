import os
import time
from dataclasses import dataclass
from pathlib import Path

from subio_v2.core.errors import ConfigError
from subio_v2.core.results import WorkflowResult
from subio_v2.infrastructure.logging import format_duration, logger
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
from subio_v2.workflow.config import (
    ConfigLoader,
    RemoteConfig,
    RunConfig,
    warn_platform_replacements,
)
from subio_v2.workflow.providers import ProviderLoaderService, ProviderLoadResult
from subio_v2.workflow.publish import (
    ArtifactPublisher,
    apply_manifest,
    managed_orphans,
    read_manifest,
)
from subio_v2.workflow.template import TemplateRenderer, resolve_template_dir
from subio_v2.workflow.uploader import GistBatchUploader, queue_upload_requests


def create_remote_loader(remote: RemoteConfig, *, use_cache: bool = True) -> RunRemoteLoader:
    return RunRemoteLoader(
        timeout=remote.timeout_seconds,
        max_bytes=remote.max_bytes,
        cache_enabled=remote.cache.enabled if use_cache else False,
        cache_ttl=remote.cache.ttl_seconds,
        stale_if_error=remote.cache.stale_if_error if use_cache else False,
    )


def load_local_snippets(config_path: str, *, snippet_loader=load_snippets) -> RuleSetStore:
    snippet_dir = os.path.join(os.path.dirname(os.path.abspath(config_path)), "snippet")
    return snippet_loader(snippet_dir)


def load_workspace_rulesets(
    config: RunConfig,
    loader: RunRemoteLoader,
    *,
    local_rulesets: RuleSetStore | None = None,
    config_path: str | None = None,
    metadata_sink: dict[str, RemoteMetadata] | None = None,
    snippet_loader=load_snippets,
    ruleset_loader=load_rulesets,
) -> RuleSetStore:
    base = local_rulesets if local_rulesets is not None else (
        load_local_snippets(config_path, snippet_loader=snippet_loader) if config_path is not None else RuleSetStore()
    )
    remote = ruleset_loader(config.rulesets, loader=loader, metadata_sink=metadata_sink)
    return merge_stores(base, remote)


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

        warn_platform_replacements(self.config)

        # Parsers and emitters are constructed by their registries.

        # Template Renderer
        template_dir, _ = resolve_template_dir(self.config_path)
        self.renderer = TemplateRenderer(template_dir)

        # Local snippets are static; remote rulesets are rebuilt for every run.
        self._local_rulesets = load_local_snippets(self.config_path)

    def run(self) -> WorkflowResult:
        started_at = time.monotonic()
        mode = " (dry run)" if self.dry_run else ""
        logger.info(f"subio convert {self.config_path}{mode}")
        self.batch_uploader.reset()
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
            orphaned = (
                managed_orphans(
                    dist_dir,
                    read_manifest(dist_dir),
                    {summary.filename for summary in artifact_result.summaries},
                )
                if self.write_manifest and self.clean_dist
                else None
            )
            self._commit_artifacts(artifact_result.drafts)
            if self.write_manifest:
                apply_manifest(
                    self.config_path,
                    artifact_result.summaries,
                    preparation.provider_result.summaries,
                    dist_dir=dist_dir,
                    clean=self.clean_dist,
                    orphaned=orphaned,
                )
            self.batch_uploader.flush()
        except BaseException:
            self.batch_uploader.reset()
            raise
        elapsed = format_duration(time.monotonic() - started_at)
        logger.success(
            f"Done in {elapsed} ({len(self.config.providers)} providers, "
            f"{len(generated)} artifacts{', dry run' if self.dry_run else ''})"
        )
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
            rulesets = load_workspace_rulesets(
                self.config,
                remote_loader,
                local_rulesets=self._local_rulesets,
                metadata_sink=ruleset_metadata,
            )
            provider_service = ProviderLoaderService(
                self.config_path, self.global_age_secret_key
            )
            provider_result, prepared_providers = provider_service.load_batch(
                self.config, remote_loader, defer_parameterized=True
            )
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
        return create_remote_loader(self.config.remote)

    def _commit_artifacts(self, drafts: tuple[ArtifactDraft, ...]) -> None:
        self.publisher.commit(drafts)
