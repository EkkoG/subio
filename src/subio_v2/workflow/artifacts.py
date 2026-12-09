import hashlib
import os
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any

from subio_v2.adapters.base import BaseEmitter
from subio_v2.adapters.catalog import (
    common_policy_for_format,
    get_emitter,
    get_representation,
    normalize_format,
)
from subio_v2.core.errors import ArtifactGenerationError
from subio_v2.core.nodes import Node
from subio_v2.core.parameters import ParameterValue
from subio_v2.core.results import ConversionIssue, EmissionFragments, IssueSeverity
from subio_v2.infrastructure import age
from subio_v2.infrastructure.files import validate_safe_filename
from subio_v2.infrastructure.logging import (
    compute_column_width,
    format_bytes,
    format_count,
    logger,
    pad_display,
)
from subio_v2.protocols.user_overrides import get_nodes_for_user
from subio_v2.rules.runtime import RuleSetStore
from subio_v2.workflow.config import ArtifactConfig, RunConfig
from subio_v2.workflow.parameters import normalize_parameters
from subio_v2.workflow.providers import PreparedProvider, ProviderSummary, filter_nodes
from subio_v2.workflow.selectors import SelectorEngine, resolve_duplicate_names
from subio_v2.workflow.template import TemplateRenderer, build_template_context


@dataclass(frozen=True)
class ArtifactDraft:
    filename: str
    content: str


@dataclass(frozen=True)
class ArtifactSummary:
    name: str
    artifact_type: str
    filename: str
    user: str | None
    input_nodes: int
    supported_nodes: int
    content_bytes: int
    content_sha256: str
    issue_codes: tuple[str, ...]
    parameterized_providers: tuple[ProviderSummary, ...] = ()


@dataclass(frozen=True)
class ArtifactUploadRequest:
    content: str
    artifact_config: ArtifactConfig
    username: str | None = None


@dataclass(frozen=True)
class ArtifactGenerationResult:
    drafts: tuple[ArtifactDraft, ...]
    issues: tuple[ConversionIssue, ...] = ()
    upload_requests: tuple[ArtifactUploadRequest, ...] = ()
    summaries: tuple[ArtifactSummary, ...] = ()


class ArtifactGenerationService:
    def __init__(
        self,
        config: RunConfig,
        providers: dict[str, list[Node]],
        provider_issues: dict[str, list[ConversionIssue]],
        renderer: TemplateRenderer,
        rulesets: RuleSetStore,
        global_age_public_key: str = "",
        *,
        parameters: Mapping[str, ParameterValue] | None = None,
        parameter_pairs: tuple[tuple[str, str], ...] | None = None,
        prepared_providers: Mapping[str, PreparedProvider] | None = None,
        provider_node_names: Mapping[str, frozenset[str]] | None = None,
        selector_engine: SelectorEngine | None = None,
        compute_digests: bool = True,
        emit_logs: bool = True,
    ):
        self.config = config
        self.providers = providers
        self.provider_issues = provider_issues
        self.renderer = renderer
        self.rulesets = rulesets
        self.global_age_public_key = global_age_public_key
        self.parameters = parameters
        self.parameter_pairs = parameter_pairs
        self.prepared_providers = prepared_providers or {}
        self.provider_node_names = provider_node_names or {}
        self.selector_engine = (
            selector_engine
            if selector_engine is not None
            else SelectorEngine(config.selectors)
        )
        self.compute_digests = compute_digests
        self.emit_logs = emit_logs

    def generate(self) -> ArtifactGenerationResult:
        drafts: list[ArtifactDraft] = []
        issues: list[ConversionIssue] = []
        upload_requests: list[ArtifactUploadRequest] = []
        summaries: list[ArtifactSummary] = []
        filenames: set[str] = set()
        global_filter = self.config.filters
        work_items = [
            (artifact_config, output_name, username)
            for artifact_config in self.config.artifacts
            for output_name, username in artifact_config.output_names()
        ]

        if self.emit_logs and work_items:
            name_width = compute_column_width(
                (output_name for _, output_name, _ in work_items),
                min_width=16,
                max_width=36,
            )
            type_width = compute_column_width(
                (cfg.artifact_type for cfg, _, _ in work_items),
                min_width=6,
                max_width=12,
            )
            logger.section("Artifacts", len(work_items))
        else:
            name_width = 16
            type_width = 6

        for artifact_config, _, username in work_items:
            result = self._generate_one(
                artifact_config,
                global_filter,
                username,
                name_width=name_width,
                type_width=type_width,
            )
            self._collect_result(
                result, drafts, issues, upload_requests, summaries, filenames
            )
        return ArtifactGenerationResult(
            drafts=tuple(drafts),
            issues=tuple(issues),
            upload_requests=tuple(upload_requests),
            summaries=tuple(summaries),
        )

    def generate_one(
        self,
        artifact_config: ArtifactConfig,
        username: str | None = None,
    ) -> ArtifactGenerationResult:
        draft, artifact_issues, upload_request, summary = self._generate_one(
            artifact_config,
            self.config.filters,
            username,
        )
        return ArtifactGenerationResult(
            drafts=(draft,),
            issues=artifact_issues,
            upload_requests=(upload_request,) if upload_request is not None else (),
            summaries=(summary,),
        )

    @staticmethod
    def _collect_result(
        result: tuple[
            ArtifactDraft,
            tuple[ConversionIssue, ...],
            ArtifactUploadRequest | None,
            ArtifactSummary,
        ],
        drafts: list[ArtifactDraft],
        issues: list[ConversionIssue],
        upload_requests: list[ArtifactUploadRequest],
        summaries: list[ArtifactSummary],
        filenames: set[str],
    ) -> None:
        draft, artifact_issues, upload_request, summary = result
        if draft.filename in filenames:
            raise ArtifactGenerationError(
                f"Multiple artifacts would overwrite 'dist/{draft.filename}'"
            )
        filenames.add(draft.filename)
        drafts.append(draft)
        issues.extend(artifact_issues)
        if upload_request is not None:
            upload_requests.append(upload_request)
        summaries.append(summary)

    def _generate_one(
        self,
        artifact_config: ArtifactConfig,
        global_filter,
        username: str | None,
        *,
        name_width: int = 0,
        type_width: int = 0,
    ) -> tuple[
        ArtifactDraft,
        tuple[ConversionIssue, ...],
        ArtifactUploadRequest | None,
        ArtifactSummary,
    ]:
        name = artifact_config.name
        artifact_type = artifact_config.artifact_type
        parameters = (
            self.parameters
            if self.parameters is not None
            else normalize_parameters(
                artifact_config.params, self.parameter_pairs or ()
            )
        )
        nodes: list[Node] = []
        provider_issues: list[ConversionIssue] = []
        provider_summaries: list[ProviderSummary] = []
        known_node_names: set[str] = set()
        for provider_name in artifact_config.providers:
            if provider_name in self.prepared_providers:
                bound = self.prepared_providers[provider_name].bind(parameters)
                nodes.extend(bound.providers[provider_name])
                provider_issues.extend(bound.issues.get(provider_name, ()))
                provider_summaries.append(bound.summaries[provider_name])
                known_node_names.update(bound.known_node_names.get(provider_name, ()))
            elif provider_name in self.providers:
                nodes.extend(self.providers[provider_name])
                provider_issues.extend(self.provider_issues.get(provider_name, ()))
                known_node_names.update(self.provider_node_names.get(provider_name, ()))
            else:
                raise ArtifactGenerationError(
                    f"Artifact '{name}' references unloaded provider '{provider_name}'"
                )
        known_node_names.update(node.name for node in nodes)
        if username:
            try:
                nodes = get_nodes_for_user(nodes, username)
            except ValueError as exc:
                raise ArtifactGenerationError(
                    f"Invalid user overrides for artifact '{name}': {exc}",
                    issues=(
                        ConversionIssue(
                            severity=IssueSeverity.ERROR,
                            node=None,
                            protocol=None,
                            source=None,
                            target=normalize_format(artifact_type),
                            field="users",
                            message=str(exc),
                            stage="selection",
                            code="conversion.invalid-value",
                            artifact=name,
                            user=username,
                        ),
                    ),
                ) from exc
        if global_filter:
            nodes = filter_nodes(nodes, global_filter)
        if artifact_config.selector:
            nodes = self.selector_engine.select(nodes, artifact_config.selector)

        display_name = f"{name} (user: {username})" if username else name
        actual_filename = name.replace("{user}", username) if username else name
        nodes, preflight_issues = self._preflight_nodes(
            nodes,
            artifact_config.artifact_type,
            artifact_config.on_duplicate_name,
            name,
            username,
            known_node_names=known_node_names,
        )
        if any(issue.severity == IssueSeverity.ERROR for issue in preflight_issues):
            if self.emit_logs:
                logger.item(
                    "✗",
                    "error",
                    actual_filename,
                    [
                        (pad_display(artifact_type, type_width), "badge"),
                        ("validation failed", "error"),
                    ],
                    label_width=name_width,
                    level="error",
                )
                BaseEmitter.log_issues(preflight_issues)
            raise ArtifactGenerationError(
                f"Node validation failed for '{display_name}'",
                issues=preflight_issues,
            )

        emitter = get_emitter(artifact_type)
        if emitter is None:
            raise ArtifactGenerationError(
                f"Unsupported artifact type '{artifact_type}' for artifact '{name}'"
            )
        try:
            emission = emitter.emit_result(nodes)
        except Exception as exc:
            raise ArtifactGenerationError(
                f"Failed to emit artifact '{display_name}': {exc}"
            ) from exc

        artifact_issues = [
            replace(issue, artifact=name, user=username) for issue in provider_issues
        ]
        artifact_issues.extend(preflight_issues)
        artifact_issues.extend(
            replace(issue, artifact=name, user=username) for issue in emission.issues
        )
        rendered_content, ruleset_issues = self._render_content(
            emission.content,
            artifact_config.template,
            artifact_type,
            artifact_config.options,
            username,
            emission.supported_nodes,
            emission.fragments,
            name,
            parameters,
        )
        artifact_issues.extend(ruleset_issues)
        errors = [
            issue for issue in artifact_issues if issue.severity == IssueSeverity.ERROR
        ]
        warnings = [
            issue for issue in artifact_issues if issue.severity == IssueSeverity.WARNING
        ]
        allow_errors = bool(
            self.config.allow_conversion_errors
            or artifact_config.allow_conversion_errors
        )
        blocking_error = bool(errors and not allow_errors)
        empty_error = bool(not emission.supported_nodes and not artifact_config.allow_empty)

        draft: ArtifactDraft | None = None
        if not blocking_error and not empty_error:
            draft = self._stage(name, rendered_content, artifact_config, username)

        encrypted = bool(artifact_config.age_public_key or self.global_age_public_key)
        encoded = (
            draft.content.encode("utf-8")
            if draft is not None and self.compute_digests
            else b""
        )
        byte_size = (
            len(encoded)
            if encoded
            else len((draft.content if draft is not None else rendered_content).encode("utf-8"))
        )

        if self.emit_logs:
            self._log_artifact_row(
                actual_filename=actual_filename,
                name=name,
                artifact_type=artifact_type,
                username=username,
                supported_count=len(emission.supported_nodes),
                byte_size=byte_size,
                encrypted=encrypted,
                warnings=warnings,
                errors=errors,
                allow_errors=allow_errors,
                blocking_error=blocking_error,
                empty_error=empty_error,
                artifact_issues=artifact_issues,
                name_width=name_width,
                type_width=type_width,
            )

        if blocking_error:
            raise ArtifactGenerationError(
                f"'{display_name}' failed with {format_count(len(errors), 'conversion error')}",
                issues=errors,
            )
        if empty_error:
            raise ArtifactGenerationError(
                f"No usable nodes for '{display_name}' "
                "(set allow_empty = true to allow an empty output)",
                issues=artifact_issues,
            )
        assert draft is not None
        upload_request = (
            ArtifactUploadRequest(draft.content, artifact_config, username)
            if artifact_config.upload
            else None
        )
        summary = ArtifactSummary(
            name=name,
            artifact_type=artifact_type,
            filename=draft.filename,
            user=username,
            input_nodes=len(nodes),
            supported_nodes=len(emission.supported_nodes),
            content_bytes=len(encoded),
            content_sha256=(
                hashlib.sha256(encoded).hexdigest() if self.compute_digests else ""
            ),
            issue_codes=tuple(sorted({issue.code for issue in artifact_issues})),
            parameterized_providers=tuple(provider_summaries),
        )
        return draft, tuple(artifact_issues), upload_request, summary

    def _render_content(
        self,
        content: str | dict[str, Any],
        template_path: str | None,
        artifact_type: str,
        artifact_options: dict[str, Any],
        username: str | None,
        supported_nodes: list[Node] | tuple[Node, ...],
        fragments: EmissionFragments,
        artifact_name: str,
        parameters: Mapping[str, ParameterValue],
    ) -> tuple[str, list[ConversionIssue]]:
        representation = get_representation(artifact_type)
        raw_content = representation.serialize(content, bool(template_path))
        if template_path:
            context = build_template_context(
                platform=artifact_type,
                rendered=raw_content,
                nodes=supported_nodes,
                fragments=fragments,
                selector_engine=self.selector_engine,
            )
            context.update(
                {
                    "proxies": raw_content,
                    "options": {
                        **self.config.options,
                        **artifact_options,
                    },
                    "user": username,
                }
            )
            context["params"] = parameters
            render_result = self.renderer.render_result(
                template_path, context, artifact_type, self.rulesets
            )
            final_content = render_result.content
            representation.validate_template(final_content, template_path)
            ruleset_issues = [
                replace(issue, artifact=artifact_name, user=username)
                for issue in render_result.issues
            ]
            return final_content, ruleset_issues
        return raw_content, []

    @staticmethod
    def _preflight_nodes(
        nodes: list[Node],
        artifact_type: str,
        duplicate_policy: str,
        artifact_name: str,
        username: str | None,
        known_node_names: set[str],
    ) -> tuple[list[Node], list[ConversionIssue]]:
        selected, duplicates = resolve_duplicate_names(nodes, duplicate_policy)
        target = normalize_format(artifact_type)
        issues: list[ConversionIssue] = []
        severity = (
            IssueSeverity.ERROR
            if duplicate_policy == "error"
            else IssueSeverity.WARNING
        )
        for name in duplicates:
            issues.append(
                ConversionIssue(
                    severity=severity,
                    node=name,
                    protocol=None,
                    source=None,
                    target=target,
                    field="name",
                    message=f"Duplicate node name in artifact: {name}",
                    stage="selection",
                    code="conversion.duplicate-node-name",
                    artifact=artifact_name,
                    user=username,
                )
            )

        policy = common_policy_for_format(artifact_type)
        if policy is not None and policy.dialer_proxy:
            names = {node.name for node in selected}
            removed = known_node_names - names
            for node in selected:
                if isinstance(node.dialer_proxy, str) and node.dialer_proxy in removed:
                    issues.append(
                        ConversionIssue(
                            severity=IssueSeverity.ERROR,
                            node=node.name,
                            protocol=node.type.value,
                            source=node.source_provider,
                            target=target,
                            field="dialer_proxy",
                            message=(
                                f"Dialer proxy '{node.dialer_proxy}' is not present "
                                "in the selected nodes"
                            ),
                            stage="selection",
                            code="conversion.missing-dialer-proxy",
                            artifact=artifact_name,
                            user=username,
                        )
                    )
        return selected, issues

    def _stage(
        self,
        filename: str,
        content: str,
        artifact_config: ArtifactConfig,
        username: str | None,
    ) -> ArtifactDraft:
        final_content = content
        actual_filename = filename.replace("{user}", username) if username else filename
        try:
            validate_safe_filename(actual_filename)
        except ValueError as exc:
            raise ArtifactGenerationError(
                f"Invalid artifact filename: {actual_filename!r}"
            ) from exc
        public_key = artifact_config.age_public_key or self.global_age_public_key
        if public_key:
            try:
                final_content = age.encrypt_bytes(final_content, public_key).decode(
                    "ascii"
                )
            except Exception as exc:
                raise ArtifactGenerationError(
                    f"Failed to encrypt artifact '{actual_filename}': {exc}"
                ) from exc
        return ArtifactDraft(actual_filename, final_content)

    @staticmethod
    def _log_artifact_row(
        *,
        actual_filename: str,
        name: str,
        artifact_type: str,
        username: str | None,
        supported_count: int,
        byte_size: int,
        encrypted: bool,
        warnings: list[ConversionIssue],
        errors: list[ConversionIssue],
        allow_errors: bool,
        blocking_error: bool,
        empty_error: bool,
        artifact_issues: list[ConversionIssue],
        name_width: int,
        type_width: int,
    ) -> None:
        meta_parts = [format_bytes(byte_size)]
        if username and "{user}" not in name:
            meta_parts.append(f"user: {username}")

        issue_parts: list[str] = []
        if warnings:
            issue_parts.append(format_count(len(warnings), "warning"))
        if errors:
            label = format_count(len(errors), "error")
            issue_parts.append(f"{label} (ignored)" if allow_errors else label)

        columns: list[tuple[str, str]] = [
            (pad_display(artifact_type, type_width), "badge"),
            (
                pad_display(format_count(supported_count, "node"), 10, align="right"),
                "warning" if not supported_count else "none",
            ),
            (" · ".join(meta_parts), "dim"),
        ]
        if encrypted:
            columns.append(("age", "tag"))
        if issue_parts:
            columns.append(
                (" · ".join(issue_parts), "error" if blocking_error else "warning")
            )
        elif empty_error:
            columns.append(("no nodes", "error"))

        if blocking_error or empty_error:
            icon, icon_style, row_level = "✗", "error", "error"
        elif warnings or errors:
            icon, icon_style, row_level = "!", "warning", "warning"
        else:
            icon, icon_style, row_level = "✓", "success", "info"

        logger.item(
            icon,
            icon_style,
            actual_filename,
            columns,
            label_width=name_width,
            level=row_level,
        )
        BaseEmitter.log_issues(artifact_issues)
