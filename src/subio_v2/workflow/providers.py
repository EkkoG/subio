import copy
import hashlib
import os
import re
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace

from subio_v2.adapters.catalog import get_parser
from subio_v2.core.errors import ProviderLoadError
from subio_v2.core.nodes import Node
from subio_v2.core.parameters import ParameterValue
from subio_v2.core.results import ConversionIssue, ParseResult
from subio_v2.infrastructure import age
from subio_v2.infrastructure.logging import (
    compute_column_width,
    format_bytes,
    format_count,
    format_duration,
    friendly_error_reason,
    logger,
    pad_display,
)
from subio_v2.infrastructure.remote import (
    RemoteLoadError,
    RemoteMetadata,
    RunRemoteLoader,
)
from subio_v2.workflow.config import FilterConfig, ProviderConfig, RenameConfig, RunConfig


def filter_nodes(nodes: list[Node], config: FilterConfig | None) -> list[Node]:
    if config is None:
        return nodes
    include = re.compile(config.include) if config.include else None
    exclude = re.compile(config.exclude) if config.exclude else None
    result: list[Node] = []
    for node in nodes:
        name = node.original_name if node.original_name is not None else node.name
        if exclude and exclude.search(name):
            continue
        if include and not include.search(name):
            continue
        result.append(node)
    return result


def rename_nodes(nodes: list[Node], config: RenameConfig) -> list[Node]:
    renamed: dict[str, str] = {}
    rules = [
        (re.compile(rule.old) if rule.regex else rule.old, rule.new)
        for rule in config.replace
    ]
    for node in nodes:
        if node.original_name is None:
            node.original_name = node.name
        name = node.name
        for pattern, replacement in rules:
            if isinstance(pattern, re.Pattern):
                name = pattern.sub(replacement, name)
            elif pattern:
                name = name.replace(pattern, replacement)
        old_name = node.name
        node.name = f"{config.add_prefix}{name}{config.suffix}"
        renamed[old_name] = node.name

    for node in nodes:
        if node.dialer_proxy in renamed:
            node.dialer_proxy = renamed[node.dialer_proxy]
    return nodes


def set_dialer_proxy(nodes: Iterable[Node], dialer_proxy: str) -> list[Node]:
    result = list(nodes)
    for node in result:
        node.dialer_proxy = dialer_proxy
    return result


@dataclass(frozen=True)
class ProviderSummary:
    name: str
    content_sha256: str
    parsed_nodes: int
    selected_nodes: int


@dataclass(frozen=True)
class ProviderLoadResult:
    providers: dict[str, list[Node]]
    issues: dict[str, list[ConversionIssue]]
    metadata: dict[str, RemoteMetadata] = field(default_factory=dict)
    summaries: dict[str, ProviderSummary] = field(default_factory=dict)
    known_node_names: dict[str, frozenset[str]] = field(default_factory=dict)


@dataclass(frozen=True)
class PreparedProvider:
    config: ProviderConfig = field(repr=False)
    content_sha256: str
    metadata: RemoteMetadata | None = field(default=None, repr=False)
    _static: ProviderLoadResult | None = field(default=None, repr=False)
    _document: object = field(default=None, repr=False)
    content_bytes: int = field(default=0, repr=False)
    decrypted: bool = field(default=False, repr=False)

    def bind(self, parameters: Mapping[str, ParameterValue]) -> ProviderLoadResult:
        if self._static is not None:
            # Issues, metadata, summaries, and known_node_names hold frozen values;
            # only node lists/objects require per-request mutable copies.
            return ProviderLoadResult(
                providers={
                    name: [copy.deepcopy(node) for node in items]
                    for name, items in self._static.providers.items()
                },
                issues={name: list(items) for name, items in self._static.issues.items()},
                metadata=dict(self._static.metadata),
                summaries=dict(self._static.summaries),
                known_node_names=dict(self._static.known_node_names),
            )
        parser = get_parser(
            self.config.provider_type,
            source_kind="local",
            parameterized=True,
            parameters=parameters,
        )
        # The adapter binder copies the private document before invoking node codecs.
        parsed = parser.parse_document(self._document)
        return ProviderLoaderService._finish_parse(
            parsed, self.config, self.content_sha256, self.metadata
        )


class ProviderLoaderService:
    def __init__(self, config_path: str, global_age_secret_key: str = ""):
        self.config_path = config_path
        self.global_age_secret_key = global_age_secret_key
        self._prepared_content: dict[tuple[str | None, ...], bytes] = {}
        self._show_section = True
        self._name_width: int | None = None
        self._type_width: int | None = None

    def configure_layout(
        self,
        *,
        show_section: bool = True,
        name_width: int | None = None,
        type_width: int | None = None,
    ) -> None:
        self._show_section = show_section
        self._name_width = name_width
        self._type_width = type_width

    def prepare(
        self, config: ProviderConfig, remote_loader: RunRemoteLoader
    ) -> PreparedProvider:
        return self._prepare(config, remote_loader, snapshot=True)

    def _prepare(
        self, config: ProviderConfig, remote_loader: RunRemoteLoader, *, snapshot: bool
    ) -> PreparedProvider:
        try:
            parser = get_parser(
                config.provider_type,
                source_kind="remote" if config.url else "local",
                parameterized=config.parameterized,
                parameters={} if config.parameterized else None,
            )
        except ValueError as exc:
            if snapshot:
                raise
            raise ProviderLoadError(str(exc)) from exc
        if parser is None:
            raise ProviderLoadError(
                f"Unsupported provider type '{config.provider_type}' for provider '{config.name}'"
            )
        source_key = (config.url, config.file, config.user_agent)
        if config.url or not snapshot:
            # The run loader owns remote deduplication and last-result metadata.
            content_bytes = self._fetch_content(config, remote_loader)
        else:
            if source_key not in self._prepared_content:
                self._prepared_content[source_key] = self._fetch_content(config, remote_loader)
            content_bytes = self._prepared_content[source_key]
        if not content_bytes:
            raise ProviderLoadError(f"Provider '{config.name}' returned empty content")
        was_encrypted = bool(
            (config.age_secret_key or self.global_age_secret_key)
            and age.is_age_encrypted(content_bytes)
        )
        content = self._decode_content(content_bytes, config)
        digest = hashlib.sha256(content_bytes).hexdigest()
        metadata = (
            remote_loader.last_result.metadata
            if config.url and remote_loader.last_result is not None else None
        )
        try:
            if config.parameterized:
                return PreparedProvider(
                    config,
                    digest,
                    metadata,
                    _document=parser.decode_source(content),
                    content_bytes=len(content_bytes),
                    decrypted=was_encrypted,
                )
            parsed = parser.parse_result(content)
        except Exception as exc:
            # Snapshot diagnostics retain parser categories and YAML locations.
            if snapshot:
                raise
            raise ProviderLoadError(
                f"Failed to parse provider '{config.name}': {exc}"
            ) from exc
        return PreparedProvider(
            config, digest, metadata,
            _static=self._finish_parse(parsed, config, digest, metadata),
            content_bytes=len(content_bytes),
            decrypted=was_encrypted,
        )

    @staticmethod
    def log_prepared_provider(
        config: ProviderConfig,
        prepared: PreparedProvider,
        *,
        name_width: int,
        type_width: int,
    ) -> None:
        source_label = config.file or "remote"
        meta_parts = [
            source_label,
            format_bytes(prepared.content_bytes),
            prepared.content_sha256[:8],
        ]
        columns: list[tuple[str, str]] = [
            (pad_display(config.provider_type, type_width), "badge"),
            (pad_display("template", 10, align="right"), "tag"),
            (" · ".join(meta_parts), "dim"),
        ]
        if prepared.decrypted:
            columns.append(("age", "tag"))
        logger.item("·", "info", config.name, columns, label_width=name_width)

    def load(
        self,
        config: RunConfig,
        remote_loader: RunRemoteLoader,
        *,
        parameters: Mapping[str, ParameterValue] | None = None,
    ) -> ProviderLoadResult:
        if parameters is None and any(item.parameterized for item in config.providers):
            raise ProviderLoadError("Parameterized providers require runtime bindings")
        providers: dict[str, list[Node]] = {}
        provider_issues: dict[str, list[ConversionIssue]] = {}
        provider_metadata: dict[str, RemoteMetadata] = {}
        provider_summaries: dict[str, ProviderSummary] = {}
        known_node_names: dict[str, frozenset[str]] = {}
        total = len(config.providers)
        if not total:
            return ProviderLoadResult(
                providers,
                provider_issues,
                provider_metadata,
                provider_summaries,
                known_node_names,
            )
        resolved_name_width = (
            self._name_width
            if self._name_width is not None
            else compute_column_width(
                (item.name for item in config.providers), min_width=14, max_width=32
            )
        )
        resolved_type_width = (
            self._type_width
            if self._type_width is not None
            else compute_column_width(
                (item.provider_type for item in config.providers), min_width=6, max_width=12
            )
        )
        if self._show_section:
            logger.section("Providers", total)
        with logger.status("Loading providers...") as status:
            for index, provider_config in enumerate(config.providers, start=1):
                name = provider_config.name
                provider_type = provider_config.provider_type
                status.update(
                    f"Loading provider {index}/{total}: {name} ({provider_type})"
                )
                started_at = time.monotonic()
                try:
                    prepared = self._prepare(provider_config, remote_loader, snapshot=False)
                    # A one-shot load owns this result; no reusable snapshot needs a copy.
                    result = prepared._static
                    if result is None:
                        try:
                            result = prepared.bind(parameters or {})
                        except Exception as exc:
                            raise ProviderLoadError(
                                f"Failed to parse provider '{name}': {exc}"
                            ) from exc
                except Exception as exc:
                    logger.item(
                        "✗",
                        "error",
                        name,
                        [
                            (pad_display(provider_type, resolved_type_width), "badge"),
                            (friendly_error_reason(exc), "error"),
                        ],
                        label_width=resolved_name_width,
                        level="error",
                    )
                    raise
                elapsed = time.monotonic() - started_at
                nodes = result.providers[name]
                provider_issues.update(result.issues)
                provider_metadata.update(result.metadata)
                provider_summaries.update(result.summaries)
                known_node_names.update(result.known_node_names)
                meta_parts: list[str] = []
                if provider_config.url:
                    state = prepared.metadata.state if prepared.metadata else "network"
                    state_label = {
                        "memory": "reused",
                        "cache": "cached",
                        "not-modified": "cached (304)",
                        "stale": "stale cache",
                    }.get(state, "remote")
                    meta_parts.append(state_label)
                elif provider_config.file:
                    meta_parts.append(provider_config.file)
                meta_parts.append(format_bytes(prepared.content_bytes))
                meta_parts.append(prepared.content_sha256[:8])
                if provider_config.url and (
                    prepared.metadata is None or prepared.metadata.state == "network"
                ):
                    meta_parts.append(format_duration(elapsed))
                columns: list[tuple[str, str]] = [
                    (pad_display(provider_type, resolved_type_width), "badge"),
                    (
                        pad_display(format_count(len(nodes), "node"), 10, align="right"),
                        "warning" if not nodes else "none",
                    ),
                    (" · ".join(meta_parts), "dim"),
                ]
                if prepared.decrypted:
                    columns.append(("age", "tag"))
                logger.item(
                    "✓",
                    "success",
                    name,
                    columns,
                    label_width=resolved_name_width,
                )
                providers[name] = nodes
        return ProviderLoadResult(
            providers,
            provider_issues,
            provider_metadata,
            provider_summaries,
            known_node_names,
        )

    @staticmethod
    def _finish_parse(
        result: ParseResult,
        config: ProviderConfig,
        digest: str,
        metadata: RemoteMetadata | None = None,
    ) -> ProviderLoadResult:
        name = config.name
        for node in result.nodes:
            node.source_provider = name
        nodes = ProviderLoaderService._process_nodes(result.nodes, config)
        return ProviderLoadResult(
            {name: nodes},
            {name: [replace(issue, source=name) for issue in result.issues]},
            {name: metadata} if metadata is not None else {},
            {name: ProviderSummary(name, digest, len(result.nodes), len(nodes))},
            {name: frozenset(node.name for node in result.nodes)},
        )

    @staticmethod
    def _process_nodes(
        nodes: list[Node], provider_config: ProviderConfig
    ) -> list[Node]:
        rename = provider_config.rename
        if rename is not None:
            nodes = rename_nodes(nodes, rename)
        dialer_proxy = provider_config.dialer_proxy
        if dialer_proxy:
            nodes = set_dialer_proxy(nodes, str(dialer_proxy))
        filters = provider_config.filters
        if filters is not None:
            nodes = filter_nodes(nodes, filters)
        return nodes

    def _fetch_content(
        self, config: ProviderConfig, remote_loader: RunRemoteLoader
    ) -> bytes:
        provider_name = config.name
        if config.url:
            headers = {}
            if config.user_agent:
                headers["User-Agent"] = config.user_agent
            try:
                content = remote_loader.fetch(config.url, headers=headers)
            except RemoteLoadError as exc:
                reason = friendly_error_reason(exc)
                raise ProviderLoadError(
                    f"Failed to fetch provider '{provider_name}': {reason}"
                ) from exc
            return content
        if not config.file:
            raise ProviderLoadError(
                f"Provider '{provider_name}' must define either 'url' or 'file'"
            )
        path = config.file
        config_dir = os.path.dirname(self.config_path)
        candidates = (os.path.join(config_dir, path), os.path.join(config_dir, "provider", path))
        for absolute_path in candidates:
            if os.path.exists(absolute_path):
                try:
                    with open(absolute_path, "rb") as handle:
                        content = handle.read()
                except OSError as exc:
                    raise ProviderLoadError(
                        f"Failed to read provider '{provider_name}' ({type(exc).__name__})"
                    ) from exc
                return content
        raise ProviderLoadError(
            f"File for provider '{provider_name}' not found: {path}"
        )

    def _decode_content(
        self, content: bytes, config: ProviderConfig
    ) -> str:
        provider_name = config.name
        secret_keys = [
            str(value)
            for value in (config.age_secret_key, self.global_age_secret_key)
            if value
        ]
        if secret_keys:
            try:
                if age.is_age_encrypted(content):
                    content = age.decrypt_bytes(content, *secret_keys)
            except Exception as exc:
                raise ProviderLoadError(
                    f"Failed to decrypt provider '{provider_name}': {exc}"
                ) from exc
        try:
            return content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ProviderLoadError(
                f"Provider '{provider_name}' is not valid UTF-8"
            ) from exc
