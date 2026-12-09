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
from subio_v2.infrastructure.remote import RemoteLoadError, RemoteMetadata, RunRemoteLoader
from subio_v2.workflow.config import FilterConfig, ProviderConfig, RenameConfig, RunConfig

_REMOTE_STATE_LABELS = {
    "memory": "reused",
    "cache": "cached",
    "not-modified": "cached (304)",
    "stale": "stale cache",
}


def filter_nodes(nodes: list[Node], config: FilterConfig | None) -> list[Node]:
    if config is None:
        return nodes
    include = re.compile(config.include) if config.include else None
    exclude = re.compile(config.exclude) if config.exclude else None
    result: list[Node] = []
    for node in nodes:
        name = node.original_name if node.original_name is not None else node.name
        if (exclude and exclude.search(name)) or (include and not include.search(name)):
            continue
        result.append(node)
    return result


def rename_nodes(nodes: list[Node], config: RenameConfig) -> list[Node]:
    renamed: dict[str, str] = {}
    rules = [(re.compile(rule.old) if rule.regex else rule.old, rule.new) for rule in config.replace]
    for node in nodes:
        if node.original_name is None:
            node.original_name = node.name
        name = node.name
        for pattern, replacement in rules:
            name = pattern.sub(replacement, name) if isinstance(pattern, re.Pattern) else (name.replace(pattern, replacement) if pattern else name)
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

    def update(self, other: "ProviderLoadResult") -> None:
        self.providers.update(other.providers)
        self.issues.update(other.issues)
        self.metadata.update(other.metadata)
        self.summaries.update(other.summaries)
        self.known_node_names.update(other.known_node_names)


@dataclass(frozen=True)
class PreparedProvider:
    config: ProviderConfig = field(repr=False)
    content_sha256: str
    metadata: RemoteMetadata | None = field(default=None, repr=False)
    _static: ProviderLoadResult | None = field(default=None, repr=False)
    _document: object = field(default=None, repr=False)
    content_bytes: int = field(default=0, repr=False)
    decrypted: bool = field(default=False, repr=False)

    def take_static(self) -> ProviderLoadResult | None:
        return self._static

    def bind(self, parameters: Mapping[str, ParameterValue]) -> ProviderLoadResult:
        if self._static is not None:
            return ProviderLoadResult(
                providers={name: [copy.deepcopy(node) for node in items] for name, items in self._static.providers.items()},
                issues={name: list(items) for name, items in self._static.issues.items()},
                metadata=dict(self._static.metadata),
                summaries=dict(self._static.summaries),
                known_node_names=dict(self._static.known_node_names),
            )
        parser = get_parser(self.config.provider_type, source_kind="local", parameterized=True, parameters=parameters)
        parsed = parser.parse_document(self._document)
        return ProviderLoaderService._finish_parse(parsed, self.config, self.content_sha256, self.metadata)


class ProviderLoaderService:
    def __init__(self, config_path: str, global_age_secret_key: str = ""):
        self.config_path = config_path
        self.global_age_secret_key = global_age_secret_key
        self._prepared_content: dict[tuple[str | None, ...], bytes] = {}

    def prepare(self, config: ProviderConfig, remote_loader: RunRemoteLoader) -> PreparedProvider:
        return self._prepare(config, remote_loader, snapshot=True)

    def _prepare(self, config: ProviderConfig, remote_loader: RunRemoteLoader, *, snapshot: bool) -> PreparedProvider:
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
            raise ProviderLoadError(f"Unsupported provider type '{config.provider_type}' for provider '{config.name}'")
        source_key = (config.url, config.file, config.user_agent)
        if config.url or not snapshot:
            content_bytes = self._fetch_content(config, remote_loader)
        else:
            if source_key not in self._prepared_content:
                self._prepared_content[source_key] = self._fetch_content(config, remote_loader)
            content_bytes = self._prepared_content[source_key]
        if not content_bytes:
            raise ProviderLoadError(f"Provider '{config.name}' returned empty content")
        was_encrypted = bool((config.age_secret_key or self.global_age_secret_key) and age.is_age_encrypted(content_bytes))
        content = self._decode_content(content_bytes, config)
        digest = hashlib.sha256(content_bytes).hexdigest()
        metadata = remote_loader.last_result.metadata if config.url and remote_loader.last_result is not None else None
        try:
            if config.parameterized:
                return PreparedProvider(
                    config, digest, metadata, _document=parser.decode_source(content),
                    content_bytes=len(content_bytes), decrypted=was_encrypted,
                )
            parsed = parser.parse_result(content)
        except Exception as exc:
            if snapshot:
                raise
            raise ProviderLoadError(f"Failed to parse provider '{config.name}': {exc}") from exc
        return PreparedProvider(
            config, digest, metadata, _static=self._finish_parse(parsed, config, digest, metadata),
            content_bytes=len(content_bytes), decrypted=was_encrypted,
        )

    def load(
        self, config: RunConfig, remote_loader: RunRemoteLoader, *, parameters: Mapping[str, ParameterValue] | None = None,
    ) -> ProviderLoadResult:
        return self.load_batch(config, remote_loader, parameters=parameters, defer_parameterized=False)[0]

    def load_batch(
        self, config: RunConfig, remote_loader: RunRemoteLoader,
        *, parameters: Mapping[str, ParameterValue] | None = None, defer_parameterized: bool = False,
    ) -> tuple[ProviderLoadResult, dict[str, PreparedProvider]]:
        if not defer_parameterized and parameters is None and any(item.parameterized for item in config.providers):
            raise ProviderLoadError("Parameterized providers require runtime bindings")
        loaded = ProviderLoadResult({}, {})
        deferred: dict[str, PreparedProvider] = {}
        total = len(config.providers)
        if not total:
            return loaded, deferred

        name_width = compute_column_width((item.name for item in config.providers), min_width=14, max_width=32)
        type_width = compute_column_width((item.provider_type for item in config.providers), min_width=6, max_width=12)
        logger.section("Providers", total)
        with logger.status("Loading providers...") as status:
            for index, provider_config in enumerate(config.providers, start=1):
                name, provider_type = provider_config.name, provider_config.provider_type
                status.update(f"Loading provider {index}/{total}: {name} ({provider_type})")
                started_at = time.monotonic()
                if defer_parameterized and provider_config.parameterized:
                    prepared = self.prepare(provider_config, remote_loader)
                    deferred[name] = prepared
                    self._log_row(provider_config, prepared, None, 0.0, name_width=name_width, type_width=type_width)
                    continue
                try:
                    prepared = self._prepare(provider_config, remote_loader, snapshot=False)
                    result = prepared.take_static()
                    if result is None:
                        try:
                            result = prepared.bind(parameters or {})
                        except Exception as exc:
                            raise ProviderLoadError(f"Failed to parse provider '{name}': {exc}") from exc
                except Exception as exc:
                    logger.item(
                        "✗", "error", name,
                        [(pad_display(provider_type, type_width), "badge"), (friendly_error_reason(exc), "error")],
                        label_width=name_width, level="error",
                    )
                    raise
                loaded.update(result)
                self._log_row(
                    provider_config, prepared, len(result.providers[name]), time.monotonic() - started_at,
                    name_width=name_width, type_width=type_width,
                )
        return loaded, deferred

    @staticmethod
    def _log_row(
        config: ProviderConfig, prepared: PreparedProvider, node_count: int | None, elapsed: float,
        *, name_width: int, type_width: int,
    ) -> None:
        if node_count is None:
            meta = [config.file or "remote", format_bytes(prepared.content_bytes), prepared.content_sha256[:8]]
            count_col = (pad_display("template", 10, align="right"), "tag")
            icon, icon_style = "·", "info"
        else:
            state = prepared.metadata.state if prepared.metadata else "network"
            source = _REMOTE_STATE_LABELS.get(state, "remote") if config.url else config.file
            meta = [*([] if not source else [source]), format_bytes(prepared.content_bytes), prepared.content_sha256[:8]]
            if config.url and (prepared.metadata is None or prepared.metadata.state == "network"):
                meta.append(format_duration(elapsed))
            count_col = (pad_display(format_count(node_count, "node"), 10, align="right"), "warning" if not node_count else "none")
            icon, icon_style = "✓", "success"
        cols = [(pad_display(config.provider_type, type_width), "badge"), count_col, (" · ".join(meta), "dim")]
        if prepared.decrypted:
            cols.append(("age", "tag"))
        logger.item(icon, icon_style, config.name, cols, label_width=name_width)

    @staticmethod
    def _finish_parse(
        result: ParseResult, config: ProviderConfig, digest: str, metadata: RemoteMetadata | None = None,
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
    def _process_nodes(nodes: list[Node], provider_config: ProviderConfig) -> list[Node]:
        if provider_config.rename is not None:
            nodes = rename_nodes(nodes, provider_config.rename)
        if provider_config.dialer_proxy:
            nodes = set_dialer_proxy(nodes, str(provider_config.dialer_proxy))
        if provider_config.filters is not None:
            nodes = filter_nodes(nodes, provider_config.filters)
        return nodes

    def _fetch_content(self, config: ProviderConfig, remote_loader: RunRemoteLoader) -> bytes:
        provider_name = config.name
        if config.url:
            headers = {"User-Agent": config.user_agent} if config.user_agent else {}
            try:
                return remote_loader.fetch(config.url, headers=headers)
            except RemoteLoadError as exc:
                raise ProviderLoadError(f"Failed to fetch provider '{provider_name}': {friendly_error_reason(exc)}") from exc
        if not config.file:
            raise ProviderLoadError(f"Provider '{provider_name}' must define either 'url' or 'file'")
        config_dir = os.path.dirname(self.config_path)
        for absolute_path in (os.path.join(config_dir, config.file), os.path.join(config_dir, "provider", config.file)):
            if os.path.exists(absolute_path):
                try:
                    with open(absolute_path, "rb") as handle:
                        return handle.read()
                except OSError as exc:
                    raise ProviderLoadError(f"Failed to read provider '{provider_name}' ({type(exc).__name__})") from exc
        raise ProviderLoadError(f"File for provider '{provider_name}' not found: {config.file}")

    def _decode_content(self, content: bytes, config: ProviderConfig) -> str:
        secret_keys = [str(v) for v in (config.age_secret_key, self.global_age_secret_key) if v]
        if secret_keys and age.is_age_encrypted(content):
            try:
                content = age.decrypt_bytes(content, *secret_keys)
            except Exception as exc:
                raise ProviderLoadError(f"Failed to decrypt provider '{config.name}': {exc}") from exc
        try:
            return content.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise ProviderLoadError(f"Provider '{config.name}' is not valid UTF-8") from exc
