"""Render artifact templates with data-only ruleset callables."""

import os
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import CodeType, MappingProxyType
from typing import Any, Dict, Optional

import jinja2
import yaml
from jinja2.loaders import split_template_path

from subio_v2.adapters.catalog import get_representation
from subio_v2.adapters.representation import FormatRepresentation
from subio_v2.core.errors import TemplateRenderError
from subio_v2.core.nodes import Node
from subio_v2.core.parameters import MissingParameterError
from subio_v2.core.results import ConversionIssue, EmissionFragments
from subio_v2.rules.runtime import RuleIssueCollector, RuleSetStore
from subio_v2.workflow.filters import all_filters
from subio_v2.workflow.selectors import SelectorEngine


@dataclass(frozen=True)
class TemplateNodeSummary:
    """The non-sensitive node fields needed for template composition."""

    name: str
    protocol: str
    source_provider: str | None
    original_name: str | None
    dialer_proxy: str | None


@dataclass(frozen=True)
class TemplateNodeSet:
    """Read-only node view backed by the target emitter's successful output."""

    _rendered: str
    _summaries: tuple[TemplateNodeSummary, ...]
    _representation: FormatRepresentation
    _fragments: EmissionFragments
    _selector_engine: SelectorEngine

    def render(self) -> str:
        return self._rendered

    def outbounds(self) -> str:
        return self._representation.fragment(self._rendered, "outbounds")

    def endpoints(self) -> str:
        return self._representation.fragment(self._rendered, "endpoints")

    def _selected(self, selector: str | None = None, **filters: Any) -> list[TemplateNodeSummary]:
        return self._selector_engine.select(self._summaries, selector, **filters)

    def names(
        self,
        selector: str | None = None,
        *,
        prepend: Sequence[str] | None = None,
        fallback: Sequence[str] | None = None,
        **filters: Any,
    ) -> list[str]:
        names = [summary.name for summary in self._selected(selector, **filters)]
        if not names and fallback is not None:
            return list(fallback)
        return [*prepend, *names] if prepend else names

    def count(self, selector: str | None = None, **filters: Any) -> int:
        return len(self._selected(selector, **filters))

    def exists(self, selector: str | None = None, **filters: Any) -> bool:
        return bool(self._selected(selector, **filters))

    def legacy_names(self) -> list[str] | str:
        return self._representation.legacy_names(self.names())


def build_template_context(
    *,
    platform: str,
    rendered: str,
    nodes: Sequence[Node],
    fragments: EmissionFragments,
    selector_engine: SelectorEngine,
) -> dict[str, Any]:
    """Build legacy variables and the new node API in one place."""

    summaries = tuple(
        TemplateNodeSummary(
            name=node.name,
            protocol=node.type.value,
            source_provider=node.source_provider,
            original_name=node.original_name,
            dialer_proxy=node.dialer_proxy,
        )
        for node in nodes
    )
    node_set = TemplateNodeSet(
        rendered, summaries, get_representation(platform), fragments, selector_engine
    )
    context: dict[str, Any] = {
        "nodes": node_set,
        "proxies": rendered,
        "proxies_names": node_set.legacy_names(),
    }
    if fragments.subscription is not None:
        context["subscription"] = fragments.subscription
    if fragments.plain_list is not None:
        context["list"] = fragments.plain_list
    return context


@dataclass(frozen=True)
class TemplateRenderResult:
    content: str
    issues: tuple[ConversionIssue, ...] = ()


class _TemplateParameters(dict):
    def __missing__(self, key):
        raise MissingParameterError("Missing rendering parameter")


def _plain_data(value):
    if isinstance(value, Mapping):
        return {key: _plain_data(item) for key, item in value.items()}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_plain_data(item) for item in value]
    return value


def _template_name(name: str) -> str:
    return "/".join(split_template_path(name))


def resolve_template_dir(config_path: str) -> tuple[str, bool]:
    """Return (template_dir, is_fallback_root) for a config path."""
    config_dir = os.path.dirname(os.path.abspath(config_path))
    template_dir = os.path.join(config_dir, "template")
    if os.path.isdir(template_dir):
        return template_dir, False
    return config_dir, True


class _CapturedTemplateLoader(jinja2.BaseLoader):
    def __init__(self, sources, compiled):
        self._sources = sources
        self._compiled = compiled

    def get_source(self, environment, template):
        template = _template_name(template)
        if template not in self._sources:
            raise jinja2.TemplateNotFound(template)
        source = self._sources[template]
        if source is None:
            # Existing-but-broken entries must not be swallowed by ignore missing.
            raise jinja2.TemplateError("Prepared template source is unavailable")
        return source, None, None

    def load(self, environment, name, globals=None):
        name = _template_name(name)
        code = self._compiled.get(name)
        if code is not None:
            return environment.template_class.from_code(environment, code, globals or {})
        return super().load(environment, name, globals)


_MAX_CAPTURED_TEMPLATES = 512
_MAX_CAPTURED_TEMPLATE_BYTES = 16 * 1024 * 1024
_FALLBACK_EXCLUDED_DIRS = frozenset({"dist", "provider", "snippet", "vendor", "__pycache__"})


def _is_excluded_fallback_template(name: str, excluded_names: frozenset[str]) -> bool:
    parts = name.split("/")
    if any(part.startswith(".") for part in parts):
        return True
    if len(parts) > 1 and parts[0] in _FALLBACK_EXCLUDED_DIRS:
        return True
    return name in excluded_names


@dataclass(frozen=True)
class PreparedTemplates:
    _sources: Mapping[str, str | None] = field(repr=False)
    _compiled: Mapping[str, CodeType] = field(repr=False)
    failed_roots: frozenset[str]

    @classmethod
    def capture(
        cls,
        template_dir: str,
        roots: set[str],
        *,
        fallback_root: bool = False,
        excluded_names: frozenset[str] = frozenset(),
    ) -> "PreparedTemplates":
        effective_dir = template_dir or "."
        renderer = TemplateRenderer(effective_dir)
        loader = renderer.env.loader
        sources: dict[str, str | None] = {}
        compiled: dict[str, CodeType] = {}
        failed_roots = set()
        root_names = {}
        for name in roots:
            try:
                root_names[name] = _template_name(name)
            except jinja2.TemplateNotFound:
                failed_roots.add(name)
        explicit_roots = set(root_names.values())
        # FileSystemLoader deliberately does not traverse directory symlinks.
        discovered = {
            _template_name(name)
            for name in loader.list_templates()
            if not fallback_root
            or _template_name(name) in explicit_roots
            or not _is_excluded_fallback_template(_template_name(name), excluded_names)
        }
        names = sorted(discovered | explicit_roots)
        if len(names) > _MAX_CAPTURED_TEMPLATES:
            raise TemplateRenderError("Template directory exceeds maximum template count")
        total_bytes = 0
        for name in names:
            try:
                source = loader.get_source(renderer.env, name)[0]
            except jinja2.TemplateNotFound:
                if name in discovered:
                    sources[name] = None
            except Exception:
                sources[name] = None
            else:
                total_bytes += len(source.encode("utf-8"))
                if total_bytes > _MAX_CAPTURED_TEMPLATE_BYTES:
                    raise TemplateRenderError("Captured templates exceed size limit")
                sources[name] = source
        for name in sorted(explicit_roots):
            try:
                compiled[name] = renderer.env.compile(sources[name], name=name)
            except Exception:
                failed_roots.update(root for root in roots if root_names.get(root) == name)
        return cls(
            MappingProxyType(sources), MappingProxyType(compiled),
            frozenset(failed_roots),
        )

    def renderer(self) -> "TemplateRenderer":
        # Each request owns Jinja caches/modules and globals; only source/code is shared.
        return TemplateRenderer(loader=_CapturedTemplateLoader(self._sources, self._compiled))


class TemplateRenderer:
    def __init__(self, template_dir: str = "", *, loader: jinja2.BaseLoader | None = None):
        def finalize_unicode(value):
            """Finalize function to preserve Unicode characters in output"""
            if value is None:
                return ""
            # For lists, convert to YAML format with allow_unicode=True.
            # Use width=float('inf') so flow-style sequences stay on one line; otherwise
            # PyYAML wraps and continuation lines break YAML (flow sequence must be
            # sufficiently indented or end with ]).
            if isinstance(value, list):
                return yaml.safe_dump(
                    _plain_data(value),
                    allow_unicode=True,
                    sort_keys=False,
                    default_flow_style=True,
                    width=float("inf"),
                ).strip()
            return str(value)

        self.env = jinja2.Environment(
            loader=loader if loader is not None else jinja2.FileSystemLoader(template_dir),
            undefined=jinja2.StrictUndefined,
            finalize=finalize_unicode,
        )
        self._register_base_filters()
        self._register_globals()

    def _register_base_filters(self):
        def to_yaml_filter(value):
            return yaml.safe_dump(_plain_data(value), allow_unicode=True, sort_keys=False).strip()

        self.env.filters["to_yaml"] = to_yaml_filter
        builtin_tojson = self.env.filters["tojson"]

        @jinja2.pass_eval_context
        def to_json_filter(eval_context, value, indent=None):
            return builtin_tojson(eval_context, _plain_data(value), indent)

        self.env.filters["tojson"] = to_json_filter

    def _register_globals(self):
        self.env.globals["filter"] = all_filters

    def render(
        self,
        template_name: str,
        context: Dict[str, Any],
        artifact_type: str = None,
        rulesets: Optional[RuleSetStore] = None,
    ) -> str:
        return self.render_result(
            template_name,
            context,
            artifact_type=artifact_type,
            rulesets=rulesets,
        ).content

    def render_result(
        self,
        template_name: str,
        context: Dict[str, Any],
        artifact_type: str = None,
        rulesets: Optional[RuleSetStore] = None,
    ) -> TemplateRenderResult:
        """
        渲染模板

        Args:
            template_name: 模板文件名
            context: 模板上下文变量
            artifact_type: 目标平台类型
            rulesets: RuleSetStore 对象

        Returns:
            渲染后的字符串
        """
        try:
            platform = artifact_type or "mihomo"
            render_context = dict(context)
            if isinstance(render_context.get("params"), Mapping):
                # Missing request fields are input errors, including before Jinja filters.
                render_context["params"] = MappingProxyType(
                    _TemplateParameters(render_context["params"])
                )
            collector = RuleIssueCollector()
            if rulesets:
                callables = rulesets.get_callables(platform, collector)
                conflicts = sorted(
                    set(callables) & (set(render_context) | set(self.env.globals))
                )
                if conflicts:
                    raise ValueError(
                        "Ruleset callable name conflicts with template context/global: "
                        + ", ".join(conflicts)
                    )
                render_context.update(callables)

            template = self.env.get_template(template_name)
            return TemplateRenderResult(
                content=template.render(**render_context),
                issues=tuple(collector.issues),
            )

        except TemplateRenderError:
            raise
        except Exception as e:
            raise TemplateRenderError(
                f"Error rendering template '{template_name}': {e}"
            ) from e
