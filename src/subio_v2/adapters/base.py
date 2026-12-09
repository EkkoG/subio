from abc import ABC, abstractmethod
from collections import Counter, defaultdict, deque
from typing import Any

from subio_v2.adapters.catalog import normalize_format
from subio_v2.adapters.target import TargetValidationService
from subio_v2.core.nodes import Node
from subio_v2.core.results import ConversionIssue, EmissionResult, IssueSeverity, TargetCheckResult
from subio_v2.infrastructure.logging import compact_line_fields, format_count, logger, summarize_names

_SEVERITY_ORDER = {IssueSeverity.ERROR: 0, IssueSeverity.WARNING: 1, IssueSeverity.INFO: 2}
_SEVERITY_META = {
    IssueSeverity.ERROR: ("err", "error", "error"),
    IssueSeverity.WARNING: ("warn", "warning", "warning"),
    IssueSeverity.INFO: ("info", "dim", "info"),
}


class BaseEmitter(ABC):
    """Base class for checked, structured subscription emitters."""

    platform: str = ""

    def __init__(self):
        self.platform = normalize_format(self.platform)
        self._conversion = TargetValidationService(self.platform)
        self.target_context = self._conversion.target_context

    @abstractmethod
    def emit_result(self, nodes: list[Node]) -> EmissionResult[Any]:
        """Return content, actually emitted nodes, and structured issues."""

    def check_node(self, node: Node) -> TargetCheckResult:
        return self._conversion.check_node(node)

    def issue_for_node(
        self, node: Node, severity: IssueSeverity, message: str, *,
        field: str | None = None, suggestion: str | None = None, stage: str = "emit", code: str = "conversion",
    ) -> ConversionIssue:
        return self._conversion.issue_for_node(
            node, severity, message, field=field, suggestion=suggestion, stage=stage, code=code,
        )

    def encode_node(self, node: Node):
        return self._conversion.encode_node(node, context=self)

    def retain_dialer_indices(
        self, source: list[Node], candidates: list[Node],
    ) -> tuple[set[int], list[ConversionIssue]]:
        """Remove dependencies on rejected internal nodes; external names stay local to templates."""
        retained = set(range(len(candidates)))
        issues: list[ConversionIssue] = []
        if not self._conversion.common_policy.dialer_proxy:
            return retained, issues
        counts = Counter(n.name for n in candidates if isinstance(n.name, str))
        dependents: dict[str, list[int]] = defaultdict(list)
        for idx, node in enumerate(candidates):
            if isinstance(node.dialer_proxy, str) and node.dialer_proxy:
                dependents[node.dialer_proxy].append(idx)
        source_names = {n.name for n in source if isinstance(n.name, str)}
        missing = deque(sorted(source_names - counts.keys()))
        while missing:
            for idx in dependents.get(missing.popleft(), ()):
                if idx not in retained:
                    continue
                retained.remove(idx)
                node = candidates[idx]
                issues.append(self.issue_for_node(
                    node, IssueSeverity.ERROR, f"Dialer proxy '{node.dialer_proxy}' was not emitted",
                    field="dialer_proxy", code="conversion.missing-dialer-proxy",
                ))
                if isinstance(node.name, str):
                    counts[node.name] -= 1
                    if counts[node.name] == 0:
                        missing.append(node.name)
        return retained, issues

    @staticmethod
    def log_issues(issues: list[ConversionIssue]) -> None:
        if not issues:
            return

        def _detail(issue: ConversionIssue) -> str:
            return f"{issue.message} ({issue.suggestion})" if issue.suggestion else issue.message

        def _ruleset_loc(source: str | None, field_text: str | None, target: str | None) -> str:
            loc = f"Ruleset '{source}'" if source else "Ruleset"
            ctx = [p for p in (field_text, f"target '{target}'" if target else None) if p]
            return f"{loc} ({', '.join(ctx)})" if ctx else loc

        def _location(issue: ConversionIssue) -> str:
            if issue.code.startswith("ruleset."):
                return _ruleset_loc(issue.source, issue.field, issue.target)
            if issue.node:
                return f"Node '{issue.node}'"
            return f"Source '{issue.source}'" if issue.source else "Conversion"

        if not hasattr(logger, "tree_line"):
            for issue in issues:
                msg = f"{_location(issue)}: {_detail(issue)}"
                (logger.error if issue.severity == IssueSeverity.ERROR
                 else logger.warning if issue.severity == IssueSeverity.WARNING else logger.dim)(msg)
            return

        entries: list[tuple[IssueSeverity, str, str | None]] = []
        if getattr(logger, "is_verbose", False):
            for issue in sorted(issues, key=lambda i: _SEVERITY_ORDER[i.severity]):
                entries.append((issue.severity, f"{_location(issue)}: {_detail(issue)}", None))
        else:
            grouped: dict[tuple[Any, ...], list[ConversionIssue]] = {}
            for issue in issues:
                detail = _detail(issue)
                if issue.code.startswith("ruleset."):
                    key: tuple[Any, ...] = ("ruleset", issue.severity, issue.source, issue.target, detail)
                elif issue.node:
                    key = ("node", issue.severity, detail)
                else:
                    key = ("other", issue.severity, _location(issue), detail)
                grouped.setdefault(key, []).append(issue)

            for key, group in sorted(grouped.items(), key=lambda p: _SEVERITY_ORDER[p[1][0].severity]):
                first, detail, kind = group[0], _detail(group[0]), key[0]
                if kind == "node":
                    nodes = [i.node for i in group if i.node]
                    if len(group) == 1:
                        entries.append((first.severity, f"Node '{first.node}': {detail}", None))
                    else:
                        extra = f"({format_count(len(nodes), 'node')}: {summarize_names(nodes, limit=2)})"
                        entries.append((first.severity, detail, extra))
                elif kind == "ruleset":
                    loc = _ruleset_loc(first.source, compact_line_fields([i.field for i in group]), first.target)
                    entries.append((first.severity, f"{loc}: {detail}", f"(×{len(group)})" if len(group) > 1 else None))
                else:
                    entries.append((first.severity, f"{_location(first)}: {detail}", f"(×{len(group)})" if len(group) > 1 else None))

        total = len(entries)
        for idx, (severity, message, extra) in enumerate(entries):
            tag, tag_style, level = _SEVERITY_META[severity]
            logger.tree_line("╰─" if idx == total - 1 else "├─", tag, tag_style, message, extra=extra, level=level)
