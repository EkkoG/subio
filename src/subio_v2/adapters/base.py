from abc import ABC, abstractmethod
from collections import Counter, defaultdict, deque
from typing import Any

from subio_v2.adapters.catalog import normalize_format
from subio_v2.adapters.target import TargetValidationService
from subio_v2.core.nodes import Node
from subio_v2.core.results import (
    ConversionIssue,
    EmissionResult,
    IssueSeverity,
    TargetCheckResult,
)
from subio_v2.infrastructure.logging import (
    compact_line_fields,
    format_count,
    logger,
    summarize_names,
)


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
        self,
        node: Node,
        severity: IssueSeverity,
        message: str,
        *,
        field: str | None = None,
        suggestion: str | None = None,
        stage: str = "emit",
        code: str = "conversion",
    ) -> ConversionIssue:
        return self._conversion.issue_for_node(
            node,
            severity,
            message,
            field=field,
            suggestion=suggestion,
            stage=stage,
            code=code,
        )

    def encode_node(self, node: Node):
        return self._conversion.encode_node(node, context=self)

    def retain_dialer_indices(
        self, source: list[Node], candidates: list[Node]
    ) -> tuple[set[int], list[ConversionIssue]]:
        """Remove dependencies on rejected internal nodes; external names stay local to templates."""
        retained = set(range(len(candidates)))
        issues: list[ConversionIssue] = []
        if not self._conversion.common_policy.dialer_proxy:
            return retained, issues
        counts = Counter(node.name for node in candidates if isinstance(node.name, str))
        dependents: dict[str, list[int]] = defaultdict(list)
        for index, node in enumerate(candidates):
            if isinstance(node.dialer_proxy, str) and node.dialer_proxy:
                dependents[node.dialer_proxy].append(index)
        # Rejected source nodes can still contain malformed fields from a parser.
        source_names = {node.name for node in source if isinstance(node.name, str)}
        missing = deque(sorted(source_names - counts.keys()))
        while missing:
            for index in dependents.get(missing.popleft(), ()):
                if index not in retained:
                    continue
                retained.remove(index)
                node = candidates[index]
                issues.append(
                    self.issue_for_node(
                        node,
                        IssueSeverity.ERROR,
                        f"Dialer proxy '{node.dialer_proxy}' was not emitted",
                        field="dialer_proxy",
                        code="conversion.missing-dialer-proxy",
                    )
                )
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
            if issue.suggestion:
                return f"{issue.message} ({issue.suggestion})"
            return issue.message

        def _location(issue: ConversionIssue) -> str:
            if issue.code.startswith("ruleset."):
                location = f"Ruleset '{issue.source}'" if issue.source else "Ruleset"
                context = []
                if issue.field:
                    context.append(issue.field)
                if issue.target:
                    context.append(f"target '{issue.target}'")
                if context:
                    location += f" ({', '.join(context)})"
                return location
            if issue.node:
                return f"Node '{issue.node}'"
            if issue.source:
                return f"Source '{issue.source}'"
            return "Conversion"

        if not hasattr(logger, "tree_line"):
            for issue in issues:
                message = f"{_location(issue)}: {_detail(issue)}"
                if issue.severity == IssueSeverity.ERROR:
                    logger.error(message)
                elif issue.severity == IssueSeverity.WARNING:
                    logger.warning(message)
                else:
                    logger.dim(message)
            return

        severity_order = {
            IssueSeverity.ERROR: 0,
            IssueSeverity.WARNING: 1,
            IssueSeverity.INFO: 2,
        }
        entries: list[tuple[IssueSeverity, str, str | None]] = []
        if getattr(logger, "is_verbose", False):
            ordered = sorted(issues, key=lambda item: severity_order[item.severity])
            for issue in ordered:
                entries.append(
                    (issue.severity, f"{_location(issue)}: {_detail(issue)}", None)
                )
        else:
            grouped: dict[tuple[Any, ...], list[ConversionIssue]] = {}
            for issue in issues:
                detail = _detail(issue)
                if issue.code.startswith("ruleset."):
                    key: tuple[Any, ...] = (
                        "ruleset",
                        issue.severity,
                        issue.source,
                        issue.target,
                        detail,
                    )
                elif issue.node:
                    key = ("node", issue.severity, detail)
                else:
                    key = ("other", issue.severity, _location(issue), detail)
                grouped.setdefault(key, []).append(issue)

            ordered_groups = sorted(
                grouped.items(),
                key=lambda pair: severity_order[pair[1][0].severity],
            )
            for key, group in ordered_groups:
                first = group[0]
                detail = _detail(first)
                kind = key[0]
                if kind == "node":
                    nodes = [item.node for item in group if item.node]
                    if len(group) == 1:
                        entries.append(
                            (first.severity, f"Node '{first.node}': {detail}", None)
                        )
                    else:
                        preview = summarize_names(nodes, limit=2)
                        extra = f"({format_count(len(nodes), 'node')}: {preview})"
                        entries.append((first.severity, detail, extra))
                elif kind == "ruleset":
                    location = (
                        f"Ruleset '{first.source}'" if first.source else "Ruleset"
                    )
                    context = []
                    compacted = compact_line_fields([item.field for item in group])
                    if compacted:
                        context.append(compacted)
                    if first.target:
                        context.append(f"target '{first.target}'")
                    if context:
                        location += f" ({', '.join(context)})"
                    extra = f"(×{len(group)})" if len(group) > 1 else None
                    entries.append((first.severity, f"{location}: {detail}", extra))
                else:
                    extra = f"(×{len(group)})" if len(group) > 1 else None
                    entries.append(
                        (first.severity, f"{_location(first)}: {detail}", extra)
                    )

        total = len(entries)
        for idx, (severity, message, extra) in enumerate(entries):
            branch = "╰─" if idx == total - 1 else "├─"
            if severity == IssueSeverity.ERROR:
                tag, tag_style, level = "err", "error", "error"
            elif severity == IssueSeverity.WARNING:
                tag, tag_style, level = "warn", "warning", "warning"
            else:
                tag, tag_style, level = "info", "dim", "info"
            logger.tree_line(branch, tag, tag_style, message, extra=extra, level=level)
