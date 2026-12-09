from abc import ABC, abstractmethod
from collections import Counter, defaultdict, deque
from typing import Any

from subio_v2.adapters.catalog import normalize_format
from subio_v2.adapters.target import TargetValidationService
from subio_v2.core.nodes import Node
from subio_v2.core.results import ConversionIssue, EmissionResult, IssueSeverity, TargetCheckResult
from subio_v2.infrastructure.logging import logger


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
        for issue in issues:
            if issue.code.startswith("ruleset."):
                ctx = ", ".join(p for p in (issue.field, f"target '{issue.target}'" if issue.target else None) if p)
                loc = f"Ruleset '{issue.source}'" if issue.source else "Ruleset"
                location = f"{loc} ({ctx})" if ctx else loc
            elif issue.node:
                location = f"Node '{issue.node}'"
            else:
                location = f"Source '{issue.source}'" if issue.source else "Conversion"
            detail = f"{issue.message} ({issue.suggestion})" if issue.suggestion else issue.message
            msg = f"{location}: {detail}"
            if issue.severity == IssueSeverity.ERROR:
                logger.error(msg)
            elif issue.severity == IssueSeverity.WARNING:
                logger.warning(msg)
            else:
                logger.debug(msg)
