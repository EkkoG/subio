from subio_v2.adapters.catalog import common_policy_for_format, get_target, normalize_format
from subio_v2.adapters.checks import extension_semantic_fields
from subio_v2.core.nodes import Node, SourcePassthroughNode
from subio_v2.core.results import (
    ConversionIssue,
    IssueSeverity,
    TargetCheckResult,
    TargetEncodingResult,
)
from subio_v2.core.validation import validate_node
from subio_v2.protocols import get_definition


class TargetValidationService:
    def __init__(self, platform: str):
        self.platform = normalize_format(platform)
        self.target = get_target(self.platform)
        self.common_policy = common_policy_for_format(self.platform)
        if self.target is None:
            raise ValueError(f"Unknown platform: {platform}")
        self.target_context = self.target.context

    def _binding(self, node: Node):
        return self.target.source_passthrough if isinstance(node, SourcePassthroughNode) else self.target.codecs.get(node.type)

    def check_node(self, node: Node) -> TargetCheckResult:
        result = TargetCheckResult(supported=True)
        for error in validate_node(node, definition=get_definition(node.type)):
            result.add_error(error.message, field=error.field)
        binding = self._binding(node)
        if result.has_errors():
            result.warnings.extend((binding.precheck if binding is not None else self.target.precheck)(node))
            return result
        if binding is None:
            result.warnings.extend(self.target.precheck(node))
            if result.has_errors():
                result.supported = False
                return result
            supported = ", ".join(sorted(p.value for p in self.target.codecs))
            result.add_error(
                f"Protocol '{node.type.value}' is not supported by {self.platform}",
                field="type", suggestion=f"Use a supported protocol: {supported}",
            )
            return result
        for issue in binding.check(node):
            result.warnings.append(issue)
            if issue.severity == IssueSeverity.ERROR:
                result.supported = False
        return result

    def encode_node(self, node: Node, *, context: object = None) -> TargetEncodingResult[object]:
        selected, issues = self.select([node])
        if not selected:
            return TargetEncodingResult(content=None, supported_node=None, issues=issues)
        try:
            content = self._binding(node).encode(node, context)
        except Exception as exc:
            issues.append(self.issue_for_node(
                node, IssueSeverity.ERROR, str(exc),
                field=getattr(exc, "field", None), code=getattr(exc, "code", "conversion"), stage="emit",
            ))
            return TargetEncodingResult(content=None, supported_node=None, issues=issues)
        return TargetEncodingResult(content=content, supported_node=node, issues=issues)

    def issue_for_node(
        self, node: Node, severity: IssueSeverity, message: str, *,
        field: str | None = None, suggestion: str | None = None, stage: str = "emit", code: str = "conversion",
    ) -> ConversionIssue:
        return ConversionIssue(
            severity=severity,
            node=node.name,
            protocol=node.original_type if isinstance(node, SourcePassthroughNode) else node.type.value,
            source=node.source_provider,
            target=self.platform,
            field=field,
            message=message,
            suggestion=suggestion,
            stage=stage,
            code=code,
        )

    def _emit_check_warnings(self, node: Node, result: TargetCheckResult, issues: list[ConversionIssue]) -> None:
        issues.extend(
            self.issue_for_node(
                node, w.severity, w.message, field=w.field, suggestion=w.suggestion, stage="capability", code=w.code,
            )
            for w in result.warnings
        )

    def _record_dropped(
        self, node: Node, fields: list[str] | tuple[str, ...], issue_field: str, issues: list[ConversionIssue], *, prefix: str = "",
    ) -> None:
        if not fields:
            return
        noun = "field" if len(fields) == 1 else "fields"
        label = f"{prefix} {noun}" if prefix else noun
        issues.append(self.issue_for_node(
            node, IssueSeverity.WARNING, f"Dropped unsupported {label}: {', '.join(fields)}",
            field=issue_field, stage="conversion", code="conversion.unconsumed-source-field",
        ))

    def select(self, nodes: list[Node]) -> tuple[list[Node], list[ConversionIssue]]:
        supported_nodes: list[Node] = []
        issues: list[ConversionIssue] = []

        for node in nodes:
            if isinstance(node, SourcePassthroughNode):
                source_dialect = node.source_context.dialect if node.source_context else None
                if source_dialect == self.target_context.dialect:
                    result = self.check_node(node)
                    self._emit_check_warnings(node, result, issues)
                    if result.supported:
                        supported_nodes.append(node)
                else:
                    issues.append(self.issue_for_node(
                        node, IssueSeverity.WARNING,
                        f"Source-bound proxy record was ignored: type '{node.original_type}', "
                        f"source dialect '{source_dialect or 'unknown'}', target '{self.target_context.dialect}'",
                        field="type", stage="conversion", code="conversion.ignored-source-passthrough",
                    ))
                continue

            result = self.check_node(node)
            self._emit_check_warnings(node, result, issues)
            if result.supported:
                supported_nodes.append(node)
            elif not result.has_errors():
                issues.append(self.issue_for_node(
                    node, IssueSeverity.ERROR, f"Unsupported node for {self.platform}", field="type", stage="capability",
                ))

            for source_dialect, extension in node.source_extensions.items():
                if source_dialect != self.target_context.dialect:
                    self._record_dropped(node, extension_semantic_fields(extension), f"source_extensions.{source_dialect}", issues)

            if node.source_context is not None and node.source_context.dialect != self.target_context.dialect:
                sd = node.source_context.dialect
                if (smux := getattr(node, "smux", None)) is not None and smux.extra:
                    self._record_dropped(node, sorted(smux.extra), f"smux.extra.{sd}", issues, prefix="SMUX")
                if node.extra:
                    self._record_dropped(node, sorted(node.extra), f"extra.{sd}", issues)
                if (transport := getattr(node, "transport", None)) is not None and getattr(transport, "extra", None):
                    self._record_dropped(
                        node,
                        sorted(f"transport.{blk}.{k}" for blk, vals in transport.extra.items() for k in vals),
                        f"transport.extra.{sd}", issues,
                    )

        return supported_nodes, issues
