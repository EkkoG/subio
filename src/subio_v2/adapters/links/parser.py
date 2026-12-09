import urllib.parse
from typing import Any

import subio_v2.protocols as protocol_registry
from subio_v2.adapters.links import codecs as links
from subio_v2.adapters.links.codecs._base import decode_base64_unpadded
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult
from subio_v2.core.validation import validate_node


def _decode_subscription_lines(content: str) -> list[str]:
    if "://" in content:
        return content.splitlines()
    compact = "".join(content.split())
    if not compact:
        return []
    try:
        decoded = decode_base64_unpadded(compact, validate=True).decode("utf-8")
    except Exception:  # noqa: BLE001
        return content.splitlines()
    return decoded.splitlines() if "://" in decoded else content.splitlines()


class V2RayNParser:
    def parse_result(self, content: Any) -> ParseResult:
        if not isinstance(content, str):
            raise ValueError("Invalid content type for V2RayNParser")  # noqa: TRY004

        lines = _decode_subscription_lines(content)

        nodes: list[Node] = []
        issues: list[ConversionIssue] = []
        for index, raw_line in enumerate(lines):
            line = raw_line.strip()
            if not line:
                continue
            node = links.parse_url(line)
            if node is not None:
                errors = validate_node(
                    node, definition=protocol_registry.get_definition(node.type)
                )
                if not errors:
                    node.source_context = DialectContext("v2rayn", "text")
                    nodes.append(node)
                    continue
                issues.extend(
                    ConversionIssue(
                        severity=IssueSeverity.ERROR,
                        node=node.name,
                        protocol=node.type.value,
                        source=None,
                        target=None,
                        field=f"lines[{index}].{error.field}",
                        message=error.message,
                        stage="parse",
                        code="parse.link",
                    )
                    for error in errors
                )
                continue
            scheme = line.partition("://")[0] or None
            fragment = line.partition("#")[2]
            issues.append(
                ConversionIssue(
                    severity=IssueSeverity.ERROR,
                    node=urllib.parse.unquote(fragment) if fragment else None,
                    protocol=scheme,
                    source=None,
                    target=None,
                    field=f"lines[{index}]",
                    message="Failed to parse v2rayN subscription link",
                    stage="parse",
                    code="parse.link",
                )
            )
        return ParseResult(nodes=nodes, issues=issues)
