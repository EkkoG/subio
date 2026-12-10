import copy
from collections.abc import Mapping
from typing import Any, Dict

from pydantic import ValidationError
import yaml

import subio_v2.adapters.clash_family.codecs as clash_registry
from subio_v2.adapters.catalog import normalize_format
from subio_v2.adapters.clash_family.dialect import pre_descriptor_normalize
from subio_v2.adapters.clash_family.errors import ClashParseError
from subio_v2.adapters.clash_family.fields import PASSTHROUGH_BASE_FIELDS
from subio_v2.adapters.source_credentials import restrict_source_credentials
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import SourcePassthroughNode
from subio_v2.core.parameters import ParameterValue, bind_document_parameters
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult


class ClashParser:
    def __init__(
        self,
        context: DialectContext | None = None,
        *,
        parameters: Mapping[str, ParameterValue] | None = None,
        source_kind: str = "unknown",
    ):
        context = context or DialectContext("mihomo", "yaml")
        self.context = DialectContext(normalize_format(context.dialect), context.format)
        self.parameters = dict(parameters) if parameters is not None else None
        self.source_kind = source_kind

    def parse_result(self, content: Any) -> ParseResult:
        return self.parse_document(self.decode_source(content))

    @staticmethod
    def decode_source(content: Any) -> Any:
        if isinstance(content, str):
            try:
                return yaml.safe_load(content)
            except Exception as e:
                mark = getattr(e, "problem_mark", None)
                location = f"; line={mark.line + 1}; column={mark.column + 1}" if mark else ""
                raise ValueError(f"YAML parse error ({type(e).__name__}){location}") from None
        elif isinstance(content, dict):
            return content
        else:
            raise ValueError("Invalid content type for ClashParser")

    def parse_document(self, data: Any) -> ParseResult:
        if self.parameters is not None:
            data = bind_document_parameters(data, "proxies", self.parameters)
        if not isinstance(data, dict):
            raise ValueError(
                f"Invalid Clash config format: Expected dict, got {type(data)}"
            )

        proxies = data.get("proxies")
        if proxies is None:
            raise ValueError("Clash config missing 'proxies' key")
        if not isinstance(proxies, list):
            raise ValueError("'proxies' is not a list")

        nodes = []
        issues: list[ConversionIssue] = []
        for index, proxy in enumerate(proxies):
            if not isinstance(proxy, dict):
                issues.append(
                    ConversionIssue(
                        severity=IssueSeverity.ERROR,
                        node=None,
                        protocol=None,
                        source=None,
                        target=None,
                        field=f"proxies[{index}]",
                        message="Clash proxy entry must be an object",
                        stage="parse",
                        code="parse.invalid-entry",
                    )
                )
                continue
            try:
                node = self._parse_node(proxy)
            except ValidationError as exc:
                first = exc.errors()[0]
                loc = ".".join(str(part) for part in first.get("loc", ()))
                issues.append(
                    ConversionIssue(
                        severity=IssueSeverity.ERROR,
                        node=proxy.get("name") if isinstance(proxy.get("name"), str) else None,
                        protocol=proxy.get("type") if isinstance(proxy.get("type"), str) else None,
                        source=None,
                        target=None,
                        field=loc or f"proxies[{index}]",
                        message=first["msg"],
                        stage="parse",
                        code="parse.node",
                    )
                )
                continue
            except Exception as exc:
                issues.append(
                    ConversionIssue(
                        severity=IssueSeverity.ERROR,
                        node=proxy.get("name") if isinstance(proxy.get("name"), str) else None,
                        protocol=proxy.get("type") if isinstance(proxy.get("type"), str) else None,
                        source=None,
                        target=None,
                        field=f"proxies[{index}]",
                        message=(str(exc) if isinstance(exc, ClashParseError) else
                                 f"Failed to parse Clash proxy ({type(exc).__name__})"),
                        stage="parse",
                        code="parse.node",
                    )
                )
                continue
            nodes.append(node)
        return restrict_source_credentials(ParseResult(nodes=nodes, issues=issues), self.source_kind)

    def _parse_node(self, data: Dict[str, Any]):
        name = data.get("name", "Unknown")
        if not isinstance(name, str) or not name.strip():
            raise ClashParseError("Proxy name must be a non-empty string")
        node_type = data.get("type")
        if not isinstance(node_type, str) or not node_type.strip():
            raise ClashParseError("Proxy type must be a non-empty string")

        desc = clash_registry.by_clash_type(str(node_type))
        if not desc:
            node = SourcePassthroughNode(
                name=name,
                original_type=str(node_type),
                raw=copy.deepcopy(data),
                **{attr: data.get(key, default) for attr, key, default in PASSTHROUGH_BASE_FIELDS},
            )
            node.source_context = self.context
            return node
        if not desc.supports_dialect(self.context.dialect):
            raise ClashParseError(
                f"Known proxy type '{desc.clash_type}' is not supported by "
                f"the {self.context.dialect} input dialect"
            )
        normalized = pre_descriptor_normalize(data, self.context)
        return desc.parse_clash(normalized, self.context)


class StashParser(ClashParser):
    """Stash YAML parser using the shared Clash-family document path."""

    def __init__(self, *, source_kind: str = "unknown"):
        super().__init__(DialectContext("stash", "yaml"), source_kind=source_kind)
