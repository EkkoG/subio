import copy
from collections.abc import Mapping
from typing import Any, Dict

import yaml
from yaml.events import AliasEvent

import subio_v2.adapters.clash_family.codecs as clash_registry
from subio_v2.adapters.catalog import normalize_format
from subio_v2.adapters.clash_family.dialect import pre_descriptor_normalize
from subio_v2.adapters.clash_family.errors import ClashParseError
from subio_v2.adapters.source_credentials import restrict_source_credentials
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import SourcePassthroughNode
from subio_v2.core.parameters import ParameterValue, bind_document_parameters
from subio_v2.core.records import NodeRecord
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult


class _NoAliasSafeLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(AliasEvent):
            raise yaml.composer.ComposerError(
                None, None, "YAML aliases are not allowed", self.peek_event().start_mark
            )
        return super().compose_node(parent, index)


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
        return self.parse_document(
            self.decode_source(content, allow_aliases=self.source_kind == "local")
        )

    @staticmethod
    def decode_source(content: Any, *, allow_aliases: bool = True) -> Any:
        if isinstance(content, str):
            try:
                if allow_aliases:
                    return yaml.safe_load(content)
                return yaml.load(content, Loader=_NoAliasSafeLoader)
            except Exception as e:
                # YAML constructors also raise built-in errors that can expose input values.
                mark = getattr(e, "problem_mark", None)
                location = (
                    f"; line={mark.line + 1}; column={mark.column + 1}" if mark else ""
                )
                raise ValueError(
                    f"YAML parse error ({type(e).__name__}){location}"
                ) from None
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
            if node:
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
                name=data.get("name", "Unknown"),
                record=NodeRecord(
                    opaque_type=str(node_type), opaque_raw=copy.deepcopy(data)
                ),
                server=data.get("server"),
                port=data.get("port"),
                udp=data.get("udp", True),
                ip_version=data.get("ip-version"),
                tfo=data.get("tfo", False),
                mptcp=data.get("mptcp", False),
                dialer_proxy=data.get("dialer-proxy"),
                users=data.get("users"),
                interface_name=data.get("interface-name"),
                routing_mark=data.get("routing-mark"),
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
