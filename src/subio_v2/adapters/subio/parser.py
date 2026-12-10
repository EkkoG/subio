from collections.abc import Mapping
from typing import Any

from subio_v2.adapters.subio.codec import SubioNodeCodec
from subio_v2.adapters.source_credentials import restrict_source_credentials
from subio_v2.core.parameters import ParameterValue, bind_document_parameters
from subio_v2.core.results import ParseResult
from subio_v2.infrastructure.files import decode_structured_document


class SubioParser:
    """
    Subio 格式解析器

    支持的格式（按优先级）：
    1. TOML
    2. JSON
    3. JSON5 (支持注释、尾逗号等)
    4. YAML
    """

    def __init__(self, *, parameters: Mapping[str, ParameterValue] | None = None,
                 source_kind: str = "unknown"):
        self.node_codec = SubioNodeCodec()
        self.parameters = dict(parameters) if parameters is not None else None
        self.source_kind = source_kind

    def parse_result(self, content: Any) -> ParseResult:
        return self.parse_document(self.decode_source(content))

    @staticmethod
    def decode_source(content: Any) -> tuple[Any, str]:
        if not isinstance(content, str):
            raise ValueError("Invalid content type for SubioParser")
        try:
            return decode_structured_document(content)
        except ValueError as exc:
            raise ValueError(f"Error parsing subio provider: {exc}") from None

    def parse_document(self, document: tuple[Any, str]) -> ParseResult:
        data, source_format = document
        if self.parameters is not None:
            data = bind_document_parameters(data, "nodes", self.parameters)

        if (
            isinstance(data, dict)
            and "proxies" in data
            and ("version" in data or "nodes" in data)
        ):
            return restrict_source_credentials(
                self.node_codec.decode_document(data, source_format or "unknown"), self.source_kind)
        if isinstance(data, dict) and "proxies" in data:
            return self.node_codec.fatal_result(
                "parse.subio.legacy-format-removed",
                "Legacy SubIO 'proxies' syntax is no longer supported",
                field="proxies",
            )
        return restrict_source_credentials(
            self.node_codec.decode_document(data, source_format or "unknown"), self.source_kind)
