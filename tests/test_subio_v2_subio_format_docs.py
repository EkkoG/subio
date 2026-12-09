import re
from pathlib import Path

from subio_v2.adapters.subio.parser import SubioParser
from subio_v2.adapters.subio.schema import PUBLIC_PROTOCOLS

FORMAT_DOC_PATH = Path(__file__).parents[1] / "docs" / "subio_node_format.md"


def test_subio_format_document_examples_cover_every_public_protocol():
    examples = re.findall(
        r"<!-- subio-example:([^ ]+) -->\s*```toml\n(.*?)```\s*"
        r"<!-- /subio-example -->",
        FORMAT_DOC_PATH.read_text(encoding="utf-8"),
        re.DOTALL,
    )
    assert {name for name, _ in examples} == {
        protocol.value for protocol in PUBLIC_PROTOCOLS
    }

    parser = SubioParser(source_kind="local")
    for name, content in examples:
        result = parser.parse_result(content)
        assert result.issues == [], (name, result.issues)
        assert result.nodes, name
        assert {node.type.value for node in result.nodes} == {name}
