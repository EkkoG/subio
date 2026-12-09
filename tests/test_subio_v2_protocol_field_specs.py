from dataclasses import dataclass, fields

import subio_v2.adapters.clash_family.codecs as clash_registry
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field
from subio_v2.core.nodes import BaseNode, Protocol


@dataclass
class SpecNode(BaseNode):
    canonical: str = ""
    always: str = ""
    truthy: str | None = None
    not_none: int | None = None


class SpecCodec(StructuredClashProtocolCodec):
    protocol = Protocol.HTTP
    clash_type = "spec"
    node_class = SpecNode
    fields = (
        scalar_field("canonical", aliases=("legacy",), emit_policy=EmitPolicy.ALWAYS),
        scalar_field("always", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("truthy", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("not-none", "not_none", emit_policy=EmitPolicy.NOT_NONE),
    )


def test_field_spec_derives_alias_handling_extra_and_emit_policies():
    codec = SpecCodec()
    node = codec.parse_clash(
        {
            "name": "spec",
            "type": "spec",
            "server": "example.com",
            "port": 443,
            "legacy": "from-alias",
            "always": "",
            "truthy": "",
            "not-none": 0,
            "future-field": False,
        }
    )

    assert node.canonical == "from-alias"
    assert node.extra == {"future-field": False}

    emitted = codec.emit_clash(node)
    assert emitted["canonical"] == "from-alias"
    assert "legacy" not in emitted
    assert emitted["always"] == ""
    assert "truthy" not in emitted
    assert emitted["not-none"] == 0
    assert emitted["future-field"] is False


def test_structured_codec_specs_reference_real_unique_node_fields():
    for codec in clash_registry.all():
        if not isinstance(codec, StructuredClashProtocolCodec):
            continue
        node_fields = {item.name for item in fields(codec.node_class)}
        consumed: set[str] = set()
        for field_spec in codec.fields:
            assert field_spec.node_attrs <= node_fields
            assert not consumed.intersection(field_spec.consumed_keys)
            consumed.update(field_spec.consumed_keys)
        assert codec.consumed_keys == frozenset(consumed)
