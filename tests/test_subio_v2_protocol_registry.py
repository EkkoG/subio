from dataclasses import fields
from typing import get_type_hints

import pytest

import subio_v2.adapters.clash_family.codecs as clash_registry
import subio_v2.protocols as registry
from subio_v2.core.nodes import BaseNode, Protocol, SSHNode, ShadowsocksNode
from subio_v2.core.validation import validate_node
from subio_v2.protocols.spec import (
    TERMINAL_NATIVE_COMMON_EXCLUDED_FIELDS,
    TERMINAL_NATIVE_COMMON_FIELDS,
)


def test_protocol_definitions_are_complete_and_authoritative():
    definitions = list(registry.all_definitions())
    expected = set(Protocol) - {Protocol.SOURCE_PASSTHROUGH}

    assert {definition.protocol for definition in definitions} == expected
    assert len({definition.node_class for definition in definitions}) == len(definitions)
    assert all(issubclass(definition.node_class, BaseNode) for definition in definitions)
    assert registry.get_definition(Protocol.SOURCE_PASSTHROUGH) is None

    for codec in clash_registry.all():
        definition = registry.get_definition(codec.protocol)
        assert definition is not None
        assert codec.definition is definition
        assert codec.node_class is definition.node_class
        assert codec.requires_endpoint is definition.requires_endpoint


@pytest.mark.parametrize(
    "node",
    [
        ShadowsocksNode(name="ss", server="example.test", port=443, cipher="none"),
        SSHNode(
            name="ssh",
            server="example.test",
            port=22,
            username="alice",
            private_key="synthetic",
        ),
    ],
)
def test_validate_node_allows_private_key_or_none_cipher_without_password(node):
    definition = registry.get_definition(node.type)
    assert definition is not None
    assert validate_node(node, definition=definition) == []


def test_user_override_policy_preserves_previous_runtime_behavior():
    for definition in registry.all_definitions():
        model_fields = frozenset(get_type_hints(definition.node_class))
        assert set(definition.required_fields) <= model_fields
        assert definition.user_override_fields <= model_fields
        assert definition.terminal_native_user_override_fields <= model_fields


def test_terminal_native_field_policy_classifies_every_model_field():
    base_fields = {field.name for field in fields(BaseNode)}
    assert TERMINAL_NATIVE_COMMON_FIELDS.isdisjoint(
        TERMINAL_NATIVE_COMMON_EXCLUDED_FIELDS
    )
    assert (
        TERMINAL_NATIVE_COMMON_FIELDS | TERMINAL_NATIVE_COMMON_EXCLUDED_FIELDS
    ) == base_fields

    for definition in registry.all_definitions():
        protocol_fields = {
            field.name for field in fields(definition.node_class)
        } - base_fields
        assert definition.terminal_native_fields.isdisjoint(
            definition.terminal_native_excluded_fields
        )
        assert (
            definition.terminal_native_fields
            | definition.terminal_native_excluded_fields
        ) == protocol_fields, definition.protocol.value
