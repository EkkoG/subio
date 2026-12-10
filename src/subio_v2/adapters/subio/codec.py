from __future__ import annotations

import copy
import functools
import math
import operator
import types
from dataclasses import MISSING, fields, is_dataclass
from enum import StrEnum
from functools import lru_cache
from typing import Annotated, Any, ClassVar, Literal, Union, get_args, get_origin, get_type_hints

from pydantic import (
    AfterValidator,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictStr,
    ValidationError,
    create_model,
)

import subio_v2.protocols as protocol_registry
from subio_v2.adapters.subio.schema import (
    PUBLIC_MAPPING_FIELDS,
    PUBLIC_MAPPING_SPECS,
    PUBLIC_NESTED_FIELDS,
    PUBLIC_PROTOCOLS,
    SUBIO_FORMAT_VERSION,
    PublicMappingSpec,
    public_field_enum,
    public_node_fields,
    public_user_override_fields,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, Protocol
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult
from subio_v2.core.validation import validate_node
from subio_v2.protocols.user_overrides import clone_node_for_user

_STRICT_CONFIG = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)
_NonEmptyKey = Annotated[StrictStr, Field(min_length=1)]


class _SubioMappingModel(BaseModel):
    model_config = _STRICT_CONFIG
    _mapping_spec: ClassVar[PublicMappingSpec]


class _SubioNestedModel(BaseModel):
    model_config = _STRICT_CONFIG
    _dataclass_type: ClassVar[type]


class _SubioUserModel(BaseModel):
    model_config = _STRICT_CONFIG


def _check_json_value(value: Any, *, depth: int = 0) -> Any:
    if depth > 64:
        raise ValueError("SubIO v2 value nesting exceeds depth limit")
    if value is None:
        raise ValueError("SubIO v2 values must not be null")
    if isinstance(value, (str, bool)) or type(value) is int:
        return value
    if type(value) is float:
        if not math.isfinite(value):
            raise ValueError("must be a finite number")
        return value
    if isinstance(value, list):
        return [_check_json_value(item, depth=depth + 1) for item in value]
    if isinstance(value, dict):
        if any(not isinstance(k, str) for k in value):
            raise ValueError("SubIO v2 object keys must be strings")
        return {k: _check_json_value(v, depth=depth + 1) for k, v in value.items()}
    raise ValueError("must contain JSON-compatible values")


_JsonValue = Annotated[Any, AfterValidator(_check_json_value)]


def _enum_validator(enum_cls: type[StrEnum]):
    def _coerce(value: Any) -> Any:
        if not isinstance(value, str):
            raise ValueError("must be a string enum")
        return enum_cls(value)

    return _coerce


def _pydantic_type(expected: Any) -> Any:
    if expected is Any:
        return _JsonValue
    origin, args = get_origin(expected), get_args(expected)
    if origin in {Union, types.UnionType}:
        converted = [_pydantic_type(a) for a in args if a is not type(None)]
        return converted[0] if len(converted) == 1 else functools.reduce(operator.or_, converted)
    if origin is list:
        return list[_pydantic_type(args[0] if args else Any)]
    if origin is dict:
        key_type, val_type = args or (Any, Any)
        return dict[_pydantic_type(key_type), _pydantic_type(val_type)]
    if isinstance(expected, type) and issubclass(expected, StrEnum):
        return Annotated[expected, BeforeValidator(_enum_validator(expected))]
    if isinstance(expected, type) and expected in PUBLIC_NESTED_FIELDS:
        return _nested_model(expected)
    if expected in {bool, int, str}:
        return expected
    raise TypeError(f"Unsupported SubIO schema type: {expected}")


def _pydantic_field_type(owner: type, field_name: str, expected: Any) -> Any:
    if (spec_name := PUBLIC_MAPPING_FIELDS.get((owner, field_name))) is not None:
        return _mapping_type(spec_name)
    if (enum_values := public_field_enum(owner, field_name)) is not None:
        return Literal[enum_values]  # type: ignore[valid-type]
    return _pydantic_type(expected)


@lru_cache(maxsize=None)
def _mapping_type(spec_name: str) -> Any:
    spec = PUBLIC_MAPPING_SPECS[spec_name]
    if not spec.fields and spec.additional_value_type is not None:
        return dict[StrictStr, _pydantic_type(spec.additional_value_type)]
    field_defs: dict[str, Any] = {}
    for key, fs in spec.fields.items():
        val_type = _mapping_type(fs.object_spec) if fs.object_spec is not None else _pydantic_type(fs.value_type)
        field_defs[key] = (val_type, ... if fs.required else None)
    model = create_model(f"_{spec_name}Input", __base__=_SubioMappingModel, **field_defs)
    model._mapping_spec = spec
    return model


@lru_cache(maxsize=None)
def _nested_model(cls: type) -> type[_SubioNestedModel]:
    hints = _type_hints(cls)
    allowed = PUBLIC_NESTED_FIELDS[cls]
    field_defs: dict[str, Any] = {}
    for item in fields(cls):
        if item.name not in allowed:
            continue
        required = item.default is MISSING and item.default_factory is MISSING
        field_defs[item.name] = (_pydantic_field_type(cls, item.name, hints[item.name]), ... if required else None)
    model = create_model(f"_{cls.__name__}Input", __base__=_SubioNestedModel, **field_defs)
    model._dataclass_type = cls
    return model


@lru_cache(maxsize=None)
def _protocol_input_model(protocol: Protocol) -> type[BaseModel]:
    definition = protocol_registry.get_definition(protocol)
    assert definition is not None
    node_cls = definition.node_class
    hints = _type_hints(node_cls)
    user_override_fields = {
        fname: (_pydantic_field_type(node_cls, fname, hints[fname]), None)
        for fname in sorted(public_user_override_fields(protocol))
        if fname in hints
    }
    user_model = create_model(f"_{protocol.name}UserInput", __base__=_SubioUserModel, **user_override_fields)

    field_defs: dict[str, Any] = {"type": (Literal[protocol.value], ...)}  # type: ignore[valid-type]
    for fname in sorted(public_node_fields(protocol) - {"type"}):
        if fname == "users":
            field_defs[fname] = (dict[_NonEmptyKey, user_model], None)
        else:
            field_defs[fname] = (_pydantic_field_type(node_cls, fname, hints[fname]), ... if fname == "name" else None)
    return create_model(f"_{protocol.name}NodeInput", __config__=_STRICT_CONFIG, **field_defs)


@lru_cache(maxsize=None)
def _owner_default_factories(owner: type) -> dict[str, Any]:
    return {
        f.name: f.default_factory
        for f in fields(owner)
        if f.default_factory is not MISSING
    }


def _materialize(value: Any, *, owner: type | None = None, field_name: str | None = None) -> Any:
    if isinstance(value, _SubioMappingModel):
        spec = value._mapping_spec
        return {
            spec.fields[key].target_key or key: _materialize(getattr(value, key))
            for key in value.model_fields_set
        }
    if isinstance(value, _SubioNestedModel):
        kwargs = {k: _materialize(getattr(value, k)) for k in value.model_fields_set}
        instance = value._dataclass_type(**kwargs)
        if owner is not None and field_name is not None:
            if (factory := _owner_default_factories(owner).get(field_name)) is not None and is_dataclass(owner_default := factory()):
                for item in fields(owner_default):
                    if item.name not in value.model_fields_set:
                        setattr(instance, item.name, copy.deepcopy(getattr(owner_default, item.name)))
        return instance
    if isinstance(value, _SubioUserModel):
        return {k: _materialize(getattr(value, k), owner=owner, field_name=k) for k in value.model_fields_set}
    if isinstance(value, list):
        return [_materialize(item) for item in value]
    if isinstance(value, dict):
        return {k: _materialize(v, owner=owner) for k, v in value.items()}
    return value


def _format_error_loc(base: str, loc: tuple[str | int, ...], err_type: str) -> str:
    parts = loc
    if parts and parts[-1] == "[key]":
        parts = parts[:-2]
    elif err_type == "invalid_key" and parts:
        parts = parts[:-1]
    out = base
    for part in parts:
        out += f"[{part}]" if isinstance(part, int) else f".{part}"
    return out


class SubioNodeCodec:
    def decode_document(self, data: Any, source_format: str) -> ParseResult:
        if not isinstance(data, dict):
            return self.fatal_result("parse.subio.invalid-document", "SubIO node document must be an object", None)
        if any(not isinstance(k, str) for k in data):
            return self.fatal_result("parse.subio.invalid-field", "SubIO v2 object keys must be strings", None)
        if "nodes" in data and "proxies" in data:
            return self.fatal_result(
                "parse.subio.invalid-document",
                "SubIO node document cannot contain both 'nodes' and legacy 'proxies'", None,
            )
        if "nodes" not in data:
            return self.fatal_result("parse.subio.missing-nodes", "SubIO node document requires a 'nodes' array", "nodes")
        if unknown := sorted(set(data) - {"version", "nodes"}):
            return self.fatal_result("parse.subio.unknown-field", f"Unknown SubIO v2 top-level field '{unknown[0]}'", unknown[0])
        version = data.get("version")
        if type(version) is not int or version != SUBIO_FORMAT_VERSION:
            return self.fatal_result(
                "parse.subio.unsupported-version",
                f"Unsupported SubIO node format version; expected {SUBIO_FORMAT_VERSION}", "version",
            )
        if not isinstance(nodes_data := data.get("nodes"), list):
            return self.fatal_result("parse.subio.invalid-document", "SubIO node document field 'nodes' must be an array", "nodes")

        nodes: list[Node] = []
        issues: list[ConversionIssue] = []
        for idx, raw_node in enumerate(nodes_data):
            node, node_issues = self._decode_node(raw_node, idx, source_format)
            issues.extend(node_issues)
            if node is not None:
                nodes.append(node)
        return ParseResult(nodes=nodes, issues=issues)

    def _decode_node(self, raw_node: Any, index: int, source_format: str) -> tuple[Node | None, list[ConversionIssue]]:
        path = f"nodes[{index}]"
        if not isinstance(raw_node, dict):
            return None, [self._issue("parse.subio.invalid-node", "SubIO node entry must be an object", field=path)]

        name = raw_node.get("name") if isinstance(raw_node.get("name"), str) else None
        if any(not isinstance(k, str) for k in raw_node):
            return None, [self._issue("parse.subio.invalid-field", "SubIO v2 object keys must be strings", field=path, node=name)]
        raw_type = raw_node.get("type")
        if not isinstance(raw_type, str):
            return None, [self._issue("parse.subio.invalid-field", "SubIO node field 'type' must be a string", field=f"{path}.type", node=name)]
        try:
            protocol = Protocol(raw_type)
        except ValueError:
            protocol = None
        if protocol not in PUBLIC_PROTOCOLS or (definition := protocol_registry.get_definition(protocol)) is None:
            return None, [self._issue(
                "parse.subio.unknown-type", f"Unknown or source-bound SubIO node type '{raw_type}'",
                field=f"{path}.type", node=name, protocol=raw_type,
            )]

        try:
            parsed = _protocol_input_model(protocol).model_validate(raw_node)
        except ValidationError as exc:
            return None, [
                self._issue(
                    "parse.subio.unknown-field" if err["type"] == "extra_forbidden" else "parse.subio.invalid-field",
                    f"Unknown SubIO v2 field '{err['loc'][-1]}'" if err["type"] == "extra_forbidden" else err["msg"],
                    field=_format_error_loc(path, err["loc"], err["type"]),
                    node=name,
                    protocol=protocol.value,
                )
                for err in exc.errors()
            ]

        kwargs: dict[str, Any] = {"type": protocol}
        for field_name in parsed.model_fields_set - {"type"}:
            kwargs[field_name] = _materialize(getattr(parsed, field_name), owner=definition.node_class, field_name=field_name)
        try:
            node = definition.node_class(**kwargs)
        except (TypeError, ValueError):
            return None, [self._issue(
                "parse.subio.invalid-combination", "SubIO node fields could not construct the requested protocol",
                field=path, node=name, protocol=protocol.value,
            )]
        node.source_context = DialectContext("subio", source_format)
        if validation_issues := self._validate_node(node, path, protocol):
            return None, validation_issues
        return node, []

    def _validate_node(self, node: Node, path: str, protocol: Protocol) -> list[ConversionIssue]:
        targets: list[tuple[str | None, Node]] = [(None, node)]
        if node.users:
            targets = []
            for username in node.users:
                try:
                    user_node = clone_node_for_user(node, username)
                except ValueError:
                    return [self._issue(
                        "parse.subio.invalid-combination", "SubIO user overrides produce an invalid node",
                        field=f"{path}.users.{username}", node=node.name, protocol=protocol.value,
                    )]
                assert user_node is not None
                targets.append((username, user_node))

        definition = protocol_registry.get_definition(protocol)
        issues: list[ConversionIssue] = []
        for username, candidate in targets:
            prefix = path if username is None else f"{path}.users.{username}"
            for error in validate_node(candidate, definition=definition):
                msg = error.message if username is None else f"SubIO user '{username}' produces an invalid node: {error.message}"
                issues.append(self._issue(
                    "parse.subio.invalid-combination", msg,
                    field=f"{prefix}.{error.field}", node=node.name, protocol=protocol.value,
                ))
        return issues

    @staticmethod
    def fatal_result(code: str, message: str, field: str | None) -> ParseResult:
        return ParseResult(nodes=[], issues=[SubioNodeCodec._issue(code, message, field=field)])

    @staticmethod
    def _issue(
        code: str, message: str, *, field: str | None, node: str | None = None, protocol: str | None = None,
    ) -> ConversionIssue:
        return ConversionIssue(
            severity=IssueSeverity.ERROR, node=node, protocol=protocol, source=None, target=None,
            field=field, message=message, stage="parse", code=code,
        )


@lru_cache(maxsize=None)
def _type_hints(cls: type) -> dict[str, Any]:
    return get_type_hints(cls)
