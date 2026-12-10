from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Collection, Mapping
import copy
from dataclasses import fields
from types import MappingProxyType
from typing import Any, Dict

from subio_v2.adapters.clash_family.codecs._fields import ClashFieldSpec
from subio_v2.adapters.clash_family.fields import (
    assign_extra,
    emit_base,
    merge_extra,
    parse_base_fields,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import BaseNode, Node, Protocol, TLSSettings
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.protocols import get_definition
from subio_v2.protocols.spec import ProtocolSpec


class ClashProtocolCodec(ABC):
    """One protocol's Clash-family parse, emit, and target-check contract."""

    protocol: Protocol
    clash_type: str
    clash_dialects: frozenset[str] = frozenset({"mihomo"})
    target_constraints: Mapping[str, Mapping[str, Any]] = MappingProxyType({})
    dialect_fields: Mapping[str, frozenset[str]] = MappingProxyType({})
    stash_dialect_fields: frozenset[str] = frozenset()
    stash_aliases: Mapping[str, str] = MappingProxyType({})
    stash_lossless_defaults: Mapping[str, object] = MappingProxyType({})
    spec: ProtocolSpec | None = None

    def __init_subclass__(cls, **kwargs: Any) -> None:
        super().__init_subclass__(**kwargs)
        protocol = cls.__dict__.get("protocol")
        if isinstance(protocol, Protocol) and "clash_type" not in cls.__dict__:
            cls.clash_type = protocol.value

    @property
    def definition(self) -> ProtocolSpec:
        spec = self.spec if self.spec is not None else get_definition(self.protocol)
        if spec is None:
            raise ValueError(f"Protocol has no definition: {self.protocol!r}")
        return spec

    @property
    def node_class(self) -> type[BaseNode]:
        return self.definition.node_class

    @property
    def requires_endpoint(self) -> bool:
        return self.definition.requires_endpoint

    def supports_dialect(self, dialect: str) -> bool:
        return dialect in self.clash_dialects

    def constraints_for_target(self, target: str) -> Mapping[str, Any]:
        return self.target_constraints.get(target, MappingProxyType({}))

    def checker_for_target(self, target: str) -> Callable[[Node], list[IssueDraft]]:
        constraints = dict(self.constraints_for_target(target))
        return lambda node: self.check(node, constraints, target)

    def fields_for_dialect(self, dialect: str) -> frozenset[str]:
        if dialect == "stash" and self.stash_dialect_fields:
            return self.stash_dialect_fields
        return self.dialect_fields.get(dialect, frozenset())

    def normalize_stash(self, data: dict[str, Any]) -> dict[str, Any]:
        return data

    def post_stash_emit(
        self, data: dict[str, Any], node: Node
    ) -> tuple[dict[str, Any], tuple[str, ...]]:
        return data, ()

    def stash_lossless_default(self, node: Node, key: str, value: object) -> bool:
        return (
            key in self.stash_lossless_defaults
            and value is self.stash_lossless_defaults[key]
        )

    @abstractmethod
    def parse_clash(
        self, data: Dict[str, Any], context: DialectContext | None = None
    ) -> Node:
        raise NotImplementedError

    @abstractmethod
    def emit_clash(
        self, node: Node, context: DialectContext | None = None
    ) -> Dict[str, Any]:
        raise NotImplementedError

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        return []


class StructuredClashProtocolCodec(ClashProtocolCodec):
    """Codec whose handled, parse, and emit behavior share one field spec."""

    fields: tuple[ClashFieldSpec, ...] = ()
    has_endpoint: bool = True
    default_udp: bool = True

    def check_tls_fields(
        self,
        node: Node,
        target: str,
        finalize_tls: Callable[[dict[str, Any], Node], Mapping[str, Any]],
    ) -> list[IssueDraft]:
        issues = []
        tls = getattr(node, "tls", None)
        if not isinstance(node, self.node_class) or not isinstance(tls, TLSSettings):
            return issues
        for spec in self.fields:
            if spec.node_attrs != frozenset({"tls"}):
                continue
            encoded = {"type": self.clash_type}
            spec.emit_into(encoded, node)
            represented = spec.parse_kwargs(finalize_tls(encoded, node))["tls"]
            # Read back the final dialect fields through their owning codec.
            for item in fields(tls):
                if item.name in {"enabled", "sni_disabled"}:
                    continue
                value = getattr(tls, item.name)
                if value and value != getattr(represented, item.name):
                    issues.append(IssueDraft(
                        IssueSeverity.ERROR,
                        f"TLS field cannot be represented by {target}",
                        f"tls.{item.name}",
                        code="conversion.unsupported-platform-field",
                    ))
        return issues

    @property
    def consumed_keys(self) -> frozenset[str]:
        return frozenset(key for field in self.fields for key in field.consumed_keys)

    def prepare_parse_kwargs(
        self, data: Dict[str, Any], kwargs: Dict[str, Any]
    ) -> Dict[str, Any]:
        return kwargs

    def after_parse(self, node: Node, data: Dict[str, Any]) -> Node:
        return node

    def after_emit(self, out: Dict[str, Any], node: Node) -> None:
        return None

    def merge_dialect_extensions(
        self, out: Dict[str, Any], node: Node, context: DialectContext
    ) -> None:
        return None

    @staticmethod
    def record_nested_mapping_unknowns(
        node: Node, data: Mapping[str, Any], key: str, known_keys: Collection[str], ext_key: str | None = None
    ) -> None:
        raw = data.get(key)
        if not isinstance(raw, Mapping):
            return
        unknown = {k: copy.deepcopy(v) for k, v in raw.items() if k not in known_keys}
        if unknown:
            node.source_extensions.setdefault(node.source_context.dialect, {}).update(
                {ext_key or key: unknown, "semantic_fields": [f"{key}.{k}" for k in unknown]}
            )

    @staticmethod
    def restore_nested_mapping_unknowns(
        out: Dict[str, Any],
        node: Node,
        context: DialectContext,
        key: str,
        known_keys: Collection[str],
        ext_key: str | None = None,
        *,
        create_if_missing: bool = False,
    ) -> None:
        if not (node.source_context and node.source_context.dialect == context.dialect):
            return
        unknown = node.source_extensions.get(context.dialect, {}).get(ext_key or key, {})
        if not unknown:
            return
        if create_if_missing:
            out[key] = {**copy.deepcopy(unknown), **out.get(key, {})}
        elif isinstance(out.get(key), dict):
            for item_key, value in unknown.items():
                if item_key not in known_keys:
                    out[key].setdefault(item_key, copy.deepcopy(value))

    def parse_clash(
        self, data: Dict[str, Any], context: DialectContext | None = None
    ) -> Node:
        context = context or DialectContext("mihomo", "yaml")
        kwargs: Dict[str, Any] = {
            "type": self.protocol,
            **parse_base_fields(data),
        }
        for field in self.fields:
            parsed = field.parse_kwargs(data)
            duplicate = kwargs.keys() & parsed.keys()
            if duplicate:
                names = ", ".join(sorted(duplicate))
                raise ValueError(
                    f"Duplicate parsed attribute(s) for {self.protocol.value}: {names}"
                )
            kwargs.update(parsed)
        if not self.has_endpoint:
            kwargs["server"] = None
            kwargs["port"] = None
        if not self.default_udp and "udp" not in data:
            kwargs["udp"] = False
        kwargs = self.prepare_parse_kwargs(data, kwargs)
        node = self.node_class(**kwargs)
        node.source_context = context
        assign_extra(node, data, set(self.consumed_keys))
        return self.after_parse(node, data)

    def emit_clash(
        self, node: Node, context: DialectContext | None = None
    ) -> Dict[str, Any]:
        context = context or DialectContext("mihomo", "yaml")
        if not isinstance(node, self.node_class):
            raise TypeError(f"Expected {self.node_class.__name__}, got {type(node)}")
        out = emit_base(node)
        for field in self.fields:
            field.emit_into(out, node)
        if not self.has_endpoint:
            out.pop("server", None)
            out.pop("port", None)
        self.after_emit(out, node)
        self.merge_dialect_extensions(out, node, context)
        return merge_extra(out, node, context)
