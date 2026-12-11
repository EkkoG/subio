from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Collection, Mapping
import copy
from types import MappingProxyType
from typing import Any, Dict, Literal

from subio_v2.adapters.checks import FieldProjection, TlsMode
from subio_v2.adapters.clash_family.codecs._fields import ClashFieldSpec
from subio_v2.adapters.clash_family.fields import (
    assign_extra,
    emit_base,
    merge_extra,
    parse_base_fields,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import BaseNode, Node, Protocol
from subio_v2.core.results import IssueDraft
from subio_v2.protocols import get_definition
from subio_v2.protocols.spec import ProtocolSpec

_CLASH_BASE_FIELDS = frozenset({"server", "port", "ip_version", "interface_name", "users", "routing_mark"})
_CLASH_IGNORED_FIELDS = frozenset({
    "surge_options", "shadow_tls", "vmess_aead", "always_use_connect", "obfs_uri",
})
_CLASH_TRANSPORT_ATTRS = frozenset({
    "path", "headers", "host", "method", "grpc_service_name",
    "max_early_data", "early_data_header_name",
})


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
    """Codec whose handled, parse, emit, and field projection share one field spec."""

    fields: tuple[ClashFieldSpec, ...] = ()
    has_endpoint: bool = True
    default_udp: bool = True
    extra_supported_fields: Mapping[str, frozenset[str]] = MappingProxyType({})
    unsupported_fields: Mapping[str, frozenset[str]] = MappingProxyType({})
    dropped_warning_fields: Mapping[str, frozenset[str]] = MappingProxyType({})
    equivalent_defaults: Mapping[str, frozenset[Any]] = MappingProxyType({})
    error_codes: Mapping[str, str] = MappingProxyType({})
    error_codes_by_target: Mapping[str, Mapping[str, str]] = MappingProxyType({})
    stash_warn_smux: bool = False

    def projection_for_target(self, target: str) -> FieldProjection:
        field_attrs = frozenset(
            attr
            for spec in self.fields
            if spec.tls_keys is None and spec.transport_keys is None and spec.node_attrs != frozenset({"smux"})
            for attr in spec.node_attrs
        )
        extra = self.extra_supported_fields.get(target, frozenset()) | self.extra_supported_fields.get("*", frozenset())
        unsupported = self.unsupported_fields.get(target, frozenset())
        dropped = self.dropped_warning_fields.get(target, frozenset())
        features = self.constraints_for_target(target).get("features", set())

        tls_spec = next((spec for spec in self.fields if spec.tls_keys is not None), None)
        if tls_spec is None or tls_spec.tls_keys is None:
            tls_mode = TlsMode.NONE
            supported_tls: frozenset[str] = frozenset()
        else:
            tls_mode = TlsMode.REQUIRED if tls_spec.tls_required else TlsMode.OPTIONAL
            sni_key = "servername" if self.clash_type in {"vmess", "vless"} else "sni"
            stash_allowed = self.fields_for_dialect("stash") if target == "stash" else frozenset()
            stash_key_map = {
                "fingerprint": "server-cert-fingerprint",
                "servername": "sni",
                **{dst: src for src, dst in self.stash_aliases.items()},
            }
            supported_tls = frozenset(
                attr
                for attr, key in (
                    ("server_name", sni_key),
                    ("alpn", "alpn"),
                    ("skip_cert_verify", "skip-cert-verify"),
                    ("sni_disabled", "disable-sni"),
                    ("certificate_sha256", "fingerprint"),
                    ("client_fingerprint", "client-fingerprint"),
                    ("verify_name", "name-cert-verify"),
                    ("reality_opts", "reality-opts"),
                    ("ech_opts", "ech-opts"),
                    ("certificate", "certificate"),
                    ("private_key", "private-key"),
                )
                if key in tls_spec.tls_keys
                and (attr != "reality_opts" or "reality" in features)
                and (attr != "ech_opts" or target in {"mihomo", "stash"})
                and (
                    target != "stash"
                    or (
                        key not in {"certificate", "name-cert-verify"}
                        and stash_key_map.get(key, key) in stash_allowed
                    )
                )
            )

        tr_spec = next((spec for spec in self.fields if spec.transport_keys is not None), None)
        tr_fields = (
            _CLASH_TRANSPORT_ATTRS
            | (
                frozenset({"xhttp_mode", "xhttp_extra"})
                if "xhttp-opts" in (tr_spec.transport_keys or ())
                else frozenset()
            )
            if tr_spec is not None
            else frozenset()
        )
        smux_mode: Literal["supported", "error", "warn_unconsumed", "ignore"] = (
            "supported"
            if "smux" in features
            else ("warn_unconsumed" if target == "stash" and self.stash_warn_smux else "ignore")
        )
        return FieldProjection(
            supported_fields=(_CLASH_BASE_FIELDS | field_attrs | extra) - unsupported - dropped,
            dropped_warning_fields=dropped,
            grouped_ignored_fields=_CLASH_IGNORED_FIELDS,
            equivalent_defaults={"obfs_uri": frozenset({None, ""}), **self.equivalent_defaults},
            error_codes={**self.error_codes, **self.error_codes_by_target.get(target, {})},
            tls_mode=tls_mode,
            supported_tls_fields=supported_tls,
            require_tls_enabled_for_subfields=True,
            supports_transport=tr_spec is not None,
            supported_transport_fields=tr_fields,
            smux_mode=smux_mode,
        )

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
        out = emit_base(node, include_endpoint=self.has_endpoint)
        excluded_attrs = (
            self.unsupported_fields.get(context.dialect, frozenset())
            | self.dropped_warning_fields.get(context.dialect, frozenset())
        )
        for field in self.fields:
            if excluded_attrs and field.node_attrs <= excluded_attrs:
                continue
            field.emit_into(out, node, context)
        self.after_emit(out, node)
        self.merge_dialect_extensions(out, node, context)
        return merge_extra(out, node, context)
