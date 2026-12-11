from __future__ import annotations

import argparse
import json
import types
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any, Mapping, Union, get_args, get_origin, get_type_hints

import subio_v2.protocols as protocol_registry
from subio_v2.core.nodes import (
    GENERIC_IP_VERSION_ORDER,
    GRPC_MODES,
    TUIC_VERSIONS,
    BaseNode,
    EasyTierNode,
    Network,
    Protocol,
    ShadowsocksNode,
    ShadowTLSSettings,
    SmuxSettings,
    SnellNode,
    SudokuHTTPMaskSettings,
    SurgePolicyOptions,
    TLSSettings,
    TransportSettings,
    TUICNode,
    WireguardNode,
    WireguardPeer,
    ZeroTierNode,
    ZeroTierOrbit,
)
from subio_v2.protocols.spec import TERMINAL_NATIVE_COMMON_FIELDS
from subio_v2.protocols.validators import EASYTIER_ENCRYPTION_ALGORITHMS

all_definitions = protocol_registry.all_definitions
get_definition = protocol_registry.get_definition

SUBIO_FORMAT_VERSION = 2


@dataclass(frozen=True)
class PublicMappingField:
    value_type: Any = Any
    target_key: str | None = None
    object_spec: str | None = None
    required: bool = False


@dataclass(frozen=True)
class PublicMappingSpec:
    fields: Mapping[str, PublicMappingField]
    additional_value_type: Any | None = None


_F = PublicMappingField
_HTTP_HEADER_VALUE = str | list[str]

_AMNEZIA_FIELDS = {
    **{k: _F(int) for k in ("version", "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "itime")},
    **{k: _F(str) for k in ("h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5", "j1", "j2", "j3")},
    "header_protection_key": _F(str, target_key="header-protection-key"),
    "content_padding_addition": _F(str, target_key="content-padding-addition"),
    "rekey_after_time": _F(str, target_key="rekey-after-time"),
    "rekey_timeout": _F(str, target_key="rekey-timeout"),
    "reject_after_time": _F(str, target_key="reject-after-time"),
    "keepalive_timeout": _F(str, target_key="keepalive-timeout"),
    "max_handshake_attempts": _F(str, target_key="max-handshake-attempts"),
    "random_trailers": _F(bool, target_key="random-trailers"),
    "disable_cookies": _F(bool, target_key="disable-cookies"),
}
_KCPTUN_INTEGER_FIELDS = {
    k: _F(int) for k in (
        "conn", "autoexpire", "scavengettl", "mtu", "ratelimit", "sndwnd", "rcvwnd",
        "datashard", "parityshard", "dscp", "nodelay", "interval", "resend", "nc",
        "sockbuf", "smuxver", "smuxbuf", "framesize", "streambuf", "keepalive",
    )
}
_SHARED_OBFS_FIELDS = {
    "mode": _F(str),
    "host": _F(str),
    "password": _F(str),
    "fingerprint": _F(str),
    "certificate": _F(str),
    "private_key": _F(str, target_key="private-key"),
    "skip_cert_verify": _F(bool, target_key="skip-cert-verify"),
    "verify_name": _F(str, target_key="name-cert-verify"),
    "version": _F(int),
    "version_hint": _F(str, target_key="version-hint"),
    "restls_script": _F(str, target_key="restls-script"),
    "username": _F(str),
    "alpn": _F(list[str]),
}

PUBLIC_MAPPING_SPECS: dict[str, PublicMappingSpec] = {
    "HttpHeaders": PublicMappingSpec(fields={}, additional_value_type=_HTTP_HEADER_VALUE),
    "XHTTPExtraOptions": PublicMappingSpec(fields={}, additional_value_type=Any),
    "RealityOptions": PublicMappingSpec(fields={
        "public_key": _F(str, target_key="public-key", required=True),
        "short_id": _F(str, target_key="short-id"),
        "support_x25519mlkem768": _F(bool, target_key="support-x25519mlkem768"),
        "mldsa65_verify": _F(str, target_key="mldsa65-verify"),
        "spider_x": _F(str, target_key="spider-x"),
    }),
    "ECHOptions": PublicMappingSpec(fields={
        "enable": _F(bool),
        "config": _F(str),
        "query_server_name": _F(str, target_key="query-server-name"),
    }),
    "BrutalOptions": PublicMappingSpec(fields={"enabled": _F(bool), "up": _F(int), "down": _F(int)}),
    "AmneziaWGOptions": PublicMappingSpec(fields=_AMNEZIA_FIELDS),
    "ShadowsocksPluginOptions": PublicMappingSpec(fields={
        **_SHARED_OBFS_FIELDS,
        "path": _F(str),
        "tls": _F(bool),
        "ech_opts": _F(target_key="ech-opts", object_spec="ECHOptions"),
        "headers": _F(object_spec="HttpHeaders"),
        "mux": _F(bool),
        "v2ray_http_upgrade": _F(bool, target_key="v2ray-http-upgrade"),
        "v2ray_http_upgrade_fast_open": _F(bool, target_key="v2ray-http-upgrade-fast-open"),
        "key": _F(str),
        "crypt": _F(str),
        **_KCPTUN_INTEGER_FIELDS,
        "nocomp": _F(bool),
        "acknodelay": _F(bool),
    }),
    "SnellObfsOptions": PublicMappingSpec(fields=_SHARED_OBFS_FIELDS),
}

PUBLIC_MAPPING_FIELDS: dict[tuple[type, str], str] = {
    (TLSSettings, "reality_opts"): "RealityOptions",
    (TLSSettings, "ech_opts"): "ECHOptions",
    (TransportSettings, "headers"): "HttpHeaders",
    (TransportSettings, "xhttp_extra"): "XHTTPExtraOptions",
    (SmuxSettings, "brutal_opts"): "BrutalOptions",
    (ShadowsocksNode, "plugin_opts"): "ShadowsocksPluginOptions",
    (WireguardNode, "amnezia_wg_option"): "AmneziaWGOptions",
    (SnellNode, "obfs_opts"): "SnellObfsOptions",
}

PUBLIC_FIELD_ENUMS: dict[tuple[type, str], tuple[Any, ...]] = {
    (BaseNode, "ip_version"): GENERIC_IP_VERSION_ORDER,
    (TransportSettings, "network"): tuple(item.value for item in Network),
    (TransportSettings, "grpc_mode"): GRPC_MODES,
    (SmuxSettings, "protocol"): ("smux", "yamux", "h2mux"),
    (ShadowTLSSettings, "version"): (1, 2, 3),
    (ShadowsocksNode, "plugin"): ("obfs", "v2ray-plugin", "shadow-tls", "restls", "jls", "gost-plugin", "kcptun"),
    (ShadowsocksNode, "udp_over_tcp_version"): (1, 2),
    (SnellNode, "version"): (1, 2, 3, 4, 5, 6),
    (TUICNode, "version"): TUIC_VERSIONS,
    (ZeroTierNode, "tcp_fallback_mode"): ("auto", "force", "disable"),
    (EasyTierNode, "encryption_algorithm"): EASYTIER_ENCRYPTION_ALGORITHMS,
}

PUBLIC_FIELD_TYPES: dict[tuple[type, str], Any] = {
    (WireguardNode, "reserved"): list[int],
    (WireguardPeer, "reserved"): list[int],
}

NON_PUBLIC_NESTED_FIELDS: dict[type, frozenset[str]] = {TLSSettings: frozenset({"client_cert_ref"})}

PUBLIC_NESTED_FIELDS: dict[type, frozenset[str]] = {
    TLSSettings: frozenset(TLSSettings.model_fields) - NON_PUBLIC_NESTED_FIELDS[TLSSettings],
    ShadowTLSSettings: frozenset(ShadowTLSSettings.model_fields),
    SurgePolicyOptions: frozenset(SurgePolicyOptions.model_fields),
    SmuxSettings: frozenset(SmuxSettings.model_fields) - {"extra"},
    TransportSettings: frozenset(TransportSettings.model_fields) - {"extra"},
    SudokuHTTPMaskSettings: frozenset(SudokuHTTPMaskSettings.model_fields),
    WireguardPeer: frozenset(WireguardPeer.model_fields),
    ZeroTierOrbit: frozenset(ZeroTierOrbit.model_fields),
}

PUBLIC_PROTOCOLS = frozenset(d.protocol for d in all_definitions() if d.native_public)

_SCALAR_JSON_TYPES = {bool: "boolean", int: "integer", str: "string"}


def public_node_fields(protocol: Protocol) -> frozenset[str]:
    if (definition := get_definition(protocol)) is None:
        raise KeyError(protocol)
    return TERMINAL_NATIVE_COMMON_FIELDS | definition.terminal_native_fields


def public_user_override_fields(protocol: Protocol) -> frozenset[str]:
    if (definition := get_definition(protocol)) is None:
        raise KeyError(protocol)
    return definition.terminal_native_user_override_fields


def public_mapping_spec(owner: type, field_name: str) -> PublicMappingSpec | None:
    spec_name = PUBLIC_MAPPING_FIELDS.get((owner, field_name))
    return PUBLIC_MAPPING_SPECS.get(spec_name) if spec_name is not None else None


def public_field_enum(owner: type, field_name: str) -> tuple[Any, ...] | None:
    for candidate in owner.__mro__:
        if (values := PUBLIC_FIELD_ENUMS.get((candidate, field_name))) is not None:
            return values
    return None


def build_json_schema() -> dict[str, Any]:
    definitions: dict[str, Any] = {
        "jsonValue": {
            "anyOf": [
                {"type": "string"}, {"type": "integer"}, {"type": "number"}, {"type": "boolean"},
                {"type": "array", "items": {"$ref": "#/$defs/jsonValue"}},
                {"type": "object", "additionalProperties": {"$ref": "#/$defs/jsonValue"}},
            ]
        }
    }
    for cls, allowed_fields in PUBLIC_NESTED_FIELDS.items():
        hints = get_type_hints(cls)
        required = sorted(
            name for name, info in cls.model_fields.items()
            if name in allowed_fields and info.is_required()
        )
        nested: dict[str, Any] = {
            "type": "object", "additionalProperties": False,
            "properties": {n: _json_schema_for_field(cls, n, hints[n]) for n in sorted(allowed_fields)},
        }
        if required:
            nested["required"] = required
        definitions[cls.__name__] = nested
    for name, spec in PUBLIC_MAPPING_SPECS.items():
        definitions[name] = _json_schema_for_mapping_spec(spec)

    node_schemas = []
    for protocol in sorted(PUBLIC_PROTOCOLS, key=lambda p: p.value):
        if (definition := get_definition(protocol)) is None:
            raise ValueError(f"Protocol has no registered node model: {protocol.value}")
        hints = get_type_hints(definition.node_class)
        properties = {
            name: (
                _json_schema_for_users(protocol, hints)
                if name == "users"
                else _json_schema_for_field(definition.node_class, name, hints[name])
            )
            for name in sorted(public_node_fields(protocol) - {"type"})
        }
        properties["type"] = {"const": protocol.value}
        node_schemas.append({
            "title": protocol.value, "type": "object", "additionalProperties": False,
            "required": ["name", "type"], "properties": properties,
        })

    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://github.com/ekkog/subio/schemas/subio-node-v2.schema.json",
        "title": "SubIO node document v2",
        "type": "object",
        "additionalProperties": False,
        "required": ["version", "nodes"],
        "properties": {
            "version": {"const": SUBIO_FORMAT_VERSION},
            "nodes": {"type": "array", "items": {"oneOf": node_schemas}},
        },
        "$defs": definitions,
    }


def _json_schema_for_field(owner: type, name: str, expected: Any) -> dict[str, Any]:
    if (spec_name := PUBLIC_MAPPING_FIELDS.get((owner, name))) is not None:
        return {"$ref": f"#/$defs/{spec_name}"}
    if (enum_values := public_field_enum(owner, name)) is not None:
        return {"type": "string" if isinstance(enum_values[0], str) else "integer", "enum": list(enum_values)}
    return _json_schema_for_type(PUBLIC_FIELD_TYPES.get((owner, name), expected))


def _json_schema_for_mapping_spec(spec: PublicMappingSpec) -> dict[str, Any]:
    properties = {
        name: ({"$ref": f"#/$defs/{fs.object_spec}"} if fs.object_spec is not None else _json_schema_for_type(fs.value_type))
        for name, fs in sorted(spec.fields.items())
    }
    required = [name for name, fs in sorted(spec.fields.items()) if fs.required]
    schema: dict[str, Any] = {
        "type": "object",
        "additionalProperties": _json_schema_for_type(spec.additional_value_type) if spec.additional_value_type is not None else False,
        "properties": properties,
    }
    if required:
        schema["required"] = required
    return schema


def _json_schema_for_type(expected: Any) -> dict[str, Any]:
    if expected is Any:
        return {"$ref": "#/$defs/jsonValue"}
    origin, args = get_origin(expected), get_args(expected)
    if origin in {Union, types.UnionType}:
        schemas = [_json_schema_for_type(a) for a in args if a is not type(None)]
        return schemas[0] if len(schemas) == 1 else {"anyOf": schemas}
    if origin is list:
        return {"type": "array", "items": _json_schema_for_type(args[0] if args else Any)}
    if origin is dict:
        key_type, value_type = args or (str, Any)
        if key_type not in {str, Any}:
            raise ValueError(f"SubIO schema only supports string object keys: {expected}")
        return {"type": "object", "additionalProperties": _json_schema_for_type(value_type)}
    if isinstance(expected, type) and issubclass(expected, StrEnum):
        return {"type": "string", "enum": [item.value for item in expected]}
    if isinstance(expected, type) and expected in PUBLIC_NESTED_FIELDS:
        return {"$ref": f"#/$defs/{expected.__name__}"}
    if expected in _SCALAR_JSON_TYPES:
        return {"type": _SCALAR_JSON_TYPES[expected]}
    raise ValueError(f"Unsupported SubIO schema type: {expected}")


def _json_schema_for_users(protocol: Protocol, node_hints: dict[str, Any]) -> dict[str, Any]:
    definition = get_definition(protocol)
    owner = definition.node_class if definition is not None else BaseNode
    return {
        "type": "object",
        "propertyNames": {"minLength": 1},
        "additionalProperties": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                n: _json_schema_for_field(owner, n, node_hints[n])
                for n in sorted(public_user_override_fields(protocol))
            },
        },
    }


def write_json_schema(path: str | Path) -> None:
    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(build_json_schema(), indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the SubIO node v2 schema")
    parser.add_argument("path", help="Output JSON schema path")
    write_json_schema(parser.parse_args().path)


if __name__ == "__main__":
    main()
