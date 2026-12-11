"""Declarative bidirectional parameter and named-section codecs for Surge."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Callable, Collection
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Literal

from subio_v2.adapters.surge.resources import SurgeNamedSection
from subio_v2.adapters.surge.syntax import (
    SurgeParameter,
    SurgeProxyRecord,
    serialize_comma_separated,
    split_comma_separated,
)
from subio_v2.adapters.surge.validation import (
    SURGE_CLIENT_FINGERPRINTS,
    SURGE_POLICY_BOOL_OPTIONS,
    SURGE_POLICY_SCALAR_OPTIONS,
    _strict_bool,
    _strict_int,
    emit_surge_ip_version,
    extract_ech_config_base64,
    parse_surge_ip_version,
)
from subio_v2.core.nodes import (
    MasqueNode,
    Network,
    Node,
    ShadowTLSSettings,
    ShadowsocksNode,
    Socks5Node,
    SurgePolicyOptions,
    TLSSettings,
    TransportSettings,
    TrustTunnelNode,
    VlessNode,
    VmessNode,
)

_COMMON_BOOL_KEYS = ("allow-other-interface", "dns-follow-interface", "no-error-alert", "tfo", "skip-cert-verify", "tls")
_COMMON_SEMANTIC_KEYS = (
    "allow-other-interface", "dns-follow-interface", "no-error-alert", "hybrid", "tos", "ecn",
    "block-quic", "test-url", "test-timeout", "test-udp", "server-cert-verify-name",
    "server-cert-fingerprint-sha256", "client-cert", "shadow-tls-password",
)
SURGE_COMMON_PARAMETERS = frozenset({
    "interface", "allow-other-interface", "dns-follow-interface", "no-error-alert",
    "ip-version", "hybrid", "tfo", "tos", "ecn", "block-quic", "test-url", "test-timeout",
    "test-udp", "underlying-proxy", "skip-cert-verify", "sni", "server-cert-verify-name",
    "server-cert-fingerprint-sha256", "alpn", "client-cert", "client-fingerprint", "ech-config",
    "shadow-tls-password", "shadow-tls-sni", "shadow-tls-version",
})
_SURGE_TLS_TCP_KEYWORDS = frozenset({
    "https", "h2-connect", "socks5-tls", "trojan", "anytls", "trust-tunnel", "vmess", "vless",
})
_SURGE_TLS_ALL_KEYWORDS = _SURGE_TLS_TCP_KEYWORDS | frozenset({"tuic", "tuic-v5", "hysteria2", "masque"})
_CLIENT_ID_HEX_RE = re.compile(r"^(?:0[xX])?([0-9a-fA-F]{6})$")


class EndpointMode(StrEnum):
    HOST_PORT = "host_port"
    NO_POSITIONAL = "no_positional"
    SECTION = "section"


class SurgeParseError(ValueError):
    def __init__(
        self,
        message: str,
        *,
        code: str = "parse.protocol-parameter",
        field: str | None = None,
        raw_message: bool = False,
    ):
        super().__init__(message)
        self.code = code
        self.field = field
        self.raw_message = raw_message


class SurgeEmissionError(ValueError):
    def __init__(self, message: str, *, field: str, code: str = "conversion"):
        super().__init__(message)
        self.field = field
        self.code = code


class SurgeServerError(ValueError):
    field = "server"
    code = "conversion.invalid-value"


@dataclass(frozen=True)
class SurgeSectionCodec:
    kind: str
    default_header: str
    parse_node: Callable[[SurgeProxyRecord, dict[tuple[str, str], SurgeNamedSection]], Node]
    emit_lines: Callable[[Node, SurgeNamedSection | None], tuple[str, ...]]


@dataclass(frozen=True)
class SurgeParamSpec:
    consumed_keys: frozenset[str]
    multi_value_keys: frozenset[str] = frozenset()
    parse_kwargs: Callable[[SurgeProxyRecord, dict[str, str]], dict[str, Any]] = lambda _r, _v: {}
    emit_params: Callable[[Node, dict[int, str]], list[SurgeParameter]] = lambda _n, _k: []


def param_group(
    *,
    consumed_keys: tuple[str, ...],
    multi_value_keys: tuple[str, ...] = (),
    parse_kwargs: Callable[[SurgeProxyRecord, dict[str, str]], dict[str, Any]] = lambda _r, _v: {},
    emit_params: Callable[[Node, dict[int, str]], list[SurgeParameter]] = lambda _n, _k: [],
) -> SurgeParamSpec:
    return SurgeParamSpec(
        consumed_keys=frozenset(consumed_keys),
        multi_value_keys=frozenset(multi_value_keys),
        parse_kwargs=parse_kwargs,
        emit_params=emit_params,
    )


def str_param(
    key: str,
    attr: str | None = None,
    *,
    aliases: tuple[str, ...] = (),
    default: str | None = None,
    emit_policy: Literal["truthy", "always", "not_none"] = "truthy",
    emit_skip: Collection[str] = frozenset(),
    allowed: Collection[str] | None = None,
    allowed_error: str | None = None,
    positional_index: int | None = None,
) -> SurgeParamSpec:
    target_attr = attr or key.replace("-", "_")
    keys = (key, *aliases)

    def parse_kwargs(record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
        raw: str | None = None
        for candidate in keys:
            if candidate in values:
                raw = values[candidate]
                break
        if raw is not None and allowed is not None and raw not in allowed:
            raise SurgeParseError(allowed_error or f"Invalid {key}: {raw}")
        if not raw and positional_index is not None and len(record.positional) > 2 + positional_index:
            raw = record.positional[2 + positional_index]
        return {target_attr: default if raw is None else (raw or default if default == "" else raw)}

    def emit_params(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
        value = getattr(node, target_attr)
        if value in emit_skip:
            return []
        if emit_policy == "truthy" and not value:
            return []
        if emit_policy == "not_none" and value is None:
            return []
        return [SurgeParameter(key, "" if value is None else str(value))]

    return SurgeParamSpec(frozenset(keys), parse_kwargs=parse_kwargs, emit_params=emit_params)


def int_param(
    key: str,
    attr: str | None = None,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
    emit_policy: Literal["not_none", "truthy"] = "not_none",
    lenient: bool = False,
    strict_parse_error: bool = True,
) -> SurgeParamSpec:
    target_attr = attr or key.replace("-", "_")

    def parse_kwargs(_record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
        if key not in values:
            return {target_attr: None}
        try:
            parsed = _strict_int(values[key], key, minimum=minimum, maximum=maximum)
        except ValueError as exc:
            if lenient:
                return {target_attr: None}
            if strict_parse_error:
                raise SurgeParseError(str(exc)) from exc
            raise
        return {target_attr: parsed}

    def emit_params(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
        value = getattr(node, target_attr)
        if value is None or (emit_policy == "truthy" and not value):
            return []
        return [SurgeParameter(key, str(value))]

    return SurgeParamSpec(frozenset({key}), parse_kwargs=parse_kwargs, emit_params=emit_params)


def bool_param(
    key: str,
    attr: str | None = None,
    *,
    default: bool | None = False,
    emit_mode: Literal["true_only", "false_only", "not_none"] = "true_only",
    field_on_error: str | None = None,
) -> SurgeParamSpec:
    target_attr = attr or key.replace("-", "_")

    def parse_kwargs(_record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
        if key not in values:
            return {target_attr: default}
        try:
            return {target_attr: _strict_bool(values[key], key)}
        except ValueError as exc:
            if field_on_error is not None:
                raise SurgeParseError(str(exc), field=field_on_error, raw_message=True) from exc
            raise SurgeParseError(str(exc)) from exc

    def emit_params(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
        value = getattr(node, target_attr)
        if emit_mode == "true_only":
            return [SurgeParameter(key, "true")] if value else []
        if emit_mode == "false_only":
            return [SurgeParameter(key, "false")] if value is False else []
        return [SurgeParameter(key, str(value).lower())] if value is not None else []

    return SurgeParamSpec(frozenset({key}), parse_kwargs=parse_kwargs, emit_params=emit_params)


def parse_headers(value: str, *, separator: str = "|") -> dict[str, str]:
    headers: dict[str, str] = {}
    for item in value.split(separator):
        if ":" in item:
            key, header_value = item.split(":", 1)
            headers[key.strip()] = header_value.strip()
    return headers


def serialize_headers(headers: dict[str, str], *, separator: str, field: str) -> str:
    for key, value in headers.items():
        if (
            not isinstance(key, str)
            or not isinstance(value, str)
            or ":" in key
            or separator in key
            or separator in value
            or key != key.strip()
            or value != value.strip()
        ):
            raise SurgeEmissionError(
                "Surge headers contain an unrepresentable key or value",
                field=field,
                code="conversion.invalid-value",
            )
    return separator.join(f"{key}:{value}" for key, value in headers.items())


def headers_param(key: str = "headers", attr: str = "headers", *, separator: str = ";") -> SurgeParamSpec:
    return SurgeParamSpec(
        frozenset({key}),
        parse_kwargs=lambda _r, values: {
            attr: parse_headers(values[key], separator=separator) if values.get(key) else None
        },
        emit_params=lambda node, _k: (
            [SurgeParameter(key, serialize_headers(val, separator=separator, field=attr))]
            if (val := getattr(node, attr))
            else []
        ),
    )


def csv_section_param(key: str, attr: str) -> SurgeParamSpec:
    return SurgeParamSpec(
        frozenset({key}),
        multi_value_keys=frozenset({key}),
        parse_kwargs=lambda record, _v: {
            attr: [v for entry in record.parameters.get_all(key) for v in split_comma_separated(entry)] or None
        },
        emit_params=lambda node, _k: (
            [SurgeParameter(key, serialize_comma_separated(val))] if (val := getattr(node, attr)) else []
        ),
    )


def build_surge_tls(
    values: dict[str, str],
    *,
    enabled: bool = True,
    strip_single_alpn: bool = False,
) -> TLSSettings:
    sni = values.get("sni")
    alpn = values.get("alpn")
    alpn_list = (
        [part.strip() for part in alpn.split(",")]
        if alpn and ("," in alpn or strip_single_alpn)
        else ([alpn] if alpn else None)
    )
    ech_raw = values.get("ech-config")
    ech_b64 = extract_ech_config_base64(ech_raw) if ech_raw is not None else None
    return TLSSettings(
        enabled=enabled,
        server_name=None if sni == "off" else sni,
        skip_cert_verify=values.get("skip-cert-verify") == "true",
        alpn=alpn_list,
        sni_disabled=sni == "off",
        verify_name=values.get("server-cert-verify-name"),
        certificate_sha256=values.get("server-cert-fingerprint-sha256"),
        client_cert_ref=values.get("client-cert"),
        client_fingerprint=values.get("client-fingerprint"),
        ech_opts={"enable": True, "config": ech_b64} if ech_b64 else None,
    )


def tls_param(
    *,
    mode: Literal["always", "optional", "keyword"] = "always",
    enabled_keywords: Collection[str] = (),
    strip_single_alpn: bool = False,
    reality: bool = False,
) -> SurgeParamSpec:
    kw_set = frozenset(enabled_keywords)
    consumed = (
        ("tls", "reality-public-key", "reality-short-id", "reality-mldsa65-verify")
        if reality
        else (("tls",) if mode == "optional" else ())
    )

    def parse_kwargs(record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
        flag = values.get("tls") == "true"
        enabled = (
            True
            if mode == "always"
            else ((record.type.lower() in kw_set or flag) if mode == "keyword" else flag)
        )
        tls = build_surge_tls(values, enabled=enabled, strip_single_alpn=strip_single_alpn)
        if reality:
            if "reality-short-id" in values and "reality-public-key" not in values:
                raise SurgeParseError(
                    "REALITY short ID requires a public key",
                    field="tls.reality_opts.short-id",
                    raw_message=True,
                )
            if "reality-mldsa65-verify" in values and "reality-public-key" not in values:
                raise SurgeParseError(
                    "REALITY ML-DSA-65 verification key requires a public key",
                    field="tls.reality_opts.mldsa65-verify",
                    raw_message=True,
                )
            if "reality-public-key" in values:
                tls.enabled = True
                reality_opts: dict[str, str | bool] = {
                    "public-key": values["reality-public-key"],
                    "short-id": values.get("reality-short-id", ""),
                }
                if "reality-mldsa65-verify" in values:
                    reality_opts["mldsa65-verify"] = values["reality-mldsa65-verify"]
                tls.reality_opts = reality_opts
                tls.skip_cert_verify = False
                tls.certificate_sha256 = None
                tls.verify_name = None
        return {"tls": tls}

    def emit_params(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
        if not reality or not node.tls.reality_opts:
            return []
        out = [SurgeParameter("reality-public-key", str(node.tls.reality_opts["public-key"]))]
        if sid := node.tls.reality_opts.get("short-id"):
            out.append(SurgeParameter("reality-short-id", str(sid)))
        if mldsa := node.tls.reality_opts.get("mldsa65-verify"):
            out.append(SurgeParameter("reality-mldsa65-verify", str(mldsa)))
        return out

    return SurgeParamSpec(frozenset(consumed), parse_kwargs=parse_kwargs, emit_params=emit_params)


def emit_ws_params(transport: TransportSettings, *, allow_empty_path: bool = False) -> list[SurgeParameter]:
    if transport.network not in {Network.WS, Network.HTTPUPGRADE}:
        return []
    out = [SurgeParameter("ws", "true")]
    if transport.network == Network.HTTPUPGRADE:
        out.append(SurgeParameter("ws-http-upgrade", "true"))
    if isinstance(transport.path, list):
        raise SurgeEmissionError(
            "Surge WebSocket/HTTPUpgrade requires a single path",
            field="transport.path",
            code="conversion.invalid-value",
        )
    if (transport.path is not None) if allow_empty_path else bool(transport.path):
        out.append(SurgeParameter("ws-path", str(transport.path)))
    headers = dict(transport.headers or {})
    if transport.network == Network.HTTPUPGRADE and transport.host:
        if isinstance(transport.host, list) and len(transport.host) != 1:
            raise SurgeEmissionError(
                "Surge HTTPUpgrade requires a single Host value",
                field="transport.host",
                code="conversion.invalid-value",
            )
        host_val = transport.host[0] if isinstance(transport.host, list) else transport.host
        for hk, hv in headers.items():
            if hk.lower() == "host" and hv != host_val:
                raise SurgeEmissionError(
                    "Conflicting HTTPUpgrade host and Host header",
                    field="transport.host",
                    code="conversion.invalid-value",
                )
        if not any(hk.lower() == "host" for hk in headers):
            headers = {"Host": host_val, **headers}
    if headers:
        out.append(SurgeParameter("ws-headers", serialize_headers(headers, separator="|", field="transport.headers")))
    return out


def ws_transport_param(*, allow_empty_path: bool = False) -> SurgeParamSpec:
    def parse_kwargs(_record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
        if "ws" in values:
            try:
                enabled = _strict_bool(values["ws"], "ws")
            except ValueError as exc:
                raise SurgeParseError(str(exc)) from exc
        else:
            enabled = False
        if "ws-http-upgrade" in values:
            try:
                http_upgrade = _strict_bool(values["ws-http-upgrade"], "ws-http-upgrade")
            except ValueError as exc:
                raise SurgeParseError(str(exc), field="transport.network", raw_message=True) from exc
        else:
            http_upgrade = False
        if http_upgrade and not enabled:
            raise SurgeParseError("ws-http-upgrade requires ws=true", field="transport.network", raw_message=True)
        if not enabled:
            for key, attr in (("ws-path", "path"), ("ws-headers", "headers")):
                if key in values:
                    raise SurgeParseError("WebSocket parameters require ws=true", field=f"transport.{attr}", raw_message=True)
            return {"transport": TransportSettings()}
        return {
            "transport": TransportSettings(
                network=Network.HTTPUPGRADE if http_upgrade else Network.WS,
                path=values.get("ws-path"),
                headers=parse_headers(values["ws-headers"]) if values.get("ws-headers") else None,
            )
        }

    return SurgeParamSpec(
        frozenset({"ws", "ws-http-upgrade", "ws-path", "ws-headers"}),
        parse_kwargs=parse_kwargs,
        emit_params=lambda node, _k: emit_ws_params(node.transport, allow_empty_path=allow_empty_path),
    )


def server_str(node: Node) -> str:
    server = node.server
    if isinstance(server, list) and len(server) != 1:
        raise SurgeServerError("Surge requires exactly one server address")
    value = str(server[0]) if isinstance(server, list) else str(server)
    if "=" in value:
        raise SurgeServerError("Surge positional server cannot contain '='")
    return value


def section_scalar(value: str, field: str) -> str:
    if value != value.strip() or value.splitlines() != [value]:
        raise SurgeEmissionError(
            "Surge section scalar cannot contain line breaks or surrounding whitespace",
            field=field,
            code="conversion.invalid-value",
        )
    return value


def append_unknown_section_lines(
    lines: list[str], existing: SurgeNamedSection | None, known_keys: Collection[str]
) -> tuple[str, ...]:
    for raw_line in existing.lines if existing else ():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith(("#", "//")) or "=" not in stripped:
            lines.append(raw_line)
        elif stripped.split("=", 1)[0].strip().lower() not in known_keys:
            lines.append(raw_line)
    return tuple(lines)


def section_values(section: SurgeNamedSection) -> dict[str, list[str]]:
    values: dict[str, list[str]] = {}
    for raw_line in section.lines:
        line = raw_line.strip()
        if line and not line.startswith(("#", "//")) and "=" in line:
            key, value = line.split("=", 1)
            values.setdefault(key.strip().lower(), []).append(value.strip())
    return values


def require_section(
    record: SurgeProxyRecord,
    named_sections: dict[tuple[str, str], SurgeNamedSection],
    kind: str,
    label: str,
) -> tuple[str, tuple[str, str], SurgeNamedSection, dict[str, list[str]]]:
    section_name = record.parameters.get("section-name")
    if not section_name:
        raise ValueError("section-name is required")
    section_key = (kind, section_name)
    section = named_sections.get(section_key)
    if section is None:
        raise ValueError(f"referenced {label} section '{section_name}' is missing")
    return section_name, section_key, section, section_values(section)


def client_id_bytes(value: str) -> list[int] | None:
    parts = value.split("/")
    if len(parts) == 3 and all(part.isdigit() for part in parts):
        candidate = [int(part) for part in parts]
        if all(0 <= item <= 255 for item in candidate):
            return candidate
    if hex_match := _CLIENT_ID_HEX_RE.fullmatch(value):
        hex_str = hex_match.group(1)
        return [int(hex_str[0:2], 16), int(hex_str[2:4], 16), int(hex_str[4:6], 16)]
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return None
    return list(decoded) if len(decoded) == 3 else None


def validate_common_raw_parameters(values: dict[str, str], keyword: str) -> None:
    for key in _COMMON_BOOL_KEYS:
        if key in values:
            try:
                _strict_bool(values[key], key)
            except ValueError as exc:
                if keyword == "vless" and key == "tls":
                    raise SurgeParseError(str(exc), field="tls.enabled", raw_message=True) from exc
                raise SurgeParseError(str(exc)) from exc
    if "always-use-connect" in values and keyword not in {"http", "https"}:
        raise SurgeParseError("always-use-connect is only supported by Surge http/https")
    if "client-fingerprint" in values:
        if values["client-fingerprint"] not in SURGE_CLIENT_FINGERPRINTS:
            raise SurgeParseError(
                "client-fingerprint must be one of auto, apple-26, chromium-155, none",
                field="tls.client_fingerprint" if keyword == "vless" else None,
                raw_message=keyword == "vless",
            )
        if keyword not in _SURGE_TLS_TCP_KEYWORDS:
            raise SurgeParseError(f"client-fingerprint is not supported by Surge {keyword}")
    if "ech-config" in values:
        if extract_ech_config_base64(values["ech-config"]) is None:
            raise SurgeParseError(
                "ech-config must be a valid base64 or base64url ECHConfigList",
                field="tls.ech_opts" if keyword == "vless" else None,
                raw_message=keyword == "vless",
            )
        if keyword not in _SURGE_TLS_ALL_KEYWORDS:
            raise SurgeParseError(f"ech-config is not supported by Surge {keyword}")
        if "reality-public-key" in values:
            raise SurgeParseError("Surge ech-config cannot be combined with REALITY", field="tls.ech_opts", raw_message=True)
    if "ip-version" in values:
        parse_surge_ip_version(values["ip-version"])
    for key in ("test-timeout", "shadow-tls-version"):
        if key in values:
            _strict_int(values[key], key)
    if {"shadow-tls-password", "shadow-tls-sni", "shadow-tls-version"} & values.keys() and not values.get("shadow-tls-password"):
        raise SurgeParseError("shadow-tls-password is required for Shadow TLS")


def apply_common_surge_options(
    node: Node,
    record: SurgeProxyRecord,
    consumed_parameters: frozenset[str],
    multi_value_parameters: frozenset[str],
) -> Node:
    kv = record.parameters.last_values
    node.dialer_proxy = kv.get("underlying-proxy")
    node.tfo = kv.get("tfo") == "true"
    node.ip_version = parse_surge_ip_version(kv.get("ip-version"))
    node.interface_name = kv.get("interface")
    opt_kwargs: dict[str, Any] = {
        attr: (kv[key] == "true" if kv.get(key) in {"true", "false"} else None)
        for key, attr in SURGE_POLICY_BOOL_OPTIONS
    }
    opt_kwargs.update({attr: kv.get(key) for key, attr in SURGE_POLICY_SCALAR_OPTIONS if attr != "test_timeout"})
    opt_kwargs["test_timeout"] = int(kv["test-timeout"]) if "test-timeout" in kv else None
    node.surge_options = SurgePolicyOptions(**opt_kwargs)
    st_ver = kv.get("shadow-tls-version")
    node.shadow_tls = ShadowTLSSettings(
        password=kv.get("shadow-tls-password"),
        server_name=kv.get("shadow-tls-sni"),
        version=int(st_ver) if st_ver is not None else 2,
    )

    consumed = SURGE_COMMON_PARAMETERS | consumed_parameters
    preserved = [
        (p.key, p.value)
        for p in record.parameters
        if p.key not in multi_value_parameters and p.key not in consumed
    ]
    semantic = [k for k in _COMMON_SEMANTIC_KEYS if k in kv]
    if record.type.lower() == "anytls" and kv.get("reuse") == "false":
        semantic.append("reuse")
    if preserved or semantic:
        ext = node.source_extensions.setdefault("surge", {})
        ext.update({
            "parameters": preserved,
            "semantic_fields": list(dict.fromkeys([*ext.get("semantic_fields", []), *semantic])),
        })
    return node


def emit_common_surge_options(node: Node) -> list[SurgeParameter]:
    params: list[SurgeParameter] = []
    if (tls := getattr(node, "tls", None)) and tls.enabled:
        if isinstance(node, (VmessNode, VlessNode)):
            params.append(SurgeParameter("tls", "true"))
        if tls.skip_cert_verify:
            params.append(SurgeParameter("skip-cert-verify", "true"))
        if tls.sni_disabled:
            params.append(SurgeParameter("sni", "off"))
        elif tls.server_name:
            if tls.server_name == "off":
                raise SurgeEmissionError(
                    "Surge cannot represent a literal SNI equal to its disable instruction",
                    field="tls.server_name",
                    code="conversion.invalid-value",
                )
            params.append(SurgeParameter("sni", tls.server_name))
        if tls.verify_name:
            params.append(SurgeParameter("server-cert-verify-name", tls.verify_name))
        if tls.certificate_sha256:
            params.append(SurgeParameter("server-cert-fingerprint-sha256", tls.certificate_sha256))
        if tls.alpn:
            if (
                tls.alpn == [""]
                or any("," in v for v in tls.alpn)
                or (
                    (len(tls.alpn) > 1 or isinstance(node, (MasqueNode, TrustTunnelNode)))
                    and any(v != v.strip() for v in tls.alpn)
                )
            ):
                raise SurgeEmissionError(
                    "Surge cannot preserve these ALPN list elements",
                    field="tls.alpn",
                    code="conversion.invalid-value",
                )
            params.append(SurgeParameter("alpn", ",".join(tls.alpn)))
        if tls.client_cert_ref:
            params.append(SurgeParameter("client-cert", tls.client_cert_ref))
        if tls.client_fingerprint:
            params.append(SurgeParameter("client-fingerprint", tls.client_fingerprint))
        if tls.ech_opts and tls.ech_opts.get("enable") is not False and tls.ech_opts.get("config"):
            ech_b64 = extract_ech_config_base64(str(tls.ech_opts["config"]))
            if ech_b64:
                params.append(SurgeParameter("ech-config", ech_b64))

    if node.shadow_tls.enabled:
        params.append(SurgeParameter("shadow-tls-password", str(node.shadow_tls.password)))
        if node.shadow_tls.server_name:
            params.append(SurgeParameter("shadow-tls-sni", node.shadow_tls.server_name))
        if node.shadow_tls.version != 2:
            params.append(SurgeParameter("shadow-tls-version", str(node.shadow_tls.version)))

    if node.udp and isinstance(node, (ShadowsocksNode, Socks5Node)):
        params.append(SurgeParameter("udp-relay", "true"))
    if node.tfo:
        params.append(SurgeParameter("tfo", "true"))
    if node.ip_version and node.ip_version != "dual":
        params.append(SurgeParameter("ip-version", emit_surge_ip_version(node.ip_version)))
    if node.dialer_proxy:
        params.append(SurgeParameter("underlying-proxy", node.dialer_proxy))
    if node.interface_name:
        params.append(SurgeParameter("interface", node.interface_name))

    opts = node.surge_options
    for key, attr in SURGE_POLICY_BOOL_OPTIONS:
        if (value := getattr(opts, attr)) is not None:
            params.append(SurgeParameter(key, str(value).lower()))
    for key, attr in SURGE_POLICY_SCALAR_OPTIONS:
        if (value := getattr(opts, attr)) is not None:
            params.append(SurgeParameter(key, str(value)))
    return params
