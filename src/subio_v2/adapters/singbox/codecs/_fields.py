from __future__ import annotations

import base64
import binascii
from contextlib import contextmanager
import re
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
    ValidationError,
)

from subio_v2.core.nodes import BaseNode, Network, Node, SmuxSettings, TLSSettings, TransportSettings
from subio_v2.protocols.validators import UINT32_MAX


class SingBoxCodecError(ValueError):
    def __init__(self, field: str, message: str, code: str):
        super().__init__(message)
        self.field = field
        self.code = code


_COMMON_KEYS = frozenset({
    "type", "tag", "detour", "bind_interface", "routing_mark", "tcp_fast_open", "tcp_multi_path",
})
_UNSAFE_FIELDS = frozenset({
    "protect_path", "netns", "certificate_path", "client_certificate_path", "client_key_path",
    "private_key_path", "static_key_path", "config_path", "state_dir", "state_directory",
    "taildrop_directory", "interactive_login",
})
_TLS_KEYS = frozenset({
    "enabled", "disable_sni", "server_name", "insecure", "alpn",
    "utls", "reality", "ech", "client_certificate", "client_key",
})
_UTLS_KEYS = frozenset({"enabled", "fingerprint"})
_REALITY_KEYS = frozenset({"enabled", "public_key", "short_id"})
_ECH_KEYS = frozenset({"enabled", "config", "query_server_name"})
_UTLS_FINGERPRINTS = frozenset({
    "chrome", "firefox", "edge", "safari", "360", "qq", "ios", "android", "random", "randomized",
})
_MULTIPLEX_PROTOCOLS = frozenset({"smux", "yamux", "h2mux"})
_MULTIPLEX_KEYS = frozenset({
    "enabled", "protocol", "max_connections", "min_streams", "max_streams", "padding", "brutal",
})
_BRUTAL_KEYS = frozenset({"enabled", "up_mbps", "down_mbps"})
_ROUTING_MARK_MAX = UINT32_MAX
_LIFECYCLE_FIELDS = frozenset({"original_name", "extra", "source_extensions", "source_provider", "source_context"})
_ENDPOINT_COMMON_NODE_FIELDS = (
    frozenset({"name", "type", "udp", "tfo", "mptcp", "dialer_proxy", "interface_name", "routing_mark"})
    | _LIFECYCLE_FIELDS
)
_DURATION_RE = re.compile(r"^(?:([0-9]+)h)?(?:([0-9]+)m)?(?:([0-9]+)s)?$")
_PORT_RANGE_COLON_RE = re.compile(r"^([0-9]{1,5}):([0-9]{1,5})$")
_PORT_RANGE_HYPHEN_RE = re.compile(r"^([0-9]{1,5})(?:-([0-9]{1,5}))?$")
_EVEN_HEX_RE = re.compile(r"^(?:[0-9a-fA-F]{2}){0,8}$")


def unsupported_field_code(field: str) -> str:
    leaf = field.rsplit(".", 1)[-1]
    if leaf in _UNSAFE_FIELDS or (leaf.endswith("_path") and leaf != "tcp_multi_path"):
        return "parse.singbox.unsafe-field"
    return "parse.singbox.unsupported-field"


def _is_inline_pem(value: object) -> bool:
    if not isinstance(value, str):
        return False
    stripped = value.strip()
    return stripped.startswith("-----BEGIN ") and "\n-----END " in stripped and stripped.endswith("-----")


def _extract_ech_b64(raw: str) -> str | None:
    stripped = raw.strip()
    if stripped.startswith("-----BEGIN ECH CONFIGS-----") and stripped.endswith("-----END ECH CONFIGS-----"):
        body = stripped.removeprefix("-----BEGIN ECH CONFIGS-----").removesuffix("-----END ECH CONFIGS-----")
        stripped = "".join(body.split())
    if not stripped or any(c.isspace() for c in stripped):
        return None
    try:
        decoded = base64.b64decode(stripped + "=" * (-len(stripped) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        return None
    return stripped if decoded else None


def _to_pem_ech_config(raw: str) -> str | None:
    stripped = raw.strip()
    if stripped.startswith("-----BEGIN ECH CONFIGS-----") and stripped.endswith("-----END ECH CONFIGS-----"):
        return stripped if _extract_ech_b64(stripped) is not None else None
    b64 = _extract_ech_b64(stripped)
    if b64 is None:
        return None
    # Normalize base64url to standard padded base64 for PEM compatibility
    decoded = base64.b64decode(b64 + "=" * (-len(b64) % 4), altchars=b"-_", validate=True)
    std_b64 = base64.b64encode(decoded).decode("ascii")
    return f"-----BEGIN ECH CONFIGS-----\n{std_b64}\n-----END ECH CONFIGS-----"


def _is_valid_reality_pk(value: object) -> bool:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return False
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(decoded) == 32


def _optional_string(data: dict[str, Any], key: str) -> str | None:
    if (value := data.get(key)) is None:
        return None
    if not isinstance(value, str):
        raise SingBoxCodecError(key, f"Sing-box field '{key}' must be a string", "parse.singbox.invalid-field")
    return value


def _optional_bool(data: dict[str, Any], key: str, default: bool = False) -> bool:
    value = data.get(key, default)
    if type(value) is not bool:
        raise SingBoxCodecError(key, f"Sing-box field '{key}' must be a boolean", "parse.singbox.invalid-field")
    return value


def _optional_int(data: dict[str, Any], key: str) -> int | None:
    if (value := data.get(key)) is None:
        return None
    if type(value) is not int:
        raise SingBoxCodecError(key, f"Sing-box field '{key}' must be an integer", "parse.singbox.invalid-field")
    return value


def _is_uint32(value: Any) -> bool:
    return type(value) is int and 0 <= value <= UINT32_MAX


def _parse_duration_seconds(data: dict[str, Any], key: str, *, allow_zero: bool = False) -> int | None:
    if (raw := data.get(key)) is None:
        return None
    if not isinstance(raw, str) or not raw:
        raise SingBoxCodecError(key, f"Sing-box field '{key}' must be a duration string", "parse.singbox.invalid-field")
    if raw == "0" and allow_zero:
        return 0
    match = _DURATION_RE.fullmatch(raw)
    if match is None or not any(match.groups()):
        code = "parse.singbox.unsupported-field" if re.fullmatch(r"[0-9]+(?:ns|us|µs|ms)", raw) else "parse.singbox.invalid-field"
        raise SingBoxCodecError(key, f"Sing-box duration '{key}' must be whole seconds (e.g. '30s')", code)
    hours = int(match[1] or 0)
    minutes = int(match[2] or 0)
    seconds = int(match[3] or 0)
    total = hours * 3600 + minutes * 60 + seconds
    if (total < 0 if allow_zero else total <= 0) or total > UINT32_MAX:
        raise SingBoxCodecError(key, f"Sing-box duration '{key}' is out of range", "parse.singbox.invalid-field")
    return total


def _parse_server_ports(data: dict[str, Any]) -> str | None:
    items = _string_or_list(data, "server_ports")
    if items is None:
        return None
    if not items:
        raise SingBoxCodecError("server_ports", "Sing-box server_ports must not be empty", "parse.singbox.invalid-field")
    ranges: list[str] = []
    for item in items:
        match = _PORT_RANGE_COLON_RE.fullmatch(item)
        if match is None:
            raise SingBoxCodecError("server_ports", "Sing-box server_ports entries must use 'start:end' range format", "parse.singbox.invalid-field")
        start, end = int(match[1]), int(match[2])
        if not 1 <= start <= end <= 65535:
            raise SingBoxCodecError("server_ports", "Sing-box server_ports must be between 1 and 65535", "parse.singbox.invalid-field")
        ranges.append(f"{start}-{end}")
    return ",".join(ranges)


def _encode_server_ports(ports: str) -> list[str] | None:
    parts = [p.strip() for p in ports.split(",")]
    if not parts or any(not p for p in parts):
        return None
    encoded: list[str] = []
    for part in parts:
        match = _PORT_RANGE_HYPHEN_RE.fullmatch(part)
        if match is None:
            return None
        start = int(match[1])
        end = int(match[2]) if match[2] is not None else start
        if not 1 <= start <= end <= 65535:
            return None
        encoded.append(f"{start}:{end}")
    return encoded


def _reject_unknown_keys(
    data: dict[str, Any], allowed: frozenset[str], *, prefix: str, label: str
) -> None:
    if unknown := sorted(set(data) - allowed):
        field = f"{prefix}.{unknown[0]}"
        raise SingBoxCodecError(
            field, f"{label} field '{unknown[0]}' is not supported", unsupported_field_code(field)
        )


@contextmanager
def _prefix_codec_errors(prefix: str):
    try:
        yield
    except SingBoxCodecError as exc:
        raise SingBoxCodecError(f"{prefix}.{exc.field}", str(exc), exc.code) from exc


def _optional_uint32(data: dict[str, Any], key: str, label: str) -> int | None:
    value = _optional_int(data, key)
    if value is not None and not _is_uint32(value):
        raise SingBoxCodecError(key, f"{label} must be between 0 and {UINT32_MAX}", "parse.singbox.invalid-field")
    return value


def _optional_enum_string(data: dict[str, Any], key: str, allowed: frozenset[str]) -> str | None:
    value = _optional_string(data, key)
    if value is not None and value not in allowed:
        raise SingBoxCodecError(key, f"Sing-box field '{key}' must be one of: {', '.join(sorted(allowed))}", "parse.singbox.invalid-field")
    return value


def _string_list(value: Any, field: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return value
    raise SingBoxCodecError(field, f"Sing-box field '{field}' must be a string or string array", "parse.singbox.invalid-field")


def _str_or_str_list(value: Any) -> Any:
    return [value] if isinstance(value, str) else value


_StrList = Annotated[list[StrictStr], BeforeValidator(_str_or_str_list)]
_NonEmptyStr = Annotated[StrictStr, Field(min_length=1)]


class _SingBoxUTLSInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    enabled: StrictBool = False
    fingerprint: StrictStr | None = None


class _SingBoxRealityInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    enabled: StrictBool = False
    public_key: StrictStr = ""
    short_id: StrictStr = ""


class _SingBoxECHInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    enabled: StrictBool = False
    config: _StrList | None = None
    query_server_name: StrictStr | None = None


class _SingBoxTLSInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    enabled: StrictBool | None = None
    disable_sni: StrictBool = False
    server_name: StrictStr | None = None
    insecure: StrictBool = False
    alpn: _StrList | None = None
    utls: _SingBoxUTLSInput | None = None
    reality: _SingBoxRealityInput | None = None
    ech: _SingBoxECHInput | None = None
    client_certificate: _StrList | None = None
    client_key: _StrList | None = None


class _SingBoxCommonInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="ignore", hide_input_in_errors=True)

    tag: _NonEmptyStr
    detour: StrictStr | None = None
    bind_interface: StrictStr | None = None
    routing_mark: Annotated[StrictInt, Field(ge=0, le=UINT32_MAX)] | None = None
    tcp_fast_open: StrictBool = False
    tcp_multi_path: StrictBool = False


def _raise_pydantic_codec_error(exc: ValidationError, *, prefix: str = "") -> None:
    first = exc.errors()[0]
    field = ".".join(str(p) for p in first["loc"] if isinstance(p, str)) or (prefix or "node")
    if prefix and not field.startswith(f"{prefix}."):
        field = f"{prefix}.{field}" if field != prefix else prefix
    raise SingBoxCodecError(field, first["msg"], "parse.singbox.invalid-field") from None


def _parse_tls(
    value: Any,
    *,
    force_enabled: bool,
    utls_supported: bool = False,
    reality_supported: bool = False,
) -> TLSSettings:
    if value is None:
        return TLSSettings(enabled=force_enabled)
    if isinstance(value, dict):
        _reject_unknown_keys(value, _TLS_KEYS, prefix="tls", label="Sing-box TLS")
        if isinstance(value.get("utls"), dict):
            _reject_unknown_keys(value["utls"], _UTLS_KEYS, prefix="tls.utls", label="Sing-box uTLS")
        if isinstance(value.get("reality"), dict):
            _reject_unknown_keys(value["reality"], _REALITY_KEYS, prefix="tls.reality", label="Sing-box REALITY")
        if isinstance(value.get("ech"), dict):
            _reject_unknown_keys(value["ech"], _ECH_KEYS, prefix="tls.ech", label="Sing-box ECH")
    try:
        parsed = _SingBoxTLSInput.model_validate(value)
    except ValidationError as exc:
        _raise_pydantic_codec_error(exc, prefix="tls")
        raise  # pragma: no cover

    client_fingerprint: str | None = None
    if parsed.utls is not None:
        if not utls_supported:
            raise SingBoxCodecError("tls.utls", "Sing-box uTLS is not supported by this outbound", "parse.singbox.unsupported-field")
        if parsed.utls.fingerprint is not None and parsed.utls.fingerprint not in _UTLS_FINGERPRINTS:
            raise SingBoxCodecError("tls.utls.fingerprint", "Unsupported sing-box uTLS fingerprint", "parse.singbox.invalid-field")
        if parsed.utls.enabled:
            client_fingerprint = parsed.utls.fingerprint or "chrome"

    reality_opts: dict[str, str | bool] | None = None
    if parsed.reality is not None:
        if not reality_supported:
            raise SingBoxCodecError("tls.reality", "Sing-box REALITY is not supported by this outbound", "parse.singbox.unsupported-field")
        if parsed.reality.enabled:
            if parsed.utls is None or not parsed.utls.enabled:
                raise SingBoxCodecError("tls.utls", "Sing-box REALITY requires enabled uTLS", "parse.singbox.invalid-field")
            if not _is_valid_reality_pk(parsed.reality.public_key):
                raise SingBoxCodecError("tls.reality.public_key", "Sing-box REALITY requires a 32-byte Base64 public_key", "parse.singbox.invalid-field")
            if _EVEN_HEX_RE.fullmatch(parsed.reality.short_id) is None:
                raise SingBoxCodecError("tls.reality.short_id", "Sing-box REALITY short_id must be even-length hex up to 16 digits", "parse.singbox.invalid-field")
            reality_opts = {"public-key": parsed.reality.public_key}
            if parsed.reality.short_id:
                reality_opts["short-id"] = parsed.reality.short_id

    ech_opts: dict[str, Any] | None = None
    if parsed.ech is not None:
        cfg_joined = "\n".join(parsed.ech.config).strip() if parsed.ech.config else ""
        if cfg_joined:
            if not (cfg_joined.startswith("-----BEGIN ECH CONFIGS-----") and cfg_joined.endswith("-----END ECH CONFIGS-----")) or _extract_ech_b64(cfg_joined) is None:
                raise SingBoxCodecError("tls.ech.config", "Sing-box ECH config must be a valid ECH CONFIGS PEM block", "parse.singbox.invalid-field")
        if parsed.ech.enabled or cfg_joined or parsed.ech.query_server_name:
            ech_opts = {"enable": parsed.ech.enabled}
            if cfg_joined:
                ech_opts["config"] = cfg_joined
            if parsed.ech.query_server_name:
                ech_opts["query-server-name"] = parsed.ech.query_server_name

    cert_str = "\n".join(parsed.client_certificate).strip() if parsed.client_certificate else None
    key_str = "\n".join(parsed.client_key).strip() if parsed.client_key else None
    cert_str = cert_str or None
    key_str = key_str or None
    if bool(cert_str) != bool(key_str):
        raise SingBoxCodecError("tls.client_certificate", "Sing-box mTLS requires both client_certificate and client_key", "parse.singbox.invalid-field")
    if cert_str and not _is_inline_pem(cert_str):
        raise SingBoxCodecError("tls.client_certificate", "Sing-box client_certificate must be inline PEM", "parse.singbox.invalid-field")
    if key_str and not _is_inline_pem(key_str):
        raise SingBoxCodecError("tls.client_key", "Sing-box client_key must be inline PEM", "parse.singbox.invalid-field")

    return TLSSettings(
        enabled=force_enabled if parsed.enabled is None else parsed.enabled,
        sni_disabled=parsed.disable_sni,
        server_name=parsed.server_name,
        skip_cert_verify=parsed.insecure,
        alpn=parsed.alpn,
        client_fingerprint=client_fingerprint,
        reality_opts=reality_opts,
        ech_opts=ech_opts,
        certificate=cert_str,
        private_key=key_str,
    )


def _check_tls(tls: TLSSettings, *, utls_supported: bool, reality_supported: bool) -> list[str]:
    bad: list[str] = []
    if tls.client_fingerprint is not None:
        if not utls_supported or tls.client_fingerprint not in _UTLS_FINGERPRINTS:
            bad.append("tls.client_fingerprint")
    if tls.reality_opts is not None:
        if not reality_supported:
            bad.append("tls.reality_opts")
        else:
            if not tls.enabled:
                bad.append("tls.enabled")
            if not tls.server_name or tls.sni_disabled:
                bad.append("tls.server_name")
            if not _is_valid_reality_pk(tls.reality_opts.get("public-key")):
                bad.append("tls.reality_opts.public-key")
            sid = tls.reality_opts.get("short-id", "")
            if not isinstance(sid, str) or _EVEN_HEX_RE.fullmatch(sid) is None:
                bad.append("tls.reality_opts.short-id")
            for extra_k in sorted(set(tls.reality_opts) - {"public-key", "short-id"}):
                bad.append(f"tls.reality_opts.{extra_k}")
    if tls.ech_opts is not None:
        if any(k not in {"enable", "config", "query-server-name"} for k in tls.ech_opts):
            bad.append("tls.ech_opts")
        elif (cfg := tls.ech_opts.get("config")) is not None:
            if not isinstance(cfg, str) or _to_pem_ech_config(cfg) is None:
                bad.append("tls.ech_opts")
    if bool(tls.certificate) != bool(tls.private_key):
        bad.append("tls.certificate" if not tls.certificate else "tls.private_key")
    else:
        if tls.certificate and not _is_inline_pem(tls.certificate):
            bad.append("tls.certificate")
        if tls.private_key and not _is_inline_pem(tls.private_key):
            bad.append("tls.private_key")
    return bad


def _emit_tls(tls: TLSSettings) -> dict[str, Any]:
    out: dict[str, Any] = {"enabled": tls.enabled}
    if tls.sni_disabled:
        out["disable_sni"] = True
    if tls.server_name:
        out["server_name"] = tls.server_name
    if tls.skip_cert_verify:
        out["insecure"] = True
    if tls.alpn:
        out["alpn"] = list(tls.alpn)
    if tls.client_fingerprint or tls.reality_opts:
        out["utls"] = {"enabled": True, "fingerprint": tls.client_fingerprint or "chrome"}
    if tls.reality_opts:
        reality: dict[str, Any] = {"enabled": True, "public_key": str(tls.reality_opts["public-key"])}
        if sid := tls.reality_opts.get("short-id"):
            reality["short_id"] = str(sid)
        out["reality"] = reality
    if tls.ech_opts:
        ech: dict[str, Any] = {"enabled": bool(tls.ech_opts.get("enable", True))}
        if cfg := tls.ech_opts.get("config"):
            pem_cfg = _to_pem_ech_config(str(cfg))
            if pem_cfg:
                ech["config"] = pem_cfg
        if qsn := tls.ech_opts.get("query-server-name"):
            ech["query_server_name"] = str(qsn)
        out["ech"] = ech
    if tls.certificate and tls.private_key:
        out["client_certificate"] = tls.certificate
        out["client_key"] = tls.private_key
    return out


def _emit_optional_tls(out: dict[str, Any], tls: TLSSettings) -> None:
    if (
        tls.enabled
        or tls.server_name
        or tls.alpn
        or tls.client_fingerprint
        or tls.reality_opts
        or tls.ech_opts
        or tls.certificate
        or tls.private_key
    ):
        out["tls"] = _emit_tls(tls)


def _parse_http_headers(raw: Any, prefix: str) -> dict[str, str | list[str]] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise SingBoxCodecError(prefix, f"Sing-box '{prefix}' must be an object", "parse.singbox.invalid-field")
    headers: dict[str, str | list[str]] = {}
    for k, v in raw.items():
        if not isinstance(k, str):
            raise SingBoxCodecError(prefix, "Header keys must be strings", "parse.singbox.invalid-field")
        if isinstance(v, str):
            headers[k] = v
        elif isinstance(v, list) and all(isinstance(i, str) for i in v):
            headers[k] = v[0] if len(v) == 1 else list(v)
        else:
            raise SingBoxCodecError(f"{prefix}.{k}", "Header values must be strings or string arrays", "parse.singbox.invalid-field")
    return headers or None


def _parse_v2ray_transport(raw: Any, *, tls_enabled: bool) -> TransportSettings:
    if raw is None:
        return TransportSettings()
    if not isinstance(raw, dict):
        raise SingBoxCodecError("transport", "Sing-box transport must be an object", "parse.singbox.invalid-field")
    tr_type = _optional_string(raw, "type")
    if tr_type == "ws":
        _reject_unknown_keys(
            raw, frozenset({"type", "path", "headers", "max_early_data", "early_data_header_name"}),
            prefix="transport", label="Sing-box WS transport",
        )
        with _prefix_codec_errors("transport"):
            return TransportSettings(
                network=Network.WS,
                path=_optional_string(raw, "path"),
                headers=_parse_http_headers(raw.get("headers"), "headers"),
                max_early_data=_optional_uint32(raw, "max_early_data", "Sing-box max_early_data"),
                early_data_header_name=_optional_string(raw, "early_data_header_name"),
            )
    if tr_type == "grpc":
        _reject_unknown_keys(raw, frozenset({"type", "service_name"}), prefix="transport", label="Sing-box gRPC transport")
        with _prefix_codec_errors("transport"):
            return TransportSettings(network=Network.GRPC, grpc_service_name=_optional_string(raw, "service_name"))
    if tr_type == "httpupgrade":
        _reject_unknown_keys(
            raw, frozenset({"type", "host", "path", "headers"}),
            prefix="transport", label="Sing-box HTTPUpgrade transport",
        )
        with _prefix_codec_errors("transport"):
            return TransportSettings(
                network=Network.HTTPUPGRADE,
                host=_optional_string(raw, "host"),
                path=_optional_string(raw, "path"),
                headers=_parse_http_headers(raw.get("headers"), "headers"),
            )
    if tr_type == "http":
        _reject_unknown_keys(
            raw, frozenset({"type", "host", "path", "method", "headers"}),
            prefix="transport", label="Sing-box HTTP transport",
        )
        with _prefix_codec_errors("transport"):
            raw_host = raw.get("host")
            host: str | list[str] | None
            if raw_host is None or isinstance(raw_host, str):
                host = raw_host
            else:
                host = _string_list(raw_host, "host")
            return TransportSettings(
                network=Network.H2 if tls_enabled else Network.HTTP,
                host=host,
                path=_optional_string(raw, "path"),
                method=_optional_string(raw, "method") or "GET",
                headers=_parse_http_headers(raw.get("headers"), "headers"),
            )
    raise SingBoxCodecError("transport.type", f"Sing-box transport type '{tr_type}' is not supported", "parse.singbox.unsupported-field")


def _check_v2ray_transport(node: Node) -> list[str]:
    tr: TransportSettings = node.transport
    net = tr.network_value
    bad: list[str] = []
    if net not in {"tcp", "ws", "grpc", "http", "h2", "httpupgrade"}:
        return ["transport.network"]
    for attr in tr.inapplicable_set_attrs():
        bad.append(f"transport.{attr}")
    if net == "h2" and not node.tls.enabled:
        bad.append("transport.network")
    if net == "http" and node.tls.enabled:
        bad.append("transport.network")
    if isinstance(tr.path, list) and len(tr.path) != 1:
        bad.append("transport.path")
    if net == "httpupgrade" and isinstance(tr.host, list) and len(tr.host) != 1:
        bad.append("transport.host")
    if tr.max_early_data is not None and not _is_uint32(tr.max_early_data):
        bad.append("transport.max_early_data")
    if tr.headers is not None:
        for v in tr.headers.values():
            if not (isinstance(v, str) or (isinstance(v, list) and all(isinstance(i, str) for i in v))):
                bad.append("transport.headers")
                break
    return bad


def _emit_v2ray_transport(out: dict[str, Any], tr: TransportSettings) -> None:
    net = tr.network_value
    if net == "tcp":
        return
    path_str = tr.path[0] if isinstance(tr.path, list) else tr.path
    if net == "ws":
        payload: dict[str, Any] = {"type": "ws"}
        if path_str is not None:
            payload["path"] = path_str
        if tr.headers:
            payload["headers"] = dict(tr.headers)
        if tr.max_early_data is not None:
            payload["max_early_data"] = tr.max_early_data
        if tr.early_data_header_name is not None:
            payload["early_data_header_name"] = tr.early_data_header_name
        out["transport"] = payload
    elif net == "grpc":
        payload = {"type": "grpc"}
        if tr.grpc_service_name is not None:
            payload["service_name"] = tr.grpc_service_name
        out["transport"] = payload
    elif net == "httpupgrade":
        payload = {"type": "httpupgrade"}
        if tr.host:
            payload["host"] = tr.host[0] if isinstance(tr.host, list) else tr.host
        if path_str is not None:
            payload["path"] = path_str
        if tr.headers:
            payload["headers"] = dict(tr.headers)
        out["transport"] = payload
    elif net in {"http", "h2"}:
        payload = {"type": "http"}
        if tr.host:
            payload["host"] = list(tr.host) if isinstance(tr.host, list) else tr.host
        if path_str is not None:
            payload["path"] = path_str
        if tr.method and tr.method != "GET":
            payload["method"] = tr.method
        if tr.headers:
            payload["headers"] = dict(tr.headers)
        out["transport"] = payload


def _parse_multiplex(raw: Any) -> SmuxSettings:
    if raw is None:
        return SmuxSettings()
    if not isinstance(raw, dict):
        raise SingBoxCodecError("multiplex", "Sing-box multiplex must be an object", "parse.singbox.invalid-field")
    _reject_unknown_keys(raw, _MULTIPLEX_KEYS, prefix="multiplex", label="Sing-box multiplex")
    with _prefix_codec_errors("multiplex"):
        enabled = _optional_bool(raw, "enabled", False)
        protocol = _optional_enum_string(raw, "protocol", _MULTIPLEX_PROTOCOLS) or "h2mux"
        max_conn = _optional_uint32(raw, "max_connections", "multiplex.max_connections")
        min_str = _optional_uint32(raw, "min_streams", "multiplex.min_streams")
        max_str = _optional_uint32(raw, "max_streams", "multiplex.max_streams") or 0
        padding = _optional_bool(raw, "padding", False)
        if max_str > 0 and ((max_conn or 0) > 0 or (min_str or 0) > 0):
            raise SingBoxCodecError("max_streams", "Sing-box multiplex max_streams conflicts with max_connections/min_streams", "parse.singbox.invalid-field")
        brutal_opts: dict[str, Any] | None = None
        if (brutal := raw.get("brutal")) is not None:
            if not isinstance(brutal, dict):
                raise SingBoxCodecError("brutal", "Sing-box multiplex.brutal must be an object", "parse.singbox.invalid-field")
            _reject_unknown_keys(brutal, _BRUTAL_KEYS, prefix="brutal", label="Sing-box multiplex brutal")
            with _prefix_codec_errors("brutal"):
                b_enabled = _optional_bool(brutal, "enabled", False)
                b_up = _optional_int(brutal, "up_mbps")
                b_down = _optional_int(brutal, "down_mbps")
                if b_enabled and (not b_up or b_up <= 0 or not b_down or b_down <= 0):
                    raise SingBoxCodecError("up_mbps", "Sing-box brutal requires positive up_mbps and down_mbps", "parse.singbox.invalid-field")
                brutal_opts = {"enabled": b_enabled}
                if b_up is not None:
                    brutal_opts["up"] = b_up
                if b_down is not None:
                    brutal_opts["down"] = b_down
    if not enabled:
        return SmuxSettings()
    return SmuxSettings(
        enabled=True,
        protocol=protocol,
        max_connections=4 if max_conn is None else max_conn,
        min_streams=4 if min_str is None else min_str,
        max_streams=max_str,
        padding=padding,
        brutal_opts=brutal_opts,
    )


def _check_multiplex(smux: SmuxSettings) -> list[str]:
    if not smux.enabled:
        return []
    if smux.protocol not in _MULTIPLEX_PROTOCOLS:
        return ["smux"]
    if smux.max_streams < 0 or smux.max_connections < 0 or smux.min_streams < 0:
        return ["smux"]
    if smux.max_streams > 0 and (smux.max_connections not in {0, 4} or smux.min_streams not in {0, 4}):
        return ["smux"]
    if smux.brutal_opts is not None:
        if any(k not in {"enabled", "up", "down"} for k in smux.brutal_opts):
            return ["smux"]
        if smux.brutal_opts.get("enabled"):
            up, down = smux.brutal_opts.get("up"), smux.brutal_opts.get("down")
            if type(up) is not int or up <= 0 or type(down) is not int or down <= 0:
                return ["smux"]
    return []


def _emit_multiplex(out: dict[str, Any], smux: SmuxSettings) -> None:
    if not smux.enabled:
        return
    payload: dict[str, Any] = {"enabled": True, "protocol": smux.protocol}
    if smux.max_streams > 0:
        payload["max_streams"] = smux.max_streams
    else:
        payload["max_connections"] = smux.max_connections
        payload["min_streams"] = smux.min_streams
    if smux.padding:
        payload["padding"] = True
    if smux.brutal_opts:
        brutal: dict[str, Any] = {"enabled": bool(smux.brutal_opts.get("enabled", False))}
        if "up" in smux.brutal_opts:
            brutal["up_mbps"] = smux.brutal_opts["up"]
        if "down" in smux.brutal_opts:
            brutal["down_mbps"] = smux.brutal_opts["down"]
        payload["brutal"] = brutal
    out["multiplex"] = payload


def _parse_password_tls(
    data: dict[str, Any], *, force_tls: bool = True, utls_supported: bool = False, reality_supported: bool = False,
) -> dict[str, Any]:
    return {
        "password": _optional_string(data, "password") or "",
        "tls": _parse_tls(
            data.get("tls"), force_enabled=force_tls,
            utls_supported=utls_supported, reality_supported=reality_supported,
        ),
    }


def _emit_password_tls(out: dict[str, Any], node: Node) -> None:
    out["password"] = node.password
    out["tls"] = _emit_tls(node.tls)


def _emit_user_pass(out: dict[str, Any], node: Node) -> None:
    if node.username:
        out["username"] = node.username
    if node.password:
        out["password"] = node.password


def _parse_network(data: dict[str, Any]) -> bool:
    if (value := data.get("network")) is None:
        return True
    values = _string_list(value, "network")
    if values == ["tcp"]:
        return False
    if len(values) == 2 and set(values) == {"tcp", "udp"}:
        return True
    raise SingBoxCodecError(
        "network", "Sing-box network must be 'tcp' or contain both 'tcp' and 'udp'", "parse.singbox.unsupported-field",
    )


def _emit_no_fields(out: dict[str, Any], node: Node) -> None:
    return


def _keys(*values: str) -> frozenset[str]:
    return frozenset(values)


def _common_kwargs(
    data: dict[str, Any], *, udp: bool, kind: str = "endpoint", server: str | None = None, port: int | None = None,
) -> dict[str, Any]:
    mark = data.get("routing_mark")
    if mark is not None and type(mark) is not int:
        raise SingBoxCodecError("routing_mark", "String routing marks are not supported", "parse.singbox.unsupported-field")
    try:
        parsed = _SingBoxCommonInput.model_validate(data)
    except ValidationError as exc:
        _raise_pydantic_codec_error(exc)
        raise  # pragma: no cover
    return {
        "name": parsed.tag,
        "server": server,
        "port": port,
        "udp": udp,
        "dialer_proxy": parsed.detour,
        "interface_name": parsed.bind_interface,
        "routing_mark": parsed.routing_mark,
        "tfo": parsed.tcp_fast_open,
        "mptcp": parsed.tcp_multi_path,
    }


def _string_or_list(data: dict[str, Any], key: str) -> list[str] | None:
    return None if (val := data.get(key)) is None else list(_string_list(val, key))


def _required_string(data: dict[str, Any], key: str) -> str:
    if not (value := _optional_string(data, key)):
        raise SingBoxCodecError(key, f"Sing-box endpoint field '{key}' must be a non-empty string", "parse.singbox.invalid-field")
    return value


def _emit_common(out: dict[str, Any], node: BaseNode) -> None:
    if node.dialer_proxy:
        out["detour"] = node.dialer_proxy
    if node.interface_name:
        out["bind_interface"] = node.interface_name
    if node.routing_mark is not None:
        out["routing_mark"] = node.routing_mark
    if node.tfo:
        out["tcp_fast_open"] = True
    if node.mptcp:
        out["tcp_multi_path"] = True
