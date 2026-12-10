from __future__ import annotations

from collections.abc import Iterable
from contextlib import contextmanager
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

from subio_v2.core.nodes import BaseNode, Node, TLSSettings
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
    "private_key_path", "state_dir", "state_directory", "taildrop_directory", "interactive_login",
})
_TLS_KEYS = frozenset({"enabled", "disable_sni", "server_name", "insecure", "alpn"})
_ROUTING_MARK_MAX = UINT32_MAX
_LIFECYCLE_FIELDS = frozenset({"original_name", "extra", "source_extensions", "source_provider", "source_context"})
_ENDPOINT_COMMON_NODE_FIELDS = (
    frozenset({"name", "type", "udp", "tfo", "mptcp", "dialer_proxy", "interface_name", "routing_mark"})
    | _LIFECYCLE_FIELDS
)


def unsupported_field_code(field: str) -> str:
    leaf = field.rsplit(".", 1)[-1]
    if leaf in _UNSAFE_FIELDS or (leaf.endswith("_path") and leaf != "tcp_multi_path"):
        return "parse.singbox.unsafe-field"
    return "parse.singbox.unsupported-field"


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


def _check_opt_strings(node: BaseNode, fields: Iterable[str]) -> list[str]:
    return [f for f in fields if (val := getattr(node, f)) is not None and not isinstance(val, str)]


def _check_bools(node: BaseNode, fields: Iterable[str]) -> list[str]:
    return [f for f in fields if type(getattr(node, f)) is not bool]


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


class _SingBoxTLSInput(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", hide_input_in_errors=True)

    enabled: StrictBool | None = None
    disable_sni: StrictBool = False
    server_name: StrictStr | None = None
    insecure: StrictBool = False
    alpn: _StrList | None = None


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


def _parse_tls(value: Any, *, force_enabled: bool) -> TLSSettings:
    if value is None:
        return TLSSettings(enabled=force_enabled)
    if isinstance(value, dict):
        _reject_unknown_keys(value, _TLS_KEYS, prefix="tls", label="Sing-box TLS")
    try:
        parsed = _SingBoxTLSInput.model_validate(value)
    except ValidationError as exc:
        _raise_pydantic_codec_error(exc, prefix="tls")
        raise  # pragma: no cover
    return TLSSettings(
        enabled=force_enabled if parsed.enabled is None else parsed.enabled,
        sni_disabled=parsed.disable_sni,
        server_name=parsed.server_name,
        skip_cert_verify=parsed.insecure,
        alpn=parsed.alpn,
    )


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
    return out


def _emit_optional_tls(out: dict[str, Any], tls: TLSSettings) -> None:
    if tls.enabled or tls.server_name or tls.alpn:
        out["tls"] = _emit_tls(tls)


def _parse_password_tls(data: dict[str, Any], *, force_tls: bool = True) -> dict[str, Any]:
    return {"password": _optional_string(data, "password") or "", "tls": _parse_tls(data.get("tls"), force_enabled=force_tls)}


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
