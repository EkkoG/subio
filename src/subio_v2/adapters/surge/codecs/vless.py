from __future__ import annotations

import base64
import binascii
import re
from typing import Any

from subio_v2.adapters.checks import TlsMode, UdpMode, grpc_parameters
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import (
    SurgeEmissionError,
    SurgeParseError,
    emit_ws_params,
    param_group,
    parse_headers,
    serialize_headers,
    str_param,
    tls_param,
)
from subio_v2.adapters.surge.syntax import SurgeParameter, SurgeProxyRecord
from subio_v2.adapters.surge.validation import (
    SurgeVlessParameterError,
    _error,
    _strict_bool,
    _strict_int,
    normalize_vless_uuid,
    validate_surge_common,
)
from subio_v2.core.nodes import Network, Node, Protocol, TransportSettings, VlessNode
from subio_v2.core.results import IssueDraft

_REALITY_SHORT_ID_RE = re.compile(r"[0-9a-fA-F]{0,16}")
_SNI_LABEL_RE = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_VLESS_FLOWS = frozenset({"xtls-rprx-vision", "xtls-rprx-vision-udp443"})
_XHTTP_MODES = frozenset({"auto", "packet-up", "stream-up", "stream-one"})
_XHTTP_SCALAR_SPECS: tuple[tuple[str, str, str], ...] = (
    ("xhttp-padding-bytes", "x-padding-bytes", "str"),
    ("xhttp-padding-obfs", "x-padding-obfs-mode", "bool"),
    ("xhttp-padding-key", "x-padding-key", "str"),
    ("xhttp-padding-header", "x-padding-header", "str"),
    ("xhttp-padding-placement", "x-padding-placement", "str"),
    ("xhttp-padding-method", "x-padding-method", "str"),
    ("xhttp-uplink-method", "uplink-http-method", "str"),
    ("xhttp-session-placement", "session-placement", "str"),
    ("xhttp-session-key", "session-key", "str"),
    ("xhttp-session-table", "session-table", "str"),
    ("xhttp-session-length", "session-length", "int"),
    ("xhttp-seq-placement", "seq-placement", "str"),
    ("xhttp-seq-key", "seq-key", "str"),
    ("xhttp-uplink-data-placement", "uplink-data-placement", "str"),
    ("xhttp-uplink-data-key", "uplink-data-key", "str"),
    ("xhttp-uplink-chunk-size", "uplink-chunk-size", "int_or_str"),
    ("xhttp-no-grpc-header", "no-grpc-header", "bool"),
    ("xhttp-max-each-post-bytes", "sc-max-each-post-bytes", "int_or_str"),
    ("xhttp-min-posts-interval", "sc-min-posts-interval-ms", "int_or_str"),
)
_XHTTP_XMUX_SPECS: tuple[tuple[str, str, str], ...] = (
    ("xhttp-xmux-max-concurrency", "max-concurrency", "int_or_str"),
    ("xhttp-xmux-max-connections", "max-connections", "int_or_str"),
    ("xhttp-xmux-max-reuse-times", "c-max-reuse-times", "int_or_str"),
    ("xhttp-xmux-max-request-times", "h-max-request-times", "int_or_str"),
    ("xhttp-xmux-max-reusable-secs", "h-max-reusable-secs", "int_or_str"),
    ("xhttp-xmux-keep-alive", "h-keep-alive-period", "int"),
)
_XHTTP_EXTRA_KEYS = (
    "xhttp-path", "xhttp-host", "xhttp-mode", "xhttp-headers",
    *(sk for sk, _, _ in _XHTTP_SCALAR_SPECS),
    *(sk for sk, _, _ in _XHTTP_XMUX_SPECS),
)
_ALLOWED_XHTTP_EXTRA_IR_KEYS = frozenset({"reuse-settings", *(ik for _, ik, _ in _XHTTP_SCALAR_SPECS)})
_ALLOWED_XHTTP_XMUX_IR_KEYS = frozenset(ik for _, ik, _ in _XHTTP_XMUX_SPECS)


def _is_valid_vless_encryption(value: str) -> bool:
    if not isinstance(value, str) or not value.startswith("mlkem768x25519plus."):
        return False
    parts = value.split(".")
    return (
        len(parts) >= 4
        and parts[1] in {"native", "xorpub", "random"}
        and parts[2] in {"1rtt", "0rtt"}
        and all(bool(part) and not any(c.isspace() for c in part) for part in parts[3:])
    )


def _decode_xhttp_val(raw: str, surge_key: str, kind: str) -> Any:
    if kind == "bool":
        try:
            return _strict_bool(raw, surge_key)
        except ValueError as exc:
            raise SurgeParseError(str(exc), field="transport.xhttp_extra", raw_message=True) from exc
    if kind == "int":
        try:
            return _strict_int(raw, surge_key, minimum=0)
        except ValueError as exc:
            raise SurgeParseError(str(exc), field="transport.xhttp_extra", raw_message=True) from exc
    if kind == "int_or_str":
        return int(raw) if raw.isascii() and raw.isdigit() else raw
    return raw


def _validate_raw_vless(values: dict[str, str], _keyword: str) -> None:
    for key in ("ws", "ws-http-upgrade", "grpc", "xhttp"):
        if key in values:
            try:
                _strict_bool(values[key], key)
            except ValueError as exc:
                raise SurgeParseError(str(exc), field="transport.network", raw_message=True) from exc
    try:
        normalize_vless_uuid(values.get("username", ""))
    except SurgeVlessParameterError as exc:
        raise SurgeParseError(str(exc), field=exc.field, raw_message=True) from exc
    enc = values.get("encryption", "none")
    if enc != "none" and not _is_valid_vless_encryption(enc):
        raise SurgeParseError("Invalid Surge VLESS encryption setting", field="encryption", raw_message=True)
    if sum(values.get(k) == "true" for k in ("ws", "grpc", "xhttp")) > 1:
        raise SurgeParseError("VLESS ws, grpc and xhttp are mutually exclusive", field="transport.network", raw_message=True)
    if values.get("ws-http-upgrade") == "true" and values.get("ws") != "true":
        raise SurgeParseError("ws-http-upgrade requires ws=true", field="transport.network", raw_message=True)
    for key in ("grpc-service-name", "grpc-mode", "grpc-authority"):
        if key in values and values.get("grpc") != "true":
            raise SurgeParseError(
                "gRPC parameters require grpc=true",
                field="transport." + key.replace("-", "_"),
                raw_message=True,
            )
    for key, attr in (("ws-path", "path"), ("ws-headers", "headers")):
        if key in values and values.get("ws") != "true":
            raise SurgeParseError("WebSocket parameters require ws=true", field=f"transport.{attr}", raw_message=True)
    if values.get("xhttp") != "true":
        for key in _XHTTP_EXTRA_KEYS:
            if key in values:
                attr = (
                    "path" if key == "xhttp-path"
                    else "host" if key == "xhttp-host"
                    else "xhttp_mode" if key == "xhttp-mode"
                    else "headers" if key == "xhttp-headers"
                    else "xhttp_extra"
                )
                raise SurgeParseError("XHTTP parameters require xhttp=true", field=f"transport.{attr}", raw_message=True)
    elif "xhttp-mode" in values and values["xhttp-mode"] not in _XHTTP_MODES:
        raise SurgeParseError("Invalid VLESS xhttp-mode", field="transport.xhttp_mode", raw_message=True)


def _parse_vless_auth(_record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
    enc = values.get("encryption")
    return {
        "uuid": normalize_vless_uuid(values.get("username", "")),
        "encryption": None if not enc or enc == "none" else enc,
    }


def _emit_vless_auth(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
    assert isinstance(node, VlessNode)
    out = [SurgeParameter("username", normalize_vless_uuid(node.uuid))]
    if node.encryption and node.encryption != "none":
        out.append(SurgeParameter("encryption", node.encryption))
    return out


def _parse_vless_transport(_record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
    if values.get("grpc") == "true":
        return {
            "transport": TransportSettings(
                network=Network.GRPC,
                grpc_service_name=values.get("grpc-service-name"),
                grpc_mode=values.get("grpc-mode"),
                grpc_authority=values.get("grpc-authority"),
            )
        }
    if values.get("ws") == "true":
        return {
            "transport": TransportSettings(
                network=Network.HTTPUPGRADE if values.get("ws-http-upgrade") == "true" else Network.WS,
                path=values.get("ws-path"),
                headers=parse_headers(values["ws-headers"]) if values.get("ws-headers") else None,
            )
        }
    if values.get("xhttp") == "true":
        xhttp_extra: dict[str, Any] = {}
        for surge_key, ir_key, kind in _XHTTP_SCALAR_SPECS:
            if surge_key in values:
                xhttp_extra[ir_key] = _decode_xhttp_val(values[surge_key], surge_key, kind)
        xmux: dict[str, Any] = {}
        for surge_key, ir_key, kind in _XHTTP_XMUX_SPECS:
            if surge_key in values:
                xmux[ir_key] = _decode_xhttp_val(values[surge_key], surge_key, kind)
        if xmux:
            xhttp_extra["reuse-settings"] = xmux
        return {
            "transport": TransportSettings(
                network=Network.XHTTP,
                path=values.get("xhttp-path"),
                host=values.get("xhttp-host"),
                xhttp_mode=values.get("xhttp-mode"),
                headers=parse_headers(values["xhttp-headers"]) if values.get("xhttp-headers") else None,
                xhttp_extra=xhttp_extra or None,
            )
        }
    return {"transport": TransportSettings()}


def _emit_vless_transport(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
    assert isinstance(node, VlessNode)
    tr = node.transport
    if tr.network in {Network.WS, Network.HTTPUPGRADE}:
        return emit_ws_params(tr, allow_empty_path=True)
    if tr.network == Network.GRPC:
        out = [SurgeParameter("grpc", "true")]
        for key, val in (
            ("grpc-service-name", tr.grpc_service_name),
            ("grpc-mode", tr.grpc_mode),
            ("grpc-authority", tr.grpc_authority),
        ):
            if val is not None:
                out.append(SurgeParameter(key, val))
        return out
    if tr.network != Network.XHTTP:
        return []

    out = [SurgeParameter("xhttp", "true")]
    if isinstance(tr.path, list):
        raise SurgeEmissionError("Surge XHTTP requires a single path", field="transport.path", code="conversion.invalid-value")
    if tr.path is not None:
        out.append(SurgeParameter("xhttp-path", tr.path))
    if tr.host:
        if isinstance(tr.host, list) and len(tr.host) != 1:
            raise SurgeEmissionError("Surge XHTTP requires a single host", field="transport.host", code="conversion.invalid-value")
        out.append(SurgeParameter("xhttp-host", tr.host[0] if isinstance(tr.host, list) else tr.host))
    if tr.xhttp_mode:
        out.append(SurgeParameter("xhttp-mode", tr.xhttp_mode))
    if tr.headers:
        out.append(SurgeParameter("xhttp-headers", serialize_headers(tr.headers, separator="|", field="transport.headers")))
    if extra := tr.xhttp_extra:
        for surge_key, ir_key, kind in _XHTTP_SCALAR_SPECS:
            if (val := extra.get(ir_key)) is not None:
                out.append(SurgeParameter(surge_key, str(val).lower() if kind == "bool" else str(val)))
        if isinstance(xmux := extra.get("reuse-settings"), dict):
            for surge_key, ir_key, _kind in _XHTTP_XMUX_SPECS:
                if (val := xmux.get(ir_key)) is not None:
                    out.append(SurgeParameter(surge_key, str(val)))
    return out


def _is_valid_sni(server_name: object) -> bool:
    if not isinstance(server_name, str) or server_name == "off":
        return False
    try:
        hostname = server_name.encode("idna").decode("ascii").removesuffix(".")
    except UnicodeError:
        return False
    return 0 < len(hostname) <= 253 and all(_SNI_LABEL_RE.fullmatch(lbl) for lbl in hostname.split("."))


def _is_valid_b64(value: object, *, exact_len: int | None = None) -> bool:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return False
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(decoded) == exact_len if exact_len is not None else len(decoded) > 0


def validate_vless(node: Node) -> list[IssueDraft]:
    assert isinstance(node, VlessNode)
    issues: list[IssueDraft] = []
    try:
        normalize_vless_uuid(node.uuid)
    except (ValueError, UnicodeError):
        issues.append(_error("VLESS username must be a UUID or a string of 1 to 30 UTF-8 bytes", "uuid"))

    tls, transport = node.tls, node.transport
    network = transport.network_value
    raw_extra_enc = node.extra.get("encryption")
    enc = node.encryption if node.encryption is not None else raw_extra_enc
    has_enc = bool(enc and enc != "none")
    if has_enc and not _is_valid_vless_encryption(str(enc)):
        issues.append(_error("Invalid Surge VLESS encryption setting", "encryption"))
    if network not in {"tcp", "ws", "httpupgrade", "grpc", "xhttp"}:
        issues.append(_error("Surge VLESS supports TCP, WebSocket, HTTPUpgrade, gRPC and XHTTP", "transport.network"))
    if network == "grpc" and not tls.enabled:
        issues.append(_error("VLESS gRPC requires TLS or REALITY", "tls.enabled"))
    if node.flow is not None:
        if node.flow not in _VLESS_FLOWS:
            issues.append(_error("Unsupported Surge VLESS flow", "flow"))
        elif has_enc:
            if network not in {"tcp", "ws", "httpupgrade", "xhttp"}:
                issues.append(_error("VLESS Vision with VLESS Encryption requires TCP, WebSocket, HTTPUpgrade or XHTTP", "flow"))
        elif network != "tcp" or not tls.enabled:
            issues.append(_error("VLESS Vision requires TCP with TLS or REALITY (or VLESS Encryption)", "flow"))

    for attr in transport.inapplicable_set_attrs(
        allowed_attrs=("path", "headers", "host", "xhttp_mode", "xhttp_extra", "grpc_service_name")
    ):
        msg = "gRPC parameters require the gRPC transport" if attr == "grpc_service_name" else "Surge VLESS cannot preserve this transport field"
        issues.append(_error(msg, f"transport.{attr}"))
    if network == "xhttp":
        if transport.xhttp_mode is not None and transport.xhttp_mode not in _XHTTP_MODES:
            issues.append(_error("Surge VLESS xhttp-mode must be auto, packet-up, stream-up or stream-one", "transport.xhttp_mode"))
        if isinstance(transport.path, list):
            issues.append(_error("Surge VLESS XHTTP requires a single path", "transport.path"))
        if isinstance(transport.host, list) and len(transport.host) > 1:
            issues.append(_error("Surge VLESS XHTTP requires a single host", "transport.host"))
        if transport.xhttp_extra:
            for key, val in transport.xhttp_extra.items():
                if key not in _ALLOWED_XHTTP_EXTRA_IR_KEYS:
                    issues.append(_error("Surge VLESS cannot preserve this XHTTP option", f"transport.xhttp_extra.{key}"))
                elif key == "reuse-settings":
                    if not isinstance(val, dict):
                        issues.append(_error("XHTTP reuse-settings must be a mapping", "transport.xhttp_extra.reuse-settings"))
                    else:
                        for subkey in val.keys() - _ALLOWED_XHTTP_XMUX_IR_KEYS:
                            issues.append(_error(
                                "Surge VLESS cannot preserve this XHTTP XMUX option",
                                f"transport.xhttp_extra.reuse-settings.{subkey}",
                            ))

    issues.extend(grpc_parameters(node))
    if not tls.enabled:
        for attr in ("alpn", "skip_cert_verify", "client_fingerprint", "verify_name", "certificate_sha256", "client_cert_ref"):
            if getattr(tls, attr):
                issues.append(_error("This VLESS TLS field requires TLS to be enabled", f"tls.{attr}"))

    if (reality := tls.reality_opts) is not None:
        if not _is_valid_b64(reality.get("public-key"), exact_len=32):
            issues.append(_error("REALITY requires a Base64 X25519 public key of 32 bytes", "tls.reality_opts.public-key"))
        short_id = reality.get("short-id", "")
        if not isinstance(short_id, str) or _REALITY_SHORT_ID_RE.fullmatch(short_id) is None:
            issues.append(_error("REALITY short ID must contain up to 16 hexadecimal digits", "tls.reality_opts.short-id"))
        if "mldsa65-verify" in reality and not _is_valid_b64(reality.get("mldsa65-verify")):
            issues.append(_error("REALITY ML-DSA-65 verification key must be valid Base64", "tls.reality_opts.mldsa65-verify"))
        for key in reality.keys() - {"public-key", "short-id", "mldsa65-verify"}:
            issues.append(_error("Surge VLESS cannot preserve this REALITY option", f"tls.reality_opts.{key}"))
        if not tls.enabled:
            issues.append(_error("REALITY requires TLS to be enabled", "tls.enabled"))
        if tls.sni_disabled or not _is_valid_sni(tls.server_name):
            issues.append(_error("REALITY requires a valid SNI hostname", "tls.server_name"))
        if network in {"ws", "httpupgrade"}:
            issues.append(_error("Surge VLESS does not support WebSocket or HTTPUpgrade with REALITY", "transport.network"))
        for attr in ("skip_cert_verify", "certificate_sha256", "verify_name", "client_cert_ref"):
            if getattr(tls, attr):
                issues.append(_error("REALITY cannot apply this certificate verification setting", f"tls.{attr}"))
    return issues


def validate_surge_node(node: VlessNode) -> list[IssueDraft]:
    return validate_surge_common(node) + validate_vless(node)


CODECS = (
    _spec(
        "vless",
        protocol=Protocol.VLESS,
        precheck=validate_vless,
        udp=SurgeUdpBehavior.AUTOMATIC,
        raw_validator=_validate_raw_vless,
        extra_kwargs=lambda _r: {"packet_encoding": "xudp"},
        params=(
            param_group(
                consumed_keys=("username", "encryption"),
                parse_kwargs=_parse_vless_auth,
                emit_params=_emit_vless_auth,
            ),
            str_param("flow"),
            tls_param(mode="optional", reality=True),
            param_group(
                consumed_keys=(
                    "ws", "ws-http-upgrade", "ws-path", "ws-headers",
                    "grpc", "grpc-service-name", "grpc-mode", "grpc-authority",
                    "xhttp", *_XHTTP_EXTRA_KEYS,
                ),
                parse_kwargs=_parse_vless_transport,
                emit_params=_emit_vless_transport,
            ),
        ),
        constraints={
            "transports": {"tcp", "ws", "httpupgrade", "grpc", "xhttp"},
            "features": {"reality"},
            "flows": set(_VLESS_FLOWS),
        },
        supported_fields=("uuid", "flow", "encryption"),
        equivalent_defaults={"packet_encoding": frozenset({None, "xudp"}), "encryption": frozenset({None, "none"})},
        udp_mode=UdpMode.WARN_AUTOMATIC,
        tls_mode=TlsMode.OPTIONAL,
        extra_tls_fields=("reality_opts",),
        supports_transport=True,
        supported_transport_fields=(
            "path", "host", "headers", "xhttp_mode", "xhttp_extra",
            "grpc_service_name", "grpc_mode", "grpc_authority",
        ),
    ),
)
