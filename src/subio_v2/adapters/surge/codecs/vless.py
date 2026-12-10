from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping
from typing import Any

from subio_v2.adapters.checks import TlsMode, UdpMode, grpc_parameters
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import (
    SurgeParseError,
    emit_ws_params,
    param_group,
    parse_headers,
    str_param,
    tls_param,
)
from subio_v2.adapters.surge.syntax import SurgeParameter, SurgeProxyRecord
from subio_v2.adapters.surge.validation import (
    SurgeVlessParameterError,
    _error,
    _strict_bool,
    normalize_vless_uuid,
    validate_surge_common,
)
from subio_v2.core.nodes import Network, Node, Protocol, TransportSettings, VlessNode
from subio_v2.core.results import IssueDraft

_REALITY_SHORT_ID_RE = re.compile(r"[0-9a-fA-F]{0,16}")
_SNI_LABEL_RE = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_VLESS_FLOWS = frozenset({"xtls-rprx-vision", "xtls-rprx-vision-udp443"})


def _validate_raw_vless(values: dict[str, str], _keyword: str) -> None:
    for key in ("ws", "grpc"):
        if key in values:
            try:
                _strict_bool(values[key], key)
            except ValueError as exc:
                raise SurgeParseError(str(exc), field="transport.network", raw_message=True) from exc
    try:
        normalize_vless_uuid(values.get("username", ""))
    except SurgeVlessParameterError as exc:
        raise SurgeParseError(str(exc), field=exc.field, raw_message=True) from exc
    if values.get("encryption", "none") != "none":
        raise SurgeParseError("Surge VLESS only supports encryption=none", field="encryption", raw_message=True)
    if values.get("ws") == "true" and values.get("grpc") == "true":
        raise SurgeParseError("VLESS ws and grpc are mutually exclusive", field="transport.network", raw_message=True)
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
                network=Network.WS,
                path=values.get("ws-path"),
                headers=parse_headers(values["ws-headers"]) if values.get("ws-headers") else None,
            )
        }
    return {"transport": TransportSettings()}


def _emit_vless_transport(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
    assert isinstance(node, VlessNode)
    if node.transport.network == Network.WS:
        return emit_ws_params(node.transport, allow_empty_path=True)
    if node.transport.network != Network.GRPC:
        return []
    out = [SurgeParameter("grpc", "true")]
    for key, val in (
        ("grpc-service-name", node.transport.grpc_service_name),
        ("grpc-mode", node.transport.grpc_mode),
        ("grpc-authority", node.transport.grpc_authority),
    ):
        if val is not None:
            out.append(SurgeParameter(key, val))
    return out


def _is_valid_sni(server_name: object) -> bool:
    if not isinstance(server_name, str) or server_name == "off":
        return False
    try:
        hostname = server_name.encode("idna").decode("ascii").removesuffix(".")
    except UnicodeError:
        return False
    return 0 < len(hostname) <= 253 and all(_SNI_LABEL_RE.fullmatch(lbl) for lbl in hostname.split("."))


def validate_vless(node: Node) -> list[IssueDraft]:
    assert isinstance(node, VlessNode)
    issues: list[IssueDraft] = []
    try:
        normalize_vless_uuid(node.uuid)
    except (ValueError, UnicodeError):
        issues.append(_error("VLESS username must be a UUID or a string of 1 to 30 UTF-8 bytes", "uuid"))

    tls, transport = node.tls, node.transport
    network = transport.network_value
    if node.extra.get("encryption", "none") != "none":
        issues.append(_error("Surge VLESS only supports encryption=none", "encryption"))
    if network not in {"tcp", "ws", "grpc"}:
        issues.append(_error("Surge VLESS supports TCP, WebSocket and gRPC", "transport.network"))
    if network == "grpc" and not tls.enabled:
        issues.append(_error("VLESS gRPC requires TLS or REALITY", "tls.enabled"))
    if node.flow is not None and (node.flow not in _VLESS_FLOWS or network != "tcp" or not tls.enabled):
        issues.append(_error("VLESS Vision requires TCP with TLS or REALITY and a supported flow", "flow"))

    for attr in ("path", "headers", "host", "xhttp_mode"):
        if getattr(transport, attr) is not None and not (network == "ws" and attr in {"path", "headers"}):
            issues.append(_error("Surge VLESS cannot preserve this transport field", f"transport.{attr}"))
    if transport.path is not None and not isinstance(transport.path, str):
        issues.append(_error("VLESS WebSocket path must be a string", "transport.path"))
    issues.extend(grpc_parameters(node))
    if transport.grpc_service_name is not None and network != "grpc":
        issues.append(_error("gRPC parameters require the gRPC transport", "transport.grpc_service_name"))
    if not tls.enabled:
        for attr in ("alpn", "skip_cert_verify", "client_fingerprint", "verify_name", "certificate_sha256", "client_cert_ref"):
            if getattr(tls, attr):
                issues.append(_error("This VLESS TLS field requires TLS to be enabled", f"tls.{attr}"))

    if (reality := tls.reality_opts) is not None:
        if not isinstance(reality, Mapping):
            issues.append(_error("REALITY options must be a mapping", "tls.reality_opts"))
            return issues
        pk = reality.get("public-key")
        try:
            if not isinstance(pk, str) or not pk:
                raise ValueError
            if len(base64.b64decode(pk + "=" * (-len(pk) % 4), altchars=b"-_", validate=True)) != 32:
                raise ValueError
        except (ValueError, binascii.Error):
            issues.append(_error("REALITY requires a Base64 X25519 public key of 32 bytes", "tls.reality_opts.public-key"))
        short_id = reality.get("short-id", "")
        if not isinstance(short_id, str) or _REALITY_SHORT_ID_RE.fullmatch(short_id) is None:
            issues.append(_error("REALITY short ID must contain up to 16 hexadecimal digits", "tls.reality_opts.short-id"))
        for key in reality.keys() - {"public-key", "short-id"}:
            issues.append(_error("Surge VLESS cannot preserve this REALITY option", f"tls.reality_opts.{key}"))
        if not tls.enabled:
            issues.append(_error("REALITY requires TLS to be enabled", "tls.enabled"))
        if tls.sni_disabled or not _is_valid_sni(tls.server_name):
            issues.append(_error("REALITY requires a valid SNI hostname", "tls.server_name"))
        if network == "ws":
            issues.append(_error("Surge VLESS does not support WebSocket with REALITY", "transport.network"))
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
                parse_kwargs=lambda _r, values: {"uuid": normalize_vless_uuid(values.get("username", ""))},
                emit_params=lambda node, _k: [SurgeParameter("username", normalize_vless_uuid(node.uuid))],
            ),
            str_param("flow"),
            tls_param(mode="optional", reality=True),
            param_group(
                consumed_keys=("ws", "ws-path", "ws-headers", "grpc", "grpc-service-name", "grpc-mode", "grpc-authority"),
                parse_kwargs=_parse_vless_transport,
                emit_params=_emit_vless_transport,
            ),
        ),
        constraints={
            "transports": {"tcp", "ws", "grpc"},
            "features": {"reality"},
            "flows": set(_VLESS_FLOWS),
        },
        supported_fields=("uuid", "flow"),
        equivalent_defaults={"packet_encoding": frozenset({None, "xudp"})},
        udp_mode=UdpMode.WARN_AUTOMATIC,
        tls_mode=TlsMode.OPTIONAL,
        extra_tls_fields=("reality_opts",),
        warn_tls_fields=("client_fingerprint",),
        supports_transport=True,
        supported_transport_fields=("path", "headers", "grpc_service_name"),
    ),
)
