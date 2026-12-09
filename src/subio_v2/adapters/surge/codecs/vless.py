from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Mapping

from subio_v2.adapters.checks import grpc_parameters
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._shared import (
    SurgeProtocolParseContext,
    _serialize_headers,
    _server_str,
)
from subio_v2.adapters.surge.validation import (
    _error,
    normalize_vless_uuid,
    validate_surge_common,
)
from subio_v2.core.nodes import Network, Node, Protocol, TransportSettings, VlessNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_REALITY_SHORT_ID_RE = re.compile(r"[0-9a-fA-F]{0,16}")
_SNI_LABEL_RE = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_VLESS_FLOWS = frozenset({"xtls-rprx-vision", "xtls-rprx-vision-udp443"})


def parse_vless(context: SurgeProtocolParseContext) -> Node:
    values = context.values
    tls = context.build_tls()
    if values.get("reality-public-key") is not None:
        tls.enabled = True
        tls.reality_opts = {"public-key": values["reality-public-key"], "short-id": values.get("reality-short-id", "")}
        # Surge ignores certificate-store checks during the REALITY handshake.
        tls.skip_cert_verify = False
        tls.certificate_sha256 = None
        tls.verify_name = None
    transport = context.build_transport()
    if context.get_bool("grpc"):
        transport = TransportSettings(
            network=Network.GRPC,
            grpc_service_name=values.get("grpc-service-name"),
            grpc_mode=values.get("grpc-mode"),
            grpc_authority=values.get("grpc-authority"),
        )
    return VlessNode(
        name=context.record.name, type=Protocol.VLESS, server=context.server, port=context.port,
        uuid=normalize_vless_uuid(values.get("username", "")), flow=values.get("flow"),
        tls=tls, transport=transport, udp=True, packet_encoding="xudp",
    )


def emit_vless(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, VlessNode)
    parts = ["vless", _server_str(node), str(node.port), f"username={normalize_vless_uuid(node.uuid)}"]
    if node.flow:
        parts.append(f"flow={node.flow}")
    if node.tls.reality_opts:
        parts.append(f"reality-public-key={node.tls.reality_opts['public-key']}")
        if node.tls.reality_opts.get("short-id"):
            parts.append(f"reality-short-id={node.tls.reality_opts['short-id']}")
    if node.transport.network == Network.WS:
        parts.append("ws=true")
        if node.transport.path is not None:
            parts.append(f"ws-path={node.transport.path}")
        if node.transport.headers:
            parts.append("ws-headers=" + _serialize_headers(node.transport.headers, separator="|", field="transport.headers"))
    elif node.transport.network == Network.GRPC:
        parts.append("grpc=true")
        for key, val in (
            ("grpc-service-name", node.transport.grpc_service_name),
            ("grpc-mode", node.transport.grpc_mode),
            ("grpc-authority", node.transport.grpc_authority),
        ):
            if val is not None:
                parts.append(f"{key}={val}")
    return parts


def _is_valid_sni(server_name: object) -> bool:
    if not isinstance(server_name, str) or server_name == "off":
        return False
    try:
        hostname = server_name.encode("idna").decode("ascii").removesuffix(".")
    except UnicodeError:
        return False
    return 0 < len(hostname) <= 253 and all(_SNI_LABEL_RE.fullmatch(lbl) for lbl in hostname.split("."))


def validate_vless(node: VlessNode) -> list[IssueDraft]:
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
    if node.packet_encoding not in {None, "xudp"}:
        issues.append(_error("Surge VLESS only supports XUDP packet encoding", "packet_encoding"))
    if node.smux.enabled:
        issues.append(_error("Surge VLESS cannot preserve smux settings", "smux"))

    for attr in ("path", "headers", "host", "xhttp_mode", "max_early_data", "early_data_header_name"):
        if getattr(transport, attr) is not None and not (network == "ws" and attr in {"path", "headers"}):
            issues.append(_error("Surge VLESS cannot preserve this transport field", f"transport.{attr}"))
    if transport.method not in {None, "GET"}:
        issues.append(_error("Surge VLESS cannot set the transport method", "transport.method"))
    if transport.path is not None and not isinstance(transport.path, str):
        issues.append(_error("VLESS WebSocket path must be a string", "transport.path"))
    if node.udp is False:
        issues.append(IssueDraft(
            IssueSeverity.WARNING,
            "Surge VLESS enables XUDP automatically; UDP cannot be disabled per node",
            "udp", code="conversion.automatic-udp",
        ))
    issues.extend(grpc_parameters(node))
    if transport.grpc_service_name is not None and network != "grpc":
        issues.append(_error("gRPC parameters require the gRPC transport", "transport.grpc_service_name"))
    if tls.client_fingerprint:
        issues.append(IssueDraft(
            IssueSeverity.WARNING,
            "Surge uses its own TLS fingerprint (client-fingerprint ignored)",
            "tls.client_fingerprint", code="conversion.unsupported-platform-field",
        ))
    for attr in ("ech_opts", "certificate", "private_key"):
        if getattr(tls, attr):
            issues.append(_error("Surge VLESS cannot preserve this TLS field", f"tls.{attr}"))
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


_VLESS_EMITTED = (
    "username", "flow", "tls", "ws", "ws-path", "ws-headers",
    "grpc", "grpc-service-name", "grpc-mode", "grpc-authority",
    "reality-public-key", "reality-short-id",
)

CODECS = (
    _spec(
        "vless",
        protocol=Protocol.VLESS,
        precheck=validate_vless,
        udp=SurgeUdpBehavior.AUTOMATIC,
        parser=parse_vless,
        emitter=emit_vless,
        consumed=(*_VLESS_EMITTED, "encryption"),
        emitted=_VLESS_EMITTED,
        normalized=(("encryption", "omitted (none)"),),
        constraints={
            "transports": {"tcp", "ws", "grpc"},
            "features": {"reality"},
            "flows": set(_VLESS_FLOWS),
        },
    ),
)
