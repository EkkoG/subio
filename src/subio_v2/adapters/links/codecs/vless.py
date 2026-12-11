import json
from typing import Any
import urllib.parse

from subio_v2.adapters.checks import (
    TlsMode,
    check_allowed_option,
    check_transport,
    vless_security_requirements,
)
from subio_v2.adapters.links.codecs._base import (
    LINK_TRANSPORT_FIELDS,
    LinkCodec,
    LinkValueError,
    add_tls_params,
    add_transport_params,
    build_uri,
    encode_ech_opts,
    format_token_userinfo,
    normalize_sha256_pin,
    parse_link_name,
    parse_query_tls,
    parse_query_transport,
    parse_single_query,
    require_sha256_pin,
)
from subio_v2.core.nodes import GRPC_MODES, Network, Node, Protocol, TransportSettings, VlessNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_XHTTP_MODES = frozenset({"auto", "packet-up", "stream-up", "stream-one"})
_ALLOWED_VLESS_QUERY_KEYS = frozenset({
    "type", "encryption", "security", "flow", "sni", "alpn", "fp",
    "allowInsecure", "insecure", "pcs", "vcn", "ech", "pbk", "sid", "spx", "pqv",
    "path", "host", "headerType", "serviceName", "mode", "authority", "extra",
})
_XRAY_XHTTP_SCALAR_PAIRS: tuple[tuple[str, str], ...] = (
    ("x-padding-bytes", "xPaddingBytes"),
    ("x-padding-obfs-mode", "xPaddingObfsMode"),
    ("x-padding-key", "xPaddingKey"),
    ("x-padding-header", "xPaddingHeader"),
    ("x-padding-placement", "xPaddingPlacement"),
    ("x-padding-method", "xPaddingMethod"),
    ("uplink-http-method", "uplinkHTTPMethod"),
    ("session-placement", "sessionPlacement"),
    ("session-key", "sessionKey"),
    ("seq-placement", "seqPlacement"),
    ("seq-key", "seqKey"),
    ("uplink-data-placement", "uplinkDataPlacement"),
    ("uplink-data-key", "uplinkDataKey"),
    ("uplink-chunk-size", "uplinkChunkSize"),
    ("no-grpc-header", "noGRPCHeader"),
    ("sc-max-each-post-bytes", "scMaxEachPostBytes"),
    ("sc-min-posts-interval-ms", "scMinPostsIntervalMs"),
)
_XRAY_XMUX_PAIRS: tuple[tuple[str, str], ...] = (
    ("max-concurrency", "maxConcurrency"),
    ("max-connections", "maxConnections"),
    ("c-max-reuse-times", "cMaxReuseTimes"),
    ("h-max-request-times", "hMaxRequestTimes"),
    ("h-max-reusable-secs", "hMaxReusableSecs"),
    ("h-keep-alive-period", "hKeepAlivePeriod"),
)
_IR_TO_XRAY_SCALAR = dict(_XRAY_XHTTP_SCALAR_PAIRS)
_XRAY_TO_IR_SCALAR = {camel: kebab for kebab, camel in _XRAY_XHTTP_SCALAR_PAIRS}
_IR_TO_XRAY_XMUX = dict(_XRAY_XMUX_PAIRS)
_XRAY_TO_IR_XMUX = {camel: kebab for kebab, camel in _XRAY_XMUX_PAIRS}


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


def _encode_xhttp_extra(transport: TransportSettings) -> str | None:
    payload: dict[str, Any] = {}
    if transport.headers:
        payload["headers"] = dict(transport.headers)
    if transport.xhttp_extra:
        for key, value in transport.xhttp_extra.items():
            if key == "reuse-settings":
                if not isinstance(value, dict):
                    raise LinkValueError("XHTTP reuse-settings must be a mapping", field="transport.xhttp_extra.reuse-settings")
                xmux = {_IR_TO_XRAY_XMUX[k]: v for k, v in value.items() if k in _IR_TO_XRAY_XMUX}
                if xmux:
                    payload["xmux"] = xmux
            elif key in _IR_TO_XRAY_SCALAR:
                payload[_IR_TO_XRAY_SCALAR[key]] = value
    return json.dumps(payload, separators=(",", ":")) if payload else None


def _decode_xhttp_extra(raw_extra: str, transport: TransportSettings) -> bool:
    try:
        parsed = json.loads(raw_extra)
    except Exception:  # noqa: BLE001
        return False
    if not isinstance(parsed, dict):
        return False
    xhttp_extra: dict[str, Any] = {}
    for key, value in parsed.items():
        if key == "headers":
            if not isinstance(value, dict) or not all(
                isinstance(hk, str) and hk and isinstance(hv, str) for hk, hv in value.items()
            ):
                return False
            if value:
                transport.headers = dict(value)
        elif key == "xmux":
            if not isinstance(value, dict):
                return False
            xmux: dict[str, Any] = {}
            for subkey, subval in value.items():
                ir_subkey = _XRAY_TO_IR_XMUX.get(subkey)
                if ir_subkey is None or not isinstance(subval, (str, int, bool)):
                    return False
                xmux[ir_subkey] = subval
            if xmux:
                xhttp_extra["reuse-settings"] = xmux
        elif (ir_key := _XRAY_TO_IR_SCALAR.get(key)) is not None:
            if not isinstance(value, (str, int, bool)):
                return False
            xhttp_extra[ir_key] = value
        else:
            return False
    if xhttp_extra:
        transport.xhttp_extra = xhttp_extra
    return True


def build_target(node: Node, target: str) -> str:
    assert isinstance(node, VlessNode)
    params: dict[str, str] = {"type": node.transport.network_value}
    if target == "v2rayn" and node.encryption and node.encryption != "none":
        params["encryption"] = node.encryption
    if node.tls.enabled:
        if node.tls.reality_opts:
            params["security"] = "reality"
            if node.tls.reality_opts.get("public-key"):
                params["pbk"] = str(node.tls.reality_opts["public-key"])
            if node.tls.reality_opts.get("short-id"):
                params["sid"] = str(node.tls.reality_opts["short-id"])
            if node.tls.reality_opts.get("spider-x"):
                params["spx"] = str(node.tls.reality_opts["spider-x"])
            if target == "v2rayn" and node.tls.reality_opts.get("mldsa65-verify"):
                params["pqv"] = str(node.tls.reality_opts["mldsa65-verify"])
        else:
            params["security"] = "tls"
        if node.tls.client_fingerprint:
            params["fp"] = node.tls.client_fingerprint
        add_tls_params(params, node.tls, insecure_key="allowInsecure" if target == "dae" else None)
        if target == "v2rayn" and not node.tls.reality_opts:
            if node.tls.certificate_sha256:
                params["pcs"] = require_sha256_pin(node.tls.certificate_sha256)
            if node.tls.verify_name:
                params["vcn"] = node.tls.verify_name
            if ech := encode_ech_opts(node.tls.ech_opts):
                params["ech"] = ech
    else:
        params["security"] = "none"
    if node.flow:
        params["flow"] = node.flow
    if node.transport.network == Network.XHTTP:
        if isinstance(node.transport.path, list):
            if len(node.transport.path) != 1:
                raise LinkValueError("XHTTP path must be a single string", field="transport.path")
            if node.transport.path[0]:
                params["path"] = node.transport.path[0]
        elif node.transport.path:
            params["path"] = str(node.transport.path)
        hosts = node.transport.host_list
        if len(hosts) > 1:
            raise LinkValueError("XHTTP host must be a single string", field="transport.host")
        if hosts and hosts[0]:
            params["host"] = hosts[0]
        if node.transport.xhttp_mode:
            params["mode"] = node.transport.xhttp_mode
        if extra_json := _encode_xhttp_extra(node.transport):
            params["extra"] = extra_json
    else:
        add_transport_params(params, node.transport, include_grpc_extra=True, include_http=True)
    return build_uri(
        "vless", node.server, node.port, node.name,
        userinfo=format_token_userinfo(node.uuid), params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlparse(line)
        query = parse_single_query(url.query)
        if query is None or not (set(query) <= _ALLOWED_VLESS_QUERY_KEYS):
            return None
        raw_enc = query.get("encryption", "none")
        if raw_enc != "none" and not _is_valid_vless_encryption(raw_enc):
            return None
        encryption = None if raw_enc == "none" else raw_enc
        tls = parse_query_tls(
            query, url.hostname, default_security="none",
            allowed_securities=frozenset({"none", "tls", "reality"}),
        )
        if tls is None:
            return None
        network = "tcp" if (raw_net := query.get("type", "tcp")) == "raw" else raw_net
        if network not in {item.value for item in Network}:
            return None
        if query.get("headerType", "none") not in {"", "none"}:
            return None
        if network == "tcp" and any(k in query for k in ("host", "path")):
            return None
        if any(k in query for k in ("authority", "serviceName")) and network != "grpc":
            return None
        if network == "grpc" and any(query.get(k) for k in ("host", "path")):
            return None
        if "extra" in query and network != "xhttp":
            return None
        if "mode" in query:
            if network == "grpc" and query["mode"] not in GRPC_MODES:
                return None
            if network == "xhttp" and query["mode"] and query["mode"] not in _XHTTP_MODES:
                return None
            if network not in {"grpc", "xhttp"}:
                return None
        transport = parse_query_transport(network, query, include_http=True, include_xhttp=True)
        if network == "xhttp" and (raw_extra := query.get("extra")):
            if not _decode_xhttp_extra(raw_extra, transport):
                return None
        return VlessNode(
            name=parse_link_name(url, url.hostname, url.port),
            type=Protocol.VLESS,
            server=url.hostname,
            port=url.port,
            uuid=urllib.parse.unquote(url.username) if url.username else "",
            flow=query.get("flow") or None,
            encryption=encryption,
            transport=transport,
            tls=tls,
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, VlessNode)
    issues = (
        vless_security_requirements(node)
        + check_transport(node, proto_caps, platform)
        + check_allowed_option(node.flow, proto_caps, "flows", label="Flow", field="flow", platform=platform, plural="flows")
    )
    if node.encryption not in {None, "none"} and not _is_valid_vless_encryption(node.encryption):
        issues.append(IssueDraft(
            IssueSeverity.ERROR, "Unsupported VLESS encryption setting",
            "encryption", code="conversion.invalid-value",
        ))
    if node.tls.reality_opts:
        allowed_reality = {"public-key", "short-id", "spider-x"} | ({"mldsa65-verify"} if platform == "v2rayn" else set())
        for key, val in node.tls.reality_opts.items():
            if val and key not in allowed_reality:
                issues.append(IssueDraft(
                    IssueSeverity.ERROR, f"REALITY option '{key}' cannot be represented by {platform}",
                    f"tls.reality_opts.{key}", code="conversion.unsupported-platform-field",
                ))
        for incompatible in ("certificate_sha256", "verify_name", "ech_opts"):
            if getattr(node.tls, incompatible):
                issues.append(IssueDraft(
                    IssueSeverity.ERROR, f"VLESS REALITY cannot be combined with tls.{incompatible}",
                    f"tls.{incompatible}", code="conversion.unsupported-field-combination",
                ))
    if platform == "v2rayn":
        if node.tls.certificate_sha256 and normalize_sha256_pin(node.tls.certificate_sha256) is None:
            issues.append(IssueDraft(
                IssueSeverity.ERROR, "Certificate SHA-256 pin must be 64 hexadecimal characters",
                "tls.certificate_sha256", code="conversion.invalid-value",
            ))
        if node.transport.network == Network.XHTTP and node.transport.xhttp_extra:
            for key, val in node.transport.xhttp_extra.items():
                if key == "reuse-settings":
                    if not isinstance(val, dict):
                        issues.append(IssueDraft(
                            IssueSeverity.ERROR, "XHTTP reuse-settings must be a mapping",
                            "transport.xhttp_extra.reuse-settings", code="conversion.invalid-value",
                        ))
                    else:
                        for subkey in val:
                            if subkey not in _IR_TO_XRAY_XMUX:
                                issues.append(IssueDraft(
                                    IssueSeverity.ERROR,
                                    f"XHTTP reuse-settings option '{subkey}' cannot be represented by {platform}",
                                    f"transport.xhttp_extra.reuse-settings.{subkey}",
                                    code="conversion.unsupported-platform-field",
                                ))
                elif key not in _IR_TO_XRAY_SCALAR:
                    issues.append(IssueDraft(
                        IssueSeverity.ERROR, f"XHTTP option '{key}' cannot be represented by {platform}",
                        f"transport.xhttp_extra.{key}", code="conversion.unsupported-platform-field",
                    ))
    return issues


CODEC = LinkCodec(
    Protocol.VLESS,
    frozenset({"dae", "v2rayn"}),
    build_target=build_target,
    schemes=frozenset({"vless"}),
    parse=parse,
    check=check,
    supported_fields=frozenset({"uuid", "flow"}),
    supported_fields_by_target={"v2rayn": frozenset({"encryption"})},
    equivalent_defaults={
        "packet_encoding": frozenset({None, "xudp"}),
        "encryption": frozenset({None, "none"}),
    },
    tls_mode=TlsMode.OPTIONAL,
    supported_tls_fields=frozenset({"server_name", "alpn", "client_fingerprint", "reality_opts"}),
    supported_tls_fields_by_target={
        "dae": frozenset({"skip_cert_verify"}),
        "v2rayn": frozenset({"certificate_sha256", "verify_name", "ech_opts"}),
    },
    supports_transport=True,
    supported_transport_fields=LINK_TRANSPORT_FIELDS,
    supported_transport_fields_by_target={"v2rayn": frozenset({"xhttp_mode", "xhttp_extra"})},
    target_constraints={
        "dae": {
            "transports": {"tcp", "ws", "h2", "grpc", "httpupgrade"},
            "features": {"reality"},
            "flows": {"xtls-rprx-vision"},
        },
        "v2rayn": {
            "transports": {"tcp", "ws", "grpc", "h2", "http", "httpupgrade", "xhttp"},
            "features": {"reality"},
            "flows": {"xtls-rprx-vision", "xtls-rprx-vision-udp443"},
        },
    },
)
