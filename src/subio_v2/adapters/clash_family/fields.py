"""Shared Clash/Mihomo proxy parse and emit helpers (aligned with meta-json-schema)."""

from __future__ import annotations

import copy
from typing import Any, Dict, Optional, Set

from subio_v2.adapters.clash_family.errors import ClashParseError
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import (
    GENERIC_IP_VERSION_VALUES,
    Network,
    SmuxSettings,
    TLSSettings,
    TransportSettings,
)

PASSTHROUGH_BASE_FIELDS: tuple[tuple[str, str, Any], ...] = (
    ("server", "server", None),
    ("port", "port", None),
    ("udp", "udp", True),
    ("ip_version", "ip-version", None),
    ("tfo", "tfo", False),
    ("mptcp", "mptcp", False),
    ("dialer_proxy", "dialer-proxy", None),
    ("users", "users", None),
    ("interface_name", "interface-name", None),
    ("routing_mark", "routing-mark", None),
)
_BASE_FIELD_KEYS = frozenset({"name", "type", *(key for _, key, _ in PASSTHROUGH_BASE_FIELDS)})
_SMUX_KEYS = frozenset({"enabled", "protocol", "max-connections", "min-streams", "max-streams", "padding", "brutal-opts"})
_IMPLICIT_TLS_TYPES = frozenset({"anytls", "hysteria2", "tuic", "hysteria", "trusttunnel"})
_TRANSPORT_EMIT_SPECS: dict[str, tuple[str, tuple[tuple[str, str], ...]]] = {
    Network.WS.value: ("ws-opts", (
        ("path", "path"), ("headers", "headers"),
        ("max-early-data", "max_early_data"), ("early-data-header-name", "early_data_header_name"),
    )),
    Network.HTTP.value: ("http-opts", (("method", "method"), ("path", "path"), ("headers", "headers"))),
    Network.H2.value: ("h2-opts", (("host", "host"), ("path", "path"))),
    Network.GRPC.value: ("grpc-opts", (("grpc-service-name", "grpc_service_name"),)),
    Network.XHTTP.value: ("xhttp-opts", (("mode", "xhttp_mode"), ("path", "path"), ("host", "host"), ("headers", "headers"))),
}
_SHARED_XHTTP_EXTRA_KEYS = frozenset({
    "download-settings", "reuse-settings", "no-grpc-header",
    "x-padding-bytes", "x-padding-obfs-mode", "x-padding-key",
    "x-padding-header", "x-padding-placement", "x-padding-method",
    "sc-max-each-post-bytes", "sc-min-posts-interval-ms",
    "uplink-http-method", "uplink-chunk-size",
    "session-placement", "session-key", "session-table", "session-length",
    "seq-placement", "seq-key", "uplink-data-placement", "uplink-data-key",
})
_TRANSPORT_MODELED_KEYS = {
    block_key: {out_key for out_key, _ in mappings}
    for block_key, mappings in _TRANSPORT_EMIT_SPECS.values()
}


def parse_strict_bool(data: Dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in data or data[key] is None:
        return default
    if type(data[key]) is not bool:
        raise ClashParseError(f"{key} must be a boolean")
    return data[key]


def parse_strict_int(
    data: Dict[str, Any], key: str, default: int = 0, *, error_message: str | None = None
) -> int:
    if key not in data or data[key] is None:
        return default
    value = data[key]
    if type(value) is int:
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            pass
    raise ClashParseError(error_message or f"{key} must be an integer")


def parse_base_fields(data: Dict[str, Any]) -> Dict[str, Any]:
    ip_version = data.get("ip-version", "dual")
    if not isinstance(ip_version, str) or ip_version not in GENERIC_IP_VERSION_VALUES:
        raise ClashParseError("ip-version must be one of dual, ipv4, ipv6, ipv4-prefer, ipv6-prefer")
    return {
        "name": data.get("name", "Unknown"),
        "server": data.get("server", "") or "",
        "port": parse_strict_int(data, "port", 0, error_message="port must be an integer or integer text"),
        "udp": parse_strict_bool(data, "udp", True),
        "ip_version": None if ip_version == "dual" else ip_version,
        "tfo": parse_strict_bool(data, "tfo", False),
        "mptcp": parse_strict_bool(data, "mptcp", False),
        "dialer_proxy": data.get("dialer-proxy"),
        "users": data.get("users"),
        "interface_name": data.get("interface-name"),
        "routing_mark": data.get("routing-mark"),
    }


def assign_extra(node: Any, data: Dict[str, Any], handled: Set[str]) -> None:
    keys = handled | _BASE_FIELD_KEYS
    node.extra = {k: v for k, v in data.items() if k not in keys}


def parse_tls(data: Dict[str, Any], *, default_enabled: bool = False) -> TLSSettings:
    return TLSSettings(
        enabled=parse_strict_bool(data, "tls", default_enabled),
        server_name=data.get("servername") or data.get("sni"),
        alpn=data.get("alpn"),
        skip_cert_verify=parse_strict_bool(data, "skip-cert-verify", False),
        sni_disabled=parse_strict_bool(data, "disable-sni", False),
        certificate_sha256=data.get("fingerprint"),
        client_fingerprint=data.get("client-fingerprint"),
        verify_name=data.get("name-cert-verify"),
        reality_opts=data.get("reality-opts"),
        ech_opts=data.get("ech-opts"),
        certificate=data.get("certificate"),
        private_key=data.get("private-key"),
    )


def parse_transport(data: Dict[str, Any]) -> TransportSettings:
    net = data.get("network") or Network.TCP.value
    try:
        network: Network | str = Network(net)
    except ValueError:
        network = str(net)

    option_blocks: Dict[str, Dict[str, Any]] = {}
    for key in _TRANSPORT_MODELED_KEYS:
        if (value := data.get(key)) is not None:
            if not isinstance(value, dict):
                raise ClashParseError(f"{key} must be a mapping")
            option_blocks[key] = value

    active_key, mappings = _TRANSPORT_EMIT_SPECS.get(str(net), (None, ()))
    active = option_blocks.get(active_key, {}) if active_key else {}
    is_httpupgrade = str(net) == Network.WS.value and active.get("v2ray-http-upgrade") is True
    if is_httpupgrade:
        network = Network.HTTPUPGRADE

    consumed_by_block = {k: set(v) for k, v in _TRANSPORT_MODELED_KEYS.items()}
    if is_httpupgrade:
        consumed_by_block["ws-opts"].add("v2ray-http-upgrade")
    if active_key == "xhttp-opts":
        consumed_by_block["xhttp-opts"].update(_SHARED_XHTTP_EXTRA_KEYS)

    extra = {
        k: {nk: copy.deepcopy(nv) for nk, nv in v.items() if k != active_key or nk not in consumed_by_block[k]}
        for k, v in option_blocks.items()
    }
    extra = {k: v for k, v in extra.items() if v}
    active_kwargs: Dict[str, Any] = {attr: active.get(out_key) for out_key, attr in mappings}
    if active_key == "xhttp-opts":
        active_kwargs["xhttp_extra"] = (
            {nk: copy.deepcopy(nv) for nk, nv in active.items() if nk in _SHARED_XHTTP_EXTRA_KEYS} or None
        )
    return TransportSettings(network=network, extra=extra, **active_kwargs)


def parse_smux(data: Dict[str, Any]) -> SmuxSettings:
    smux_data = data.get("smux")
    if smux_data is None:
        return SmuxSettings()
    if not isinstance(smux_data, dict):
        raise ClashParseError("smux must be a mapping")
    if not smux_data:
        return SmuxSettings()
    return SmuxSettings(
        enabled=parse_strict_bool(smux_data, "enabled", False),
        protocol=smux_data.get("protocol", "smux"),
        max_connections=parse_strict_int(smux_data, "max-connections", 4),
        min_streams=parse_strict_int(smux_data, "min-streams", 4),
        max_streams=parse_strict_int(smux_data, "max-streams", 0),
        padding=parse_strict_bool(smux_data, "padding", False),
        brutal_opts=smux_data.get("brutal-opts"),
        extra={k: copy.deepcopy(v) for k, v in smux_data.items() if k not in _SMUX_KEYS},
    )


def emit_base(node: Any, *, include_endpoint: bool = True) -> Dict[str, Any]:
    import subio_v2.adapters.clash_family.codecs as clash_registry

    desc = clash_registry.get(node.type)
    base: Dict[str, Any] = {"name": node.name}
    if include_endpoint:
        base["server"] = node.server
        base["port"] = node.port
    base["type"] = desc.clash_type if desc else node.type.value
    base["udp"] = node.udp
    for key, val in (
        ("ip-version", node.ip_version),
        ("tfo", True if node.tfo else None),
        ("mptcp", True if node.mptcp else None),
        ("dialer-proxy", node.dialer_proxy),
        ("interface-name", node.interface_name),
        ("users", node.users),
    ):
        if val:
            base[key] = val
    if node.routing_mark is not None:
        base["routing-mark"] = node.routing_mark
    return base


def emit_tls(base: Dict[str, Any], tls: Optional[TLSSettings]) -> None:
    if not tls or not tls.enabled:
        return
    proxy_type = base.get("type", "")
    if proxy_type not in _IMPLICIT_TLS_TYPES:
        base["tls"] = True
    if tls.server_name:
        base["servername" if proxy_type in ("vmess", "vless") else "sni"] = tls.server_name
    for key, val in (
        ("skip-cert-verify", True if tls.skip_cert_verify else None),
        ("disable-sni", True if tls.sni_disabled else None),
        ("fingerprint", tls.certificate_sha256),
        ("client-fingerprint", tls.client_fingerprint),
        ("name-cert-verify", tls.verify_name),
        ("alpn", tls.alpn),
        ("reality-opts", tls.reality_opts),
        ("ech-opts", tls.ech_opts),
        ("certificate", tls.certificate),
        ("private-key", tls.private_key),
    ):
        if val:
            base[key] = val


def emit_transport(base: Dict[str, Any], transport: Optional[TransportSettings], *, include_extra: bool = True) -> None:
    if not transport:
        return
    if include_extra:
        for key, value in transport.extra.items():
            base[key] = copy.deepcopy(value)
    network = transport.network_value
    if network == Network.TCP.value:
        return
    if network == Network.HTTPUPGRADE.value:
        base["network"] = Network.WS.value
        opts: Dict[str, Any] = copy.deepcopy(transport.extra.get("ws-opts", {})) if include_extra else {}
        opts["v2ray-http-upgrade"] = True
        if transport.path is not None:
            opts["path"] = transport.path
        headers = copy.deepcopy(transport.headers) if transport.headers else {}
        if transport.host and not any(str(k).lower() == "host" for k in headers):
            headers["Host"] = transport.host if isinstance(transport.host, str) else transport.host[0]
        if headers:
            opts["headers"] = headers
        base["ws-opts"] = opts
        return
    base["network"] = network
    if (spec := _TRANSPORT_EMIT_SPECS.get(network)) is None:
        return
    block_key, mappings = spec
    opts = copy.deepcopy(transport.extra.get(block_key, {})) if include_extra else {}
    if network == Network.XHTTP.value and transport.xhttp_extra:
        opts.update(copy.deepcopy(transport.xhttp_extra))
    for out_key, attr in mappings:
        value = getattr(transport, attr)
        if value is not None:
            opts[out_key] = transport.path_list if network == Network.HTTP.value and out_key == "path" else value
    if opts:
        base[block_key] = opts


def emit_smux(base: Dict[str, Any], smux: Optional[SmuxSettings], *, include_extra: bool = True) -> None:
    extra = smux.extra if (smux and include_extra) else {}
    if not smux or (not smux.enabled and not extra):
        return
    payload: Dict[str, Any] = {
        **copy.deepcopy(extra),
        "enabled": smux.enabled,
        "protocol": smux.protocol,
        "max-connections": smux.max_connections,
        "min-streams": smux.min_streams,
        "max-streams": smux.max_streams,
        "padding": smux.padding,
    }
    if smux.brutal_opts:
        payload["brutal-opts"] = smux.brutal_opts
    base["smux"] = payload


def merge_extra(base: Dict[str, Any], node: Any, context: DialectContext | None = None) -> Dict[str, Any]:
    if getattr(node, "extra", None):
        source_context = getattr(node, "source_context", None)
        if context is not None and source_context is not None and source_context.dialect != context.dialect:
            return base
        for key, value in node.extra.items():
            if key not in base:
                base[key] = copy.deepcopy(value)
    return base
