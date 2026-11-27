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

_BASE_FIELD_KEYS = frozenset(
    {
        "name",
        "type",
        "server",
        "port",
        "udp",
        "ip-version",
        "tfo",
        "mptcp",
        "dialer-proxy",
        "users",
        "interface-name",
        "routing-mark",
    }
)


def parse_port(data: Dict[str, Any]) -> int:
    port = data.get("port", 0)
    if isinstance(port, bool) or not isinstance(port, (int, str)):
        raise ClashParseError("port must be an integer or integer text")
    try:
        return int(port)
    except (TypeError, ValueError):
        raise ClashParseError("port must be an integer or integer text") from None


def parse_strict_bool(data: Dict[str, Any], key: str, default: bool = False) -> bool:
    if key not in data or data[key] is None:
        return default
    value = data[key]
    if type(value) is not bool:
        raise ClashParseError(f"{key} must be a boolean")
    return value


def parse_strict_int(data: Dict[str, Any], key: str, default: int = 0) -> int:
    if key not in data or data[key] is None:
        return default
    value = data[key]
    if type(value) is bool:
        raise ClashParseError(f"{key} must be an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            raise ClashParseError(f"{key} must be an integer") from None
    raise ClashParseError(f"{key} must be an integer")


def parse_base_fields(data: Dict[str, Any]) -> Dict[str, Any]:
    ip_version = data.get("ip-version", "dual")
    if not isinstance(ip_version, str) or ip_version not in GENERIC_IP_VERSION_VALUES:
        raise ClashParseError(
            "ip-version must be one of dual, ipv4, ipv6, ipv4-prefer, ipv6-prefer"
        )
    if ip_version == "dual":
        ip_version = None
    return {
        "name": data.get("name", "Unknown"),
        "server": data.get("server", "") or "",
        "port": parse_port(data),
        "udp": parse_strict_bool(data, "udp", True),
        "ip_version": ip_version,
        "tfo": parse_strict_bool(data, "tfo", False),
        "mptcp": parse_strict_bool(data, "mptcp", False),
        "dialer_proxy": data.get("dialer-proxy"),
        "users": data.get("users"),
        "interface_name": data.get("interface-name"),
        "routing_mark": data.get("routing-mark"),
    }


def assign_extra(
    node: Any,
    data: Dict[str, Any],
    handled: Set[str],
) -> None:
    keys = handled | _BASE_FIELD_KEYS
    node.extra = {k: v for k, v in data.items() if k not in keys}


def parse_tls(data: Dict[str, Any], *, default_enabled: bool = False) -> TLSSettings:
    ech = data.get("ech-opts")
    return TLSSettings(
        enabled=parse_strict_bool(data, "tls", default_enabled),
        server_name=data.get("servername") or data.get("sni"),
        alpn=data.get("alpn"),
        skip_cert_verify=parse_strict_bool(data, "skip-cert-verify", False),
        certificate_sha256=data.get("fingerprint"),
        client_fingerprint=data.get("client-fingerprint"),
        verify_name=data.get("name-cert-verify"),
        reality_opts=data.get("reality-opts"),
        ech_opts=ech,
        certificate=data.get("certificate"),
        private_key=data.get("private-key"),
    )


def parse_transport(data: Dict[str, Any]) -> TransportSettings:
    net = data.get("network") or Network.TCP.value
    try:
        network: Network | str = Network(net)
    except ValueError:
        # Keep future Mihomo transports intact for Clash-to-Clash round trips.
        network = str(net)

    option_blocks: Dict[str, Dict[str, Any]] = {}
    for key in ("ws-opts", "h2-opts", "http-opts", "grpc-opts", "xhttp-opts"):
        value = data.get(key)
        if value is None:
            continue
        if not isinstance(value, dict):
            raise ClashParseError(f"{key} must be a mapping")
        option_blocks[key] = value

    ws_opts = option_blocks.get("ws-opts", {}) if net == "ws" else {}
    h2_opts = option_blocks.get("h2-opts", {}) if net == "h2" else {}
    http_opts = option_blocks.get("http-opts", {}) if net == "http" else {}
    grpc_opts = option_blocks.get("grpc-opts", {}) if net == "grpc" else {}
    xhttp_opts = option_blocks.get("xhttp-opts", {}) if net == "xhttp" else {}

    modeled_keys = {
        "ws-opts": {
            "path",
            "headers",
            "max-early-data",
            "early-data-header-name",
        },
        "h2-opts": {"path", "host"},
        "http-opts": {"path", "headers", "method"},
        "grpc-opts": {"grpc-service-name"},
        "xhttp-opts": {"mode", "path", "host", "headers"},
    }
    active_option_key = {
        Network.WS.value: "ws-opts",
        Network.H2.value: "h2-opts",
        Network.HTTP.value: "http-opts",
        Network.GRPC.value: "grpc-opts",
        Network.XHTTP.value: "xhttp-opts",
    }.get(str(net))
    extra = {
        key: {
            nested_key: copy.deepcopy(nested_value)
            for nested_key, nested_value in value.items()
            if key != active_option_key or nested_key not in modeled_keys[key]
        }
        for key, value in option_blocks.items()
    }
    extra = {key: value for key, value in extra.items() if value}

    def first_present(*candidates: tuple[Dict[str, Any], str]) -> Any:
        for options, key in candidates:
            if key in options:
                return options[key]
        return None

    return TransportSettings(
        network=network,
        path=first_present(
            (ws_opts, "path"),
            (h2_opts, "path"),
            (http_opts, "path"),
            (xhttp_opts, "path"),
        ),
        headers=first_present(
            (ws_opts, "headers"),
            (http_opts, "headers"),
            (xhttp_opts, "headers"),
        ),
        host=first_present((h2_opts, "host"), (xhttp_opts, "host")),
        method=http_opts.get("method") if net == "http" else "GET",
        grpc_service_name=grpc_opts.get("grpc-service-name"),
        xhttp_mode=xhttp_opts.get("mode"),
        max_early_data=ws_opts.get("max-early-data"),
        early_data_header_name=ws_opts.get("early-data-header-name"),
        extra=extra,
    )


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
        extra={
            key: copy.deepcopy(value) for key, value in smux_data.items()
            if key not in {"enabled", "protocol", "max-connections", "min-streams",
                           "max-streams", "padding", "brutal-opts"}
        },
    )


def emit_base(node: Any) -> Dict[str, Any]:
    import subio_v2.adapters.clash_family.codecs as clash_registry

    desc = clash_registry.get(node.type)
    clash_type = desc.clash_type if desc else node.type.value
    base: Dict[str, Any] = {
        "name": node.name,
        "server": node.server,
        "port": node.port,
        "type": clash_type,
        "udp": node.udp,
    }
    if node.ip_version:
        base["ip-version"] = node.ip_version
    if node.tfo:
        base["tfo"] = True
    if node.mptcp:
        base["mptcp"] = True
    if node.dialer_proxy:
        base["dialer-proxy"] = node.dialer_proxy
    if node.interface_name:
        base["interface-name"] = node.interface_name
    if node.routing_mark is not None:
        base["routing-mark"] = node.routing_mark
    if node.users:
        base["users"] = node.users
    return base


def emit_tls(base: Dict[str, Any], tls: Optional[TLSSettings]) -> None:
    if not tls or not tls.enabled:
        return
    proxy_type = base.get("type", "")
    if proxy_type not in ("anytls", "hysteria2", "tuic", "hysteria", "trusttunnel"):
        base["tls"] = True
    if tls.server_name:
        if proxy_type in ("vmess", "vless"):
            base["servername"] = tls.server_name
        else:
            base["sni"] = tls.server_name
    if tls.skip_cert_verify:
        base["skip-cert-verify"] = True
    if tls.certificate_sha256:
        base["fingerprint"] = tls.certificate_sha256
    if tls.client_fingerprint:
        base["client-fingerprint"] = tls.client_fingerprint
    if tls.verify_name:
        base["name-cert-verify"] = tls.verify_name
    if tls.alpn:
        base["alpn"] = tls.alpn
    if tls.reality_opts:
        base["reality-opts"] = tls.reality_opts
    if tls.ech_opts:
        base["ech-opts"] = tls.ech_opts
    if tls.certificate:
        base["certificate"] = tls.certificate
    if tls.private_key:
        base["private-key"] = tls.private_key


def emit_transport(
    base: Dict[str, Any], transport: Optional[TransportSettings]
) -> None:
    if not transport:
        return

    for key, value in transport.extra.items():
        base[key] = copy.deepcopy(value)

    network = transport.network_value
    if network == Network.TCP.value:
        return

    base["network"] = network
    if network == Network.WS.value:
        opts: Dict[str, Any] = copy.deepcopy(transport.extra.get("ws-opts", {}))
        if transport.path is not None:
            opts["path"] = transport.path
        if transport.headers is not None:
            opts["headers"] = transport.headers
        if transport.max_early_data is not None:
            opts["max-early-data"] = transport.max_early_data
        if transport.early_data_header_name is not None:
            opts["early-data-header-name"] = transport.early_data_header_name
        if opts:
            base["ws-opts"] = opts
    elif network == Network.HTTP.value:
        opts = copy.deepcopy(transport.extra.get("http-opts", {}))
        if transport.method is not None:
            opts["method"] = transport.method
        if transport.path is not None:
            opts["path"] = (
                [transport.path] if isinstance(transport.path, str) else transport.path
            )
        if transport.headers is not None:
            opts["headers"] = transport.headers
        if opts:
            base["http-opts"] = opts
    elif network == Network.H2.value:
        opts = copy.deepcopy(transport.extra.get("h2-opts", {}))
        if transport.host is not None:
            opts["host"] = transport.host
        if transport.path is not None:
            opts["path"] = transport.path
        if opts:
            base["h2-opts"] = opts
    elif network == Network.GRPC.value:
        opts = copy.deepcopy(transport.extra.get("grpc-opts", {}))
        if transport.grpc_service_name is not None:
            opts["grpc-service-name"] = transport.grpc_service_name
        if opts:
            base["grpc-opts"] = opts
    elif network == Network.XHTTP.value:
        opts = copy.deepcopy(transport.extra.get("xhttp-opts", {}))
        if transport.xhttp_mode is not None:
            opts["mode"] = transport.xhttp_mode
        if transport.path is not None:
            opts["path"] = transport.path
        if transport.host is not None:
            opts["host"] = transport.host
        if transport.headers is not None:
            opts["headers"] = transport.headers
        if opts:
            base["xhttp-opts"] = opts


def emit_smux(base: Dict[str, Any], smux: Optional[SmuxSettings]) -> None:
    if not smux or (not smux.enabled and not smux.extra):
        return
    payload: Dict[str, Any] = {
        **copy.deepcopy(smux.extra),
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


def merge_extra(
    base: Dict[str, Any], node: Any, context: DialectContext | None = None
) -> Dict[str, Any]:
    if getattr(node, "extra", None):
        source_context = getattr(node, "source_context", None)
        if (
            context is not None
            and source_context is not None
            and source_context.dialect != context.dialect
        ):
            return base
        for key, value in node.extra.items():
            if key not in base:
                base[key] = copy.deepcopy(value)
    return base
