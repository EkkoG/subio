from __future__ import annotations

from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxOutboundCodec
from subio_v2.adapters.singbox.codecs._fields import (
    SingBoxCodecError,
    _keys,
    _optional_bool,
    _optional_enum_string,
    _optional_int,
    _optional_string,
    _prefix_codec_errors,
    _reject_unknown_keys,
)
from subio_v2.core.nodes import Node, Protocol, ShadowsocksNode

_SHADOWSOCKS_METHODS = frozenset({
    "none",
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
    "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305",
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "rc4-md5", "chacha20-ietf", "xchacha20",
})


def _split_sip003(raw: str) -> dict[str, str | None]:
    items: list[str] = []
    buf: list[str] = []
    escaped = False
    for ch in raw:
        if escaped:
            buf.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == ";":
            items.append("".join(buf))
            buf.clear()
        else:
            buf.append(ch)
    if escaped:
        raise SingBoxCodecError("plugin_opts", "Trailing escape in SIP003 plugin_opts", "parse.singbox.invalid-field")
    items.append("".join(buf))

    parsed: dict[str, str | None] = {}
    for item in items:
        if not item:
            continue
        if "=" in item:
            k, v = item.split("=", 1)
            parsed[k] = v
        else:
            parsed[item] = None
    return parsed


def _esc_sip003(value: str) -> str:
    return value.replace("\\", "\\\\").replace(";", "\\;").replace("=", "\\=")


def _parse_plugin(data: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    plugin = _optional_string(data, "plugin")
    raw_opts = _optional_string(data, "plugin_opts")
    if not plugin:
        if raw_opts:
            raise SingBoxCodecError("plugin_opts", "Sing-box plugin_opts requires plugin", "parse.singbox.invalid-field")
        return None, None
    kv = _split_sip003(raw_opts or "")
    if "cert" in kv:
        raise SingBoxCodecError("plugin_opts", "SIP003 cert path is not allowed", "parse.singbox.unsafe-field")
    if plugin in {"obfs-local", "simple-obfs"}:
        if unknown := sorted(set(kv) - {"obfs", "obfs-host"}):
            raise SingBoxCodecError("plugin_opts", f"Unsupported obfs-local option '{unknown[0]}'", "parse.singbox.unsupported-field")
        mode = kv.get("obfs") or "http"
        if mode not in {"http", "tls"}:
            raise SingBoxCodecError("plugin_opts", "obfs-local mode must be http or tls", "parse.singbox.invalid-field")
        opts: dict[str, Any] = {"mode": mode}
        if kv.get("obfs-host"):
            opts["host"] = str(kv["obfs-host"])
        return "obfs", opts
    if plugin == "v2ray-plugin":
        if unknown := sorted(set(kv) - {"mode", "tls", "host", "path", "mux"}):
            raise SingBoxCodecError("plugin_opts", f"Unsupported v2ray-plugin option '{unknown[0]}'", "parse.singbox.unsupported-field")
        mode = kv.get("mode") or "websocket"
        if mode not in {"websocket", "quic"}:
            raise SingBoxCodecError("plugin_opts", "v2ray-plugin mode must be websocket or quic", "parse.singbox.invalid-field")
        opts = {"mode": mode}
        if "tls" in kv:
            tval = kv["tls"]
            if tval not in {None, "1", "true", "0", "false"}:
                raise SingBoxCodecError("plugin_opts", "Invalid v2ray-plugin tls value", "parse.singbox.invalid-field")
            opts["tls"] = tval in {None, "1", "true"}
        if kv.get("host"):
            opts["host"] = str(kv["host"])
        if kv.get("path") is not None:
            opts["path"] = str(kv["path"])
        if "mux" in kv:
            mval = kv["mux"]
            if mval == "0" or mval == "false":
                opts["mux"] = False
            elif mval is None or mval in {"1", "true"}:
                opts["mux"] = True
            else:
                raise SingBoxCodecError("plugin_opts", "Unsupported v2ray-plugin mux value", "parse.singbox.unsupported-field")
        return "v2ray-plugin", opts
    raise SingBoxCodecError("plugin", f"Sing-box Shadowsocks plugin '{plugin}' is not supported", "parse.singbox.unsupported-field")


def _parse_uot(data: dict[str, Any]) -> tuple[bool | None, int | None]:
    if "udp_over_tcp" not in data or data["udp_over_tcp"] is None:
        return None, None
    raw = data["udp_over_tcp"]
    if type(raw) is bool:
        return (True if raw else None), None
    if isinstance(raw, dict):
        _reject_unknown_keys(raw, frozenset({"enabled", "version"}), prefix="udp_over_tcp", label="Sing-box udp_over_tcp")
        with _prefix_codec_errors("udp_over_tcp"):
            enabled = _optional_bool(raw, "enabled", False)
            version = _optional_int(raw, "version")
            if version is not None and version not in {1, 2}:
                raise SingBoxCodecError("version", "Sing-box udp_over_tcp.version must be 1 or 2", "parse.singbox.invalid-field")
        if not enabled:
            return None, None
        return True, version
    raise SingBoxCodecError("udp_over_tcp", "Sing-box udp_over_tcp must be a boolean or object", "parse.singbox.invalid-field")


def _parse_shadowsocks(data: dict[str, Any]) -> dict[str, Any]:
    plugin, plugin_opts = _parse_plugin(data)
    uot, uot_ver = _parse_uot(data)
    return {
        "cipher": _optional_enum_string(data, "method", _SHADOWSOCKS_METHODS) or "",
        "password": _optional_string(data, "password") or "",
        "plugin": plugin,
        "plugin_opts": plugin_opts,
        "udp_over_tcp": uot,
        "udp_over_tcp_version": uot_ver,
    }


def _check_plugin(node: ShadowsocksNode) -> list[str]:
    if not node.plugin:
        return ["plugin_opts"] if node.plugin_opts else []
    opts = node.plugin_opts or {}
    if node.plugin == "obfs":
        if set(opts) - {"mode", "host"}:
            return ["plugin_opts"]
        if opts.get("mode", "http") not in {"http", "tls"}:
            return ["plugin_opts"]
        if "host" in opts and not isinstance(opts["host"], str):
            return ["plugin_opts"]
        return []
    if node.plugin == "v2ray-plugin":
        if set(opts) - {"mode", "tls", "host", "path", "mux"}:
            return ["plugin_opts"]
        if opts.get("mode", "websocket") not in {"websocket", "quic"}:
            return ["plugin_opts"]
        for k in ("host", "path"):
            if k in opts and not isinstance(opts[k], str):
                return ["plugin_opts"]
        for k in ("tls", "mux"):
            if k in opts and type(opts[k]) is not bool:
                return ["plugin_opts"]
        return []
    return ["plugin"]


def _emit_shadowsocks(out: dict[str, Any], node: Node) -> None:
    assert isinstance(node, ShadowsocksNode)
    out["method"] = node.cipher
    out["password"] = node.password
    if node.plugin == "obfs":
        opts = node.plugin_opts or {}
        parts = [f"obfs={_esc_sip003(str(opts.get('mode', 'http')))}"]
        if opts.get("host"):
            parts.append(f"obfs-host={_esc_sip003(str(opts['host']))}")
        out["plugin"] = "obfs-local"
        out["plugin_opts"] = ";".join(parts)
    elif node.plugin == "v2ray-plugin":
        opts = node.plugin_opts or {}
        parts = [f"mode={_esc_sip003(str(opts.get('mode', 'websocket')))}"]
        if opts.get("tls"):
            parts.append("tls")
        if opts.get("host"):
            parts.append(f"host={_esc_sip003(str(opts['host']))}")
        if "path" in opts and opts["path"] is not None:
            parts.append(f"path={_esc_sip003(str(opts['path']))}")
        if "mux" in opts:
            parts.append("mux" if opts["mux"] else "mux=0")
        out["plugin"] = "v2ray-plugin"
        out["plugin_opts"] = ";".join(parts)
    if node.udp_over_tcp:
        if node.udp_over_tcp_version in {1, 2}:
            out["udp_over_tcp"] = {"enabled": True, "version": node.udp_over_tcp_version}
        else:
            out["udp_over_tcp"] = True


def _check_shadowsocks(node: Node) -> list[str]:
    assert isinstance(node, ShadowsocksNode)
    bad = []
    if node.cipher not in _SHADOWSOCKS_METHODS:
        bad.append("cipher")
    if not node.udp_over_tcp and node.udp_over_tcp_version not in {None, 0}:
        bad.append("udp_over_tcp_version")
    bad.extend(_check_plugin(node))
    return bad


CODEC = SingBoxOutboundCodec(
    "shadowsocks",
    Protocol.SHADOWSOCKS,
    ShadowsocksNode,
    _keys("method", "password", "plugin", "plugin_opts", "udp_over_tcp", "network"),
    _keys("cipher", "password", "plugin", "plugin_opts", "udp_over_tcp", "udp_over_tcp_version"),
    parse_fields=_parse_shadowsocks,
    emit_fields=_emit_shadowsocks,
    check_fields=_check_shadowsocks,
    network=True,
    supports_multiplex=True,
)
