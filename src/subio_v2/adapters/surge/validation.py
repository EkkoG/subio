"""Strict value and applicability checks for Surge proxy policies."""

from __future__ import annotations

import re
from collections.abc import Mapping
from uuid import UUID, uuid5

from subio_v2.adapters.surge.syntax import validate_proxy_name
from subio_v2.core.nodes import (
    GENERIC_IP_VERSION_VALUES,
    Node,
    Protocol,
    TrustTunnelNode,
)
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.protocols.validators import SNELL_V6_MODES

SURGE_WG_SECTION_KEYS = frozenset({"private-key", "self-ip", "self-ip-v6", "dns-server", "prefer-ipv6", "mtu", "peer"})
SURGE_WG_PEER_ORDER = ("public-key", "allowed-ips", "endpoint", "preshared-key", "keepalive", "client-id")
SURGE_WG_PEER_KEYS = frozenset(SURGE_WG_PEER_ORDER)
SURGE_TS_SECTION_KEYS = frozenset({
    "auth-key", "interactive-login", "control-url", "hostname", "derp-only",
    "auto-add-magic-dns-rule", "exit-node", "idle-keepalive", "prefer-ipv6", "dns-server", "mtu",
})
SURGE_POLICY_BOOL_OPTIONS = (
    ("allow-other-interface", "allow_other_interface"),
    ("dns-follow-interface", "dns_follow_interface"),
    ("no-error-alert", "no_error_alert"),
)
SURGE_POLICY_SCALAR_OPTIONS = (
    ("hybrid", "hybrid"),
    ("tos", "tos"),
    ("ecn", "ecn"),
    ("block-quic", "block_quic"),
    ("test-url", "test_url"),
    ("test-timeout", "test_timeout"),
    ("test-udp", "test_udp"),
)

SURGE_IP_VERSION_TO_GENERIC: Mapping[str, str | None] = {
    "dual": None, "v4-only": "ipv4", "v6-only": "ipv6", "prefer-v4": "ipv4-prefer", "prefer-v6": "ipv6-prefer",
}
GENERIC_IP_VERSION_TO_SURGE: Mapping[str, str] = {
    "dual": "dual", "ipv4": "v4-only", "ipv6": "v6-only", "ipv4-prefer": "prefer-v4", "ipv6-prefer": "prefer-v6",
}

SURGE_BOOLEAN_PARAMETERS = frozenset({
    "allow-other-interface", "dns-follow-interface", "no-error-alert", "tfo", "skip-cert-verify",
    "tls", "vmess-aead", "reuse", "udp-relay", "h3", "ws", "grpc", "always-use-connect",
})
SURGE_ENUM_PARAMETERS: Mapping[str, frozenset[str]] = {
    "hybrid": frozenset({"auto", "on", "off", "true", "false"}),
    "ecn": frozenset({"auto", "on", "off", "true", "false"}),
    "block-quic": frozenset({"auto", "on", "off"}),
}
SURGE_VMESS_CIPHERS = frozenset({"aes-128-gcm", "chacha20-ietf-poly1305"})
SURGE_SNELL_VERSIONS = frozenset(range(1, 7))
SURGE_SNELL_MODES = SNELL_V6_MODES
SURGE_SHADOW_TLS_PROTOCOLS = frozenset({
    Protocol.SHADOWSOCKS, Protocol.VMESS, Protocol.VLESS, Protocol.TROJAN, Protocol.SOCKS5,
    Protocol.HTTP, Protocol.ANYTLS, Protocol.SNELL, Protocol.SSH, Protocol.TRUSTTUNNEL,
})
_SHADOW_TLS_PROTOCOL_NAMES = frozenset(p.value for p in SURGE_SHADOW_TLS_PROTOCOLS)
SURGE_RESERVED_POLICY_NAMES = frozenset({
    "DIRECT", "REJECT", "REJECT-DROP", "REJECT-NO-DROP", "REJECT-TINYGIF",
    "CELLULAR", "CELLULAR-ONLY", "HYBRID", "NO-HYBRID",
})
SURGE_BUILTIN_POLICY_TYPES = frozenset({"direct", "reject", "reject-drop", "reject-no-drop", "reject-tinygif"})
_COMMON_PROTOCOL_ALIASES = {
    "ss": Protocol.SHADOWSOCKS.value, "https": "http", "h2-connect": "http",
    "socks5-tls": "socks5", "tuic-v5": "tuic", "trust-tunnel": Protocol.TRUSTTUNNEL.value,
}
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_TOS_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}")
_TEST_UDP_RE = re.compile(r"^(?P<hostname>[^@\s,:]+)@(?P<address>[0-9]{1,3}(?:\.[0-9]{1,3}){3})$")


class SurgeVlessParameterError(ValueError):
    def __init__(self, message: str, field: str):
        super().__init__(message)
        self.field = field


def normalize_vless_uuid(value: str) -> str:
    if isinstance(value, str):
        if _UUID_RE.fullmatch(value):
            return str(UUID(value))
        if 1 <= len(value.encode("utf-8")) <= 30:
            return str(uuid5(UUID(int=0), value))
    raise SurgeVlessParameterError("VLESS username must be a UUID or a string of 1 to 30 UTF-8 bytes", "uuid")


def parse_surge_ip_version(value: str | None) -> str | None:
    """Convert a Surge ip-version value to the generic node vocabulary."""
    if value is None:
        return None
    if value not in SURGE_IP_VERSION_TO_GENERIC:
        raise ValueError(f"ip-version must be one of {', '.join(SURGE_IP_VERSION_TO_GENERIC)}")
    return SURGE_IP_VERSION_TO_GENERIC[value]


def emit_surge_ip_version(value: str | None) -> str:
    """Convert a generic node ip-version value to Surge syntax."""
    if value is None:
        return "dual"
    if value not in GENERIC_IP_VERSION_TO_SURGE:
        raise ValueError(f"ip_version must be one of {', '.join(GENERIC_IP_VERSION_TO_SURGE)}")
    return GENERIC_IP_VERSION_TO_SURGE[value]


def _strict_bool(value: str, key: str) -> bool:
    if value not in {"true", "false"}:
        raise ValueError(f"{key} must be true or false")
    return value == "true"


def _strict_int(value: str, key: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{key} must be an integer") from exc
    if minimum is not None and maximum is not None and not minimum <= parsed <= maximum:
        raise ValueError(f"{key} must be between {minimum} and {maximum}")
    if minimum is not None and parsed < minimum:
        raise ValueError(f"{key} must be at least {minimum}")
    return parsed


def _validate_tos(value: str) -> None:
    if not isinstance(value, str) or not _TOS_RE.fullmatch(value):
        raise ValueError("tos must be a decimal or hexadecimal value from 0 to 255")
    parsed = int(value, 0) if value.lower().startswith("0x") else int(value)
    if not 0 <= parsed <= 255:
        raise ValueError("tos must be between 0 and 255")


def _validate_test_udp(value: str) -> None:
    match = _TEST_UDP_RE.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise ValueError("test-udp must use hostname@IPv4 syntax")
    if any(int(octet) > 255 for octet in match.group("address").split(".")):
        raise ValueError("test-udp must use a valid IPv4 address")


def _validate_obfs_uri(value: str, key: str, obfs: str | None) -> None:
    if (
        not isinstance(value, str)
        or not value
        or value != value.strip()
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)
    ):
        raise ValueError(f"{key} must be a non-empty safe string")
    if obfs != "http":
        raise ValueError(f"{key} is only supported when obfs=http")


def _validate_fingerprint(value: object, key: str) -> None:
    if not isinstance(value, str) or not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{key} must contain exactly 64 hexadecimal characters")


def validate_surge_parameters(values: Mapping[str, str], p_type: str) -> None:
    """Validate raw Surge key/value parameters before constructing a node."""
    p_type = p_type.lower()
    protocol_for_common = _COMMON_PROTOCOL_ALIASES.get(p_type, p_type)
    vless_bool_fields = {"grpc": "transport.network", "ws": "transport.network", "tls": "tls.enabled"}
    for key in SURGE_BOOLEAN_PARAMETERS:
        if key in values:
            try:
                _strict_bool(values[key], key)
            except ValueError as exc:
                if p_type == "vless":
                    raise SurgeVlessParameterError(str(exc), vless_bool_fields.get(key, key)) from exc
                raise

    if p_type == "vless":
        normalize_vless_uuid(values.get("username", ""))
        if values.get("encryption", "none") != "none":
            raise SurgeVlessParameterError("Surge VLESS only supports encryption=none", "encryption")
        if values.get("ws") == "true" and values.get("grpc") == "true":
            raise SurgeVlessParameterError("VLESS ws and grpc are mutually exclusive", "transport.network")
        if "reality-short-id" in values and "reality-public-key" not in values:
            raise SurgeVlessParameterError("REALITY short ID requires a public key", "tls.reality_opts.short-id")
        for key in ("grpc-service-name", "grpc-mode", "grpc-authority"):
            if key in values and values.get("grpc") != "true":
                raise SurgeVlessParameterError("gRPC parameters require grpc=true", "transport." + key.replace("-", "_"))
        for key, attr in (("ws-path", "path"), ("ws-headers", "headers")):
            if key in values and values.get("ws") != "true":
                raise SurgeVlessParameterError("WebSocket parameters require ws=true", f"transport.{attr}")

    if "always-use-connect" in values and p_type not in {"http", "https"}:
        raise ValueError("always-use-connect is only supported by Surge http/https")
    if "ip-version" in values:
        parse_surge_ip_version(values["ip-version"])
    for key, allowed in SURGE_ENUM_PARAMETERS.items():
        if key in values and values[key] not in allowed:
            raise ValueError(f"{key} must be one of {', '.join(sorted(allowed))}")
    if "tos" in values:
        _validate_tos(values["tos"])
    if "test-timeout" in values:
        _strict_int(values["test-timeout"], "test-timeout", minimum=1)
    if "test-udp" in values:
        _validate_test_udp(values["test-udp"])
    if "server-cert-fingerprint-sha256" in values:
        _validate_fingerprint(values["server-cert-fingerprint-sha256"], "server-cert-fingerprint-sha256")

    if {"shadow-tls-password", "shadow-tls-sni", "shadow-tls-version"} & values.keys():
        if not values.get("shadow-tls-password"):
            raise ValueError("shadow-tls-password is required for Shadow TLS")
        version = _strict_int(values.get("shadow-tls-version", "2"), "shadow-tls-version")
        if version not in {2, 3}:
            raise ValueError("shadow-tls-version must be 2 or 3")
        if version == 3 and not values.get("shadow-tls-sni"):
            raise ValueError("shadow-tls-version 3 requires shadow-tls-sni")
        if protocol_for_common not in _SHADOW_TLS_PROTOCOL_NAMES or (p_type == "trust-tunnel" and values.get("h3") == "true"):
            suffix = " with h3=true" if p_type == "trust-tunnel" else ""
            raise ValueError(f"Shadow TLS is not supported for Surge {p_type}{suffix}")

    if p_type in SURGE_BUILTIN_POLICY_TYPES:
        for key in ("no-error-alert", "ecn", "underlying-proxy"):
            if key in values:
                raise ValueError(f"{key} is only supported by proxy policies")
    if p_type in {"wireguard", "tailscale"} and "interface" in values:
        raise ValueError(f"interface is not supported by Surge {p_type}")
    if p_type == "vmess" and "encrypt-method" in values and values["encrypt-method"] not in SURGE_VMESS_CIPHERS:
        raise ValueError("Surge VMess encrypt-method must be aes-128-gcm or chacha20-ietf-poly1305")

    if p_type == "snell":
        version = _strict_int(values["version"], "version") if "version" in values else 1
        if version not in SURGE_SNELL_VERSIONS:
            raise ValueError("Snell version must be between 1 and 6")
        if "reuse" in values and version not in {4, 5, 6}:
            raise ValueError(f"Snell version {version} does not support reuse")
        if "udp-port" in values:
            _strict_int(values["udp-port"], "udp-port", minimum=1, maximum=65535)
            if version < 3:
                raise ValueError(f"Snell version {version} does not support udp-port")
        if "mode" in values:
            if version != 6:
                raise ValueError("Snell mode is only supported by version 6")
            if values["mode"] not in SURGE_SNELL_MODES:
                raise ValueError("Snell mode must be one of " + ", ".join(sorted(SURGE_SNELL_MODES)))
        if "obfs-uri" in values:
            _validate_obfs_uri(values["obfs-uri"], "obfs-uri", values.get("obfs"))

    if p_type == "ss":
        if "udp-port" in values:
            _strict_int(values["udp-port"], "udp-port", minimum=1, maximum=65535)
        if "obfs-uri" in values:
            _validate_obfs_uri(values["obfs-uri"], "obfs-uri", values.get("obfs"))


def _error(message: str, field: str) -> IssueDraft:
    return IssueDraft(severity=IssueSeverity.ERROR, message=message, field=field, code="conversion.invalid-value")


def _check_bool(value: object, field: str, errors: list[IssueDraft]) -> None:
    if value is not None and not isinstance(value, bool):
        errors.append(_error(f"{field} must be a boolean", field))


def _check_with(validator, value, field: str, errors: list[IssueDraft]) -> None:
    if value is None:
        return
    try:
        validator(value)
    except ValueError as exc:
        errors.append(_error(str(exc), field))


def validate_surge_common(node: Node) -> list[IssueDraft]:
    """Validate typed node fields that are specific to the Surge target."""
    errors: list[IssueDraft] = []
    if isinstance(node.name, str):
        _check_with(validate_proxy_name, node.name, "name", errors)
    if node.ip_version not in {None, *GENERIC_IP_VERSION_VALUES}:
        errors.append(_error("ip_version is not a supported generic value", "ip_version"))
    _check_bool(node.udp, "udp", errors)
    _check_bool(node.tfo, "tfo", errors)

    options = node.surge_options
    for _, attr in SURGE_POLICY_BOOL_OPTIONS:
        _check_bool(getattr(options, attr), f"surge_options.{attr}", errors)
    for key, allowed in SURGE_ENUM_PARAMETERS.items():
        attr = key.replace("-", "_")
        value = getattr(options, attr)
        if value is not None and value not in allowed:
            errors.append(_error(f"surge_options.{attr} must be one of {', '.join(sorted(allowed))}", f"surge_options.{attr}"))
    _check_with(_validate_tos, options.tos, "surge_options.tos", errors)
    if options.test_timeout is not None and (type(options.test_timeout) is not int or options.test_timeout < 1):
        errors.append(_error("test_timeout must be a positive integer", "surge_options.test_timeout"))
    _check_with(_validate_test_udp, options.test_udp, "surge_options.test_udp", errors)

    if (tls := getattr(node, "tls", None)) is not None:
        for attr in ("enabled", "skip_cert_verify", "sni_disabled"):
            _check_bool(getattr(tls, attr), f"tls.{attr}", errors)
        _check_with(
            lambda v: _validate_fingerprint(v, "server-cert-fingerprint-sha256"),
            tls.certificate_sha256, "tls.certificate_sha256", errors,
        )

    if node.interface_name is not None and not isinstance(node.interface_name, str):
        errors.append(_error("interface_name must be a string", "interface_name"))
    if node.type in {Protocol.WIREGUARD, Protocol.TAILSCALE} and node.interface_name:
        errors.append(_error(f"interface is not supported by Surge {node.type.value}", "interface_name"))
    if node.type in {Protocol.DIRECT, Protocol.REJECT}:
        if options.no_error_alert is not None:
            errors.append(_error("no-error-alert is only supported by proxy policies", "surge_options.no_error_alert"))
        if options.ecn is not None:
            errors.append(_error("ecn is only supported by proxy policies", "surge_options.ecn"))
        if node.dialer_proxy:
            errors.append(_error("underlying-proxy is only supported by proxy policies", "dialer_proxy"))

    shadow = node.shadow_tls
    if shadow.enabled:
        if node.type not in SURGE_SHADOW_TLS_PROTOCOLS or (isinstance(node, TrustTunnelNode) and node.quic):
            errors.append(_error(f"Shadow TLS is not supported for Surge {node.type.value}", "shadow_tls"))
        if shadow.version not in {2, 3}:
            errors.append(_error("Shadow TLS version must be 2 or 3", "shadow_tls.version"))
        if shadow.version == 3 and not shadow.server_name:
            errors.append(_error("Shadow TLS version 3 requires shadow-tls-sni", "shadow_tls.server_name"))
    return errors


def _validate_node_obfs_uri(value: str | None, obfs: str | None, errors: list[IssueDraft]) -> None:
    if value is None:
        return
    if not isinstance(value, str):
        errors.append(_error("obfs_uri must be a string", "obfs_uri"))
        return
    _check_with(lambda v: _validate_obfs_uri(v, "obfs-uri", obfs), value, "obfs_uri", errors)
