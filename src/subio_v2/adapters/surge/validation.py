"""Strict value and applicability checks for Surge proxy policies."""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from collections.abc import Mapping
from uuid import UUID, uuid5

from subio_v2.adapters.surge.syntax import split_comma_separated, validate_proxy_name
from subio_v2.core.nodes import (
    GENERIC_IP_VERSION_VALUES,
    Node,
    Protocol,
    TrustTunnelNode,
)
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.protocols.validators import SNELL_V6_MODES

SURGE_WG_SECTION_KEYS = frozenset({
    "private-key", "private-key-keystore-name", "self-ip", "self-ip-v6",
    "dns-server", "prefer-ipv6", "mtu", "listen-port", "allow-peer-access",
    "accept-incoming", "peer-passthrough-ports", "peer",
})
SURGE_WG_PEER_ORDER = ("public-key", "allowed-ips", "endpoint", "preshared-key", "keepalive", "client-id")
SURGE_WG_PEER_KEYS = frozenset(SURGE_WG_PEER_ORDER)
SURGE_TS_SECTION_KEYS = frozenset({
    "auth-key", "interactive-login", "control-url", "hostname", "derp-only",
    "auto-add-magic-dns-rule", "magic-dns-short-name", "exit-node", "idle-keepalive",
    "prefer-ipv6", "dns-server", "mtu", "listen-port", "allow-peer-access",
    "accept-incoming", "peer-passthrough-ports", "advertise-exit-node", "advertise-routes",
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

SURGE_VMESS_CIPHERS = frozenset({"aes-128-gcm", "chacha20-ietf-poly1305"})
SURGE_SNELL_MODES = SNELL_V6_MODES
SURGE_CLIENT_FINGERPRINTS = frozenset({"auto", "apple-26", "chromium-155", "none"})
SURGE_TCP_TLS_PROTOCOLS = frozenset({
    Protocol.HTTP, Protocol.SOCKS5, Protocol.TROJAN, Protocol.VMESS,
    Protocol.VLESS, Protocol.ANYTLS, Protocol.TRUSTTUNNEL,
})
SURGE_SHADOW_TLS_PROTOCOLS = frozenset({
    Protocol.SHADOWSOCKS, Protocol.VMESS, Protocol.VLESS, Protocol.TROJAN, Protocol.SOCKS5,
    Protocol.HTTP, Protocol.ANYTLS, Protocol.SNELL, Protocol.SSH, Protocol.TRUSTTUNNEL,
})
SURGE_RESERVED_POLICY_NAMES = frozenset({
    "DIRECT", "REJECT", "REJECT-DROP", "REJECT-NO-DROP", "REJECT-TINYGIF",
    "CELLULAR", "CELLULAR-ONLY", "HYBRID", "NO-HYBRID",
})
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_TOS_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|[0-9]+)$")
_UUID_RE = re.compile(r"[0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12}")
_TEST_UDP_RE = re.compile(r"^(?P<hostname>[^@\s,:]+)@(?P<address>[0-9]{1,3}(?:\.[0-9]{1,3}){3})$")


class SurgeVlessParameterError(ValueError):
    def __init__(self, message: str, field: str):
        super().__init__(message)
        self.field = field


def normalize_vless_uuid(value: str) -> str:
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
    if not _TOS_RE.fullmatch(value):
        raise ValueError("tos must be a decimal or hexadecimal value from 0 to 255")
    parsed = int(value, 0) if value.lower().startswith("0x") else int(value)
    if not 0 <= parsed <= 255:
        raise ValueError("tos must be between 0 and 255")


def _validate_test_udp(value: str) -> None:
    match = _TEST_UDP_RE.fullmatch(value)
    if not match:
        raise ValueError("test-udp must use hostname@IPv4 syntax")
    if any(int(octet) > 255 for octet in match.group("address").split(".")):
        raise ValueError("test-udp must use a valid IPv4 address")


def _validate_obfs_uri(value: str, key: str, obfs: str | None) -> None:
    if (
        not value
        or value != value.strip()
        or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value)
    ):
        raise ValueError(f"{key} must be a non-empty safe string")
    if obfs != "http":
        raise ValueError(f"{key} is only supported when obfs=http")


def _validate_fingerprint(value: str, key: str) -> None:
    if not _SHA256_RE.fullmatch(value):
        raise ValueError(f"{key} must contain exactly 64 hexadecimal characters")


def extract_ech_config_base64(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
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


def is_valid_wireguard_key(value: str) -> bool:
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        return False
    if _SHA256_RE.fullmatch(value):
        return True
    try:
        decoded = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        return False
    return len(decoded) == 32


def validate_passthrough_ports(value: str, key: str = "peer-passthrough-ports") -> str:
    items = [part.strip() for part in split_comma_separated(value)]
    if not items or any(not item for item in items):
        raise ValueError(f"{key} must be a non-empty comma-separated list of ports or port ranges")
    for item in items:
        parts = item.split("-")
        if len(parts) not in {1, 2} or not all(p.isascii() and p.isdigit() and len(p) <= 5 for p in parts):
            raise ValueError(f"{key} contains an invalid port or range")
        start, end = int(parts[0]), int(parts[-1])
        if not 1 <= start <= end <= 65535:
            raise ValueError(f"{key} ports must be between 1 and 65535")
    return ", ".join(items)


def validate_advertise_routes(value: str) -> str:
    items = [part.strip() for part in split_comma_separated(value)]
    if not items or any(not item for item in items):
        raise ValueError("advertise-routes must be a non-empty comma-separated list of CIDR prefixes")
    for item in items:
        if "/" not in item:
            raise ValueError("advertise-routes entries must be CIDR prefixes")
        net = ipaddress.ip_network(item, strict=True)
        if net.prefixlen == 0:
            raise ValueError("advertise-routes cannot contain default routes; use advertise-exit-node instead")
    return ", ".join(items)


SURGE_ENUM_PARAMETERS: Mapping[str, frozenset[str]] = {
    "hybrid": frozenset({"auto", "on", "off", "true", "false"}),
    "ecn": frozenset({"auto", "on", "off", "true", "false"}),
    "block-quic": frozenset({"auto", "on", "off", "adaptive"}),
}


def _error(message: str, field: str) -> IssueDraft:
    return IssueDraft(severity=IssueSeverity.ERROR, message=message, field=field, code="conversion.invalid-value")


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
    _check_with(validate_proxy_name, node.name, "name", errors)
    if node.ip_version not in {None, *GENERIC_IP_VERSION_VALUES}:
        errors.append(_error("ip_version is not a supported generic value", "ip_version"))

    options = node.surge_options
    for key, allowed in SURGE_ENUM_PARAMETERS.items():
        attr = key.replace("-", "_")
        value = getattr(options, attr)
        if value is not None and value not in allowed:
            errors.append(_error(f"surge_options.{attr} must be one of {', '.join(sorted(allowed))}", f"surge_options.{attr}"))
    _check_with(_validate_tos, options.tos, "surge_options.tos", errors)
    if options.test_timeout is not None and options.test_timeout < 1:
        errors.append(_error("test_timeout must be a positive integer", "surge_options.test_timeout"))
    _check_with(_validate_test_udp, options.test_udp, "surge_options.test_udp", errors)

    if (tls := getattr(node, "tls", None)) is not None:
        _check_with(
            lambda v: _validate_fingerprint(v, "server-cert-fingerprint-sha256"),
            tls.certificate_sha256, "tls.certificate_sha256", errors,
        )
        if not tls.enabled:
            if tls.client_fingerprint and node.type != Protocol.VLESS:
                errors.append(_error("Surge client-fingerprint requires TLS to be enabled", "tls.client_fingerprint"))
            if tls.ech_opts and tls.ech_opts.get("enable") is not False:
                errors.append(_error("Surge ech-config requires TLS to be enabled", "tls.ech_opts"))
        if tls.client_fingerprint is not None and node.type in SURGE_TCP_TLS_PROTOCOLS:
            if tls.client_fingerprint not in SURGE_CLIENT_FINGERPRINTS:
                errors.append(IssueDraft(
                    severity=IssueSeverity.ERROR,
                    message="Surge client-fingerprint must be one of auto, apple-26, chromium-155, none",
                    field="tls.client_fingerprint",
                    code="conversion.unsupported-platform-field",
                ))
        if tls.ech_opts is not None:
            ech = tls.ech_opts
            if tls.reality_opts:
                errors.append(_error("Surge ech-config cannot be combined with REALITY", "tls.ech_opts"))
            elif any(k not in {"enable", "config"} for k in ech):
                errors.append(IssueDraft(
                    severity=IssueSeverity.ERROR,
                    message="Surge ech-config only supports an explicit ECHConfigList",
                    field="tls.ech_opts",
                    code="conversion.unsupported-platform-field",
                ))
            elif ech.get("enable") is not False:
                cfg = ech.get("config")
                if not isinstance(cfg, str) or extract_ech_config_base64(cfg) is None:
                    errors.append(_error("Surge ech-config requires a valid base64 or base64url ECHConfigList", "tls.ech_opts"))

    if node.type == Protocol.WIREGUARD and node.interface_name:
        errors.append(_error("interface is not supported by Surge wireguard", "interface_name"))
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
    _check_with(lambda v: _validate_obfs_uri(v, "obfs-uri", obfs), value, "obfs_uri", errors)
