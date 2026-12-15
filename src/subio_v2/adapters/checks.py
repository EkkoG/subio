"""Shared checks and declarative positive field projection composed by target contracts."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any, Literal

from subio_v2.core.nodes import (
    GRPC_MODES,
    HttpNode,
    HttpVariant,
    Network,
    Node,
    SmuxSettings,
    SnellNode,
    SurgePolicyOptions,
    TLSSettings,
    TransportSettings,
    TUICNode,
    WireguardNode,
)
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.core.validation import is_valid_port

_LIFECYCLE_AND_SPECIAL_FIELDS = frozenset({
    "name", "type", "original_name", "extra", "source_extensions",
    "source_provider", "source_context", "udp",
})
_GLOBAL_EQUIVALENT_DEFAULTS: Mapping[str, frozenset[Any]] = MappingProxyType({
    "udp_over_tcp": frozenset({None, False}),
    "udp_over_tcp_version": frozenset({None, 0}),
})


def _field_names(obj: Any) -> tuple[str, ...]:
    cls = obj if isinstance(obj, type) else type(obj)
    return tuple(getattr(cls, "model_fields", ()))


class UdpMode(StrEnum):
    BOTH = "both"
    TRUE_ONLY = "true_only"
    FALSE_ONLY = "false_only"
    WARN_AUTOMATIC = "warn_automatic"
    IGNORE = "ignore"


class TlsMode(StrEnum):
    NONE = "none"
    OPTIONAL = "optional"
    REQUIRED = "required"


@dataclass(frozen=True)
class FieldProjection:
    supported_fields: frozenset[str] = frozenset()
    dropped_warning_fields: frozenset[str] = frozenset()
    grouped_ignored_fields: frozenset[str] = frozenset()
    common_policy_fields: frozenset[str] = frozenset({"tfo", "mptcp", "dialer_proxy"})
    equivalent_defaults: Mapping[str, frozenset[Any]] = field(default_factory=lambda: MappingProxyType({}))
    error_codes: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    udp_mode: UdpMode = UdpMode.BOTH
    udp_error_code: str = "conversion.unsupported-platform-field"
    tls_mode: TlsMode = TlsMode.NONE
    supported_tls_fields: frozenset[str] = frozenset()
    warn_tls_fields: frozenset[str] = frozenset()
    require_tls_enabled_for_subfields: bool = False
    allow_matching_server_sni: bool = False
    supports_transport: bool = False
    supported_transport_fields: frozenset[str] = frozenset()
    smux_mode: Literal["supported", "error", "warn_unconsumed", "ignore"] = "error"


def project_node_fields(node: Node, proj: FieldProjection, target: str) -> list[IssueDraft]:
    """Compare a node's active semantic fields against a target's positive projection."""
    default = type(node)(name="__default__")
    skip = _LIFECYCLE_AND_SPECIAL_FIELDS | proj.common_policy_fields | proj.supported_fields
    issues: list[IssueDraft] = []
    ignored: list[str] = []

    for name in _field_names(node):
        if name in skip:
            continue
        default_value = getattr(default, name)
        if isinstance(default_value, (TLSSettings, TransportSettings, SmuxSettings)):
            continue
        value = getattr(node, name)
        equiv = proj.equivalent_defaults.get(name) or _GLOBAL_EQUIVALENT_DEFAULTS.get(name)
        if name == "shadow_tls":
            active = node.shadow_tls.enabled
        elif name == "surge_options":
            active = value != SurgePolicyOptions()
        elif name == "keystore_id":
            active = bool(value) and not ("private_key" in proj.supported_fields and bool(getattr(node, "private_key", None)))
        elif equiv is not None:
            try:
                active = value not in equiv
            except TypeError:
                active = True
        else:
            active = value != default_value

        if not active:
            continue
        if name in proj.grouped_ignored_fields:
            ignored.append(name)
        elif name in proj.dropped_warning_fields:
            issues.append(IssueDraft(
                IssueSeverity.WARNING, f"Field '{name}' is not supported by {target}",
                name, code="conversion.unconsumed-source-field",
            ))
        else:
            issues.append(IssueDraft(
                IssueSeverity.ERROR, f"Node field cannot be represented by {target}: {name}",
                name, code=proj.error_codes.get(name, "conversion.unsupported-platform-field"),
            ))

    if proj.udp_mode == UdpMode.TRUE_ONLY and not node.udp:
        issues.append(IssueDraft(IssueSeverity.ERROR, f"Node field cannot be represented by {target}: udp", "udp", code=proj.udp_error_code))
    elif proj.udp_mode == UdpMode.FALSE_ONLY and node.udp:
        issues.append(IssueDraft(IssueSeverity.ERROR, f"Node field cannot be represented by {target}: udp", "udp", code=proj.udp_error_code))
    elif proj.udp_mode == UdpMode.WARN_AUTOMATIC and not node.udp:
        issues.append(IssueDraft(
            IssueSeverity.WARNING,
            "Surge VLESS enables XUDP automatically; UDP cannot be disabled per node",
            "udp", code="conversion.automatic-udp",
        ))

    if isinstance(default_tls := getattr(default, "tls", None), TLSSettings):
        tls = node.tls
        if proj.tls_mode == TlsMode.NONE and tls != default_tls:
            issues.append(IssueDraft(
                IssueSeverity.ERROR, f"Node field cannot be represented by {target}: tls",
                "tls", code="conversion.unsupported-platform-field",
            ))
        elif proj.tls_mode != TlsMode.NONE:
            if proj.tls_mode == TlsMode.REQUIRED and not tls.enabled:
                issues.append(IssueDraft(
                    IssueSeverity.ERROR, f"TLS must be enabled on {target}",
                    "tls.enabled", code="conversion.unsupported-platform-field",
                ))
            allowed_tls = frozenset() if (proj.require_tls_enabled_for_subfields and not tls.enabled) else proj.supported_tls_fields
            for attr in _field_names(tls):
                if attr == "enabled" or not getattr(tls, attr):
                    continue
                if attr == "server_name" and proj.allow_matching_server_sni and tls.server_name == node.server:
                    continue
                if attr in proj.warn_tls_fields:
                    issues.append(IssueDraft(
                        IssueSeverity.WARNING, f"TLS field '{attr}' is ignored by {target}",
                        f"tls.{attr}", code="conversion.unsupported-platform-field",
                    ))
                elif attr not in allowed_tls:
                    issues.append(IssueDraft(
                        IssueSeverity.ERROR, f"TLS field cannot be represented by {target}: tls.{attr}",
                        f"tls.{attr}", code="conversion.unsupported-platform-field",
                    ))

    if isinstance(getattr(default, "transport", None), TransportSettings):
        transport = node.transport
        active_tr = transport.non_default_attrs(exclude=("grpc_mode", "grpc_authority"))
        if not proj.supports_transport:
            if transport.network_value != "tcp" or active_tr:
                issues.append(IssueDraft(
                    IssueSeverity.ERROR, f"Node field cannot be represented by {target}: transport",
                    "transport", code="conversion.unsupported-platform-field",
                ))
        else:
            issues.extend(
                IssueDraft(
                    IssueSeverity.ERROR, f"Transport field cannot be represented by {target}: transport.{attr}",
                    f"transport.{attr}", code="conversion.unsupported-platform-field",
                )
                for attr in active_tr
                if attr not in proj.supported_transport_fields
            )

    if isinstance(smux := getattr(node, "smux", None), SmuxSettings) and smux.enabled:
        if proj.smux_mode == "error":
            issues.append(IssueDraft(
                IssueSeverity.ERROR, f"Node field cannot be represented by {target}: smux",
                "smux", code=proj.error_codes.get("smux", "conversion.unsupported-platform-field"),
            ))
        elif proj.smux_mode == "warn_unconsumed":
            issues.append(IssueDraft(
                IssueSeverity.WARNING, f"Field 'smux' is not supported by {target}",
                "smux", code="conversion.unconsumed-source-field",
            ))

    if ignored:
        issues.extend(ignored_fields(ignored, target))
    return issues


def extension_semantic_fields(extension: Mapping[str, Any]) -> tuple[str, ...]:
    """Return source-only semantic fields without exposing attachment metadata."""
    ext_fields = {str(f) for f in extension.get("semantic_fields", []) if isinstance(f, str) and f}
    if isinstance(params := extension.get("parameters", []), list):
        ext_fields.update(
            item[0] for item in params
            if isinstance(item, (list, tuple)) and item and isinstance(item[0], str) and item[0]
        )
    return tuple(sorted(ext_fields))


def grpc_parameters(node: Node, *, unsupported_target: str | None = None) -> list[IssueDraft]:
    transport = getattr(node, "transport", None)
    issues: list[IssueDraft] = []
    for attr in ("grpc_mode", "grpc_authority"):
        value = getattr(transport, attr, None)
        if value is None:
            continue
        field = f"transport.{attr}"
        if transport.network_value != "grpc":
            issues.append(IssueDraft(IssueSeverity.ERROR, "gRPC parameters require the gRPC transport", field))
        elif attr == "grpc_mode" and value not in GRPC_MODES:
            issues.append(IssueDraft(IssueSeverity.ERROR, "Invalid gRPC parameter", field))
        elif unsupported_target is not None:
            issues.append(IssueDraft(
                IssueSeverity.ERROR, f"Unsupported gRPC field for {unsupported_target}",
                field, code="conversion.unsupported-platform-field",
            ))
    return issues


def vless_security_requirements(node: Node) -> list[IssueDraft]:
    issues: list[IssueDraft] = []
    encryption = getattr(node, "encryption", None)
    has_vless_encryption = bool(encryption) and encryption != "none"
    network = node.transport.network_value
    if node.flow:
        if has_vless_encryption:
            if network not in {"tcp", "ws", "httpupgrade", "xhttp"}:
                issues.append(IssueDraft(
                    IssueSeverity.ERROR,
                    "VLESS Vision with VLESS Encryption requires TCP, WebSocket, HTTPUpgrade, or XHTTP",
                    "flow", code="conversion.unsupported-field-combination",
                ))
        elif not node.tls.enabled or network != "tcp":
            issues.append(IssueDraft(
                IssueSeverity.ERROR, "VLESS Vision requires TCP with TLS or REALITY", "flow",
                code="conversion.unsupported-field-combination",
            ))
    if node.tls.reality_opts and not node.tls.reality_opts.get("public-key"):
        issues.append(IssueDraft(
            IssueSeverity.ERROR, "VLESS REALITY requires a public key",
            "tls.reality_opts.public-key", code="conversion.invalid-value",
        ))
    return issues


def network_features(node: Node, policy, target: str) -> list[IssueDraft]:
    return [
        IssueDraft(IssueSeverity.INFO, f"{label} is not supported by {target} (ignored)", attr)
        for attr, label in (("tfo", "TFO"), ("mptcp", "MPTCP"), ("dialer_proxy", "Dialer proxy"))
        if getattr(node, attr) and not getattr(policy, attr)
    ]


def unsupported_grpc_parameters(node: Node, target: str) -> list[IssueDraft]:
    return grpc_parameters(node, unsupported_target=target)


def check_http(node: HttpNode, proto_caps: dict, platform: str) -> list[IssueDraft]:
    features = proto_caps.get("features", set())
    if node.variant == HttpVariant.H2_CONNECT:
        if "h2-connect" not in features:
            return [IssueDraft(IssueSeverity.ERROR, f"HTTP/2 CONNECT is not supported by {platform}", "variant")]
        if node.udp and "connect-udp" not in features:
            return [IssueDraft(IssueSeverity.ERROR, f"CONNECT-UDP is not supported by {platform}", "udp")]
    if node.tls.enabled and "tls" not in features:
        return [IssueDraft(IssueSeverity.ERROR, f"HTTP TLS is not supported by {platform}", "tls")]
    return []


def wireguard_peer_keepalive(node: Node) -> list[IssueDraft]:
    if isinstance(node, WireguardNode):
        for prefix, peer in node.peer_entries():
            if not peer.server or not is_valid_port(peer.port):
                return [IssueDraft(
                    IssueSeverity.ERROR,
                    "Target requires an explicit endpoint for every WireGuard peer",
                    f"{prefix}server" if not peer.server else f"{prefix}port",
                    code="conversion.unsupported-protocol-variant",
                )]
    if "wireguard.peers.keepalive" not in extension_semantic_fields(node.source_extensions.get("surge", {})):
        return []
    return [IssueDraft(
        IssueSeverity.ERROR,
        "Target does not support different per-peer keepalive values",
        "persistent_keepalive",
        code="conversion.unsupported-platform-field",
    )]


def ignored_fields(field_list: list[str], target: str) -> list[IssueDraft]:
    if not field_list:
        return []
    sorted_fields = sorted(field_list)
    names = ", ".join(sorted_fields)
    noun = "field" if len(sorted_fields) == 1 else "fields"
    return [IssueDraft(
        IssueSeverity.WARNING, f"Dropped unsupported {noun} for {target}: {names}",
        names, code="conversion.unsupported-platform-field",
    )]


def check_cipher(
    cipher: str | None, proto_caps: dict, platform: str, *, with_suggestion: bool = False,
) -> list[IssueDraft]:
    supported = proto_caps.get("ciphers", set())
    if not cipher or cipher in supported:
        return []
    return [IssueDraft(
        IssueSeverity.ERROR,
        f"Cipher '{cipher}' is not supported by {platform}",
        "cipher",
        suggestion=f"Supported ciphers: {', '.join(sorted(supported))}" if with_suggestion else None,
    )]


def check_transport(
    node: Node, proto_caps: dict, platform: str, *, allow_mihomo_unknown: bool = False,
) -> list[IssueDraft]:
    supported = proto_caps.get("transports", set())
    network = node.transport.network_value if node.transport else "tcp"
    if not supported or network in supported:
        return []
    if (
        allow_mihomo_unknown
        and platform == "mihomo"
        and node.transport
        and not isinstance(node.transport.network, Network)
        and node.source_context is not None
        and node.source_context.dialect == platform
    ):
        return []
    return [IssueDraft(
        IssueSeverity.ERROR,
        f"Transport '{network}' is not supported by {platform}",
        "transport.network",
        suggestion=f"Supported transports: {', '.join(sorted(supported))}",
    )]


def check_allowed_option(
    value: str | None, proto_caps: dict, caps_key: str, *, label: str, field: str, platform: str, plural: str,
) -> list[IssueDraft]:
    if not value:
        return []
    supported = proto_caps.get(caps_key, set())
    if value in supported:
        return []
    suggestion = f"Supported {plural}: {', '.join(sorted(supported))}" if supported else f"No {plural} supported"
    return [IssueDraft(IssueSeverity.ERROR, f"{label} '{value}' is not supported by {platform}", field, suggestion=suggestion)]


def check_snell_options(
    node: SnellNode, proto_caps: dict, platform: str, *, check_default_version: bool = True,
) -> list[IssueDraft]:
    warnings: list[IssueDraft] = []
    version = node.version if node.version is not None else 1
    if check_default_version or node.version is not None:
        supported_versions = proto_caps.get("versions", set())
        if supported_versions and version not in supported_versions:
            warnings.append(IssueDraft(
                IssueSeverity.ERROR, f"Snell version {version} is not supported by {platform}", "version",
                suggestion=f"Supported versions: {', '.join(str(v) for v in sorted(supported_versions))}",
            ))
            return warnings
    if node.obfs:
        by_version = proto_caps.get("obfs_modes_by_version", {})
        supported_obfs = by_version.get(version, proto_caps.get("obfs_modes", set()))
        if supported_obfs and node.obfs not in supported_obfs:
            warnings.append(IssueDraft(IssueSeverity.ERROR, f"Obfs mode '{node.obfs}' is not supported by {platform}", "obfs"))
        elif by_version and not supported_obfs:
            warnings.append(IssueDraft(IssueSeverity.ERROR, f"Snell version {version} does not support obfs on {platform}", "obfs"))
    if node.reuse is not None and (reuse_versions := proto_caps.get("reuse_versions", set())) and version not in reuse_versions:
        warnings.append(IssueDraft(IssueSeverity.ERROR, f"Snell version {version} does not support reuse on {platform}", "reuse"))
    return warnings


def check_tuic_version(
    node: TUICNode, proto_caps: dict, platform: str, *, check_port_hopping: bool = False,
) -> list[IssueDraft]:
    issues: list[IssueDraft] = []
    actual = node.effective_version
    supported = proto_caps.get("versions", set())
    if actual and supported and actual not in supported:
        issues.append(IssueDraft(
            IssueSeverity.ERROR, f"TUIC version {actual} is not supported by {platform}", "version",
            suggestion=f"Supported versions: {', '.join(str(v) for v in sorted(supported))}",
        ))
    if check_port_hopping and platform != "stash" and node.dialer_proxy and node.ports:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            "TUIC port hopping cannot be combined with underlying-proxy",
            "ports",
        ))
    return issues


def check_hysteria2(
    node: Node, proto_caps: dict, platform: str, *, check_port_hopping: bool = True,
) -> list[IssueDraft]:
    warnings: list[IssueDraft] = []
    if node.obfs and "obfs" not in proto_caps.get("features", set()):
        warnings.append(IssueDraft(IssueSeverity.ERROR, f"Obfs is not supported for Hysteria2 on {platform}", "obfs"))
    elif node.obfs:
        supported_modes = proto_caps.get("obfs_modes", set())
        if supported_modes and node.obfs not in supported_modes:
            warnings.append(IssueDraft(IssueSeverity.ERROR, f"Hysteria2 obfs mode '{node.obfs}' is not supported by {platform}", "obfs"))
    if check_port_hopping and platform != "stash" and node.dialer_proxy and node.ports:
        warnings.append(IssueDraft(IssueSeverity.ERROR, "Hysteria2 port hopping cannot be combined with underlying-proxy", "ports"))
    return warnings
