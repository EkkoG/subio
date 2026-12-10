"""Shared checks composed by concrete target contracts."""

from collections.abc import Iterable, Mapping
from typing import Any

from subio_v2.core.nodes import (
    GRPC_MODES,
    HttpNode,
    HttpVariant,
    Network,
    Node,
    SnellNode,
    SurgePolicyOptions,
    TLSSettings,
    TUICNode,
)
from subio_v2.core.results import IssueDraft, IssueSeverity


def extension_semantic_fields(extension: Mapping[str, Any]) -> tuple[str, ...]:
    """Return source-only semantic fields without exposing attachment metadata."""
    fields = {str(f) for f in extension.get("semantic_fields", []) if isinstance(f, str) and f}
    if isinstance(params := extension.get("parameters", []), list):
        fields.update(
            item[0] for item in params
            if isinstance(item, (list, tuple)) and item and isinstance(item[0], str) and item[0]
        )
    return tuple(sorted(fields))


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
        elif not isinstance(value, str) or (attr == "grpc_mode" and value not in GRPC_MODES):
            issues.append(IssueDraft(IssueSeverity.ERROR, "Invalid gRPC parameter", field))
        elif unsupported_target is not None:
            issues.append(IssueDraft(
                IssueSeverity.ERROR, f"Unsupported gRPC field for {unsupported_target}",
                field, code="conversion.unsupported-platform-field",
            ))
    return issues


def vless_security_requirements(node: Node) -> list[IssueDraft]:
    issues: list[IssueDraft] = []
    if node.flow and (not node.tls.enabled or node.transport.network_value != "tcp"):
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


def foreign_surge_options(node: Node) -> list[str]:
    fields = []
    if node.surge_options != SurgePolicyOptions():
        fields.append("surge_options")
    if node.shadow_tls.enabled:
        fields.append("shadow_tls")
    if getattr(node, "vmess_aead", False):
        fields.append("vmess_aead")
    if getattr(node, "always_use_connect", None) is not None:
        fields.append("always_use_connect")
    if getattr(node, "obfs_uri", None):
        fields.append("obfs_uri")
    return fields


def unsupported_grpc_parameters(node: Node, target: str) -> list[IssueDraft]:
    return grpc_parameters(node, unsupported_target=target)


def check_unsupported_fields(
    node: Node,
    fields: Iterable[str | tuple[str, Any]],
    *,
    message_template: str,
    severity: IssueSeverity = IssueSeverity.WARNING,
    code: str = "conversion.unconsumed-source-field",
    include_false: frozenset[str] = frozenset(),
) -> list[IssueDraft]:
    issues: list[IssueDraft] = []
    for entry in fields:
        field, value = entry if isinstance(entry, tuple) else (entry, getattr(node, entry, None))
        if value is not None and (field in include_false or value is not False):
            issues.append(IssueDraft(severity, message_template.format(field=field), field, code=code))
    return issues


def check_http(node: HttpNode, proto_caps: dict, platform: str) -> list[IssueDraft]:
    features = proto_caps.get("features", set())
    if node.variant == HttpVariant.H2_CONNECT:
        if "h2-connect" not in features:
            return [IssueDraft(IssueSeverity.ERROR, f"HTTP/2 CONNECT is not supported by {platform}", "variant")]
        if node.udp and "connect-udp" not in features:
            return [IssueDraft(IssueSeverity.ERROR, f"CONNECT-UDP is not supported by {platform}", "udp")]
    if node.tls and node.tls.enabled and "tls" not in features:
        return [IssueDraft(IssueSeverity.ERROR, f"HTTP TLS is not supported by {platform}", "tls")]
    return []


def wireguard_peer_keepalive(node: Node) -> list[IssueDraft]:
    if "wireguard.peers.keepalive" not in extension_semantic_fields(node.source_extensions.get("surge", {})):
        return []
    return [IssueDraft(
        IssueSeverity.ERROR,
        "Target does not support different per-peer keepalive values",
        "persistent_keepalive",
        code="conversion.unsupported-platform-field",
    )]


def ignored_fields(fields: list[str], target: str) -> list[IssueDraft]:
    if not fields:
        return []
    sorted_fields = sorted(fields)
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


def check_reality(
    node: Node, proto_caps: dict, platform: str, *, protocol_label: str | None = None,
) -> list[IssueDraft]:
    if not (node.tls and node.tls.reality_opts) or "reality" in proto_caps.get("features", set()):
        return []
    msg = f"Reality is not supported for {protocol_label} on {platform}" if protocol_label else f"Reality is not supported by {platform}"
    return [IssueDraft(IssueSeverity.ERROR, msg, "reality")]


def check_smux(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    if not (node.smux and node.smux.enabled) or "smux" in proto_caps.get("features", set()):
        return []
    return [IssueDraft(IssueSeverity.WARNING, f"SMUX is not supported by {platform} (ignored)", "smux")]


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
    node: SnellNode, proto_caps: dict, platform: str, *, check_default_version: bool = True, disallow_udp_port: bool = False,
) -> list[IssueDraft]:
    warnings: list[IssueDraft] = []
    if node.tls != TLSSettings():
        warnings.append(IssueDraft(
            IssueSeverity.ERROR, "Snell cannot preserve an additional TLS layer", "tls",
            code="conversion.unsupported-platform-field",
        ))
    version = node.version if node.version is not None else 1
    if check_default_version or node.version is not None:
        supported_versions = proto_caps.get("versions", set())
        if type(version) is not int or (supported_versions and version not in supported_versions):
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
    if node.udp_port is not None and version < 3:
        warnings.append(IssueDraft(IssueSeverity.ERROR, f"Snell version {version} does not support udp-port", "udp_port"))
    if disallow_udp_port and node.udp_port is not None:
        warnings.append(IssueDraft(
            IssueSeverity.ERROR, f"Snell udp-port is not supported by {platform}",
            "udp_port", code="conversion.unconsumed-source-field",
        ))
    if node.mode and version != 6:
        warnings.append(IssueDraft(IssueSeverity.ERROR, "Snell mode is only supported by version 6", "mode"))
    return warnings


def tuic_effective_version(node: TUICNode) -> int | None:
    if node.version is not None:
        return node.version
    if node.uuid or node.password:
        return 5
    return 4 if node.token else None


def check_tuic_version(
    node: TUICNode, proto_caps: dict, platform: str, *, check_port_hopping: bool = False,
) -> list[IssueDraft]:
    issues: list[IssueDraft] = []
    actual = tuic_effective_version(node)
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
        if not node.obfs_password:
            warnings.append(IssueDraft(IssueSeverity.ERROR, "Hysteria2 obfs requires a password", "obfs_password"))
    if check_port_hopping and platform != "stash" and node.dialer_proxy and node.ports:
        warnings.append(IssueDraft(IssueSeverity.ERROR, "Hysteria2 port hopping cannot be combined with underlying-proxy", "ports"))
    return warnings
