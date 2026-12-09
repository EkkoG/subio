"""Shared checks composed by concrete target contracts."""

from collections.abc import Mapping
from typing import Any

from subio_v2.core.nodes import (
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
    fields = {
        str(field)
        for field in extension.get("semantic_fields", [])
        if isinstance(field, str) and field
    }
    parameters = extension.get("parameters", [])
    if isinstance(parameters, list):
        for item in parameters:
            if (
                isinstance(item, (list, tuple))
                and item
                and isinstance(item[0], str)
                and item[0]
            ):
                fields.add(item[0])
    return tuple(sorted(fields))


def grpc_parameters(node: Node) -> list[IssueDraft]:
    transport = getattr(node, "transport", None)
    issues = []
    for attr in ("grpc_mode", "grpc_authority"):
        value = getattr(transport, attr, None)
        if value is None:
            continue
        field = f"transport.{attr}"
        if transport.network_value != "grpc":
            issues.append(
                IssueDraft(
                    IssueSeverity.ERROR,
                    "gRPC parameters require the gRPC transport",
                    field,
                )
            )
        elif not isinstance(value, str) or (
            attr == "grpc_mode" and value not in {"gun", "multi"}
        ):
            issues.append(
                IssueDraft(IssueSeverity.ERROR, "Invalid gRPC parameter", field)
            )
    return issues


def vless_security_requirements(node: Node) -> list[IssueDraft]:
    issues = []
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
        IssueDraft(
            IssueSeverity.INFO,
            f"{label} is not supported by {target} (ignored)",
            attr,
        )
        for attr, label in (
            ("tfo", "TFO"),
            ("mptcp", "MPTCP"),
            ("dialer_proxy", "Dialer proxy"),
        )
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
    issues = grpc_parameters(node)
    transport = getattr(node, "transport", None)
    for attr in ("grpc_mode", "grpc_authority"):
        value = getattr(transport, attr, None)
        if (
            value is not None
            and transport.network_value == "grpc"
            and isinstance(value, str)
            and (attr != "grpc_mode" or value in {"gun", "multi"})
        ):
            issues.append(
                IssueDraft(
                    IssueSeverity.ERROR,
                    f"Unsupported gRPC field for {target}",
                    f"transport.{attr}",
                    code="conversion.unsupported-platform-field",
                )
            )
    return issues


def wireguard_peer_keepalive(node: Node) -> list[IssueDraft]:
    fields = extension_semantic_fields(node.source_extensions.get("surge", {}))
    if "wireguard.peers.keepalive" not in fields:
        return []
    return [
        IssueDraft(
            IssueSeverity.ERROR,
            "Target does not support different per-peer keepalive values",
            "persistent_keepalive",
            code="conversion.unsupported-platform-field",
        )
    ]


def ignored_fields(fields: list[str], target: str) -> list[IssueDraft]:
    if not fields:
        return []
    sorted_fields = sorted(fields)
    names = ", ".join(sorted_fields)
    noun = "field" if len(sorted_fields) == 1 else "fields"
    return [
        IssueDraft(
            IssueSeverity.WARNING,
            f"Dropped unsupported {noun} for {target}: {names}",
            names,
            code="conversion.unsupported-platform-field",
        )
    ]


def check_cipher(
    cipher: str | None,
    proto_caps: dict,
    platform: str,
    *,
    with_suggestion: bool = False,
) -> list[IssueDraft]:
    supported = proto_caps.get("ciphers", set())
    if not cipher or cipher in supported:
        return []
    suggestion = f"Supported ciphers: {', '.join(sorted(supported))}" if with_suggestion else None
    return [
        IssueDraft(
            severity=IssueSeverity.ERROR,
            message=f"Cipher '{cipher}' is not supported by {platform}",
            field="cipher",
            suggestion=suggestion,
        )
    ]


def check_transport(
    node: Node,
    proto_caps: dict,
    platform: str,
    *,
    allow_mihomo_unknown: bool = False,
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
    return [
        IssueDraft(
            severity=IssueSeverity.ERROR,
            message=f"Transport '{network}' is not supported by {platform}",
            field="transport.network",
            suggestion=f"Supported transports: {', '.join(sorted(supported))}",
        )
    ]


def check_reality(
    node: Node,
    proto_caps: dict,
    platform: str,
    *,
    protocol_label: str | None = None,
) -> list[IssueDraft]:
    if not (node.tls and node.tls.reality_opts) or "reality" in proto_caps.get("features", set()):
        return []
    message = (
        f"Reality is not supported for {protocol_label} on {platform}"
        if protocol_label
        else f"Reality is not supported by {platform}"
    )
    return [IssueDraft(severity=IssueSeverity.ERROR, message=message, field="reality")]


def check_smux(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    if not (node.smux and node.smux.enabled) or "smux" in proto_caps.get("features", set()):
        return []
    return [
        IssueDraft(
            severity=IssueSeverity.WARNING,
            message=f"SMUX is not supported by {platform} (ignored)",
            field="smux",
        )
    ]


def check_allowed_option(
    value: str | None,
    proto_caps: dict,
    caps_key: str,
    *,
    label: str,
    field: str,
    platform: str,
    plural: str,
) -> list[IssueDraft]:
    if not value:
        return []
    supported = proto_caps.get(caps_key, set())
    if value in supported:
        return []
    suggestion = (
        f"Supported {plural}: {', '.join(sorted(supported))}"
        if supported
        else f"No {plural} supported"
    )
    return [
        IssueDraft(
            severity=IssueSeverity.ERROR,
            message=f"{label} '{value}' is not supported by {platform}",
            field=field,
            suggestion=suggestion,
        )
    ]


def check_snell_options(
    node: SnellNode,
    proto_caps: dict,
    platform: str,
    *,
    check_default_version: bool = True,
    disallow_udp_port: bool = False,
) -> list[IssueDraft]:
    warnings: list[IssueDraft] = []
    if node.tls != TLSSettings():
        warnings.append(
            IssueDraft(
                IssueSeverity.ERROR,
                "Snell cannot preserve an additional TLS layer",
                "tls",
                code="conversion.unsupported-platform-field",
            )
        )
    version = node.version if node.version is not None else 1
    if check_default_version or node.version is not None:
        supported_versions = proto_caps.get("versions", set())
        if type(version) is not int or (supported_versions and version not in supported_versions):
            warnings.append(
                IssueDraft(
                    severity=IssueSeverity.ERROR,
                    message=f"Snell version {version} is not supported by {platform}",
                    field="version",
                    suggestion=f"Supported versions: {', '.join(str(v) for v in sorted(supported_versions))}",
                )
            )
            return warnings
    if node.obfs:
        by_version = proto_caps.get("obfs_modes_by_version", {})
        supported_obfs = by_version.get(version, proto_caps.get("obfs_modes", set()))
        if supported_obfs and node.obfs not in supported_obfs:
            warnings.append(
                IssueDraft(
                    severity=IssueSeverity.ERROR,
                    message=f"Obfs mode '{node.obfs}' is not supported by {platform}",
                    field="obfs",
                )
            )
        elif by_version and not supported_obfs:
            warnings.append(
                IssueDraft(
                    severity=IssueSeverity.ERROR,
                    message=f"Snell version {version} does not support obfs on {platform}",
                    field="obfs",
                )
            )
    if node.reuse is not None:
        reuse_versions = proto_caps.get("reuse_versions", set())
        if reuse_versions and version not in reuse_versions:
            warnings.append(
                IssueDraft(
                    severity=IssueSeverity.ERROR,
                    message=f"Snell version {version} does not support reuse on {platform}",
                    field="reuse",
                )
            )
    if node.udp_port is not None and version < 3:
        warnings.append(
            IssueDraft(
                severity=IssueSeverity.ERROR,
                message=f"Snell version {version} does not support udp-port",
                field="udp_port",
            )
        )
    if disallow_udp_port and node.udp_port is not None:
        warnings.append(
            IssueDraft(
                severity=IssueSeverity.ERROR,
                message=f"Snell udp-port is not supported by {platform}",
                field="udp_port",
                code="conversion.unconsumed-source-field",
            )
        )
    if node.mode and version != 6:
        warnings.append(
            IssueDraft(
                severity=IssueSeverity.ERROR,
                message="Snell mode is only supported by version 6",
                field="mode",
            )
        )
    return warnings


def check_tuic_version(node: TUICNode, proto_caps: dict, platform: str) -> list[IssueDraft]:
    actual_version = node.version
    if actual_version is None:
        if node.uuid or node.password:
            actual_version = 5
        elif node.token:
            actual_version = 4
    if not actual_version:
        return []
    supported_versions = proto_caps.get("versions", set())
    if not supported_versions or actual_version in supported_versions:
        return []
    return [
        IssueDraft(
            severity=IssueSeverity.ERROR,
            message=f"TUIC version {actual_version} is not supported by {platform}",
            field="version",
            suggestion=f"Supported versions: {', '.join(str(v) for v in sorted(supported_versions))}",
        )
    ]
