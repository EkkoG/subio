from __future__ import annotations

from collections.abc import Iterator, Mapping

from subio_v2.core.nodes import (
    Node,
    OpenVPNNode,
    SSHNode,
    ShadowsocksNode,
    SnellNode,
    SourcePassthroughNode,
    TailscaleNode,
)
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult
from subio_v2.protocols.user_overrides import clone_node_for_user


_CERTIFICATE = ("CERTIFICATE",)
_PRIVATE_KEY = tuple(
    prefix + "PRIVATE KEY"
    for prefix in ("", "RSA ", "EC ", "DSA ", "OPENSSH ", "ENCRYPTED ")
)
_OPENVPN_STATIC_KEY = ("OpenVPN Static key V1",)
_OPENVPN_TLS_CRYPT_V2 = (
    "OpenVPN tls-crypt-v2 client key",
    "OpenVPN tls-crypt-v2 server key",
)
_PEM_KEYS: dict[str, tuple[str, ...]] = {
    "certificate": _CERTIFICATE,
    "cert": _CERTIFICATE,
    "ca": _CERTIFICATE,
    "private-key": _PRIVATE_KEY,
    "private_key": _PRIVATE_KEY,
    "client-cert": _CERTIFICATE,
    "client_cert": _CERTIFICATE,
    "client-key": _PRIVATE_KEY,
    "client_key": _PRIVATE_KEY,
    "tls-auth": _OPENVPN_STATIC_KEY,
    "tls_auth": _OPENVPN_STATIC_KEY,
    "tls-crypt": _OPENVPN_STATIC_KEY,
    "tls_crypt": _OPENVPN_STATIC_KEY,
    "tls-crypt-v2": _OPENVPN_TLS_CRYPT_V2,
    "tls_crypt_v2": _OPENVPN_TLS_CRYPT_V2,
}
_LOCAL_REF_KEYS = frozenset(
    {
        "certificate-path",
        "certificate_path",
        "cert-path",
        "cert_path",
        "ca-path",
        "ca_path",
        "private-key-path",
        "private_key_path",
        "key-path",
        "key_path",
        "tls-auth-path",
        "tls_auth_path",
        "tls-crypt-path",
        "tls_crypt_path",
        "tls-crypt-v2-path",
        "tls_crypt_v2_path",
        "state-dir",
        "state_dir",
        "state-directory",
        "state_directory",
    }
)
_MAX_SCAN_DEPTH = 32


def _is_inline_pem(value: object, labels: tuple[str, ...]) -> bool:
    if not isinstance(value, str):
        return False
    value = value.strip()
    return any(
        value.startswith((f"-----BEGIN {label}-----\n", f"-----BEGIN {label}-----\r\n"))
        and value.endswith(f"\n-----END {label}-----")
        for label in labels
    )


def _scan_mapping(
    mapping: Mapping[object, object],
    prefix: str,
    depth: int = 0,
) -> Iterator[tuple[str, object, tuple[str, ...] | None]]:
    if depth >= _MAX_SCAN_DEPTH:
        return
    for raw_key, value in mapping.items():
        if not isinstance(raw_key, str):
            continue
        key = raw_key.lower()
        field_name = f"{prefix}.{raw_key}" if prefix else raw_key
        if key in _LOCAL_REF_KEYS:
            yield field_name, value, None
        elif key in _PEM_KEYS:
            yield field_name, value, _PEM_KEYS[key]
        if isinstance(value, Mapping):
            yield from _scan_mapping(value, field_name, depth + 1)
        elif isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                if isinstance(item, Mapping):
                    yield from _scan_mapping(item, f"{field_name}[{idx}]", depth + 1)


def _has_inline_surge_keystore(node: Node, key_id: str) -> bool:
    surge_ext = node.source_extensions.get("surge")
    if not isinstance(surge_ext, Mapping):
        return False
    attachments = surge_ext.get("attachments")
    keystore = getattr(attachments, "keystore", None)
    if not isinstance(keystore, Mapping):
        return False
    entry = keystore.get(key_id)
    values = getattr(entry, "values", None)
    if not isinstance(values, Mapping):
        return False
    return bool(values.get("base64")) and not any(
        isinstance(k, str) and k.lower() in _LOCAL_REF_KEYS
        for k in values
    )


def _credential_fields(node: Node) -> Iterator[tuple[str, object, tuple[str, ...] | None]]:
    tls = getattr(node, "tls", None)
    if tls is not None:
        yield "tls.certificate", tls.certificate, _CERTIFICATE
        yield "tls.private_key", tls.private_key, _PRIVATE_KEY
        if tls.client_cert_ref and not _has_inline_surge_keystore(node, tls.client_cert_ref):
            yield "tls.client_cert_ref", tls.client_cert_ref, None
    if isinstance(node, SSHNode):
        yield "private_key", node.private_key, _PRIVATE_KEY
        if node.keystore_id and not node.private_key:
            yield "keystore_id", node.keystore_id, None
    if isinstance(node, OpenVPNNode):
        yield "ca", node.ca, _CERTIFICATE
        yield "certificate", node.certificate, _CERTIFICATE
        yield "private_key", node.private_key, _PRIVATE_KEY
        yield "tls_auth", node.tls_auth, _OPENVPN_STATIC_KEY
        yield "tls_crypt", node.tls_crypt, _OPENVPN_STATIC_KEY
        yield "tls_crypt_v2", node.tls_crypt_v2, _OPENVPN_TLS_CRYPT_V2
    if isinstance(node, ShadowsocksNode) and isinstance(node.plugin_opts, Mapping):
        yield from _scan_mapping(node.plugin_opts, "plugin_opts")
    if isinstance(node, SnellNode) and isinstance(node.obfs_opts, Mapping):
        yield from _scan_mapping(node.obfs_opts, "obfs_opts")
    if isinstance(node, TailscaleNode) and node.state_dir:
        yield "state_dir", node.state_dir, None

    # Known file references can also be replayed through same-dialect extras/extensions.
    raw = node.raw if isinstance(node, SourcePassthroughNode) else node.extra
    if isinstance(raw, Mapping):
        yield from _scan_mapping(raw, "")
    if isinstance(node.source_extensions, Mapping):
        for dialect, ext in node.source_extensions.items():
            if isinstance(ext, Mapping):
                # Skip opaque Surge attachment objects here; Surge keystore refs are
                # validated via tls.client_cert_ref / SSHNode.keystore_id above.
                filtered = {
                    k: v
                    for k, v in ext.items()
                    if not (dialect == "surge" and k == "attachments")
                }
                yield from _scan_mapping(filtered, f"source_extensions.{dialect}")


def restrict_source_credentials(result: ParseResult, source_kind: str) -> ParseResult:
    """Apply source authority after decoding, including effective user credentials."""
    if source_kind == "local":
        return result
    retained = []
    for node in result.nodes:
        blocked_fields = []
        candidates = [("", node)]
        if node.users:
            try:
                candidates.extend(
                    (f"users.{username}.", clone_node_for_user(node, username))
                    for username in node.users
                )
            except (TypeError, ValueError):
                blocked_fields.append("users")
        for prefix, candidate in candidates:
            if candidate is None:
                continue
            for field, value, labels in _credential_fields(candidate):
                if value and not (labels is not None and _is_inline_pem(value, labels)):
                    blocked_fields.append(prefix + field)
            if isinstance(candidate, TailscaleNode):
                if candidate.interactive_login:
                    blocked_fields.append(prefix + "interactive_login")
                elif not candidate.auth_key:
                    blocked_fields.append(prefix + "auth_key")
        if not blocked_fields:
            retained.append(node)
            continue
        result.issues.extend(
            ConversionIssue(
                severity=IssueSeverity.ERROR, node=node.name,
                protocol=node.type.value, source=None, target=None, field=field,
                message="This credential or local state reference requires a local source",
                stage="parse", code="security.local-credential-blocked",
            )
            for field in dict.fromkeys(blocked_fields)
        )
    result.nodes = retained
    return result
