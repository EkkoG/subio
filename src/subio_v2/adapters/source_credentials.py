from __future__ import annotations

from collections.abc import Iterator, Mapping

from subio_v2.core.nodes import (
    Node,
    OpenVPNNode,
    ShadowsocksNode,
    SnellNode,
    SourcePassthroughNode,
    SSHNode,
    TailscaleNode,
)
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult
from subio_v2.protocols.user_overrides import clone_node_for_user

_PEM_KEYS = frozenset({
    "certificate", "cert", "ca", "private-key", "client-cert", "client-key",
    "tls-auth", "tls-crypt", "tls-crypt-v2",
})
_LOCAL_REF_KEYS = frozenset({
    "certificate-path", "cert-path", "ca-path", "private-key-path", "key-path",
    "tls-auth-path", "tls-crypt-path", "tls-crypt-v2-path", "state-dir", "state-directory",
})


def _norm_key(raw_key: str) -> str:
    return raw_key.lower().replace("_", "-")


def _is_inline_pem(value: object) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    return text.startswith("-----BEGIN ") and "\n-----END " in text and text.endswith("-----")


def _scan_mapping(mapping: Mapping[object, object], prefix: str) -> Iterator[tuple[str, object, bool]]:
    for raw_key, value in mapping.items():
        if not isinstance(raw_key, str):
            continue
        key = _norm_key(raw_key)
        field_name = f"{prefix}.{raw_key}" if prefix else raw_key
        if key in _LOCAL_REF_KEYS:
            yield field_name, value, False
        elif key in _PEM_KEYS:
            yield field_name, value, True
        if isinstance(value, Mapping):
            yield from _scan_mapping(value, field_name)
        elif isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                if isinstance(item, Mapping):
                    yield from _scan_mapping(item, f"{field_name}[{idx}]")


def _has_inline_surge_keystore(node: Node, key_id: str) -> bool:
    surge_ext = node.source_extensions.get("surge")
    keystore = getattr(surge_ext.get("attachments"), "keystore", None) if isinstance(surge_ext, Mapping) else None
    values = getattr(keystore.get(key_id), "values", None) if isinstance(keystore, Mapping) else None
    return isinstance(values, Mapping) and bool(values.get("base64")) and not any(
        isinstance(k, str) and _norm_key(k) in _LOCAL_REF_KEYS for k in values
    )


def _credential_fields(node: Node) -> Iterator[tuple[str, object, bool]]:
    if (tls := getattr(node, "tls", None)) is not None:
        yield "tls.certificate", tls.certificate, True
        yield "tls.private_key", tls.private_key, True
        if tls.client_cert_ref and not _has_inline_surge_keystore(node, tls.client_cert_ref):
            yield "tls.client_cert_ref", tls.client_cert_ref, False
    if isinstance(node, SSHNode):
        yield "private_key", node.private_key, True
        if node.keystore_id and not node.private_key:
            yield "keystore_id", node.keystore_id, False
    if isinstance(node, OpenVPNNode):
        for attr in ("ca", "certificate", "private_key", "tls_auth", "tls_crypt", "tls_crypt_v2"):
            yield attr, getattr(node, attr), True
    if isinstance(node, ShadowsocksNode) and isinstance(node.plugin_opts, Mapping):
        yield from _scan_mapping(node.plugin_opts, "plugin_opts")
    if isinstance(node, SnellNode) and isinstance(node.obfs_opts, Mapping):
        yield from _scan_mapping(node.obfs_opts, "obfs_opts")
    if isinstance(node, TailscaleNode) and node.state_dir:
        yield "state_dir", node.state_dir, False

    raw = node.raw if isinstance(node, SourcePassthroughNode) else node.extra
    if isinstance(raw, Mapping):
        yield from _scan_mapping(raw, "")
    if isinstance(node.source_extensions, Mapping):
        for dialect, ext in node.source_extensions.items():
            if isinstance(ext, Mapping):
                filtered = {k: v for k, v in ext.items() if not (dialect == "surge" and k == "attachments")}
                yield from _scan_mapping(filtered, f"source_extensions.{dialect}")


def restrict_source_credentials(result: ParseResult, source_kind: str) -> ParseResult:
    """Apply source authority after decoding, including effective user credentials."""
    if source_kind == "local":
        return result
    retained = []
    for node in result.nodes:
        blocked: list[str] = []
        candidates: list[tuple[str, Node | None]] = [("", node)]
        if node.users:
            try:
                candidates.extend((f"users.{u}.", clone_node_for_user(node, u)) for u in node.users)
            except (TypeError, ValueError):
                blocked.append("users")
        for prefix, candidate in candidates:
            if candidate is None:
                continue
            for field, value, allow_pem in _credential_fields(candidate):
                if value and not (allow_pem and _is_inline_pem(value)):
                    blocked.append(prefix + field)
            if isinstance(candidate, TailscaleNode):
                if candidate.interactive_login:
                    blocked.append(prefix + "interactive_login")
                elif not candidate.auth_key:
                    blocked.append(prefix + "auth_key")
        if not blocked:
            retained.append(node)
            continue
        result.issues.extend(
            ConversionIssue(
                severity=IssueSeverity.ERROR, node=node.name, protocol=node.type.value,
                source=None, target=None, field=field,
                message="This credential or local state reference requires a local source",
                stage="parse", code="security.local-credential-blocked",
            )
            for field in dict.fromkeys(blocked)
        )
    result.nodes = retained
    return result
