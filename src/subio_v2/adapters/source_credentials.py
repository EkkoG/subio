from __future__ import annotations

from collections.abc import Iterator, Mapping

from subio_v2.core.nodes import (
    EasyTierNode,
    Node,
    OpenVPNNode,
    ShadowsocksNode,
    SnellNode,
    SourcePassthroughNode,
    SSHNode,
    TailscaleNode,
    WireguardNode,
    ZeroTierNode,
)
from subio_v2.core.results import ConversionIssue, IssueSeverity, ParseResult
from subio_v2.protocols.user_overrides import clone_node_for_user

_PEM_KEYS = frozenset({
    "certificate", "cert", "ca", "private-key", "client-cert", "client-key",
    "tls-auth", "tls-crypt", "tls-crypt-v2",
})
_LOCAL_REF_KEYS = frozenset({
    "certificate-path", "cert-path", "ca-path", "private-key-path", "key-path",
    "tls-auth-path", "tls-crypt-path", "tls-crypt-v2-path", "state-dir", "state-directory", "planet",
})


def _norm_key(raw_key: str) -> str:
    return raw_key.lower().replace("_", "-")


def _is_inline_pem(value: object) -> bool:
    if not isinstance(value, str):
        return False
    text = value.strip()
    return text.startswith("-----BEGIN ") and "\n-----END " in text and text.endswith("-----")


def _is_blocked(value: object, *, allow_pem: bool = False) -> bool:
    return bool(value) and not (allow_pem and _is_inline_pem(value))


def _scan_mapping(value: object, prefix: str) -> Iterator[str]:
    if not isinstance(value, Mapping):
        return
    for raw_key, item in value.items():
        if not isinstance(raw_key, str):
            continue
        key = _norm_key(raw_key)
        field_name = f"{prefix}.{raw_key}" if prefix else raw_key
        if key in _LOCAL_REF_KEYS and _is_blocked(item):
            yield field_name
        elif key in _PEM_KEYS and _is_blocked(item, allow_pem=True):
            yield field_name
        if isinstance(item, Mapping):
            yield from _scan_mapping(item, field_name)
        elif isinstance(item, (list, tuple)):
            for idx, entry in enumerate(item):
                yield from _scan_mapping(entry, f"{field_name}[{idx}]")


def _has_inline_surge_keystore(node: Node, key_id: str) -> bool:
    surge_ext = node.source_extensions.get("surge")
    keystore = getattr(surge_ext.get("attachments"), "keystore", None) if isinstance(surge_ext, Mapping) else None
    values = getattr(keystore.get(key_id), "values", None) if isinstance(keystore, Mapping) else None
    return isinstance(values, Mapping) and bool(values.get("base64")) and not any(
        isinstance(k, str) and _norm_key(k) in _LOCAL_REF_KEYS for k in values
    )


def _blocked_credential_fields(node: Node) -> Iterator[str]:
    if (tls := getattr(node, "tls", None)) is not None:
        if _is_blocked(tls.certificate, allow_pem=True):
            yield "tls.certificate"
        if _is_blocked(tls.private_key, allow_pem=True):
            yield "tls.private_key"
        if tls.client_cert_ref and not _has_inline_surge_keystore(node, tls.client_cert_ref):
            yield "tls.client_cert_ref"
    if isinstance(node, SSHNode):
        if _is_blocked(node.private_key, allow_pem=True):
            yield "private_key"
        if node.keystore_id and not node.private_key:
            yield "keystore_id"
    if isinstance(node, OpenVPNNode):
        for attr in ("ca", "certificate", "private_key", "tls_auth", "tls_crypt", "tls_crypt_v2"):
            if _is_blocked(getattr(node, attr), allow_pem=True):
                yield attr
    if isinstance(node, ShadowsocksNode):
        yield from _scan_mapping(node.plugin_opts, "plugin_opts")
    if isinstance(node, SnellNode):
        yield from _scan_mapping(node.obfs_opts, "obfs_opts")
    if isinstance(node, TailscaleNode):
        if node.state_dir:
            yield "state_dir"
        if node.interactive_login:
            yield "interactive_login"
        elif not node.auth_key:
            yield "auth_key"
    if isinstance(node, ZeroTierNode):
        if node.state_dir:
            yield "state_dir"
        if node.planet:
            yield "planet"
    if isinstance(node, EasyTierNode) and node.state_dir:
        yield "state_dir"
    if isinstance(node, WireguardNode):
        wg_ks = node.source_extensions.get("surge", {}).get("wireguard", {}).get("private_key_keystore_name")
        if wg_ks and not _has_inline_surge_keystore(node, wg_ks):
            yield "private_key"

    yield from _scan_mapping(node.raw if isinstance(node, SourcePassthroughNode) else node.extra, "")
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
        candidates: list[tuple[str, Node]] = [("", node)]
        if node.users:
            try:
                candidates.extend((f"users.{u}.", clone_node_for_user(node, u)) for u in node.users)
            except (TypeError, ValueError):
                blocked.append("users")
        for prefix, candidate in candidates:
            blocked.extend(prefix + field for field in _blocked_credential_fields(candidate))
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
