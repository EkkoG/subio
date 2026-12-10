from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from typing import Any

from subio_v2.adapters.checks import check_allowed_option, check_cipher
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import int_param, param_group, str_param
from subio_v2.adapters.surge.syntax import SurgeParameter, SurgeProxyRecord
from subio_v2.adapters.surge.validation import _error, _validate_node_obfs_uri
from subio_v2.core.nodes import Node, Protocol, ShadowsocksNode
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.core.validation import is_valid_port

_SS_CIPHERS = {
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "aes-128-cfb", "aes-128-ctr", "aes-128-gcm",
    "aes-192-cfb", "aes-192-ctr", "aes-192-gcm",
    "aes-256-cfb", "aes-256-ctr", "aes-256-gcm",
    "chacha20", "chacha20-ietf", "chacha20-ietf-poly1305",
    "none", "rc4", "rc4-md5", "salsa20", "xchacha20-ietf-poly1305",
}


def _parse_obfs(_record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
    obfs = values.get("obfs")
    return {
        "plugin": "obfs" if obfs else None,
        "plugin_opts": {"mode": obfs, "host": values.get("obfs-host", "")} if obfs else None,
        "obfs_uri": values.get("obfs-uri"),
    }


def _emit_obfs(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
    assert isinstance(node, ShadowsocksNode)
    if node.plugin != "obfs":
        return []
    opts = node.plugin_opts or {}
    out = [SurgeParameter("obfs", str(opts.get("mode", "http")))]
    if host := opts.get("host", ""):
        out.append(SurgeParameter("obfs-host", str(host)))
    if node.obfs_uri:
        out.append(SurgeParameter("obfs-uri", node.obfs_uri))
    return out


def check_shadowsocks(node: Node, proto_caps: dict) -> list[IssueDraft]:
    assert isinstance(node, ShadowsocksNode)
    warnings = check_cipher(node.cipher, proto_caps, "surge", with_suggestion=True)
    if node.cipher.startswith("2022-blake3-aes-"):
        expected = 16 if "128" in node.cipher else 32
        try:
            decoded = [base64.b64decode(k, validate=True) for k in node.password.split(":")]
        except (binascii.Error, ValueError):
            decoded = []
        if not decoded or any(len(d) != expected for d in decoded):
            warnings.append(IssueDraft(
                IssueSeverity.ERROR,
                f"{node.cipher} requires each colon-separated base64 key to encode {expected} bytes",
                "password",
            ))
    warnings.extend(check_allowed_option(
        node.plugin, proto_caps, "plugins", label="Plugin", field="plugin", platform="surge", plural="plugins",
    ))
    return warnings


def validate_shadowsocks_fields(node: Node) -> list[IssueDraft]:
    assert isinstance(node, ShadowsocksNode)
    errors: list[IssueDraft] = []
    if node.udp_port is not None and not is_valid_port(node.udp_port):
        errors.append(_error("udp_port must be between 1 and 65535", "udp_port"))
    obfs_mode = node.plugin_opts.get("mode") if node.plugin == "obfs" and isinstance(node.plugin_opts, Mapping) else node.plugin
    _validate_node_obfs_uri(node.obfs_uri, obfs_mode, errors)
    return errors


CODECS = (
    _spec(
        "ss",
        protocol=Protocol.SHADOWSOCKS,
        precheck=validate_shadowsocks_fields,
        check=check_shadowsocks,
        udp=SurgeUdpBehavior.EXPLICIT,
        params=(
            str_param("encrypt-method", "cipher", default="chacha20-ietf-poly1305", emit_policy="always"),
            param_group(
                consumed_keys=("password",),
                parse_kwargs=lambda _r, values: {"password": values.get("password") or ""},
                emit_params=lambda node, _k: (
                    [SurgeParameter("password", node.password)]
                    if (node.password or node.cipher != "none")
                    else []
                ),
            ),
            int_param("udp-port", minimum=1, maximum=65535),
            param_group(
                consumed_keys=("obfs", "obfs-host", "obfs-uri"),
                parse_kwargs=_parse_obfs,
                emit_params=_emit_obfs,
            ),
        ),
        constraints={"ciphers": _SS_CIPHERS, "plugins": {"obfs"}},
        supported_fields=("cipher", "password", "udp_port", "plugin", "plugin_opts", "obfs_uri"),
    ),
)
