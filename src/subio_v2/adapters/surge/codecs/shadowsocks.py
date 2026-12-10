from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping

from subio_v2.adapters.checks import check_allowed_option, check_cipher
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._shared import SurgeProtocolParseContext, _server_str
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


def parse_shadowsocks(context: SurgeProtocolParseContext) -> Node:
    values = context.values
    plugin = "obfs" if values.get("obfs") else None
    return ShadowsocksNode(
        name=context.record.name, type=Protocol.SHADOWSOCKS, server=context.server, port=context.port,
        cipher=values.get("encrypt-method") or "chacha20-ietf-poly1305",
        password=values.get("password") or "",
        udp_port=context.get_int("udp-port"),
        plugin=plugin,
        plugin_opts={"mode": values["obfs"], "host": values.get("obfs-host", "")} if plugin else None,
        udp=context.get_bool("udp-relay", False),
        obfs_uri=values.get("obfs-uri"),
    )


def check_shadowsocks(node: Node, proto_caps: dict) -> list[IssueDraft]:
    if not isinstance(node, ShadowsocksNode):
        return []
    warnings = check_cipher(node.cipher, proto_caps, "surge", with_suggestion=True)
    if node.cipher != "none":
        if not node.password:
            warnings.append(IssueDraft(IssueSeverity.ERROR, "Shadowsocks password is required for this cipher", "password"))
        elif node.cipher.startswith("2022-blake3-aes-"):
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


def emit_shadowsocks(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, ShadowsocksNode)
    parts = ["ss", _server_str(node), str(node.port), f"encrypt-method={node.cipher}"]
    if node.password or node.cipher != "none":
        parts.append(f"password={node.password}")
    if node.udp_port is not None:
        parts.append(f"udp-port={node.udp_port}")
    if node.plugin == "obfs":
        opts = node.plugin_opts or {}
        parts.append(f"obfs={opts.get('mode', 'http')}")
        if host := opts.get("host", ""):
            parts.append(f"obfs-host={host}")
        if node.obfs_uri:
            parts.append(f"obfs-uri={node.obfs_uri}")
    return parts


def validate_shadowsocks_fields(node: ShadowsocksNode) -> list[IssueDraft]:
    errors: list[IssueDraft] = []
    if node.udp_port is not None and not is_valid_port(node.udp_port):
        errors.append(_error("udp_port must be between 1 and 65535", "udp_port"))
    obfs_mode = node.plugin_opts.get("mode") if node.plugin == "obfs" and isinstance(node.plugin_opts, Mapping) else node.plugin
    _validate_node_obfs_uri(node.obfs_uri, obfs_mode, errors)
    return errors


CODECS = (
    _spec(
        "ss", protocol=Protocol.SHADOWSOCKS, precheck=validate_shadowsocks_fields, check=check_shadowsocks,
        udp=SurgeUdpBehavior.EXPLICIT, parser=parse_shadowsocks, emitter=emit_shadowsocks,
        consumed=("encrypt-method", "password", "udp-relay", "udp-port", "obfs", "obfs-host", "obfs-uri"),
        constraints={"ciphers": _SS_CIPHERS, "plugins": {"obfs"}},
    ),
)
