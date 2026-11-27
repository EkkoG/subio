from __future__ import annotations

from subio_v2.adapters.checks import check_cipher, check_reality, check_transport
from subio_v2.adapters.surge.codecs._base import (
    SurgeUdpBehavior,
    _spec,
)
from subio_v2.adapters.surge.codecs._shared import (
    SurgeProtocolParseContext,
    _serialize_headers,
    _server_str,
)
from subio_v2.core.nodes import (
    Network,
    Node,
    Protocol,
    VmessNode,
)
from subio_v2.core.results import IssueDraft


def parse_vmess(context: SurgeProtocolParseContext) -> Node:
    values = context.values
    return VmessNode(
        name=context.record.name,
        type=Protocol.VMESS,
        server=context.server,
        port=context.port,
        uuid=values.get("username", ""),
        cipher=values.get("encrypt-method", "aes-128-gcm"),
        vmess_aead=context.get_bool("vmess-aead", False),
        tls=context.build_tls(),
        transport=context.build_transport(),
        udp=True,
    )


def check_vmess(node: Node, proto_caps: dict) -> list[IssueDraft]:
    if not isinstance(node, VmessNode):
        return []
    return [
        *check_cipher(node.cipher, proto_caps, "surge"),
        *check_transport(node, proto_caps, "surge"),
        *check_reality(node, proto_caps, "surge", protocol_label="VMess"),
    ]


def emit_vmess(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, VmessNode)
    parts = ["vmess", _server_str(node), str(node.port), f"username={node.uuid}"]
    if node.vmess_aead:
        parts.append("vmess-aead=true")
    if node.cipher and node.cipher not in {"aes-128-gcm", "auto"}:
        parts.append(f"encrypt-method={node.cipher}")
    if node.transport.network == Network.WS:
        parts.append("ws=true")
        if node.transport.path:
            parts.append(f"ws-path={node.transport.path}")
        if node.transport.headers:
            headers = _serialize_headers(
                node.transport.headers, separator="|", field="transport.headers"
            )
            parts.append(f"ws-headers={headers}")
    return parts


CODECS = (
    _spec(
        "vmess",
        protocol=Protocol.VMESS,
        check=check_vmess,
        udp=SurgeUdpBehavior.AUTOMATIC,
        parser=parse_vmess,
        emitter=emit_vmess,
        consumed=(
            "username",
            "encrypt-method",
            "vmess-aead",
            "tls",
            "ws",
            "ws-path",
            "ws-headers",
        ),
        constraints={
            "ciphers": {"auto", "aes-128-gcm", "chacha20-ietf-poly1305"},
            "transports": {"tcp", "ws"},
        },
    ),
)
