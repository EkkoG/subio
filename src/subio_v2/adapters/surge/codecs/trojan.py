from __future__ import annotations

from subio_v2.adapters.checks import TlsMode, check_transport
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._shared import SurgeProtocolParseContext, _emit_ws_transport, _server_str
from subio_v2.core.nodes import Node, Protocol, TrojanNode
from subio_v2.core.results import IssueDraft


def parse_trojan(context: SurgeProtocolParseContext) -> Node:
    return TrojanNode(
        name=context.record.name, type=Protocol.TROJAN, server=context.server, port=context.port,
        password=context.values.get("password", ""),
        tls=context.build_tls(enabled=True), transport=context.build_transport(), udp=True,
    )


def check_trojan(node: Node, proto_caps: dict) -> list[IssueDraft]:
    assert isinstance(node, TrojanNode)
    return check_transport(node, proto_caps, "surge")


def emit_trojan(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, TrojanNode)
    parts = ["trojan", _server_str(node), str(node.port), f"password={node.password}"]
    _emit_ws_transport(parts, node.transport)
    return parts


CODECS = (
    _spec(
        "trojan", protocol=Protocol.TROJAN, check=check_trojan, udp=SurgeUdpBehavior.AUTOMATIC,
        parser=parse_trojan, emitter=emit_trojan,
        consumed=("password", "ws", "ws-path", "ws-headers"), constraints={"transports": {"tcp", "ws"}},
        supported_fields=("password",),
        tls_mode=TlsMode.REQUIRED,
        supports_transport=True,
        supported_transport_fields=("path", "headers"),
    ),
)
