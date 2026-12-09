from __future__ import annotations

from subio_v2.adapters.checks import check_reality, check_transport
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._shared import SurgeProtocolParseContext, _emit_ws_transport, _server_str
from subio_v2.core.nodes import Node, Protocol, TrojanNode
from subio_v2.core.results import IssueDraft, IssueSeverity


def parse_trojan(context: SurgeProtocolParseContext) -> Node:
    return TrojanNode(
        name=context.record.name, type=Protocol.TROJAN, server=context.server, port=context.port,
        password=context.values.get("password", ""),
        tls=context.build_tls(enabled=True), transport=context.build_transport(), udp=True,
    )


def check_trojan(node: Node, proto_caps: dict) -> list[IssueDraft]:
    if not isinstance(node, TrojanNode):
        return []
    warnings: list[IssueDraft] = []
    if not node.tls.enabled:
        warnings.append(IssueDraft(IssueSeverity.ERROR, "Surge Trojan requires TLS", "tls.enabled", code="conversion.unsupported-platform-field"))
    return warnings + check_transport(node, proto_caps, "surge") + check_reality(node, proto_caps, "surge", protocol_label="Trojan")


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
    ),
)
