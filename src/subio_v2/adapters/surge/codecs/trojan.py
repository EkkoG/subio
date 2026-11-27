from __future__ import annotations

from subio_v2.adapters.checks import check_reality, check_transport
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
    TrojanNode,
)
from subio_v2.core.results import IssueDraft, IssueSeverity


def parse_trojan(context: SurgeProtocolParseContext) -> Node:
    return TrojanNode(
        name=context.record.name,
        type=Protocol.TROJAN,
        server=context.server,
        port=context.port,
        password=context.values.get("password", ""),
        tls=context.build_tls(enabled=True),
        transport=context.build_transport(),
        udp=True,
    )


def check_trojan(node: Node, proto_caps: dict) -> list[IssueDraft]:
    if not isinstance(node, TrojanNode):
        return []
    warnings: list[IssueDraft] = []
    if not node.tls.enabled:
        warnings.append(
            IssueDraft(
                IssueSeverity.ERROR,
                "Surge Trojan requires TLS",
                "tls.enabled",
                code="conversion.unsupported-platform-field",
            )
        )
    warnings.extend(check_transport(node, proto_caps, "surge"))
    warnings.extend(check_reality(node, proto_caps, "surge", protocol_label="Trojan"))
    return warnings


def emit_trojan(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, TrojanNode)
    parts = [
        "trojan",
        _server_str(node),
        str(node.port),
        f"password={node.password}",
    ]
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
        "trojan",
        protocol=Protocol.TROJAN,
        check=check_trojan,
        udp=SurgeUdpBehavior.AUTOMATIC,
        parser=parse_trojan,
        emitter=emit_trojan,
        consumed=("password", "ws", "ws-path", "ws-headers"),
        constraints={"transports": {"tcp", "ws"}},
    ),
)
