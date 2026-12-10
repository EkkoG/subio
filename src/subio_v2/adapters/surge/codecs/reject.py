from __future__ import annotations

from subio_v2.adapters.surge.codecs._base import (
    SurgeUdpBehavior,
    _spec,
)
from subio_v2.adapters.surge.syntax import SurgeProxyRecord
from subio_v2.core.nodes import (
    Node,
    Protocol,
    RejectMode,
    RejectNode,
)


def parse_reject(record: SurgeProxyRecord) -> RejectNode:
    return RejectNode(
        name=record.name,
        type=Protocol.REJECT,
        server=None,
        port=None,
        udp=False,
        mode=RejectMode(record.type.lower()),
    )


def emit_reject(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, RejectNode)
    return [node.mode.value]


CODECS = (
    *(
        _spec(
            keyword,
            protocol=Protocol.REJECT,
            udp=SurgeUdpBehavior.UNSUPPORTED,
            parser=parse_reject,
            emitter=emit_reject,
            constraints={
                "modes": {"reject", "reject-drop", "reject-no-drop", "reject-tinygif"}
            },
            supported_fields=("mode",),
        )
        for keyword in (
            "reject",
            "reject-drop",
            "reject-no-drop",
            "reject-tinygif",
        )
    ),
)
