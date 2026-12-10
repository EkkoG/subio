from __future__ import annotations

from subio_v2.adapters.checks import TlsMode, check_transport
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import str_param, tls_param, ws_transport_param
from subio_v2.core.nodes import Node, Protocol, TrojanNode
from subio_v2.core.results import IssueDraft


def check_trojan(node: Node, proto_caps: dict) -> list[IssueDraft]:
    assert isinstance(node, TrojanNode)
    return check_transport(node, proto_caps, "surge")


CODECS = (
    _spec(
        "trojan",
        protocol=Protocol.TROJAN,
        check=check_trojan,
        udp=SurgeUdpBehavior.AUTOMATIC,
        params=(
            str_param("password", default="", emit_policy="always"),
            ws_transport_param(),
            tls_param(),
        ),
        constraints={"transports": {"tcp", "ws"}},
        supported_fields=("password",),
        tls_mode=TlsMode.REQUIRED,
        supports_transport=True,
        supported_transport_fields=("path", "headers"),
    ),
)
