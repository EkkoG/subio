from __future__ import annotations

from subio_v2.adapters.checks import TlsMode, check_transport
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import str_param, tls_param, ws_transport_param
from subio_v2.adapters.surge.validation import _error
from subio_v2.core.nodes import Node, Protocol, TrojanNode
from subio_v2.core.results import IssueDraft


def check_trojan(node: Node, proto_caps: dict) -> list[IssueDraft]:
    assert isinstance(node, TrojanNode)
    inapplicable = [
        _error("Surge Trojan cannot preserve this transport field", f"transport.{attr}")
        for attr in node.transport.inapplicable_set_attrs(allowed_attrs=("path", "host", "headers"))
    ]
    return check_transport(node, proto_caps, "surge") + inapplicable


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
        constraints={"transports": {"tcp", "ws", "httpupgrade"}},
        supported_fields=("password",),
        tls_mode=TlsMode.REQUIRED,
        supports_transport=True,
        supported_transport_fields=("path", "host", "headers"),
    ),
)
