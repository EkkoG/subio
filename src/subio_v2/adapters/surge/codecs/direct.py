from __future__ import annotations

from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import EndpointMode
from subio_v2.core.nodes import Protocol

CODECS = (
    _spec(
        "direct",
        protocol=Protocol.DIRECT,
        udp=SurgeUdpBehavior.AUTOMATIC,
        endpoint=EndpointMode.NO_POSITIONAL,
    ),
)
