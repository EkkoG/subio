from __future__ import annotations

from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import EndpointMode
from subio_v2.core.nodes import Protocol, RejectMode

_REJECT_MODES = ("reject", "reject-drop", "reject-no-drop", "reject-tinygif")

CODECS = tuple(
    _spec(
        keyword,
        protocol=Protocol.REJECT,
        udp=SurgeUdpBehavior.UNSUPPORTED,
        endpoint=EndpointMode.NO_POSITIONAL,
        resolve_keyword=lambda node: node.mode.value,
        extra_kwargs=lambda record: {"mode": RejectMode(record.type.lower())},
        constraints={"modes": set(_REJECT_MODES)},
        supported_fields=("mode",),
    )
    for keyword in _REJECT_MODES
)
