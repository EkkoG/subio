from __future__ import annotations

from subio_v2.adapters.checks import TlsMode
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import bool_param, str_param, tls_param
from subio_v2.core.nodes import Protocol

CODECS = (
    _spec(
        "anytls",
        protocol=Protocol.ANYTLS,
        udp=SurgeUdpBehavior.AUTOMATIC,
        params=(
            str_param("password", default="", emit_policy="always"),
            bool_param("reuse", default=True, emit_mode="false_only"),
            tls_param(),
        ),
        supported_fields=("password", "reuse"),
        tls_mode=TlsMode.REQUIRED,
    ),
)
