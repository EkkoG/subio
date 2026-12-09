from __future__ import annotations

from subio_v2.adapters.singbox.codecs._base import SingBoxOutboundCodec
from subio_v2.adapters.singbox.codecs._fields import _emit_password_tls, _keys, _parse_password_tls
from subio_v2.core.nodes import AnyTLSNode, Protocol

CODEC = SingBoxOutboundCodec(
    "anytls", Protocol.ANYTLS, AnyTLSNode,
    _keys("password", "tls"), _keys("password", "tls"),
    parse_fields=_parse_password_tls, emit_fields=_emit_password_tls, force_tls=True,
)
