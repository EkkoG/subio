from __future__ import annotations

from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxOutboundCodec
from subio_v2.adapters.singbox.codecs._fields import _emit_optional_tls, _keys, _parse_password_tls
from subio_v2.core.nodes import Node, Protocol, TrojanNode


def _emit_trojan(out: dict[str, Any], node: Node) -> None:
    out["password"] = node.password
    _emit_optional_tls(out, node.tls)


CODEC = SingBoxOutboundCodec(
    "trojan", Protocol.TROJAN, TrojanNode,
    _keys("password", "network", "tls"), _keys("password", "tls"),
    parse_fields=lambda data: _parse_password_tls(
        data, force_tls=False, utls_supported=True, reality_supported=True,
    ),
    emit_fields=_emit_trojan,
    network=True, utls_supported=True, reality_supported=True,
    supports_transport=True, supports_multiplex=True,
)
