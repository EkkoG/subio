from __future__ import annotations

from typing import Any, Dict

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import smux_group
from subio_v2.core.nodes import Node, Protocol
from subio_v2.protocols.specs import DIRECT_SPEC as SPEC


class DirectCodec(StructuredClashProtocolCodec):
    spec = SPEC

    def stash_lossless_default(self, node: Node, key: str, value: object) -> bool:
        return key == "udp" and node.udp

    protocol = Protocol.DIRECT
    clash_dialects = frozenset({"mihomo", "stash"})
    clash_type = "direct"
    dialect_fields = {
        "stash": stash_fields("name", "type", "interface-name", endpoint=False)
    }
    fields = (smux_group(),)

    def prepare_parse_kwargs(
        self, data: Dict[str, Any], kwargs: Dict[str, Any]
    ) -> Dict[str, Any]:
        kwargs["server"] = None
        kwargs["port"] = None
        return kwargs

    def after_emit(self, out: Dict[str, Any], node: Node) -> None:
        out.pop("server", None)
        out.pop("port", None)


CODEC = DirectCodec()
