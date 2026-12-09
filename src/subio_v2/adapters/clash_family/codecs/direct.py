from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import smux_group
from subio_v2.core.nodes import Protocol


class DirectCodec(StructuredClashProtocolCodec):
    protocol = Protocol.DIRECT
    clash_dialects = frozenset({"mihomo", "stash"})
    has_endpoint = False
    stash_lossless_defaults = {"udp": True}
    stash_dialect_fields = stash_fields("name", "type", "interface-name", endpoint=False)
    fields = (smux_group(),)


CODEC = DirectCodec()
