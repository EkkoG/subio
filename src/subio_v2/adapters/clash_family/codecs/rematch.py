from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import scalar_field, smux_group
from subio_v2.core.nodes import Protocol


class RematchCodec(StructuredClashProtocolCodec):
    protocol = Protocol.REMATCH
    has_endpoint = False
    target_constraints = {"mihomo": {"features": {"smux"}}}
    fields = (
        scalar_field("target-rematch-name"),
        scalar_field("target-sub-rule"),
        smux_group(),
    )


CODEC = RematchCodec()
