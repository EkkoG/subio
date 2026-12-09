from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import smux_group
from subio_v2.core.nodes import Protocol


class DNSCodec(StructuredClashProtocolCodec):
    protocol = Protocol.DNS
    has_endpoint = False
    target_constraints = {"mihomo": {"features": {"smux"}}}
    fields = (smux_group(),)


CODEC = DNSCodec()
