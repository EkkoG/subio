from __future__ import annotations

from typing import Any, Dict

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import smux_group
from subio_v2.core.nodes import Node, Protocol, RejectMode


class RejectCodec(StructuredClashProtocolCodec):
    protocol = Protocol.REJECT
    has_endpoint = False
    target_constraints = {"mihomo": {"modes": {"reject"}, "features": {"smux"}}}
    equivalent_defaults = {"mode": frozenset({RejectMode.REJECT})}
    error_codes = {"mode": "conversion.unsupported-protocol-variant"}
    fields = (smux_group(),)

    def prepare_parse_kwargs(
        self, data: Dict[str, Any], kwargs: Dict[str, Any]
    ) -> Dict[str, Any]:
        kwargs["udp"] = False
        return kwargs

    def after_emit(self, out: Dict[str, Any], node: Node) -> None:
        out.pop("udp", None)


CODEC = RejectCodec()
