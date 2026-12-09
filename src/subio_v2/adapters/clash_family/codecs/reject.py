from __future__ import annotations

from typing import Any, Dict

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import smux_group
from subio_v2.core.nodes import Node, Protocol, RejectNode
from subio_v2.core.results import IssueDraft, IssueSeverity


class RejectCodec(StructuredClashProtocolCodec):
    protocol = Protocol.REJECT
    has_endpoint = False
    target_constraints = {"mihomo": {"modes": {"reject"}, "features": {"smux"}}}
    fields = (smux_group(),)

    def prepare_parse_kwargs(
        self, data: Dict[str, Any], kwargs: Dict[str, Any]
    ) -> Dict[str, Any]:
        kwargs["udp"] = False
        return kwargs

    def after_emit(self, out: Dict[str, Any], node: Node) -> None:
        out.pop("udp", None)

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, RejectNode):
            return []
        warnings: list[IssueDraft] = []
        if node.mode.value not in proto_caps.get("modes", set()):
            warnings.append(IssueDraft(
                IssueSeverity.ERROR,
                f"Reject mode '{node.mode.value}' is not supported by {platform}",
                "mode",
                code="conversion.unsupported-protocol-variant",
            ))
        if node.smux.enabled and "smux" not in proto_caps.get("features", set()):
            warnings.append(IssueDraft(
                IssueSeverity.ERROR,
                f"Reject SMUX is not supported by {platform}",
                "smux",
                code="conversion.unsupported-protocol-variant",
            ))
        return warnings


CODEC = RejectCodec()
