from __future__ import annotations

import copy
from typing import Any, Dict

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import (
    MieruHandshakeMode,
    MieruMultiplexing,
    MieruNode,
    MieruTransport,
    Node,
    Protocol,
)
from subio_v2.core.results import IssueDraft, IssueSeverity


def _enum_field(key: str, enum_type: type) -> Any:
    return scalar_field(
        key,
        decode=lambda value: None if value is None else enum_type(value),
        encode=lambda value: value.value,
    )


_MIERU_MULTIPLEXING = {
    "MULTIPLEXING_DEFAULT", "MULTIPLEXING_OFF", "MULTIPLEXING_LOW",
    "MULTIPLEXING_MIDDLE", "MULTIPLEXING_HIGH",
}
_MIERU_HANDSHAKES = {"HANDSHAKE_DEFAULT", "HANDSHAKE_STANDARD", "HANDSHAKE_NO_WAIT"}


class MieruCodec(StructuredClashProtocolCodec):
    protocol = Protocol.MIERU
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_lossless_defaults = {"udp": True}
    stash_dialect_fields = stash_fields(
        "port-range", "transport", "username", "password",
        "multiplexing", "handshake-mode", "traffic-pattern",
        exclude=("udp", "tfo"),
    )
    target_constraints = {
        "mihomo": {
            "transports": {"TCP", "UDP"},
            "multiplexing": _MIERU_MULTIPLEXING,
            "handshake_modes": _MIERU_HANDSHAKES,
            "features": {"smux", "traffic-pattern"},
        },
        "stash": {
            "transports": {"TCP"},
            "multiplexing": _MIERU_MULTIPLEXING,
            "handshake_modes": _MIERU_HANDSHAKES,
            "features": {"traffic-pattern"},
        },
    }
    fields = (
        scalar_field("port-range"),
        _enum_field("transport", MieruTransport),
        scalar_field("username", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        _enum_field("multiplexing", MieruMultiplexing),
        _enum_field("handshake-mode", MieruHandshakeMode),
        scalar_field("traffic-pattern"),
        smux_group(),
    )

    def normalize_stash(self, data: dict[str, object]) -> dict[str, object]:
        if "transport" in data:
            data["transport"] = str(data["transport"]).upper()
        return data

    def post_stash_emit(
        self, data: dict[str, object], node: Node
    ) -> tuple[dict[str, object], tuple[str, ...]]:
        if "transport" in data:
            data["transport"] = str(data["transport"]).lower()
        return data, ()

    def parse_clash(
        self, data: Dict[str, Any], context: DialectContext | None = None
    ) -> Node:
        normalized = copy.deepcopy(data)
        port = normalized.get("port")
        if isinstance(port, str) and "-" in port and "port-range" not in normalized:
            normalized["port-range"] = normalized.pop("port")
        return super().parse_clash(normalized, context)

    def prepare_parse_kwargs(
        self, data: Dict[str, Any], kwargs: Dict[str, Any]
    ) -> Dict[str, Any]:
        if "port" not in data:
            kwargs["port"] = None
        return kwargs

    def after_emit(self, out: Dict[str, Any], node: Node) -> None:
        if node.port is None:
            out.pop("port", None)

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        assert isinstance(node, MieruNode)
        warnings = [
            IssueDraft(
                IssueSeverity.ERROR,
                f"Mieru {field} '{value.value}' is not supported by {platform}",
                field,
                code="conversion.unsupported-protocol-variant",
            )
            for field, value, caps_key in (
                ("transport", node.transport, "transports"),
                ("multiplexing", node.multiplexing, "multiplexing"),
                ("handshake_mode", node.handshake_mode, "handshake_modes"),
            )
            if value is not None and value.value not in proto_caps.get(caps_key, set())
        ]
        if node.traffic_pattern and "traffic-pattern" not in proto_caps.get("features", set()):
            warnings.append(IssueDraft(
                IssueSeverity.ERROR,
                f"Mieru traffic-pattern is not supported by {platform}",
                "traffic_pattern",
                code="conversion.unsupported-protocol-variant",
            ))
        return warnings


CODEC = MieruCodec()
