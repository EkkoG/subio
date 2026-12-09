from __future__ import annotations

from subio_v2.core.nodes import Protocol
from subio_v2.protocols.spec import ProtocolSpec
from subio_v2.protocols.specs import ALL_SPECS

__all__ = ["ProtocolSpec", "all_definitions", "get_definition"]

_definitions = {spec.protocol: spec for spec in ALL_SPECS}


def get_definition(protocol: Protocol) -> ProtocolSpec | None:
    return _definitions.get(protocol)


def all_definitions() -> tuple[ProtocolSpec, ...]:
    return tuple(_definitions.values())
