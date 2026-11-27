from __future__ import annotations

from subio_v2.core.nodes import Protocol
from subio_v2.protocols import (
    http,
    masque,
    mieru,
    openconnect,
    openvpn,
    rematch,
    shadowquic,
    shadowsocks,
    ssh,
    sudoku,
    trusttunnel,
    tuic,
    wireguard,
)
from subio_v2.protocols.definitions import ProtocolDefinition
from subio_v2.protocols.spec import ProtocolSpec
from subio_v2.protocols.specs import DECLARATIVE_SPECS

__all__ = ["ProtocolDefinition", "ProtocolSpec", "all_definitions", "get_definition"]

_SPECS: tuple[ProtocolSpec, ...] = (
    *DECLARATIVE_SPECS,
    http.SPEC,
    masque.SPEC,
    mieru.SPEC,
    openconnect.SPEC,
    openvpn.SPEC,
    rematch.SPEC,
    shadowquic.SPEC,
    shadowsocks.SPEC,
    ssh.SPEC,
    sudoku.SPEC,
    trusttunnel.SPEC,
    tuic.SPEC,
    wireguard.SPEC,
)

_definitions = {spec.protocol: spec for spec in _SPECS}


def get_definition(protocol: Protocol) -> ProtocolSpec | None:
    return _definitions.get(protocol)


def all_definitions() -> tuple[ProtocolSpec, ...]:
    return tuple(_definitions.values())
