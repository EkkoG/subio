from __future__ import annotations

from collections.abc import Mapping, MutableMapping
from typing import Any

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    field_group,
    scalar_field,
    smux_group,
)
from subio_v2.adapters.clash_family.errors import ClashParseError
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, Protocol, ZeroTierNode, ZeroTierOrbit


def _parse_orbit(data: Mapping[str, Any]) -> dict[str, Any]:
    raw = data.get("orbit")
    if raw is None:
        return {"orbit": None}
    if not isinstance(raw, list):
        raise ClashParseError("ZeroTier orbit must be a list")
    items: list[ZeroTierOrbit] = []
    for entry in raw:
        if not isinstance(entry, Mapping):
            raise ClashParseError("ZeroTier orbit entry must be a mapping")
        items.append(ZeroTierOrbit(world=entry.get("world"), seed=entry.get("seed")))
    return {"orbit": items}


def _emit_orbit(out: MutableMapping[str, Any], node: Node, _ctx: DialectContext | None = None) -> None:
    assert isinstance(node, ZeroTierNode)
    if node.orbit:
        out["orbit"] = [{"world": item.world, "seed": item.seed} for item in node.orbit]


class ZeroTierCodec(StructuredClashProtocolCodec):
    protocol = Protocol.ZEROTIER
    has_endpoint = False
    target_constraints = {"mihomo": {"features": {"smux"}}}
    fields = (
        scalar_field("network", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("state-dir"),
        scalar_field("identity-secret"),
        scalar_field("planet"),
        scalar_field("mtu"),
        scalar_field("physical-mtu", default=1432, emit_if=lambda _n, v: v != 1432),
        scalar_field("remote-dns-resolve", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("dns", "dns_servers"),
        scalar_field("low-bandwidth", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("encrypted-hello", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("primary-port"),
        scalar_field("secondary-port"),
        scalar_field("tcp-fallback-mode", default="auto", emit_if=lambda _n, v: v != "auto"),
        scalar_field("tcp-fallback-relay", default="204.80.128.1:443", emit_if=lambda _n, v: v != "204.80.128.1:443"),
        field_group(
            consumed_keys=("orbit",),
            node_attrs=("orbit",),
            parse_kwargs=_parse_orbit,
            emit_into=_emit_orbit,
        ),
        scalar_field("remote-trace-target"),
        scalar_field("remote-trace-level", default=0, emit_if=lambda _n, v: v != 0),
        smux_group(),
    )


CODEC = ZeroTierCodec()
