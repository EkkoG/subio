from __future__ import annotations

import copy
from collections.abc import Mapping, MutableMapping
from typing import Any

from subio_v2.adapters.checks import check_snell_options
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    field_group,
    scalar_field,
    smux_group,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, Protocol, SnellNode
from subio_v2.core.results import IssueDraft
from subio_v2.protocols.specs import SNELL_SPEC as SPEC


def _parse_obfs_opts(data: Mapping[str, Any]) -> dict[str, Any]:
    value = data.get("obfs-opts")
    if not isinstance(value, dict):
        return {"obfs": None, "obfs_host": None, "obfs_opts": value}
    return {
        "obfs": value.get("mode"),
        "obfs_host": value.get("host"),
        "obfs_opts": {key: copy.deepcopy(value[key]) for key in ("mode", "host") if key in value},
    }


def _emit_obfs_opts(out: MutableMapping[str, Any], node: Node) -> None:
    assert isinstance(node, SnellNode)
    if node.obfs:
        out["obfs-opts"] = {
            **copy.deepcopy(node.obfs_opts or {}),
            "mode": node.obfs,
            "host": node.obfs_host or "bing.com",
        }


class SnellCodec(StructuredClashProtocolCodec):
    spec = SPEC
    protocol = Protocol.SNELL
    clash_dialects = frozenset({"mihomo", "stash"})
    clash_type = "snell"
    dialect_fields = {"stash": stash_fields("psk", "version", "reuse", "obfs-opts")}
    target_constraints = {
        "mihomo": {
            "versions": {1, 2, 3, 4, 5},
            "reuse_versions": {4, 5},
            "obfs_modes": {"http", "tls"},
        },
        "stash": {
            "versions": {3, 4},
            "reuse_versions": {4},
            "obfs_modes": {"http", "tls"},
        },
    }
    fields = (
        scalar_field("psk", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("version", emit_policy=EmitPolicy.NOT_NONE),
        scalar_field("reuse", emit_policy=EmitPolicy.NOT_NONE),
        field_group(
            consumed_keys=("obfs-opts",),
            node_attrs=("obfs", "obfs_host", "obfs_opts"),
            parse_kwargs=_parse_obfs_opts,
            emit_into=_emit_obfs_opts,
        ),
        smux_group(),
    )

    def after_parse(self, node: Node, data: dict[str, Any]) -> Node:
        raw = data.get("obfs-opts")
        if isinstance(raw, dict):
            unknown = {key: copy.deepcopy(value) for key, value in raw.items()
                       if key not in {"mode", "host"}}
            if unknown:
                node.source_extensions.setdefault(node.source_context.dialect, {}).update(
                    obfs=unknown, semantic_fields=[f"obfs-opts.{key}" for key in unknown],
                )
        return node

    def emit_clash(self, node: Node, context: DialectContext | None = None) -> dict[str, Any]:
        context = context or DialectContext("mihomo", "yaml")
        out = super().emit_clash(node, context)
        if node.source_context and node.source_context.dialect == context.dialect:
            unknown = node.source_extensions.get(context.dialect, {}).get("obfs", {})
            if unknown:
                out["obfs-opts"] = {**copy.deepcopy(unknown), **out.get("obfs-opts", {})}
        return out

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, SnellNode):
            return []
        return check_snell_options(node, proto_caps, platform, disallow_udp_port=True)


CODEC = SnellCodec()
