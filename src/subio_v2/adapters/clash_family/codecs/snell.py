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


def _parse_obfs_opts(data: Mapping[str, Any]) -> dict[str, Any]:
    value = data.get("obfs-opts")
    if not isinstance(value, dict):
        return {"obfs": None, "obfs_host": None, "obfs_opts": value}
    return {
        "obfs": value.get("mode"),
        "obfs_host": value.get("host"),
        "obfs_opts": {key: copy.deepcopy(value[key]) for key in ("mode", "host") if key in value},
    }


def _emit_obfs_opts(out: MutableMapping[str, Any], node: Node, _ctx: DialectContext | None = None) -> None:
    assert isinstance(node, SnellNode)
    if node.obfs:
        out["obfs-opts"] = {
            **copy.deepcopy(node.obfs_opts or {}),
            "mode": node.obfs,
            "host": node.obfs_host or "bing.com",
        }


class SnellCodec(StructuredClashProtocolCodec):
    protocol = Protocol.SNELL
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_dialect_fields = stash_fields("psk", "version", "reuse", "mode", "userkey", "obfs-opts")
    target_constraints = {
        "mihomo": {
            "versions": {1, 2, 3, 4, 5, 6},
            "reuse_versions": {4, 5, 6},
            "obfs_modes": {"http", "tls"},
            "obfs_modes_by_version": {6: set()},
        },
        "stash": {
            "versions": {1, 2, 3, 4, 5, 6},
            "reuse_versions": {4, 5, 6},
            "obfs_modes": {"http", "tls"},
            "obfs_modes_by_version": {6: set()},
        },
    }
    error_codes = {"udp_port": "conversion.unconsumed-source-field"}
    fields = (
        scalar_field("psk", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("version"),
        scalar_field("reuse"),
        scalar_field("mode"),
        scalar_field("userkey"),
        field_group(
            consumed_keys=("obfs-opts",),
            node_attrs=("obfs", "obfs_host", "obfs_opts"),
            parse_kwargs=_parse_obfs_opts,
            emit_into=_emit_obfs_opts,
        ),
        smux_group(),
    )

    def after_parse(self, node: Node, data: dict[str, Any]) -> Node:
        self.record_nested_mapping_unknowns(node, data, "obfs-opts", {"mode", "host"}, ext_key="obfs")
        return node

    def merge_dialect_extensions(
        self, out: dict[str, Any], node: Node, context: DialectContext
    ) -> None:
        self.restore_nested_mapping_unknowns(
            out, node, context, "obfs-opts", {"mode", "host"}, ext_key="obfs", create_if_missing=True
        )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        assert isinstance(node, SnellNode)
        return check_snell_options(node, proto_caps, platform)


CODEC = SnellCodec()
