from __future__ import annotations

import copy
from collections.abc import Mapping, MutableMapping
from typing import Any

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    field_group,
    scalar_field,
    smux_group,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, Protocol, SudokuHTTPMaskSettings, SudokuNode

_HTTPMASK_FIELDS = (
    ("disable", "disable"),
    ("mode", "mode"),
    ("tls", "tls"),
    ("host", "host"),
    ("path_root", "path-root"),
    ("multiplex", "multiplex"),
)
_HTTPMASK_KEYS = {key for _, key in _HTTPMASK_FIELDS}


def _parse_httpmask(data: Mapping[str, Any]) -> dict[str, object]:
    raw = data.get("httpmask")
    if not isinstance(raw, Mapping):
        return {"httpmask": raw}
    return {"httpmask": SudokuHTTPMaskSettings(**{attr: raw.get(key) for attr, key in _HTTPMASK_FIELDS})}


def _emit_httpmask(out: MutableMapping[str, Any], node: Node) -> None:
    assert isinstance(node, SudokuNode)
    settings = node.httpmask
    if settings is None:
        return
    if not isinstance(settings, SudokuHTTPMaskSettings):
        out["httpmask"] = settings
        return
    out["httpmask"] = {
        key: value
        for attr, key in _HTTPMASK_FIELDS
        if (value := getattr(settings, attr)) is not None
    }


class SudokuCodec(StructuredClashProtocolCodec):
    protocol = Protocol.SUDOKU
    target_constraints = {"mihomo": {"features": {"smux"}}}
    fields = (
        scalar_field("key", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("aead-method", default="chacha20-poly1305", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("padding-min", default=10, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("padding-max", default=30, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("table-type", default="prefer_entropy", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("enable-pure-downlink", default=True, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("http-mask", "legacy_http_mask"),
        scalar_field("http-mask-mode", "legacy_http_mask_mode"),
        scalar_field("http-mask-tls", "legacy_http_mask_tls"),
        scalar_field("http-mask-host", "legacy_http_mask_host"),
        scalar_field("path-root", "legacy_path_root"),
        scalar_field("multiplex", default="off", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("http-mask-strategy", "legacy_http_mask_strategy"),
        scalar_field("http-mask-multiplex", "legacy_http_mask_multiplex"),
        field_group(
            consumed_keys=("httpmask",),
            node_attrs=("httpmask",),
            parse_kwargs=_parse_httpmask,
            emit_into=_emit_httpmask,
        ),
        scalar_field("custom-table"),
        scalar_field("custom-tables"),
        smux_group(),
    )

    def after_parse(self, node: Node, data: dict[str, Any]) -> Node:
        raw = data.get("httpmask")
        if isinstance(raw, Mapping):
            unknown = {k: copy.deepcopy(v) for k, v in raw.items() if k not in _HTTPMASK_KEYS}
            if unknown:
                node.source_extensions.setdefault(node.source_context.dialect, {}).update(
                    httpmask=unknown, semantic_fields=[f"httpmask.{k}" for k in unknown],
                )
        return node

    def emit_clash(self, node: Node, context: DialectContext | None = None) -> dict[str, Any]:
        context = context or DialectContext("mihomo", "yaml")
        out = super().emit_clash(node, context)
        if (
            node.source_context
            and node.source_context.dialect == context.dialect
            and isinstance(out.get("httpmask"), dict)
        ):
            for key, value in node.source_extensions.get(context.dialect, {}).get("httpmask", {}).items():
                if key not in _HTTPMASK_KEYS:
                    out["httpmask"].setdefault(key, copy.deepcopy(value))
        return out


CODEC = SudokuCodec()
