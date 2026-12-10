from __future__ import annotations

import copy
import re
from typing import Any

import subio_v2.adapters.clash_family.codecs as clash_registry
from subio_v2.adapters.clash_family.errors import ClashParseError
from subio_v2.core.nodes import Node

_COMMON_ALIASES = {"server-cert-fingerprint": "fingerprint"}
_UNSUPPORTED_COMMON_FIELDS = frozenset(
    {"certificate", "mptcp", "name-cert-verify", "routing-mark", "users"}
)


def _invert_aliases(aliases: dict[str, str] | Any) -> dict[str, str]:
    return {target: source for source, target in aliases.items()}


def _move_aliases(
    data: dict[str, Any], aliases: dict[str, str], *, dialect: str
) -> None:
    for source, target in aliases.items():
        if source not in data:
            continue
        if target in data and data[target] != data[source]:
            raise ClashParseError(f"Conflicting {dialect} fields '{source}' and '{target}'")
        data[target] = data.pop(source)


def _mbps_value(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    match = re.fullmatch(r"\s*(\d+)\s*(?:Mbps)?\s*", str(value), re.IGNORECASE)
    return int(match.group(1)) if match else None


def convert_mbps_fields(
    data: dict[str, Any], pairs: tuple[tuple[str, str], ...]
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Convert numeric/Mbps string bandwidth fields to Stash integer Mbps fields."""
    dropped: list[str] = []
    for source, target in pairs:
        if source not in data:
            continue
        value = _mbps_value(data.pop(source))
        if target in data or value is None:
            dropped.append(source)
        else:
            data[target] = value
    return data, tuple(sorted(dropped))


def normalize_stash_common(data: dict[str, Any]) -> dict[str, Any]:
    normalized = copy.deepcopy(data)
    _move_aliases(normalized, _COMMON_ALIASES, dialect="Stash")
    return normalized


def normalize_stash_proxy(data: dict[str, Any]) -> dict[str, Any]:
    """Translate documented Stash aliases into the shared codec dialect."""
    normalized = normalize_stash_common(data)
    protocol = str(normalized.get("type", ""))
    codec = clash_registry.by_clash_type(protocol)
    if codec is None:
        return normalized
    _move_aliases(normalized, dict(codec.stash_aliases), dialect="Stash")
    return codec.normalize_stash(normalized)


def post_stash_emit(
    data: dict[str, Any], node: Node
) -> tuple[dict[str, Any], tuple[str, ...]]:
    """Translate shared fields to Stash names and trim unsupported common fields."""
    output = copy.deepcopy(data)
    dropped = {key for key in _UNSUPPORTED_COMMON_FIELDS if key in output}
    for key in dropped:
        output.pop(key, None)

    _move_aliases(output, _invert_aliases(_COMMON_ALIASES), dialect="shared")
    codec = clash_registry.get(node.type)
    if codec is not None:
        _move_aliases(output, _invert_aliases(codec.stash_aliases), dialect="shared")
    if "servername" in output:
        if "sni" in output and output["sni"] != output["servername"]:
            raise ValueError("Conflicting shared fields 'servername' and 'sni'")
        output["sni"] = output.pop("servername")

    if codec is not None:
        output, codec_dropped = codec.post_stash_emit(output, node)
        dropped.update(codec_dropped)
    allowed = set(codec.fields_for_dialect("stash") if codec else frozenset())
    if node.source_context is not None and node.source_context.dialect == "stash":
        allowed.update(node.extra)
    for key in tuple(output):
        if key not in allowed:
            lossless_default = (
                codec.stash_lossless_default(node, key, output[key])
                if codec is not None
                else False
            )
            output.pop(key)
            if not lossless_default:
                dropped.add(key)
    return output, tuple(sorted(dropped))
