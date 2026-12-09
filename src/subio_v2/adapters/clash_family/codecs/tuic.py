from __future__ import annotations

from typing import Any, Dict

from subio_v2.adapters.checks import check_tuic_version, tuic_effective_version
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group, tls_group
from subio_v2.adapters.clash_family.errors import ClashParseError
from subio_v2.core.nodes import Node, Protocol, TUICNode
from subio_v2.core.results import IssueDraft, IssueSeverity


class TUICCodec(StructuredClashProtocolCodec):
    protocol = Protocol.TUIC
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_dialect_fields = stash_fields(
        "version", "uuid", "password", "token", "ports", "hop-interval", tls=True,
    )
    target_constraints = {target: {"versions": {4, 5}} for target in ("mihomo", "stash")}
    fields = (
        scalar_field("token", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("uuid", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("password", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("ports", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("hop-interval"),
        tls_group(exclude=("servername", "reality-opts"), default_enabled=True),
        smux_group(),
    )

    def normalize_stash(self, data: dict[str, object]) -> dict[str, object]:
        if "version" not in data:
            return data
        try:
            version = int(data.pop("version"))
        except (TypeError, ValueError) as exc:
            raise ClashParseError("Stash TUIC version must be 4 or 5") from exc
        if version not in {4, 5}:
            raise ClashParseError("Stash TUIC version must be 4 or 5")
        inferred = 5 if data.get("uuid") or data.get("password") else 4
        if version != inferred:
            raise ClashParseError(f"Stash TUIC version {version} does not match its credentials")
        return data

    def post_stash_emit(
        self, data: dict[str, object], node: Node
    ) -> tuple[dict[str, object], tuple[str, ...]]:
        data["version"] = tuic_effective_version(node) or 4
        return data, ()

    def prepare_parse_kwargs(
        self, data: Dict[str, Any], kwargs: Dict[str, Any]
    ) -> Dict[str, Any]:
        if data.get("uuid") or data.get("password"):
            kwargs["version"] = 5
        elif data.get("token"):
            kwargs["version"] = 4
        else:
            kwargs["version"] = None
        return kwargs

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, TUICNode):
            return []
        warnings = check_tuic_version(node, proto_caps, platform)
        if platform != "stash" and node.dialer_proxy and node.ports:
            warnings.append(IssueDraft(
                IssueSeverity.ERROR,
                "TUIC port hopping cannot be combined with underlying-proxy",
                "ports",
            ))
        return warnings


CODEC = TUICCodec()
