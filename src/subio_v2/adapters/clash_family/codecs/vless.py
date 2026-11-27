from __future__ import annotations

from subio_v2.adapters.checks import check_allowed_option, check_reality, check_transport
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    scalar_field,
    smux_group,
    tls_group,
    transport_group,
)
from subio_v2.core.nodes import Node, Protocol, VlessNode
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.protocols.values import (
    TRANSPORT_GRPC,
    TRANSPORT_H2,
    TRANSPORT_HTTP,
    TRANSPORT_TCP,
    TRANSPORT_WS,
    TRANSPORT_XHTTP,
)
from subio_v2.protocols.specs import VLESS_SPEC as SPEC


class VlessCodec(StructuredClashProtocolCodec):
    spec = SPEC
    protocol = Protocol.VLESS
    clash_dialects = frozenset({"mihomo", "stash"})
    clash_type = "vless"
    dialect_fields = {
        "stash": stash_fields(
            "uuid",
            "flow",
            "client-fingerprint",
            "reality-opts",
            tls=True,
            transport=True,
        )
    }
    target_constraints = {
        "mihomo": {
            "transports": {
                TRANSPORT_TCP,
                TRANSPORT_WS,
                TRANSPORT_GRPC,
                TRANSPORT_H2,
                TRANSPORT_HTTP,
                TRANSPORT_XHTTP,
            },
            "features": {"reality", "smux"},
            "flows": {"xtls-rprx-vision"},
        },
        "stash": {
            "transports": {
                TRANSPORT_TCP,
                TRANSPORT_WS,
                TRANSPORT_GRPC,
                TRANSPORT_H2,
                TRANSPORT_HTTP,
                TRANSPORT_XHTTP,
            },
            "features": {"reality"},
            "flows": {
                "xtls-rprx-origin",
                "xtls-rprx-direct",
                "xtls-rprx-splice",
                "xtls-rprx-vision",
            },
        },
    }
    fields = (
        scalar_field("uuid", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("flow", emit_policy=EmitPolicy.TRUTHY),
        scalar_field(
            "packet-encoding", "packet_encoding", emit_policy=EmitPolicy.TRUTHY
        ),
        tls_group(),
        transport_group(),
        smux_group(),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, VlessNode):
            return []
        warnings: list[IssueDraft] = []
        if node.tls.sni_disabled:
            warnings.append(
                IssueDraft(
                    IssueSeverity.ERROR,
                    "This target cannot preserve the VLESS SNI disable setting",
                    "tls.sni_disabled",
                    code="conversion.unsupported-platform-field",
                )
            )
        warnings.extend(check_transport(node, proto_caps, platform, allow_mihomo_unknown=True))
        warnings.extend(
            check_allowed_option(
                node.flow, proto_caps, "flows",
                label="Flow", field="flow", platform=platform, plural="flows",
            )
        )
        warnings.extend(check_reality(node, proto_caps, platform))
        return warnings


CODEC = VlessCodec()
