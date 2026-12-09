"""Bind sing-box node contracts without changing document tag ownership."""

from subio_v2.adapters.checks import (
    foreign_surge_options,
    ignored_fields,
    network_features,
    unsupported_grpc_parameters,
)
from subio_v2.adapters.contracts import NodeTargetCodec, TargetAdapter
from subio_v2.adapters.singbox.codecs import SINGBOX_ENDPOINT_CODECS, SINGBOX_OUTBOUND_CODECS
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node


def make_target(policy) -> TargetAdapter:
    def precheck(node: Node):
        return unsupported_grpc_parameters(node, "sing-box")

    def common(node: Node):
        fields = foreign_surge_options(node)
        if node.users:
            fields.append("users")
        return ignored_fields(fields, "sing-box") + network_features(node, policy, "sing-box")

    def bind(codec, section):
        return NodeTargetCodec(
            codec.protocol, codec.check, lambda node, _: codec.encode(node),
            section=section, precheck=precheck, check_common=common,
        )

    return TargetAdapter(
        DialectContext("sing-box", "json"),
        {
            **{p: bind(c, "outbounds") for p, c in SINGBOX_OUTBOUND_CODECS.items()},
            **{p: bind(c, "endpoints") for p, c in SINGBOX_ENDPOINT_CODECS.items()},
        },
        "tests/fixtures/singbox: v1.14.3 provenance; docs/support_matrix.md: implemented codecs",
        precheck=precheck,
    )
