"""Clash-family contracts own validation and final dialect encoding."""

import subio_v2.adapters.clash_family.codecs as clash_registry
from subio_v2.adapters.checks import (
    network_features,
    project_node_fields,
    unsupported_grpc_parameters,
)
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.dialect import post_descriptor_emit
from subio_v2.adapters.clash_family.stash import post_stash_emit
from subio_v2.adapters.contracts import NodeTargetCodec, TargetAdapter
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


def make_target(target: str, policy) -> TargetAdapter:
    context = DialectContext(target, "yaml")

    def bind(protocol_codec):
        constraints = protocol_codec.constraints_for_target(target)
        projection = (
            protocol_codec.projection_for_target(target)
            if isinstance(protocol_codec, StructuredClashProtocolCodec)
            else None
        )

        def finalize(output, node: Node):
            output, dropped = post_descriptor_emit(
                output,
                node,
                context,
                policy,
                constraints,
            )
            if target == "stash":
                output, stash_dropped = post_stash_emit(output, node)
                dropped = tuple(sorted({*dropped, *stash_dropped}))
            return output, dropped

        def encode(node: Node, _):
            return finalize(protocol_codec.emit_clash(node, context), node)

        def common(node: Node) -> list[IssueDraft]:
            issues = (
                project_node_fields(node, projection, target)
                if projection is not None
                else []
            ) + network_features(node, policy, target)
            if target == "stash" and node.dialer_proxy and node.interface_name:
                issues.append(
                    IssueDraft(
                        IssueSeverity.ERROR,
                        "Stash dialer-proxy cannot be combined with interface-name",
                        "dialer_proxy",
                        code="conversion.unsupported-field-combination",
                    )
                )
            return issues

        return NodeTargetCodec(
            protocol_codec.protocol,
            protocol_codec.checker_for_target(target),
            encode,
            constraints,
            precheck=lambda node: unsupported_grpc_parameters(node, target),
            check_common=common,
        )

    return TargetAdapter(
        context,
        {
            protocol: bind(codec)
            for protocol, codec in clash_registry.protocol_codecs_for(target).items()
        },
        "tests/fixtures/mihomo/schema/README.md: 304a668; docs/support_matrix.md: implemented Clash/Stash contracts",
        NodeTargetCodec(
            Protocol.SOURCE_PASSTHROUGH,
            lambda _: [],
            lambda node, emitter: (emitter._emit_source_passthrough(node), ()),
            precheck=lambda node: unsupported_grpc_parameters(node, target),
        ),
        precheck=lambda node: unsupported_grpc_parameters(node, target),
    )
