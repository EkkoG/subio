"""Link target contracts; URI limitations belong with link encoding."""

from subio_v2.adapters.checks import (
    grpc_parameters,
    network_features,
    project_node_fields,
    unsupported_grpc_parameters,
)
from subio_v2.adapters.contracts import NodeTargetCodec, TargetAdapter
from subio_v2.adapters.links.codecs import all_codecs
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


def _check_link_headers(node: Node) -> list[IssueDraft]:
    transport = getattr(node, "transport", None)
    headers = getattr(transport, "headers", None)
    if headers and (
        transport.network_value not in {"ws", "http"}
        or set(headers) != {"Host"}
        or not isinstance(headers["Host"], str)
    ):
        return [IssueDraft(
            IssueSeverity.ERROR,
            "Links can only preserve a single string Host header for WS/HTTP transport",
            "transport.headers",
            code="conversion.unsupported-platform-field",
        )]
    return []


def make_target(target: str, policy) -> TargetAdapter:
    def bind(codec):
        constraints = codec.target_constraints.get(target, {})
        projection = codec.projection
        grpc_check = (
            grpc_parameters
            if codec.protocol == Protocol.VLESS
            else lambda node: unsupported_grpc_parameters(node, target)
        )

        def check(node: Node) -> list[IssueDraft]:
            return codec.check(node, constraints, target)

        def common(node: Node) -> list[IssueDraft]:
            return (
                project_node_fields(node, projection, target)
                + _check_link_headers(node)
                + network_features(node, policy, target)
            )

        return NodeTargetCodec(
            codec.protocol,
            check,
            lambda node, _: codec.build(node),
            constraints,
            precheck=grpc_check,
            check_common=common,
        )

    return TargetAdapter(
        DialectContext(target, "text"),
        {
            codec.protocol: bind(codec)
            for codec in all_codecs()
            if target in codec.targets
        },
        "docs/support_matrix.md#13-surge-vless: implemented share-link contracts",
    )
