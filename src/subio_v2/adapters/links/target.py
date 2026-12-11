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
    if not headers:
        return []
    net = transport.network_value
    if net == "xhttp":
        if all(isinstance(k, str) and k and isinstance(v, str) for k, v in headers.items()):
            return []
    elif (
        net in {"ws", "http", "httpupgrade"}
        and set(headers) == {"Host"}
        and isinstance(headers["Host"], str)
    ):
        return []
    return [IssueDraft(
        IssueSeverity.ERROR,
        "Links can only preserve a single string Host header for WS/HTTP/HTTPUpgrade transport",
        "transport.headers",
        code="conversion.unsupported-platform-field",
    )]


def make_target(target: str, policy) -> TargetAdapter:
    def bind(codec):
        constraints = codec.target_constraints.get(target, {})
        projection = codec.projection_for_target(target)
        supports_grpc_extra = (
            codec.protocol == Protocol.VLESS
            or (codec.protocol == Protocol.TROJAN and target == "v2rayn")
        )
        grpc_check = (
            grpc_parameters
            if supports_grpc_extra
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
            lambda node, _: codec.build_for_target(node, target),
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
        "docs/support_matrix.md#12-输出协议: implemented share-link contracts",
    )
