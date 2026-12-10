"""Surge contracts bind validation to the actual policy emitter."""

from subio_v2.adapters.checks import (
    network_features,
    project_node_fields,
    unsupported_grpc_parameters,
)
from subio_v2.adapters.contracts import NodeTargetCodec, TargetAdapter
from subio_v2.adapters.surge.codecs import SURGE_PROTOCOL_CODECS
from subio_v2.adapters.surge.validation import (
    SURGE_RESERVED_POLICY_NAMES,
    validate_surge_common,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


def make_target(policy) -> TargetAdapter:
    def bind(codec):
        def precheck(node):
            issues = validate_surge_common(node) + check_policy_name(node)
            if codec.protocol != Protocol.VLESS:
                issues.extend(unsupported_grpc_parameters(node, "surge"))
            return issues + codec.precheck(node)

        def check(node):
            return codec.check(node, codec.target_constraints)

        def common(node: Node) -> list[IssueDraft]:
            return project_node_fields(node, codec.projection_for(node), "surge") + network_features(
                node, policy, "surge"
            )

        return NodeTargetCodec(
            codec.protocol,
            check,
            lambda node, context: context._encode_protocol(node, codec.emitter),
            codec.target_constraints,
            precheck=precheck,
            check_common=common,
        )

    return TargetAdapter(
        DialectContext("surge", "text"),
        {protocol: bind(codec) for protocol, codec in SURGE_PROTOCOL_CODECS.items()},
        "tests/fixtures/surge/official/README.md; docs/support_matrix.md#13-surge-vless",
        precheck=lambda node: validate_surge_common(node) + check_policy_name(node),
    )


def check_policy_name(node: Node) -> list[IssueDraft]:
    if isinstance(node.name, str) and node.name.upper() in SURGE_RESERVED_POLICY_NAMES:
        return [
            IssueDraft(
                IssueSeverity.ERROR,
                f"Surge built-in policy name '{node.name}' cannot be used for a node",
                "name",
                code="conversion.reserved-policy-name",
            )
        ]
    return []
