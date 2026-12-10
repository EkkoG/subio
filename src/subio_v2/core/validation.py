from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol as TypingProtocol

from subio_v2.core.nodes import (
    GENERIC_IP_VERSION_VALUES,
    Node,
    RejectMode,
    RejectNode,
)


@dataclass(frozen=True)
class NodeValidationError:
    field: str
    message: str


class ProtocolDefinitionLike(TypingProtocol):
    node_class: type[Node]
    requires_endpoint: bool

    def validate(self, node: Node) -> list[NodeValidationError]: ...


def is_valid_port(value: object) -> bool:
    return type(value) is int and 1 <= value <= 65535


def validate_node(
    node: Node,
    *,
    definition: ProtocolDefinitionLike | None = None,
) -> list[NodeValidationError]:
    """Validate generic node structure plus explicitly supplied protocol semantics."""
    errors: list[NodeValidationError] = []
    if not isinstance(node.name, str) or not node.name.strip():
        errors.append(NodeValidationError("name", "Node name is required"))
    if isinstance(node, RejectNode) and not isinstance(node.mode, RejectMode):
        errors.append(NodeValidationError("mode", "Reject mode is invalid"))
    if node.ip_version is not None and (
        not isinstance(node.ip_version, str) or node.ip_version not in GENERIC_IP_VERSION_VALUES
    ):
        errors.append(NodeValidationError(
            "ip_version",
            "IP version must be one of dual, ipv4, ipv6, ipv4-prefer, ipv6-prefer",
        ))
    if definition is not None:
        if not isinstance(node, definition.node_class):
            errors.append(NodeValidationError(
                "type",
                f"Expected {definition.node_class.__name__}, got {type(node).__name__}",
            ))
            return errors
        if definition.requires_endpoint:
            if not node.server:
                errors.append(NodeValidationError("server", "Server is required"))
            if not is_valid_port(node.port):
                errors.append(NodeValidationError("port", f"Port must be between 1 and 65535, got {node.port!r}"))
        errors.extend(definition.validate(node))
    return errors
