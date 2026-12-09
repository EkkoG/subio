from __future__ import annotations

import copy

import subio_v2.protocols as protocol_registry
from subio_v2.core.nodes import Node, SSHNode, SourcePassthroughNode
from subio_v2.core.validation import is_valid_port

_OPAQUE_USER_OVERRIDE_FIELDS = frozenset({"server", "port"})


def user_override_fields(node: Node) -> frozenset[str]:
    if (definition := protocol_registry.get_definition(node.type)) is not None:
        return definition.user_override_fields
    return _OPAQUE_USER_OVERRIDE_FIELDS if isinstance(node, SourcePassthroughNode) else frozenset()


def clone_node_for_user(node: Node, username: str) -> Node | None:
    if not node.users or username not in node.users:
        return None
    new_node = copy.deepcopy(node)
    user_overrides = new_node.users[username]
    if not isinstance(user_overrides, dict):
        raise ValueError(f"Overrides for user '{username}' must be an object")  # noqa: TRY004

    allowed_fields = user_override_fields(node)
    for key, value in user_overrides.items():
        if not isinstance(key, str):
            raise ValueError(f"Override field names for user '{username}' must be strings")
        normalized_key = key.replace("-", "_")
        if normalized_key not in allowed_fields or not hasattr(new_node, normalized_key):
            raise ValueError(f"User '{username}' cannot override node field '{key}'")
        if normalized_key == "port" and not is_valid_port(value):
            raise ValueError(f"Invalid port override for user '{username}'")
        setattr(new_node, normalized_key, value)
        if isinstance(new_node, SSHNode) and normalized_key == "private_key":
            new_node.keystore_id = None
    new_node.users = None
    return new_node


def get_nodes_for_user(nodes: list[Node], username: str) -> list[Node]:
    result: list[Node] = []
    for node in nodes:
        if node.users:
            if (user_node := clone_node_for_user(node, username)) is not None:
                result.append(user_node)
        else:
            result.append(copy.deepcopy(node))
    return result
