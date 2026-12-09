"""Protocol specification model and shared native field classification."""

from collections.abc import Callable
from dataclasses import dataclass

from subio_v2.core.nodes import BaseNode, Node, Protocol
from subio_v2.core.validation import NodeValidationError

TERMINAL_NATIVE_COMMON_FIELDS = frozenset({
    "name", "type", "server", "port", "udp", "ip_version", "tfo", "mptcp",
    "dialer_proxy", "users", "interface_name", "routing_mark", "surge_options", "shadow_tls",
})
TERMINAL_NATIVE_COMMON_EXCLUDED_FIELDS = frozenset({
    "original_name", "extra", "source_extensions", "source_provider", "source_context",
})


@dataclass(frozen=True)
class ProtocolSpec:
    """One protocol's model, semantic validation and native/user policy."""

    protocol: Protocol
    node_class: type[BaseNode]
    requires_endpoint: bool = True
    required_fields: tuple[str, ...] = ()
    validator: Callable[[Node], list[NodeValidationError]] | None = None
    user_override_fields: frozenset[str] = frozenset()
    terminal_native_user_override_fields: frozenset[str] | None = None
    terminal_native_fields: frozenset[str] = frozenset()
    terminal_native_excluded_fields: frozenset[str] = frozenset()
    native_public: bool = True

    def __post_init__(self) -> None:
        if self.terminal_native_user_override_fields is None:
            default = (
                self.user_override_fields & (self.terminal_native_fields | {"server", "port"})
                if (self.native_public and self.requires_endpoint)
                else frozenset()
            )
            object.__setattr__(self, "terminal_native_user_override_fields", default)

    def validate(self, node: Node) -> list[NodeValidationError]:
        errors = [
            NodeValidationError(field, f"Required field '{field}' is missing")
            for field in self.required_fields
            if getattr(node, field) is None or getattr(node, field) == ""
        ]
        if self.validator is not None:
            errors.extend(self.validator(node))
        return errors
