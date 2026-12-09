from __future__ import annotations

from typing import Any, Dict

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group
from subio_v2.core.nodes import Node, Protocol, TailscaleNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_SURGE_ONLY_FIELDS = (
    "derp_only", "auto_add_magic_dns_rule", "idle_keepalive", "prefer_ipv6", "dns_servers", "mtu",
)
_STASH_UNSUPPORTED_FIELDS = (
    "state_dir", "accept_routes", "exit_node_allow_lan_access",
    *_SURGE_ONLY_FIELDS, "routing_mark",
)


class TailscaleCodec(StructuredClashProtocolCodec):
    protocol = Protocol.TAILSCALE
    clash_dialects = frozenset({"mihomo", "stash"})
    has_endpoint = False
    default_udp = False
    stash_lossless_defaults = {
        "udp": False, "accept-routes": False, "exit-node-allow-lan-access": False,
    }
    stash_dialect_fields = stash_fields(
        "name", "type", "auth-key", "hostname", "control-url", "ephemeral", "exit-node",
        endpoint=False,
    )
    fields = (
        scalar_field("hostname"),
        scalar_field("auth-key"),
        scalar_field("control-url"),
        scalar_field("state-dir"),
        scalar_field("ephemeral", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("accept-routes", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("exit-node"),
        scalar_field("exit-node-allow-lan-access", default=False, emit_policy=EmitPolicy.ALWAYS),
        smux_group(),
    )

    def after_emit(self, out: Dict[str, Any], node: Node) -> None:
        if isinstance(node, TailscaleNode) and node.exit_node == "none":
            out.pop("exit-node", None)

    def after_parse(self, node: Node, data: Dict[str, Any]) -> Node:
        if (
            isinstance(node, TailscaleNode)
            and node.source_context is not None
            and node.source_context.dialect == "stash"
            and "exit-node" not in data
        ):
            node.exit_node_auto_fallback = True
        return node

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, TailscaleNode):
            return []
        warnings: list[IssueDraft] = []
        label = "Stash" if platform == "stash" else "Mihomo"
        if node.interactive_login:
            warnings.append(IssueDraft(
                IssueSeverity.ERROR,
                f"Surge interactive-login references local identity state and cannot be converted to {label}",
                "interactive_login",
                code="conversion.unsupported-auth-profile",
            ))
        if platform == "mihomo":
            if node.exit_node_auto_fallback:
                warnings.append(IssueDraft(
                    IssueSeverity.ERROR,
                    "Stash automatic exit-node fallback cannot be represented by Mihomo",
                    "exit_node_auto_fallback",
                    code="conversion.unsupported-protocol-variant",
                ))
            if node.exit_node == "auto":
                warnings.append(IssueDraft(
                    IssueSeverity.ERROR,
                    "Surge exit-node 'auto' only selects an unambiguous candidate and cannot be represented by Mihomo auto:any",
                    "exit_node",
                    code="conversion.unsupported-protocol-variant",
                ))
            unconsumed = [(field, getattr(node, field)) for field in _SURGE_ONLY_FIELDS]
            msg_template = "Tailscale field '{field}' is Surge-only"
        else:
            if node.exit_node in {"auto", "auto:any", "none"}:
                warnings.append(IssueDraft(
                    IssueSeverity.ERROR,
                    f"Tailscale exit-node selector '{node.exit_node}' has no equivalent Stash selection semantics",
                    "exit_node",
                    code="conversion.unsupported-protocol-variant",
                ))
            elif node.exit_node is None and not node.exit_node_auto_fallback:
                warnings.append(IssueDraft(
                    IssueSeverity.ERROR,
                    "Omitting exit-node enables automatic selection in Stash, which differs from the source node",
                    "exit_node_auto_fallback",
                    code="conversion.unsupported-protocol-variant",
                ))
            unconsumed = [
                *((field, getattr(node, field)) for field in _STASH_UNSUPPORTED_FIELDS),
                ("smux", node.smux.enabled),
            ]
            msg_template = "Tailscale field '{field}' is not supported by Stash"
        for field, value in unconsumed:
            if (field == "auto_add_magic_dns_rule" and value is not None) or (value is not None and value is not False):
                warnings.append(IssueDraft(
                    IssueSeverity.WARNING,
                    msg_template.format(field=field),
                    field,
                    code="conversion.unconsumed-source-field",
                ))
        return warnings


CODEC = TailscaleCodec()
