from __future__ import annotations

from typing import Any, Dict

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group
from subio_v2.core.nodes import Node, Protocol, TailscaleNode
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.protocols.validators import TAILSCALE_NONPORTABLE_EXIT_NODES

_SURGE_ONLY_FIELDS = frozenset({
    "derp_only", "auto_add_magic_dns_rule", "idle_keepalive", "prefer_ipv6", "dns_servers", "mtu",
})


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
        "dialer-proxy",
        endpoint=False,
    )
    extra_supported_fields = {"stash": frozenset({"exit_node_auto_fallback"})}
    dropped_warning_fields = {
        "mihomo": _SURGE_ONLY_FIELDS,
        "stash": _SURGE_ONLY_FIELDS | frozenset({"state_dir", "accept_routes", "exit_node_allow_lan_access", "routing_mark"}),
    }
    error_codes = {
        "interactive_login": "conversion.unsupported-auth-profile",
        "exit_node_auto_fallback": "conversion.unsupported-protocol-variant",
    }
    stash_warn_smux = True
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
        assert isinstance(node, TailscaleNode)
        if platform == "mihomo":
            if node.exit_node == "auto":
                return [IssueDraft(
                    IssueSeverity.ERROR,
                    "Surge exit-node 'auto' only selects an unambiguous candidate and cannot be represented by Mihomo auto:any",
                    "exit_node",
                    code="conversion.unsupported-protocol-variant",
                )]
            return []
        if node.exit_node in TAILSCALE_NONPORTABLE_EXIT_NODES:
            return [IssueDraft(
                IssueSeverity.ERROR,
                f"Tailscale exit-node selector '{node.exit_node}' has no equivalent Stash selection semantics",
                "exit_node",
                code="conversion.unsupported-protocol-variant",
            )]
        if node.exit_node is None and not node.exit_node_auto_fallback:
            return [IssueDraft(
                IssueSeverity.ERROR,
                "Omitting exit-node enables automatic selection in Stash, which differs from the source node",
                "exit_node_auto_fallback",
                code="conversion.unsupported-protocol-variant",
            )]
        return []


CODEC = TailscaleCodec()
