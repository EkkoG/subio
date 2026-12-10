from __future__ import annotations

from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.core.nodes import Node, Protocol, TailscaleNode
from subio_v2.core.results import IssueDraft, IssueSeverity


def check_tailscale(node: Node, _proto_caps: dict) -> list[IssueDraft]:
    assert isinstance(node, TailscaleNode)
    warnings: list[IssueDraft] = []
    if node.mtu is not None and (type(node.mtu) is not int or not 576 <= node.mtu <= 1420):
        warnings.append(IssueDraft(IssueSeverity.ERROR, "Tailscale mtu must be an integer from 576 to 1420", "mtu", code="conversion.invalid-value"))
    interactive_ref = bool(node.source_extensions.get("surge", {}).get("interactive_state_reference"))
    if not node.auth_key and not (node.interactive_login and interactive_ref):
        warnings.append(IssueDraft(
            IssueSeverity.ERROR,
            "Surge Tailscale output requires an auth-key or an existing Surge interactive-login state reference",
            "auth_key",
        ))
    if node.exit_node == "auto:any":
        warnings.append(IssueDraft(
            IssueSeverity.ERROR,
            "Mihomo exit-node 'auto:any' has no equivalent Surge selection semantics",
            "exit_node", code="conversion.unsupported-protocol-variant",
        ))
    return warnings


def emit_tailscale(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, TailscaleNode)
    return ["tailscale", f"section-name={node.source_extensions.get('surge', {}).get('section_name') or node.name}"]


CODECS = (
    _spec(
        "tailscale", protocol=Protocol.TAILSCALE, check=check_tailscale,
        udp=SurgeUdpBehavior.AUTOMATIC, emitter=emit_tailscale, consumed=("section-name",),
        supported_fields=(
            "hostname", "auth_key", "interactive_login", "control_url", "exit_node",
            "derp_only", "auto_add_magic_dns_rule", "idle_keepalive", "prefer_ipv6", "dns_servers", "mtu",
        ),
        dropped_warning_fields=("state_dir", "ephemeral", "accept_routes", "exit_node_allow_lan_access"),
        error_codes={"exit_node_auto_fallback": "conversion.unsupported-protocol-variant"},
    ),
)
