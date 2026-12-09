from __future__ import annotations

from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.core.nodes import Node, Protocol, TailscaleNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_MIHOMO_ONLY_FIELDS = ("state_dir", "ephemeral", "accept_routes", "exit_node_allow_lan_access")


def check_tailscale(node: Node, _proto_caps: dict) -> list[IssueDraft]:
    if not isinstance(node, TailscaleNode):
        return []
    warnings: list[IssueDraft] = []
    if node.mtu is not None and (type(node.mtu) is not int or not 576 <= node.mtu <= 1420):
        warnings.append(IssueDraft(IssueSeverity.ERROR, "Tailscale mtu must be an integer from 576 to 1420", "mtu", code="conversion.invalid-value"))
    if node.exit_node_auto_fallback:
        warnings.append(IssueDraft(
            IssueSeverity.ERROR,
            "Stash automatic exit-node fallback has no equivalent Surge selection semantics",
            "exit_node_auto_fallback", code="conversion.unsupported-protocol-variant",
        ))
    interactive_ref = bool(node.source_extensions.get("surge", {}).get("interactive_state_reference"))
    if not node.auth_key and not (node.interactive_login and interactive_ref):
        warnings.append(IssueDraft(
            IssueSeverity.ERROR,
            "Surge Tailscale output requires an auth-key or an existing Surge interactive-login state reference",
            "auth_key",
        ))
    if node.interface_name:
        warnings.append(IssueDraft(IssueSeverity.ERROR, "Surge Tailscale does not support interface binding", "interface_name"))
    if node.exit_node == "auto:any":
        warnings.append(IssueDraft(
            IssueSeverity.ERROR,
            "Mihomo exit-node 'auto:any' has no equivalent Surge selection semantics",
            "exit_node", code="conversion.unsupported-protocol-variant",
        ))
    warnings.extend(
        IssueDraft(IssueSeverity.WARNING, f"Tailscale field '{f}' is Mihomo-only", f, code="conversion.unconsumed-source-field")
        for f in _MIHOMO_ONLY_FIELDS
        if getattr(node, f)
    )
    return warnings


def emit_tailscale(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, TailscaleNode)
    return ["tailscale", f"section-name={node.source_extensions.get('surge', {}).get('section_name') or node.name}"]


CODECS = (
    _spec(
        "tailscale", protocol=Protocol.TAILSCALE, check=check_tailscale,
        udp=SurgeUdpBehavior.AUTOMATIC, emitter=emit_tailscale, consumed=("section-name",),
    ),
)
