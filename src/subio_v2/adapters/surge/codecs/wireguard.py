from __future__ import annotations

from subio_v2.adapters.surge.codecs._base import (
    SurgeUdpBehavior,
    _spec,
)
from subio_v2.core.nodes import (
    Node,
    Protocol,
    WireguardNode,
)
from subio_v2.core.results import IssueDraft, IssueSeverity


def check_wireguard(node: Node, constraints: dict) -> list[IssueDraft]:
    assert isinstance(node, WireguardNode)
    issues: list[IssueDraft] = []
    if isinstance(node.interface_ip, list):
        issues.append(IssueDraft(IssueSeverity.ERROR,
                           "Surge WireGuard self-ip must be a single address",
                           "interface_ip",
                           code="conversion.unsupported-platform-field"))
    if isinstance(node.interface_ipv6, list):
        issues.append(IssueDraft(IssueSeverity.ERROR,
                           "Surge WireGuard self-ip-v6 must be a single address",
                           "interface_ipv6",
                           code="conversion.unsupported-platform-field"))
    return issues


def emit_wireguard(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, WireguardNode)
    extension = node.source_extensions.get("surge", {})
    return ["wireguard", f"section-name={extension.get('section_name') or node.name}"]


CODECS = (
    _spec(
        "wireguard",
        protocol=Protocol.WIREGUARD,
        check=check_wireguard,
        udp=SurgeUdpBehavior.AUTOMATIC,
        emitter=emit_wireguard,
        consumed=("section-name",),
        supported_fields=(
            "private_key", "public_key", "preshared_key", "interface_ip", "interface_ipv6",
            "allowed_ips", "reserved", "mtu", "persistent_keepalive", "peers",
            "remote_dns_resolve", "dns_servers",
        ),
        dropped_warning_fields=("workers", "refresh_server_ip_interval"),
    ),
)
