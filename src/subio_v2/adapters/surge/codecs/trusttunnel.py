from __future__ import annotations

from subio_v2.adapters.checks import TlsMode, UdpMode
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import bool_param, int_param, str_param, tls_param
from subio_v2.core.nodes import Node, Protocol, TrustTunnelNode
from subio_v2.core.results import IssueDraft, IssueSeverity


def _validate_raw_trusttunnel(values: dict[str, str], _keyword: str) -> None:
    if not values.get("username") or not values.get("password"):
        raise ValueError("username and password are required")
    if values.get("h3") == "true" and values.get("ws") == "true":
        raise ValueError("h3 and ws cannot be enabled together")
    if values.get("client-random-auth-key") and values.get("client-random-prefix"):
        raise ValueError("client-random-auth-key and client-random-prefix cannot be combined")
    if values.get("client-random-auth-key") and values.get("sni") == "off":
        raise ValueError("client-random-auth-key cannot be combined with sni=off")


def check_trusttunnel(node: Node, _proto_caps: dict) -> list[IssueDraft]:
    assert isinstance(node, TrustTunnelNode)
    issues: list[IssueDraft] = []
    if node.max_streams is not None and node.max_streams <= 0:
        issues.append(IssueDraft(
            IssueSeverity.ERROR, "Trust Tunnel max_streams must be a positive integer",
            "max_streams", code="conversion.invalid-value",
        ))
    if node.client_random_auth_key and node.tls.sni_disabled:
        issues.append(IssueDraft(
            IssueSeverity.ERROR, "Trust Tunnel client-random-auth-key requires SNI and cannot use sni=off",
            "tls.sni_disabled", code="conversion.unsupported-field-combination",
        ))
    return issues


CODECS = (
    _spec(
        "trust-tunnel",
        protocol=Protocol.TRUSTTUNNEL,
        check=check_trusttunnel,
        udp=SurgeUdpBehavior.UNSUPPORTED,
        parse_error_code="parse.protocol",
        raw_validator=_validate_raw_trusttunnel,
        params=(
            str_param("username", default="", emit_policy="always"),
            str_param("password", default="", emit_policy="always"),
            str_param("headers"),
            str_param("client-random-auth-key"),
            str_param("client-random-prefix"),
            int_param("max-streams", minimum=1, strict_parse_error=False),
            bool_param("h3", "quic"),
            bool_param("ws", "websocket"),
            tls_param(strip_single_alpn=True),
        ),
        supported_fields=(
            "username", "password", "headers", "client_random_auth_key", "client_random_prefix",
            "max_streams", "quic", "websocket",
        ),
        dropped_warning_fields=("health_check", "congestion_controller", "cwnd", "bbr_profile", "max_connections", "min_streams"),
        udp_mode=UdpMode.FALSE_ONLY,
        udp_error_code="conversion.unsupported-protocol-variant",
        tls_mode=TlsMode.REQUIRED,
    ),
)
