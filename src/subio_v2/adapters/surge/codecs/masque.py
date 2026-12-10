from __future__ import annotations

from subio_v2.adapters.checks import TlsMode
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import int_param, str_param, tls_param
from subio_v2.core.nodes import MasqueMode, Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity


def _validate_raw_masque(values: dict[str, str], _keyword: str) -> None:
    if values.get("port-hopping") and values.get("underlying-proxy"):
        raise ValueError("port-hopping cannot be combined with underlying-proxy")
    if bool(values.get("username")) != bool(values.get("password")):
        raise ValueError("MASQUE Basic authentication requires both username and password")


def check_masque(node: Node, _constraints) -> list[IssueDraft]:
    issues: list[IssueDraft] = []
    if node.hop_interval is not None and (type(node.hop_interval) is not int or node.hop_interval <= 0):
        issues.append(IssueDraft(
            IssueSeverity.ERROR, "MASQUE hop_interval must be a positive integer",
            "hop_interval", code="conversion.invalid-value",
        ))
    if node.dialer_proxy and node.ports:
        issues.append(IssueDraft(
            IssueSeverity.ERROR, "MASQUE port hopping cannot be combined with underlying-proxy",
            "ports", code="conversion.unsupported-field-combination",
        ))
    return issues


CODECS = (
    _spec(
        "masque",
        protocol=Protocol.MASQUE,
        check=check_masque,
        udp=SurgeUdpBehavior.AUTOMATIC,
        parse_error_code="parse.protocol",
        raw_validator=_validate_raw_masque,
        extra_kwargs=lambda _record: {"mode": MasqueMode.FORWARD_PROXY, "transport": "h3"},
        params=(
            str_param("username"),
            str_param("password"),
            str_param("port-hopping", "ports"),
            int_param("port-hopping-interval", "hop_interval", minimum=1, strict_parse_error=False),
            tls_param(strip_single_alpn=True),
        ),
        supported_fields=("username", "password", "ports", "hop_interval"),
        error_codes={
            "mode": "conversion.unsupported-protocol-variant",
            "transport": "conversion.unsupported-protocol-variant",
        },
        tls_mode=TlsMode.REQUIRED,
    ),
)
