from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from subio_v2.adapters.checks import FieldProjection, TlsMode, UdpMode
from subio_v2.core.nodes import Node, Protocol
from subio_v2.core.results import IssueDraft

DEFAULT_SURGE_TARGET = "latest"
_SURGE_BASE_FIELDS = frozenset({"server", "port", "ip_version", "interface_name", "surge_options", "shadow_tls"})
SURGE_TLS_FIELDS = frozenset({
    "server_name", "alpn", "skip_cert_verify", "sni_disabled",
    "verify_name", "certificate_sha256", "client_cert_ref",
})
_SURGE_IGNORED_FIELDS = frozenset({"routing_mark", "users"})


class SurgePolicyKind(StrEnum):
    NODE = "node"
    DOCUMENT = "document"


class SurgeUdpBehavior(StrEnum):
    EXPLICIT = "explicit"
    AUTOMATIC = "automatic"
    VERSIONED = "versioned"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class SurgeCodecSpec:
    keyword: str
    check: Callable[[Node, Mapping[str, Any]], list[IssueDraft]]
    protocol: Protocol | None
    policy_kind: SurgePolicyKind
    udp_behavior: SurgeUdpBehavior
    precheck: Callable[[Node], list[IssueDraft]] = lambda node: []
    consumed_parameters: frozenset[str] = frozenset()
    emitted_parameters: frozenset[str] = frozenset()
    normalized_parameters: tuple[tuple[str, str], ...] = ()
    multi_value_parameters: frozenset[str] = frozenset()
    target_constraints: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
    parser: Callable[[Any], Any] | None = None
    emitter: Callable[[Any, dict[int, str]], list[str]] | None = None
    supported_fields: frozenset[str] = frozenset()
    dropped_warning_fields: frozenset[str] = frozenset()
    equivalent_defaults: Mapping[str, frozenset[Any]] = field(default_factory=lambda: MappingProxyType({}))
    error_codes: Mapping[str, str] = field(default_factory=lambda: MappingProxyType({}))
    udp_mode: UdpMode | None = None
    udp_error_code: str = "conversion.unsupported-platform-field"
    tls_mode: TlsMode = TlsMode.NONE
    supported_tls_fields: frozenset[str] = frozenset()
    warn_tls_fields: frozenset[str] = frozenset()
    supports_transport: bool = False
    supported_transport_fields: frozenset[str] = frozenset()

    @property
    def parameter_path_sources(self) -> frozenset[str]:
        return self.emitted_parameters | frozenset(src for src, _ in self.normalized_parameters)

    def projection_for(self, node: Node) -> FieldProjection:
        if self.udp_mode is not None:
            udp_mode = self.udp_mode
        elif self.udp_behavior == SurgeUdpBehavior.AUTOMATIC:
            udp_mode = UdpMode.TRUE_ONLY
        elif self.udp_behavior == SurgeUdpBehavior.VERSIONED and ((getattr(node, "version", None) or 1) >= 3):
            udp_mode = UdpMode.TRUE_ONLY
        else:
            udp_mode = UdpMode.BOTH
        return FieldProjection(
            supported_fields=_SURGE_BASE_FIELDS | self.supported_fields,
            dropped_warning_fields=self.dropped_warning_fields,
            grouped_ignored_fields=_SURGE_IGNORED_FIELDS,
            equivalent_defaults={"obfs_uri": frozenset({None, ""}), **self.equivalent_defaults},
            error_codes=self.error_codes,
            udp_mode=udp_mode,
            udp_error_code=self.udp_error_code,
            tls_mode=self.tls_mode,
            supported_tls_fields=self.supported_tls_fields if self.tls_mode != TlsMode.NONE else frozenset(),
            warn_tls_fields=self.warn_tls_fields,
            supports_transport=self.supports_transport,
            supported_transport_fields=self.supported_transport_fields,
        )


def _spec(
    keyword: str,
    *,
    protocol: Protocol | None,
    check: Callable[[Node, Mapping[str, Any]], list[IssueDraft]] = lambda node, constraints: [],
    precheck: Callable[[Node], list[IssueDraft]] = lambda node: [],
    kind: SurgePolicyKind = SurgePolicyKind.NODE,
    udp: SurgeUdpBehavior,
    consumed: tuple[str, ...] = (),
    emitted: tuple[str, ...] | None = None,
    normalized: tuple[tuple[str, str], ...] = (),
    multi: tuple[str, ...] = (),
    constraints: Mapping[str, Any] | None = None,
    parser: Callable[[Any], Any] | None = None,
    emitter: Callable[[Any, dict[int, str]], list[str]] | None = None,
    supported_fields: tuple[str, ...] = (),
    dropped_warning_fields: tuple[str, ...] = (),
    equivalent_defaults: Mapping[str, frozenset[Any]] | None = None,
    error_codes: Mapping[str, str] | None = None,
    udp_mode: UdpMode | None = None,
    udp_error_code: str = "conversion.unsupported-platform-field",
    tls_mode: TlsMode = TlsMode.NONE,
    extra_tls_fields: tuple[str, ...] = (),
    warn_tls_fields: tuple[str, ...] = (),
    supports_transport: bool = False,
    supported_transport_fields: tuple[str, ...] = (),
) -> SurgeCodecSpec:
    return SurgeCodecSpec(
        keyword=keyword, check=check, precheck=precheck, protocol=protocol, policy_kind=kind,
        udp_behavior=udp, consumed_parameters=frozenset(consumed),
        emitted_parameters=frozenset(consumed if emitted is None else emitted),
        normalized_parameters=normalized, multi_value_parameters=frozenset(multi),
        target_constraints=MappingProxyType(dict(constraints or {})), parser=parser, emitter=emitter,
        supported_fields=frozenset(supported_fields),
        dropped_warning_fields=frozenset(dropped_warning_fields),
        equivalent_defaults=MappingProxyType(dict(equivalent_defaults or {})),
        error_codes=MappingProxyType(dict(error_codes or {})),
        udp_mode=udp_mode,
        udp_error_code=udp_error_code,
        tls_mode=tls_mode,
        supported_tls_fields=(SURGE_TLS_FIELDS | frozenset(extra_tls_fields)) if tls_mode != TlsMode.NONE else frozenset(),
        warn_tls_fields=frozenset(warn_tls_fields),
        supports_transport=supports_transport,
        supported_transport_fields=frozenset(supported_transport_fields),
    )


SURGE_COMMON_PARAMETERS = frozenset({
    "interface", "allow-other-interface", "dns-follow-interface", "no-error-alert",
    "ip-version", "hybrid", "tfo", "tos", "ecn", "block-quic", "test-url", "test-timeout",
    "test-udp", "underlying-proxy", "skip-cert-verify", "sni", "server-cert-verify-name",
    "server-cert-fingerprint-sha256", "alpn", "client-cert", "shadow-tls-password",
    "shadow-tls-sni", "shadow-tls-version",
})
SURGE_COMMON_PARAMETER_PATHS = SURGE_COMMON_PARAMETERS
