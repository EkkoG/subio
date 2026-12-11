from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from subio_v2.adapters.checks import FieldProjection, TlsMode, UdpMode
from subio_v2.adapters.surge.codecs._fields import (
    EndpointMode,
    SurgeParamSpec,
    SurgeParseError,
    SurgeSectionCodec,
    apply_common_surge_options,
    server_str,
)
from subio_v2.adapters.surge.resources import SurgeNamedSection
from subio_v2.adapters.surge.syntax import SurgeParameter, SurgeProxyRecord
from subio_v2.adapters.surge.validation import SURGE_TCP_TLS_PROTOCOLS, _strict_bool
from subio_v2.core.nodes import BaseNode, Node, Protocol
from subio_v2.core.results import IssueDraft
from subio_v2.core.validation import is_valid_port
from subio_v2.protocols import get_definition

DEFAULT_SURGE_TARGET = "latest"
_SURGE_BASE_FIELDS = frozenset({"server", "port", "ip_version", "interface_name", "surge_options", "shadow_tls"})
SURGE_TLS_FIELDS = frozenset({
    "server_name", "alpn", "skip_cert_verify", "sni_disabled",
    "verify_name", "certificate_sha256", "client_cert_ref", "ech_opts",
})
_SURGE_IGNORED_FIELDS = frozenset({"routing_mark", "users"})


class SurgeUdpBehavior(StrEnum):
    EXPLICIT = "explicit"
    AUTOMATIC = "automatic"
    VERSIONED = "versioned"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class SurgeCodecSpec:
    keyword: str
    protocol: Protocol
    udp_behavior: SurgeUdpBehavior
    endpoint: EndpointMode = EndpointMode.HOST_PORT
    parse_error_code: str = "parse.line"
    params: tuple[SurgeParamSpec, ...] = ()
    section_codec: SurgeSectionCodec | None = None
    resolve_keyword: Callable[[Node], str] | None = None
    extra_kwargs: Callable[[SurgeProxyRecord], dict[str, Any]] | None = None
    raw_validator: Callable[[dict[str, str], str], None] | None = None
    resolve_udp: Callable[[str, dict[str, str], dict[str, Any]], bool] | None = None
    run_target_check_on_parse: bool = False
    check: Callable[[Node, Mapping[str, Any]], list[IssueDraft]] = lambda _node, _constraints: []
    precheck: Callable[[Node], list[IssueDraft]] = lambda _node: []
    target_constraints: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}))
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
    def node_class(self) -> type[BaseNode]:
        definition = get_definition(self.protocol)
        assert definition is not None
        return definition.node_class

    @property
    def consumed_parameters(self) -> frozenset[str]:
        extra = frozenset({"udp-relay"}) if self.udp_behavior == SurgeUdpBehavior.EXPLICIT else frozenset()
        sec = frozenset({"section-name"}) if self.endpoint == EndpointMode.SECTION else frozenset()
        return extra | sec | frozenset().union(*(p.consumed_keys for p in self.params))

    @property
    def multi_value_parameters(self) -> frozenset[str]:
        return frozenset().union(*(p.multi_value_keys for p in self.params))

    def _wrap_parse_error(self, exc: ValueError, keyword: str) -> SurgeParseError:
        if isinstance(exc, SurgeParseError):
            return exc
        if self.parse_error_code == "parse.protocol":
            return SurgeParseError(f"Failed to parse Surge {keyword} node: {exc}", code="parse.protocol", raw_message=True)
        return SurgeParseError(str(exc))

    def _parse_endpoint(self, record: SurgeProxyRecord, keyword: str) -> tuple[str | None, int | None]:
        if self.endpoint == EndpointMode.NO_POSITIONAL:
            if record.positional:
                raise SurgeParseError(
                    f"Failed to parse Surge alias: Surge {keyword} does not accept positional arguments",
                    code="parse.line", raw_message=True,
                )
            return None, None
        try:
            if len(record.positional) < 2:
                raise ValueError("host and port are required")
            server, port = record.positional[0], int(record.positional[1])
            if not server or not is_valid_port(port):
                raise ValueError("host or port is invalid")
            return server, port
        except ValueError as exc:
            if self.parse_error_code == "parse.protocol":
                raise SurgeParseError(
                    f"Failed to parse Surge {keyword} node: {exc}", code="parse.protocol", raw_message=True
                ) from exc
            raise SurgeParseError("Failed to parse Surge proxy line", code="parse.line", raw_message=True) from exc

    def parse_node(
        self, record: SurgeProxyRecord, named_sections: dict[tuple[str, str], SurgeNamedSection]
    ) -> Node:
        keyword = record.type.lower()
        values = record.parameters.last_values
        if "udp-relay" in values:
            try:
                _strict_bool(values["udp-relay"], "udp-relay")
            except ValueError as exc:
                raise SurgeParseError(str(exc)) from exc
        if self.raw_validator is not None:
            try:
                self.raw_validator(values, keyword)
            except ValueError as exc:
                raise self._wrap_parse_error(exc, keyword) from exc

        if self.endpoint == EndpointMode.SECTION:
            assert self.section_codec is not None
            try:
                node = self.section_codec.parse_node(record, named_sections)
            except SurgeParseError:
                raise
            except ValueError as exc:
                raise SurgeParseError(
                    f"Failed to parse Surge {self.section_codec.default_header} resource: {exc}",
                    code="parse.resource", raw_message=True,
                ) from exc
            return apply_common_surge_options(node, record, self.consumed_parameters, self.multi_value_parameters)

        server, port = self._parse_endpoint(record, keyword)
        kwargs: dict[str, Any] = {}
        try:
            for param in self.params:
                kwargs.update(param.parse_kwargs(record, values))
            if self.extra_kwargs is not None:
                kwargs.update(self.extra_kwargs(record))
        except ValueError as exc:
            raise self._wrap_parse_error(exc, keyword) from exc

        udp = (
            self.resolve_udp(keyword, values, kwargs)
            if self.resolve_udp is not None
            else (values.get("udp-relay") == "true" if self.udp_behavior == SurgeUdpBehavior.EXPLICIT
                  else self.udp_behavior == SurgeUdpBehavior.AUTOMATIC)
        )
        node = self.node_class(name=record.name, type=self.protocol, server=server, port=port, udp=udp, **kwargs)
        return apply_common_surge_options(node, record, self.consumed_parameters, self.multi_value_parameters)

    def emit_parts(self, node: Node, keystore_map: dict[int, str]) -> tuple[str, tuple[str, ...], list[SurgeParameter]]:
        proxy_type = self.resolve_keyword(node) if self.resolve_keyword is not None else self.keyword
        if self.endpoint == EndpointMode.SECTION:
            section_name = node.source_extensions.get("surge", {}).get("section_name") or node.name
            return proxy_type, (), [SurgeParameter("section-name", section_name)]
        positional = (server_str(node), str(node.port)) if self.endpoint == EndpointMode.HOST_PORT else ()
        return proxy_type, positional, [p for spec in self.params for p in spec.emit_params(node, keystore_map)]

    def projection_for(self, node: Node) -> FieldProjection:
        if self.udp_mode is not None:
            udp_mode = self.udp_mode
        elif self.udp_behavior == SurgeUdpBehavior.AUTOMATIC or (
            self.udp_behavior == SurgeUdpBehavior.VERSIONED and ((getattr(node, "version", None) or 1) >= 3)
        ):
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
    protocol: Protocol,
    udp: SurgeUdpBehavior,
    constraints: Mapping[str, Any] | None = None,
    supported_fields: Iterable[str] = (),
    dropped_warning_fields: Iterable[str] = (),
    equivalent_defaults: Mapping[str, frozenset[Any]] | None = None,
    error_codes: Mapping[str, str] | None = None,
    tls_mode: TlsMode = TlsMode.NONE,
    extra_tls_fields: Iterable[str] = (),
    warn_tls_fields: Iterable[str] = (),
    supported_transport_fields: Iterable[str] = (),
    **kwargs: Any,
) -> SurgeCodecSpec:
    tcp_tls = frozenset({"client_fingerprint"}) if protocol in SURGE_TCP_TLS_PROTOCOLS else frozenset()
    return SurgeCodecSpec(
        keyword=keyword,
        protocol=protocol,
        udp_behavior=udp,
        target_constraints=MappingProxyType(dict(constraints or {})),
        supported_fields=frozenset(supported_fields),
        dropped_warning_fields=frozenset(dropped_warning_fields),
        equivalent_defaults=MappingProxyType(dict(equivalent_defaults or {})),
        error_codes=MappingProxyType(dict(error_codes or {})),
        tls_mode=tls_mode,
        supported_tls_fields=(SURGE_TLS_FIELDS | tcp_tls | frozenset(extra_tls_fields)) if tls_mode != TlsMode.NONE else frozenset(),
        warn_tls_fields=frozenset(warn_tls_fields),
        supported_transport_fields=frozenset(supported_transport_fields),
        **kwargs,
    )
