from __future__ import annotations

from subio_v2.adapters.checks import TlsMode, check_http as _check_http
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import (
    bool_param,
    headers_param,
    int_param,
    param_group,
    str_param,
    tls_param,
)
from subio_v2.adapters.surge.syntax import SurgeParameter
from subio_v2.adapters.surge.validation import _check_bool, _error
from subio_v2.core.nodes import HttpNode, HttpVariant, Node, Protocol
from subio_v2.core.results import IssueDraft

_HTTP_CONSTRAINTS = {"features": {"tls", "h2-connect", "connect-udp"}}
_HTTP_SUPPORTED = ("username", "password", "headers", "variant", "always_use_connect", "max_streams")
_BASE_PARAMS = (
    str_param("username", positional_index=0),
    str_param("password", positional_index=1),
    headers_param(separator=";"),
)
_H2_UDP_EMIT = param_group(
    consumed_keys=(),
    emit_params=lambda node, _: (
        [SurgeParameter("udp-relay", "true")]
        if isinstance(node, HttpNode) and node.variant == HttpVariant.H2_CONNECT and node.udp
        else []
    ),
)
_TLS_PARAM = tls_param(mode="keyword", enabled_keywords=("https", "h2-connect"))


def _resolve_http_keyword(node: Node) -> str:
    assert isinstance(node, HttpNode)
    if node.variant in {HttpVariant.H2_CONNECT, HttpVariant.HTTP, HttpVariant.HTTPS}:
        return node.variant.value
    return "https" if node.tls.enabled else "http"


def check_http(node: Node, proto_caps: dict) -> list[IssueDraft]:
    return _check_http(node, proto_caps, "surge") if isinstance(node, HttpNode) else []


def validate_http_fields(node: Node) -> list[IssueDraft]:
    assert isinstance(node, HttpNode)
    errors: list[IssueDraft] = []
    _check_bool(node.always_use_connect, "always_use_connect", errors)
    if node.variant == HttpVariant.H2_CONNECT and node.always_use_connect is not None:
        errors.append(_error("always_use_connect is only supported by Surge http/https", "always_use_connect"))
    return errors


CODECS = (
    *(
        _spec(
            kw,
            protocol=Protocol.HTTP,
            precheck=validate_http_fields,
            check=check_http,
            udp=SurgeUdpBehavior.UNSUPPORTED,
            resolve_keyword=_resolve_http_keyword,
            extra_kwargs=lambda record: {"variant": HttpVariant(record.type.lower())},
            params=(
                *_BASE_PARAMS,
                bool_param("always-use-connect", default=None, emit_mode="not_none"),
                int_param("max-streams", strict_parse_error=False),
                _H2_UDP_EMIT,
                _TLS_PARAM,
            ),
            constraints=_HTTP_CONSTRAINTS,
            supported_fields=_HTTP_SUPPORTED,
            tls_mode=TlsMode.OPTIONAL,
        )
        for kw in ("http", "https")
    ),
    _spec(
        "h2-connect",
        protocol=Protocol.HTTP,
        precheck=validate_http_fields,
        check=check_http,
        udp=SurgeUdpBehavior.EXPLICIT,
        resolve_keyword=_resolve_http_keyword,
        extra_kwargs=lambda record: {"variant": HttpVariant(record.type.lower())},
        params=(
            *_BASE_PARAMS,
            int_param("max-streams", strict_parse_error=False),
            _H2_UDP_EMIT,
            _TLS_PARAM,
        ),
        constraints=_HTTP_CONSTRAINTS,
        supported_fields=_HTTP_SUPPORTED,
        tls_mode=TlsMode.OPTIONAL,
    ),
)
