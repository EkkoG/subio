from __future__ import annotations

from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._shared import (
    SurgeProtocolParseContext,
    _parse_headers,
    _serialize_headers,
    _server_str,
)
from subio_v2.adapters.surge.validation import _check_bool, _error
from subio_v2.core.nodes import HttpNode, HttpVariant, Node, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity

_HTTP_CONSTRAINTS = {"features": {"tls", "h2-connect", "connect-udp"}}


def parse_http(context: SurgeProtocolParseContext) -> Node:
    values, positional = context.values, context.positional
    return HttpNode(
        name=context.record.name,
        type=Protocol.HTTP,
        server=context.server,
        port=context.port,
        username=values.get("username") or (positional[0] if positional else None),
        password=values.get("password") or (positional[1] if len(positional) > 1 else None),
        headers=(
            _parse_headers(values["headers"], separator=";" if context.keyword in {"http", "https", "h2-connect"} else "|")
            if values.get("headers") else None
        ),
        always_use_connect=context.get_bool("always-use-connect") if values.get("always-use-connect") is not None else None,
        variant=HttpVariant(context.keyword),
        max_streams=context.get_int("max-streams"),
        tls=context.build_tls(enabled=context.keyword in {"https", "h2-connect"}),
        udp=context.get_bool("udp-relay", False) if context.keyword == "h2-connect" else False,
    )


def check_http(node: Node, proto_caps: dict) -> list[IssueDraft]:
    if not isinstance(node, HttpNode):
        return []
    features = proto_caps.get("features", set())
    if node.variant == HttpVariant.H2_CONNECT:
        if "h2-connect" not in features:
            return [IssueDraft(IssueSeverity.ERROR, "HTTP/2 CONNECT is not supported by surge", "variant")]
        if node.udp and "connect-udp" not in features:
            return [IssueDraft(IssueSeverity.ERROR, "CONNECT-UDP is not supported by surge", "udp")]
    if node.tls and node.tls.enabled and "tls" not in features:
        return [IssueDraft(IssueSeverity.ERROR, "HTTP TLS is not supported by surge", "tls")]
    return []


def emit_http(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, HttpNode)
    proxy_type = (
        node.variant.value
        if node.variant in {HttpVariant.H2_CONNECT, HttpVariant.HTTP, HttpVariant.HTTPS}
        else ("https" if node.tls.enabled else "http")
    )
    parts = [proxy_type, _server_str(node), str(node.port)]
    if node.username:
        parts.append(f"username={node.username}")
    if node.password:
        parts.append(f"password={node.password}")
    if node.headers:
        parts.append("headers=" + _serialize_headers(node.headers, separator=";", field="headers"))
    if node.always_use_connect is not None:
        parts.append(f"always-use-connect={str(node.always_use_connect).lower()}")
    if node.max_streams is not None:
        parts.append(f"max-streams={node.max_streams}")
    if node.variant == HttpVariant.H2_CONNECT and node.udp:
        parts.append("udp-relay=true")
    return parts


def validate_http_fields(node: HttpNode) -> list[IssueDraft]:
    errors: list[IssueDraft] = []
    _check_bool(node.always_use_connect, "always_use_connect", errors)
    if node.variant == HttpVariant.H2_CONNECT and node.always_use_connect is not None:
        errors.append(_error("always_use_connect is only supported by Surge http/https", "always_use_connect"))
    return errors


CODECS = (
    *(
        _spec(
            kw, protocol=Protocol.HTTP, precheck=validate_http_fields, check=check_http,
            udp=SurgeUdpBehavior.UNSUPPORTED, parser=parse_http, emitter=emit_http,
            consumed=("username", "password", "headers", "always-use-connect"),
            constraints=_HTTP_CONSTRAINTS,
        )
        for kw in ("http", "https")
    ),
    _spec(
        "h2-connect", protocol=Protocol.HTTP, precheck=validate_http_fields, check=check_http,
        udp=SurgeUdpBehavior.EXPLICIT, parser=parse_http, emitter=emit_http,
        consumed=("username", "password", "headers", "max-streams", "udp-relay"),
        constraints=_HTTP_CONSTRAINTS,
    ),
)
