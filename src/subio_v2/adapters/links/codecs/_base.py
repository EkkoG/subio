import base64
import ipaddress
import re
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from subio_v2.core.nodes import Network, Node, Protocol, TLSSettings, TransportSettings
from subio_v2.core.results import IssueDraft, IssueSeverity

LinkParser = Callable[[str], Node | None]


@dataclass(frozen=True)
class LinkCodec:
    protocol: Protocol
    targets: frozenset[str]
    build: Callable[[Node], str | None]
    check: Callable[[Node, Mapping[str, Any], str], list[IssueDraft]]
    schemes: frozenset[str] = frozenset()
    parse: LinkParser | None = None
    target_constraints: Mapping[str, Mapping[str, Any]] = field(default_factory=lambda: MappingProxyType({}))


def quote_name(name: str) -> str:
    return urllib.parse.quote(name, safe="")


class LinkAuthorityError(ValueError):
    field = "server"
    code = "conversion.invalid-value"


class LinkValueError(ValueError):
    code = "conversion.invalid-value"

    def __init__(self, message: str, *, field: str):
        super().__init__(message)
        self.field = field


def join_comma_values(values: list[str], *, field: str) -> str:
    if values == [""] or any("," in value for value in values):
        raise LinkValueError("Value is not representable in a comma-separated link field", field=field)
    return ",".join(values)


def format_authority(server: str, port: int) -> str:
    if ":" in server or "[" in server or "]" in server:
        address = server[1:-1] if server.startswith("[") and server.endswith("]") else server
        try:
            if "%" in address:
                raise ValueError("Scoped IPv6 is not represented by this link codec")
            ipaddress.IPv6Address(address)
        except ValueError as exc:
            raise LinkAuthorityError("Server is not a representable URI host") from exc
        host = f"[{address}]"
    elif re.fullmatch(r"[A-Za-z0-9._~-]+", server):
        host = server
    else:
        raise LinkAuthorityError("Server is not a representable URI host")
    return f"{host}:{port}"


def format_userinfo(username: str | None, password: str | None) -> str:
    if not (username or password):
        return ""
    return f"{urllib.parse.quote(username or '', safe='')}:{urllib.parse.quote(password or '', safe='')}@"


def format_token_userinfo(secret: str | None) -> str:
    return f"{urllib.parse.quote(secret or '', safe='')}@"


def build_uri(
    scheme: str,
    server: str,
    port: int,
    name: str,
    *,
    userinfo: str = "",
    path: str = "",
    params: Mapping[str, str] | None = None,
) -> str:
    url = f"{scheme}://{userinfo}{format_authority(server, port)}{path}"
    if params:
        url += f"?{urllib.parse.urlencode(params)}"
    return f"{url}#{quote_name(name)}"


def add_tls_params(params: dict[str, str], tls: TLSSettings, *, insecure_key: str) -> None:
    if tls.server_name:
        params["sni"] = tls.server_name
    if tls.skip_cert_verify:
        params[insecure_key] = "1"
    if tls.alpn:
        params["alpn"] = join_comma_values(tls.alpn, field="tls.alpn")


def decode_base64_unpadded(value: str, *, urlsafe: bool = False, validate: bool = False) -> bytes:
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(padded) if urlsafe else base64.b64decode(padded, validate=validate)


def parse_link_name(url: urllib.parse.ParseResult, server: str | None, port: int | None) -> str:
    return urllib.parse.unquote(url.fragment) if url.fragment else f"{server}:{port}"


def check_no_port_hopping(node: Node) -> list[IssueDraft]:
    return [
        IssueDraft(IssueSeverity.ERROR, "This link cannot preserve port hopping", attr, code="conversion.unsupported-platform-field")
        for attr in ("ports", "hop_interval")
        if getattr(node, attr) is not None
    ]


def parse_single_query(raw_query: str) -> dict[str, str] | None:
    query = urllib.parse.parse_qs(raw_query, keep_blank_values=True)
    if any(len(values) != 1 for values in query.values()):
        return None
    return {key: values[0] for key, values in query.items()}


def parse_query_tls(
    query: Mapping[str, str],
    hostname: str | None,
    *,
    default_security: str,
    allowed_securities: frozenset[str],
    default_sni_for_tls: bool = False,
) -> TLSSettings | None:
    security = query.get("security", default_security)
    if security not in allowed_securities:
        return None
    if security != "reality" and any(key in query for key in ("pbk", "sid")):
        return None
    if security == "reality" and not query.get("pbk"):
        return None
    insecure = query.get("allowInsecure", "0")
    if insecure not in {"0", "1"} or (insecure == "1" and security == "none"):
        return None
    alpn = query["alpn"].split(",") if "alpn" in query else None
    if alpn is not None and any(not value or value != value.strip() for value in alpn):
        return None
    if "sni" in query:
        server_name = query["sni"] or (hostname if default_sni_for_tls else None)
    else:
        server_name = hostname if (security == "reality" or (default_sni_for_tls and security == "tls")) else None
    return TLSSettings(
        enabled=security in {"tls", "reality"},
        server_name=server_name,
        skip_cert_verify=insecure == "1",
        alpn=alpn,
        client_fingerprint=query.get("fp"),
        reality_opts=(
            {"public-key": query.get("pbk", ""), "short-id": query.get("sid", "")}
            if security == "reality" else None
        ),
    )


def add_transport_params(
    params: dict[str, str],
    transport: TransportSettings,
    *,
    include_type: bool = False,
    include_grpc_extra: bool = False,
    include_http: bool = False,
    grpc_service_key: str = "serviceName",
) -> None:
    net = transport.network
    if net == Network.WS:
        if include_type:
            params["type"] = "ws"
        if transport.path:
            params["path"] = str(transport.path)
        if transport.headers and "Host" in transport.headers:
            params["host"] = transport.headers["Host"]
    elif net == Network.GRPC:
        if include_type:
            params["type"] = "grpc"
        if include_grpc_extra:
            for key, val in (
                (grpc_service_key, transport.grpc_service_name),
                ("mode", transport.grpc_mode),
                ("authority", transport.grpc_authority),
            ):
                if val is not None:
                    params[key] = val
        elif transport.grpc_service_name:
            params[grpc_service_key] = transport.grpc_service_name
    elif net == Network.H2:
        if include_type:
            params["type"] = "h2"
        if transport.path:
            params["path"] = str(transport.path)
        if transport.host:
            host = transport.host if isinstance(transport.host, list) else [transport.host]
            params["host"] = join_comma_values(host, field="transport.host")
    elif include_http and net == Network.HTTP:
        if transport.path:
            path = [transport.path] if isinstance(transport.path, str) else transport.path
            params["path"] = join_comma_values(path, field="transport.path")
        if transport.headers and "Host" in transport.headers:
            params["host"] = transport.headers["Host"]


def parse_query_transport(
    network: str,
    query: Mapping[str, Any],
    *,
    include_http: bool = False,
    include_xhttp: bool = False,
    grpc_service_key: str = "serviceName",
    include_grpc_extra: bool = True,
) -> TransportSettings:
    try:
        network_value: Network | str = Network(network)
    except ValueError:
        network_value = network
    transport = TransportSettings(network=network_value)
    if network == Network.WS.value:
        transport.path = query.get("path")
        if query.get("host"):
            transport.headers = {"Host": query["host"]}
    elif network == Network.H2.value:
        transport.path = query.get("path")
        if query.get("host"):
            transport.host = query["host"].split(",")
    elif network == Network.GRPC.value:
        transport.grpc_service_name = query.get(grpc_service_key)
        if include_grpc_extra:
            transport.grpc_mode = query.get("mode")
            transport.grpc_authority = query.get("authority")
    elif include_http and network == Network.HTTP.value:
        path = query.get("path")
        transport.path = path.split(",") if path else None
        if query.get("host"):
            transport.headers = {"Host": query["host"]}
    elif include_xhttp and network == Network.XHTTP.value:
        transport.path = query.get("path")
        transport.host = query.get("host")
        transport.xhttp_mode = query.get("mode")
    return transport
