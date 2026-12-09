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


def add_transport_params(
    params: dict[str, str],
    transport: TransportSettings,
    *,
    include_type: bool = False,
    include_grpc_extra: bool = False,
    include_http: bool = False,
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
                ("serviceName", transport.grpc_service_name),
                ("mode", transport.grpc_mode),
                ("authority", transport.grpc_authority),
            ):
                if val is not None:
                    params[key] = val
        elif transport.grpc_service_name:
            params["serviceName"] = transport.grpc_service_name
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
    network: str, query: Mapping[str, list[str]], *, include_http_xhttp: bool = False,
) -> TransportSettings:
    try:
        network_value: Network | str = Network(network)
    except ValueError:
        network_value = network
    transport = TransportSettings(network=network_value)
    if network == Network.WS.value:
        transport.path = query.get("path", [None])[0]
        if query.get("host"):
            transport.headers = {"Host": query["host"][0]}
    elif network == Network.H2.value:
        transport.path = query.get("path", [None])[0]
        if query.get("host"):
            transport.host = query["host"][0].split(",")
    elif network == Network.GRPC.value:
        transport.grpc_service_name = query.get("serviceName", [None])[0]
        transport.grpc_mode = query.get("mode", [None])[0]
        transport.grpc_authority = query.get("authority", [None])[0]
    elif include_http_xhttp and network == Network.HTTP.value:
        path = query.get("path", [None])[0]
        transport.path = path.split(",") if path else None
        if query.get("host"):
            transport.headers = {"Host": query["host"][0]}
    elif include_http_xhttp and network == Network.XHTTP.value:
        transport.path = query.get("path", [None])[0]
        transport.host = query.get("host", [None])[0]
        transport.xhttp_mode = query.get("mode", [None])[0]
    return transport
