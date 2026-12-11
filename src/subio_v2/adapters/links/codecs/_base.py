import base64
import binascii
import ipaddress
import re
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from subio_v2.adapters.checks import FieldProjection, TlsMode, UdpMode
from subio_v2.core.nodes import Network, Node, Protocol, TLSSettings, TransportSettings
from subio_v2.core.results import IssueDraft

LinkParser = Callable[[str], Node | None]

LINK_TLS_FIELDS = frozenset({"server_name", "alpn", "skip_cert_verify"})
LINK_TRANSPORT_FIELDS = frozenset({"path", "headers", "host", "grpc_service_name"})
_LINK_IGNORED_FIELDS = frozenset({
    "surge_options", "shadow_tls", "vmess_aead", "always_use_connect",
    "obfs_uri", "interface_name", "users", "routing_mark",
})
_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_SHA256_COLON_RE = re.compile(r"^[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){31}$")


@dataclass(frozen=True)
class LinkCodec:
    protocol: Protocol
    targets: frozenset[str]
    build: Callable[[Node], str] | None = None
    build_target: Callable[[Node, str], str] | None = None
    check: Callable[[Node, Mapping[str, Any], str], list[IssueDraft]] = lambda _n, _c, _p: []
    schemes: frozenset[str] = frozenset()
    parse: LinkParser | None = None
    target_constraints: Mapping[str, Mapping[str, Any]] = field(default_factory=lambda: MappingProxyType({}))
    supported_fields: frozenset[str] = frozenset()
    supported_fields_by_target: Mapping[str, frozenset[str]] = field(default_factory=lambda: MappingProxyType({}))
    equivalent_defaults: Mapping[str, frozenset[Any]] = field(default_factory=lambda: MappingProxyType({}))
    udp_mode: UdpMode = UdpMode.TRUE_ONLY
    tls_mode: TlsMode = TlsMode.NONE
    supported_tls_fields: frozenset[str] = frozenset()
    supported_tls_fields_by_target: Mapping[str, frozenset[str]] = field(default_factory=lambda: MappingProxyType({}))
    require_tls_enabled_for_subfields: bool = False
    allow_matching_server_sni: bool = False
    supports_transport: bool = False
    supported_transport_fields: frozenset[str] = LINK_TRANSPORT_FIELDS
    supported_transport_fields_by_target: Mapping[str, frozenset[str]] = field(default_factory=lambda: MappingProxyType({}))

    @property
    def default_target(self) -> str:
        return "v2rayn" if "v2rayn" in self.targets else next(iter(sorted(self.targets)))

    def build_for_target(self, node: Node, target: str) -> str:
        if self.build_target is not None:
            return self.build_target(node, target)
        assert self.build is not None
        return self.build(node)

    def projection_for_target(self, target: str) -> FieldProjection:
        return FieldProjection(
            supported_fields=(
                frozenset({"server", "port"})
                | self.supported_fields
                | self.supported_fields_by_target.get(target, frozenset())
            ),
            grouped_ignored_fields=_LINK_IGNORED_FIELDS,
            equivalent_defaults={"ip_version": frozenset({None, "dual"}), **self.equivalent_defaults},
            udp_mode=self.udp_mode,
            tls_mode=self.tls_mode,
            supported_tls_fields=(
                self.supported_tls_fields
                | self.supported_tls_fields_by_target.get(target, frozenset())
            ),
            require_tls_enabled_for_subfields=self.require_tls_enabled_for_subfields,
            allow_matching_server_sni=self.allow_matching_server_sni,
            supports_transport=self.supports_transport,
            supported_transport_fields=(
                self.supported_transport_fields
                | self.supported_transport_fields_by_target.get(target, frozenset())
            ),
        )

    @property
    def projection(self) -> FieldProjection:
        return self.projection_for_target(self.default_target)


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


def normalize_sha256_pin(value: str | None) -> str | None:
    if not isinstance(value, str) or not value:
        return None
    if _SHA256_HEX_RE.fullmatch(value):
        return value
    if _SHA256_COLON_RE.fullmatch(value):
        return value.replace(":", "").lower()
    return None


def require_sha256_pin(value: str, *, field: str = "tls.certificate_sha256") -> str:
    normalized = normalize_sha256_pin(value)
    if normalized is None:
        raise LinkValueError("Certificate SHA-256 pin must be 64 hexadecimal characters", field=field)
    return normalized


def decode_ech_token(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    stripped = raw.strip()
    is_pem = False
    if stripped.startswith("-----BEGIN ECH CONFIGS-----") and stripped.endswith("-----END ECH CONFIGS-----"):
        body = stripped.removeprefix("-----BEGIN ECH CONFIGS-----").removesuffix("-----END ECH CONFIGS-----")
        stripped = "".join(body.split())
        is_pem = True
    if not stripped or any(c.isspace() for c in stripped):
        return None
    try:
        decoded = base64.b64decode(stripped + "=" * (-len(stripped) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error):
        return None
    if not decoded:
        return None
    return base64.b64encode(decoded).decode("ascii") if is_pem else stripped


def encode_ech_opts(ech_opts: Mapping[str, Any] | None, *, field: str = "tls.ech_opts") -> str | None:
    if not ech_opts:
        return None
    extra_keys = set(ech_opts) - {"enable", "config"}
    if extra_keys:
        if extra_keys == {"query-server-name"} and not ech_opts.get("query-server-name"):
            pass
        else:
            raise LinkValueError("Share links only support inline base64 ECH config", field=field)
    if ech_opts.get("enable") is False:
        if ech_opts.get("config"):
            raise LinkValueError("Disabled ECH with config cannot be represented in a share link", field=field)
        return None
    token = decode_ech_token(ech_opts.get("config"))
    if token is None:
        raise LinkValueError("Share links require a valid base64 ECH config", field=field)
    return token


def format_host(server: str) -> str:
    if ":" in server or "[" in server or "]" in server:
        address = server[1:-1] if server.startswith("[") and server.endswith("]") else server
        try:
            if "%" in address:
                raise ValueError("Scoped IPv6 is not represented by this link codec")
            ipaddress.IPv6Address(address)
        except ValueError as exc:
            raise LinkAuthorityError("Server is not a representable URI host") from exc
        return f"[{address}]"
    if re.fullmatch(r"[A-Za-z0-9._~-]+", server):
        return server
    raise LinkAuthorityError("Server is not a representable URI host")


def format_authority(server: str, port: int) -> str:
    return f"{format_host(server)}:{port}"


def parse_host_and_optional_port(netloc: str, *, default_port: int | None = None) -> tuple[str, str, int] | None:
    userinfo, has_at, hostport = netloc.rpartition("@")
    if not has_at:
        userinfo, hostport = "", netloc
    if not hostport:
        return None
    if hostport.startswith("["):
        end = hostport.find("]")
        if end <= 1:
            return None
        server = hostport[1:end]
        rest = hostport[end + 1 :]
        if rest == "":
            port_str = ""
        elif rest.startswith(":"):
            port_str = rest[1:]
        else:
            return None
    else:
        server, sep, port_str = hostport.partition(":")
        if not server or ":" in port_str or (sep and not port_str):
            return None
    if not port_str:
        if default_port is None:
            return None
        return userinfo, server, default_port
    if not (port_str.isascii() and port_str.isdigit()):
        return None
    port = int(port_str)
    if not 1 <= port <= 65535:
        return None
    return userinfo, server, port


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


def add_tls_params(
    params: dict[str, str],
    tls: TLSSettings,
    *,
    insecure_key: str | None = None,
    include_alpn: bool = True,
) -> None:
    if tls.server_name:
        params["sni"] = tls.server_name
    if insecure_key and tls.skip_cert_verify:
        params[insecure_key] = "1"
    if include_alpn and tls.alpn:
        params["alpn"] = join_comma_values(tls.alpn, field="tls.alpn")


def decode_base64_unpadded(value: str, *, urlsafe: bool = False, validate: bool = False) -> bytes:
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    if urlsafe:
        return base64.b64decode(padded, altchars=b"-_", validate=validate)
    return base64.b64decode(padded, validate=validate)


def parse_link_name(url: urllib.parse.ParseResult, server: str | None, port: int | None) -> str:
    return urllib.parse.unquote(url.fragment) if url.fragment else f"{server}:{port}"


def parse_single_query(raw_query: str) -> dict[str, str] | None:
    query = urllib.parse.parse_qs(raw_query, keep_blank_values=True)
    if any(len(values) != 1 for values in query.values()):
        return None
    return {key: values[0] for key, values in query.items()}


def parse_bool_flag(raw: str | None, *, default: bool = False) -> bool | None:
    if raw is None or raw == "":
        return default
    lowered = raw.lower()
    if lowered in {"1", "true"}:
        return True
    if lowered in {"0", "false"}:
        return False
    return None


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
    if security != "reality" and any(key in query for key in ("pbk", "sid", "spx", "pqv")):
        return None
    if security == "reality" and not query.get("pbk"):
        return None
    if security == "none" and any(query.get(key) for key in ("sni", "alpn", "fp", "pcs", "vcn", "ech")):
        return None
    if "allowInsecure" in query and "insecure" in query and query["allowInsecure"] != query["insecure"]:
        return None
    raw_insecure = query.get("allowInsecure", query.get("insecure", "0"))
    if raw_insecure not in {"0", "1"} or (raw_insecure == "1" and security == "none"):
        return None
    alpn = query["alpn"].split(",") if "alpn" in query else None
    if alpn is not None and any(not value or value != value.strip() for value in alpn):
        return None

    certificate_sha256: str | None = None
    if "pcs" in query:
        if security != "tls":
            return None
        certificate_sha256 = normalize_sha256_pin(query["pcs"])
        if certificate_sha256 is None:
            return None

    verify_name: str | None = None
    if "vcn" in query:
        if security != "tls" or not query["vcn"] or any(c.isspace() for c in query["vcn"]):
            return None
        verify_name = query["vcn"]

    ech_opts: dict[str, Any] | None = None
    if "ech" in query:
        if security != "tls":
            return None
        ech_b64 = decode_ech_token(query["ech"])
        if ech_b64 is None:
            return None
        ech_opts = {"enable": True, "config": ech_b64}

    reality_opts: dict[str, str | bool] | None = None
    if security == "reality":
        reality_opts = {"public-key": query.get("pbk", ""), "short-id": query.get("sid", "")}
        if (spx := query.get("spx")) is not None and spx != "":
            if not spx.startswith("/") or any(c.isspace() for c in spx):
                return None
            reality_opts["spider-x"] = spx
        if "pqv" in query:
            pqv = decode_ech_token(query["pqv"])
            if pqv is None:
                return None
            reality_opts["mldsa65-verify"] = query["pqv"].strip()

    if "sni" in query:
        server_name = query["sni"] or (hostname if default_sni_for_tls else None)
    else:
        server_name = hostname if (security == "reality" or (default_sni_for_tls and security == "tls")) else None
    return TLSSettings(
        enabled=security in {"tls", "reality"},
        server_name=server_name,
        skip_cert_verify=raw_insecure == "1",
        alpn=alpn,
        client_fingerprint=query.get("fp") or None,
        reality_opts=reality_opts,
        ech_opts=ech_opts,
        certificate_sha256=certificate_sha256,
        verify_name=verify_name,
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
    if include_type and net in {Network.WS, Network.GRPC, Network.H2, Network.HTTPUPGRADE}:
        params["type"] = net.value
    if net == Network.WS:
        if isinstance(transport.path, list):
            raise LinkValueError("WebSocket path must be a single string", field="transport.path")
        if transport.path:
            params["path"] = str(transport.path)
        if transport.headers and "Host" in transport.headers:
            params["host"] = transport.headers["Host"]
    elif net == Network.HTTPUPGRADE:
        if isinstance(transport.path, list):
            if len(transport.path) != 1:
                raise LinkValueError("HTTPUpgrade path must be a single string", field="transport.path")
            if transport.path[0]:
                params["path"] = transport.path[0]
        elif transport.path:
            params["path"] = str(transport.path)
        header_host = transport.headers.get("Host") if transport.headers else None
        field_hosts = transport.host_list
        if len(field_hosts) > 1:
            raise LinkValueError("HTTPUpgrade host must be a single string", field="transport.host")
        field_host = field_hosts[0] if field_hosts else None
        if header_host is not None and field_host is not None and header_host != field_host:
            raise LinkValueError("Conflicting HTTPUpgrade host values", field="transport.headers")
        if host_val := (header_host if header_host is not None else field_host):
            params["host"] = host_val
    elif net == Network.GRPC:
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
        if isinstance(transport.path, list):
            raise LinkValueError("H2 path must be a single string", field="transport.path")
        if transport.path:
            params["path"] = str(transport.path)
        if transport.host:
            params["host"] = join_comma_values(transport.host_list, field="transport.host")
    elif include_http and net == Network.HTTP:
        if transport.path:
            params["path"] = join_comma_values(transport.path_list, field="transport.path")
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
        transport.path = query.get("path") or None
        if query.get("host"):
            transport.headers = {"Host": query["host"]}
    elif network == Network.HTTPUPGRADE.value:
        transport.path = query.get("path") or None
        if query.get("host"):
            transport.headers = {"Host": query["host"]}
    elif network == Network.H2.value:
        transport.path = query.get("path") or None
        if query.get("host"):
            transport.host = query["host"].split(",")
    elif network == Network.GRPC.value:
        transport.grpc_service_name = query.get(grpc_service_key) or None
        if include_grpc_extra:
            transport.grpc_mode = query.get("mode") or None
            transport.grpc_authority = query.get("authority") or None
    elif include_http and network == Network.HTTP.value:
        path = query.get("path")
        transport.path = path.split(",") if path else None
        if query.get("host"):
            transport.headers = {"Host": query["host"]}
    elif include_xhttp and network == Network.XHTTP.value:
        transport.path = query.get("path") or None
        transport.host = query.get("host") or None
        transport.xhttp_mode = query.get("mode") or None
    return transport
