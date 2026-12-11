import urllib.parse

from subio_v2.adapters.checks import TlsMode, UdpMode
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    build_uri,
    format_userinfo,
    parse_bool_flag,
    parse_host_and_optional_port,
    parse_link_name,
    parse_single_query,
)
from subio_v2.core.nodes import NaiveNode, Node, Protocol, TLSSettings
from subio_v2.core.results import IssueDraft, IssueSeverity

_ALLOWED_NAIVE_QUERY_KEYS = frozenset({
    "sni", "peer", "allowInsecure", "insecure",
    "insecure-concurrency", "insecure_concurrency", "padding",
})


def build_target(node: Node, target: str) -> str:
    assert isinstance(node, NaiveNode)
    scheme = "naive+quic" if (target == "v2rayn" and node.quic) else "naive+https"
    params: dict[str, str] = {}
    if node.tls.server_name and node.tls.server_name != node.server:
        params["sni"] = node.tls.server_name
    if target == "dae" and node.tls.skip_cert_verify:
        params["allowInsecure"] = "1"
    if target == "v2rayn" and node.insecure_concurrency:
        params["insecure-concurrency"] = str(node.insecure_concurrency)
    return build_uri(
        scheme, node.server, node.port, node.name,
        userinfo=format_userinfo(node.username, node.password),
        params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlsplit(line)
        if url.path not in {"", "/"}:
            return None
        query = parse_single_query(url.query)
        if query is None or not (set(query) <= _ALLOWED_NAIVE_QUERY_KEYS):
            return None
        auth = parse_host_and_optional_port(url.netloc, default_port=443)
        if auth is None:
            return None
        userinfo, server, port = auth
        username: str | None = None
        password: str | None = None
        if userinfo:
            if ":" not in userinfo:
                return None
            raw_u, raw_p = userinfo.split(":", 1)
            username = urllib.parse.unquote(raw_u) if raw_u != "" else None
            password = urllib.parse.unquote(raw_p) if raw_p != "" else None

        if "sni" in query and "peer" in query and query["sni"] != query["peer"]:
            return None
        sni = query.get("sni", query.get("peer")) or None

        if "allowInsecure" in query and "insecure" in query and query["allowInsecure"] != query["insecure"]:
            return None
        insecure = parse_bool_flag(query.get("allowInsecure", query.get("insecure")))
        if insecure is None:
            return None

        if "padding" in query and parse_bool_flag(query["padding"]) is None:
            return None

        if "insecure-concurrency" in query and "insecure_concurrency" in query and query["insecure-concurrency"] != query["insecure_concurrency"]:
            return None
        raw_ic = query.get("insecure-concurrency", query.get("insecure_concurrency"))
        insecure_concurrency: int | None = None
        if raw_ic is not None and raw_ic != "":
            if not (raw_ic.isascii() and raw_ic.isdigit()):
                return None
            ic_val = int(raw_ic)
            if not 0 <= ic_val <= 4_294_967_295:
                return None
            insecure_concurrency = ic_val or None

        parsed_url = urllib.parse.ParseResult(url.scheme, "", url.path, "", url.query, url.fragment)
        return NaiveNode(
            name=parse_link_name(parsed_url, server, port),
            type=Protocol.NAIVE,
            server=server,
            port=port,
            udp=False,
            username=username,
            password=password,
            quic=url.scheme.lower() == "naive+quic",
            insecure_concurrency=insecure_concurrency,
            tls=TLSSettings(enabled=True, server_name=sni, skip_cert_verify=insecure),
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, _constraints: dict, _platform: str) -> list[IssueDraft]:
    assert isinstance(node, NaiveNode)
    if node.insecure_concurrency is not None and not 0 <= node.insecure_concurrency <= 4_294_967_295:
        return [IssueDraft(
            IssueSeverity.ERROR,
            "Naive insecure_concurrency must be a non-negative 32-bit integer",
            "insecure_concurrency",
            code="conversion.invalid-value",
        )]
    return []


CODEC = LinkCodec(
    Protocol.NAIVE,
    frozenset({"dae", "v2rayn"}),
    build_target=build_target,
    schemes=frozenset({"naive", "naive+https", "naive+quic"}),
    parse=parse,
    check=check,
    supported_fields=frozenset({"username", "password"}),
    supported_fields_by_target={"v2rayn": frozenset({"quic", "insecure_concurrency"})},
    udp_mode=UdpMode.FALSE_ONLY,
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=frozenset({"server_name"}),
    supported_tls_fields_by_target={"dae": frozenset({"skip_cert_verify"})},
    allow_matching_server_sni=True,
)
