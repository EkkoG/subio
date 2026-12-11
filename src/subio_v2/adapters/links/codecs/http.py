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
from subio_v2.core.nodes import HttpNode, HttpVariant, Node, Protocol, TLSSettings

_ALLOWED_HTTP_QUERY_KEYS = frozenset({"sni", "peer", "allowInsecure", "insecure"})


def build(node: Node) -> str:
    assert isinstance(node, HttpNode)
    params: dict[str, str] = {}
    if node.tls.enabled:
        if node.tls.server_name and node.tls.server_name != node.server:
            params["sni"] = node.tls.server_name
        if node.tls.skip_cert_verify:
            params["allowInsecure"] = "1"
    return build_uri(
        "https" if node.tls.enabled else "http",
        node.server, node.port, node.name,
        userinfo=format_userinfo(node.username, node.password),
        params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlsplit(line)
        if url.path not in {"", "/"}:
            return None
        query = parse_single_query(url.query)
        if query is None or not (set(query) <= _ALLOWED_HTTP_QUERY_KEYS):
            return None
        auth = parse_host_and_optional_port(url.netloc)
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

        tls_enabled = url.scheme.lower() == "https"
        if not tls_enabled and query:
            return None
        if "sni" in query and "peer" in query and query["sni"] != query["peer"]:
            return None
        if "allowInsecure" in query and "insecure" in query and query["allowInsecure"] != query["insecure"]:
            return None
        insecure = parse_bool_flag(query.get("allowInsecure", query.get("insecure")))
        if insecure is None:
            return None
        sni = query.get("sni", query.get("peer")) or None
        parsed_url = urllib.parse.ParseResult(url.scheme, "", url.path, "", url.query, url.fragment)
        return HttpNode(
            name=parse_link_name(parsed_url, server, port),
            type=Protocol.HTTP,
            server=server,
            port=port,
            username=username,
            password=password,
            variant=HttpVariant.HTTPS if tls_enabled else HttpVariant.HTTP,
            tls=TLSSettings(enabled=tls_enabled, server_name=sni, skip_cert_verify=insecure),
        )
    except Exception:  # noqa: BLE001
        return None


CODEC = LinkCodec(
    Protocol.HTTP,
    frozenset({"dae"}),
    build,
    schemes=frozenset({"http", "https"}),
    parse=parse,
    target_constraints={"dae": {"features": {"tls"}}},
    supported_fields=frozenset({"username", "password"}),
    equivalent_defaults={"variant": frozenset({HttpVariant.AUTO, HttpVariant.HTTP, HttpVariant.HTTPS})},
    udp_mode=UdpMode.BOTH,
    tls_mode=TlsMode.OPTIONAL,
    supported_tls_fields=frozenset({"server_name", "skip_cert_verify"}),
    require_tls_enabled_for_subfields=True,
    allow_matching_server_sni=True,
)
