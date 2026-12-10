import urllib.parse

from subio_v2.adapters.checks import TlsMode, check_transport
from subio_v2.adapters.links.codecs._base import (
    LINK_TLS_FIELDS,
    LinkCodec,
    add_tls_params,
    add_transport_params,
    build_uri,
    format_token_userinfo,
    parse_link_name,
    parse_query_tls,
    parse_query_transport,
    parse_single_query,
)
from subio_v2.core.nodes import Node, Protocol, TrojanNode


def build(node: Node) -> str:
    assert isinstance(node, TrojanNode)
    params: dict[str, str] = {}
    if node.tls.enabled:
        add_tls_params(params, node.tls, insecure_key="allowInsecure")
    add_transport_params(params, node.transport, include_type=True)
    return build_uri(
        "trojan", node.server, node.port, node.name,
        userinfo=format_token_userinfo(node.password), params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlparse(line)
        query = parse_single_query(url.query)
        if query is None:
            return None
        network = query.get("type", "tcp")
        if any(k in query for k in ("mode", "authority", "serviceName")) and network != "grpc":
            return None
        tls = parse_query_tls(
            query, url.hostname, default_security="tls",
            allowed_securities=frozenset({"tls", "reality"}), default_sni_for_tls=True,
        )
        if tls is None:
            return None
        userinfo, has_at, _ = url.netloc.rpartition("@")
        return TrojanNode(
            name=parse_link_name(url, url.hostname, url.port),
            type=Protocol.TROJAN,
            server=url.hostname,
            port=url.port,
            password=urllib.parse.unquote(userinfo) if has_at and userinfo else None,
            transport=parse_query_transport(network, query),
            tls=tls,
        )
    except Exception:  # noqa: BLE001
        return None


CODEC = LinkCodec(
    Protocol.TROJAN, frozenset({"dae", "v2rayn"}), build,
    schemes=frozenset({"trojan"}), parse=parse, check=check_transport,
    supported_fields=frozenset({"password"}),
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=LINK_TLS_FIELDS,
    supports_transport=True,
    target_constraints={
        "dae": {"transports": {"tcp", "ws", "grpc"}},
        "v2rayn": {"transports": {"tcp", "ws", "h2", "grpc"}},
    },
)
