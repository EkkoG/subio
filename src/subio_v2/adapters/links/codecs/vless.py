import urllib.parse

from subio_v2.adapters.checks import (
    TlsMode,
    check_allowed_option,
    check_transport,
    vless_security_requirements,
)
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
from subio_v2.core.nodes import GRPC_MODES, Node, Protocol, VlessNode
from subio_v2.core.results import IssueDraft


def build(node: Node) -> str:
    assert isinstance(node, VlessNode)
    params: dict[str, str] = {"type": node.transport.network_value}
    if node.tls.enabled:
        if node.tls.reality_opts:
            params["security"] = "reality"
            if node.tls.reality_opts.get("public-key"):
                params["pbk"] = node.tls.reality_opts["public-key"]
            if node.tls.reality_opts.get("short-id"):
                params["sid"] = node.tls.reality_opts["short-id"]
        else:
            params["security"] = "tls"
        if node.tls.client_fingerprint:
            params["fp"] = node.tls.client_fingerprint
        add_tls_params(params, node.tls, insecure_key="allowInsecure")
    else:
        params["security"] = "none"
    if node.flow:
        params["flow"] = node.flow
    add_transport_params(params, node.transport, include_grpc_extra=True, include_http=True)
    return build_uri(
        "vless", node.server, node.port, node.name,
        userinfo=format_token_userinfo(node.uuid), params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlparse(line)
        query = parse_single_query(url.query)
        if query is None or query.get("encryption", "none") != "none":
            return None
        if any(query.get(k, "") for k in ("pcs", "vcn", "ech", "pqv", "fm")) or "spx" in query:
            return None
        tls = parse_query_tls(
            query, url.hostname, default_security="none",
            allowed_securities=frozenset({"none", "tls", "reality"}),
        )
        if tls is None:
            return None
        network = "tcp" if (raw_net := query.get("type", "tcp")) == "raw" else raw_net
        if network == "tcp" and (query.get("headerType", "none") != "none" or any(k in query for k in ("host", "path"))):
            return None
        if any(k in query for k in ("authority", "serviceName")) and network != "grpc":
            return None
        if "mode" in query and (network not in {"grpc", "xhttp"} or (network == "grpc" and query["mode"] not in GRPC_MODES)):
            return None
        return VlessNode(
            name=parse_link_name(url, url.hostname, url.port),
            type=Protocol.VLESS,
            server=url.hostname,
            port=url.port,
            uuid=urllib.parse.unquote(url.username) if url.username else url.username,
            flow=query.get("flow") or None,
            transport=parse_query_transport(network, query, include_http=True, include_xhttp=True),
            tls=tls,
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, VlessNode)
    return (
        vless_security_requirements(node)
        + check_transport(node, proto_caps, platform)
        + check_allowed_option(node.flow, proto_caps, "flows", label="Flow", field="flow", platform=platform, plural="flows")
    )


CODEC = LinkCodec(
    Protocol.VLESS, frozenset({"dae", "v2rayn"}), build,
    schemes=frozenset({"vless"}), parse=parse, check=check,
    supported_fields=frozenset({"uuid", "flow"}),
    equivalent_defaults={"packet_encoding": frozenset({None, "xudp"})},
    tls_mode=TlsMode.OPTIONAL,
    supported_tls_fields=LINK_TLS_FIELDS | frozenset({"client_fingerprint", "reality_opts"}),
    supports_transport=True,
    target_constraints={
        "dae": {"transports": {"tcp", "ws", "h2", "grpc"}, "features": {"reality"}, "flows": {"xtls-rprx-vision"}},
        "v2rayn": {"transports": {"tcp", "ws", "grpc", "h2", "http"}, "features": {"reality"}, "flows": {"xtls-rprx-vision"}},
    },
)
