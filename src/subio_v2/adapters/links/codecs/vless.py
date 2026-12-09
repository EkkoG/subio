import urllib.parse

from subio_v2.adapters.checks import (
    check_allowed_option,
    check_reality,
    check_transport,
    vless_security_requirements,
)
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    add_tls_params,
    add_transport_params,
    build_uri,
    parse_link_name,
    parse_query_transport,
)
from subio_v2.core.nodes import Node, Protocol, TLSSettings, VlessNode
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
        if node.tls.server_name:
            params["sni"] = node.tls.server_name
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
        userinfo=f"{urllib.parse.quote(node.uuid, safe='')}@", params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlparse(line)
        query = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if any(len(v) != 1 for v in query.values()) or query.get("encryption", ["none"])[0] != "none":
            return None
        security = query.get("security", ["none"])[0]
        if security not in {"none", "tls", "reality"}:
            return None
        if any(query.get(k, [""])[0] for k in ("pcs", "vcn", "ech", "pqv", "fm")) or "spx" in query:
            return None
        if security != "reality" and any(k in query for k in ("pbk", "sid")):
            return None
        if security == "reality" and not query.get("pbk", [""])[0]:
            return None
        insecure = query.get("allowInsecure", ["0"])[0]
        if insecure not in {"0", "1"} or (insecure == "1" and security == "none"):
            return None
        alpn = query["alpn"][0].split(",") if "alpn" in query else None
        if alpn is not None and any(not v or v != v.strip() for v in alpn):
            return None
        network = "tcp" if (raw_net := query.get("type", ["tcp"])[0]) == "raw" else raw_net
        if network == "tcp" and (query.get("headerType", ["none"])[0] != "none" or any(k in query for k in ("host", "path"))):
            return None
        if any(k in query for k in ("authority", "serviceName")) and network != "grpc":
            return None
        if "mode" in query and (network not in {"grpc", "xhttp"} or (network == "grpc" and query["mode"][0] not in {"gun", "multi"})):
            return None
        return VlessNode(
            name=parse_link_name(url, url.hostname, url.port),
            type=Protocol.VLESS,
            server=url.hostname,
            port=url.port,
            uuid=urllib.parse.unquote(url.username) if url.username else url.username,
            flow=query.get("flow", [None])[0] or None,
            transport=parse_query_transport(network, query, include_http_xhttp=True),
            tls=TLSSettings(
                enabled=security in {"tls", "reality"},
                server_name=query.get("sni", [url.hostname if security == "reality" else None])[0],
                skip_cert_verify=insecure == "1",
                alpn=alpn,
                client_fingerprint=query.get("fp", [None])[0],
                reality_opts=(
                    {"public-key": query.get("pbk", [""])[0], "short-id": query.get("sid", [""])[0]}
                    if security == "reality" else None
                ),
            ),
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, VlessNode)
    return (
        vless_security_requirements(node)
        + check_transport(node, proto_caps, platform)
        + check_allowed_option(node.flow, proto_caps, "flows", label="Flow", field="flow", platform=platform, plural="flows")
        + check_reality(node, proto_caps, platform)
    )


CODEC = LinkCodec(
    Protocol.VLESS, frozenset({"dae", "v2rayn"}), build,
    schemes=frozenset({"vless"}), parse=parse, check=check,
    target_constraints={
        "dae": {"transports": {"tcp", "ws", "h2", "grpc"}, "features": {"reality"}, "flows": {"xtls-rprx-vision"}},
        "v2rayn": {"transports": {"tcp", "ws", "grpc", "h2", "http"}, "features": {"reality"}, "flows": {"xtls-rprx-vision"}},
    },
)
