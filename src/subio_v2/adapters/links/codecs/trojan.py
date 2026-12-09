import urllib.parse

from subio_v2.adapters.checks import check_reality, check_transport
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    add_tls_params,
    add_transport_params,
    build_uri,
    parse_link_name,
    parse_query_transport,
)
from subio_v2.core.nodes import Node, Protocol, TLSSettings, TrojanNode
from subio_v2.core.results import IssueDraft, IssueSeverity


def build(node: Node) -> str:
    assert isinstance(node, TrojanNode)
    params: dict[str, str] = {}
    if node.tls.enabled:
        add_tls_params(params, node.tls, insecure_key="allowInsecure")
    add_transport_params(params, node.transport, include_type=True)
    return build_uri(
        "trojan", node.server, node.port, node.name,
        userinfo=f"{urllib.parse.quote(node.password, safe='')}@", params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlparse(line)
        query = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if any(len(v) != 1 for v in query.values()):
            return None
        network = query.get("type", ["tcp"])[0]
        if any(k in query for k in ("mode", "authority", "serviceName")) and network != "grpc":
            return None
        security = query.get("security", ["tls"])[0]
        if security not in {"tls", "reality"}:
            return None
        userinfo, has_at, _ = url.netloc.rpartition("@")
        return TrojanNode(
            name=parse_link_name(url, url.hostname, url.port),
            type=Protocol.TROJAN,
            server=url.hostname,
            port=url.port,
            password=urllib.parse.unquote(userinfo) if has_at and userinfo else None,
            transport=parse_query_transport(network, query),
            tls=TLSSettings(
                enabled=True,
                alpn=query["alpn"][0].split(",") if "alpn" in query else None,
                server_name=query.get("sni", [None])[0] or url.hostname,
                skip_cert_verify=query.get("allowInsecure", ["0"])[0] == "1",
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
    assert isinstance(node, TrojanNode)
    warnings: list[IssueDraft] = []
    if not node.tls.enabled:
        warnings.append(IssueDraft(
            IssueSeverity.ERROR, "Trojan links require TLS", "tls.enabled",
            code="conversion.unsupported-platform-field",
        ))
    warnings.extend(check_transport(node, proto_caps, platform))
    warnings.extend(check_reality(node, proto_caps, platform, protocol_label="Trojan"))
    return warnings


CODEC = LinkCodec(
    Protocol.TROJAN, frozenset({"dae", "v2rayn"}), build,
    schemes=frozenset({"trojan"}), parse=parse, check=check,
    target_constraints={
        "dae": {"transports": {"tcp", "ws", "grpc"}},
        "v2rayn": {"transports": {"tcp", "ws", "h2", "grpc"}},
    },
)
