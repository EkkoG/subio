import urllib.parse

from subio_v2.adapters.checks import TlsMode, check_transport
from subio_v2.adapters.links.codecs._base import (
    LINK_TLS_FIELDS,
    LinkCodec,
    add_tls_params,
    add_transport_params,
    build_uri,
    encode_ech_opts,
    format_token_userinfo,
    normalize_sha256_pin,
    parse_link_name,
    parse_query_tls,
    parse_query_transport,
    parse_single_query,
    require_sha256_pin,
)
from subio_v2.core.nodes import GRPC_MODES, Network, Node, Protocol, TrojanNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_ALLOWED_TROJAN_QUERY_KEYS = frozenset({
    "type", "security", "sni", "alpn", "fp", "allowInsecure", "insecure",
    "pcs", "vcn", "ech", "pbk", "sid", "spx", "pqv",
    "path", "host", "headerType", "serviceName", "mode", "authority",
})


def build_target(node: Node, target: str) -> str:
    assert isinstance(node, TrojanNode)
    params: dict[str, str] = {}
    if node.tls.enabled:
        add_tls_params(params, node.tls, insecure_key="allowInsecure")
        if node.tls.client_fingerprint:
            params["fp"] = node.tls.client_fingerprint
        if target == "v2rayn":
            if node.tls.certificate_sha256:
                params["pcs"] = require_sha256_pin(node.tls.certificate_sha256)
            if node.tls.verify_name:
                params["vcn"] = node.tls.verify_name
            if ech := encode_ech_opts(node.tls.ech_opts):
                params["ech"] = ech
    add_transport_params(
        params, node.transport, include_type=True, include_grpc_extra=(target == "v2rayn"),
    )
    return build_uri(
        "trojan", node.server, node.port, node.name,
        userinfo=format_token_userinfo(node.password), params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlparse(line)
        query = parse_single_query(url.query)
        if query is None or not (set(query) <= _ALLOWED_TROJAN_QUERY_KEYS):
            return None
        network = "tcp" if (raw_net := query.get("type", "tcp")) == "raw" else raw_net
        if network not in {
            Network.TCP.value, Network.WS.value, Network.H2.value,
            Network.GRPC.value, Network.HTTPUPGRADE.value,
        }:
            return None
        if query.get("headerType", "none") not in {"", "none"}:
            return None
        if network == "tcp" and any(k in query for k in ("host", "path")):
            return None
        if any(k in query for k in ("mode", "authority", "serviceName")) and network != "grpc":
            return None
        if "mode" in query and query["mode"] not in GRPC_MODES:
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
            password=urllib.parse.unquote(userinfo) if has_at and userinfo else "",
            transport=parse_query_transport(network, query),
            tls=tls,
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, TrojanNode)
    issues = check_transport(node, proto_caps, platform)
    if platform == "v2rayn" and node.tls.certificate_sha256 and normalize_sha256_pin(node.tls.certificate_sha256) is None:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            "Certificate SHA-256 pin must be 64 hexadecimal characters",
            "tls.certificate_sha256",
            code="conversion.invalid-value",
        ))
    return issues


CODEC = LinkCodec(
    Protocol.TROJAN,
    frozenset({"dae", "v2rayn"}),
    build_target=build_target,
    schemes=frozenset({"trojan"}),
    parse=parse,
    check=check,
    supported_fields=frozenset({"password"}),
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=LINK_TLS_FIELDS | frozenset({"client_fingerprint"}),
    supported_tls_fields_by_target={"v2rayn": frozenset({"certificate_sha256", "verify_name", "ech_opts"})},
    supports_transport=True,
    target_constraints={
        "dae": {"transports": {"tcp", "ws", "grpc", "httpupgrade"}},
        "v2rayn": {"transports": {"tcp", "ws", "h2", "grpc", "httpupgrade"}},
    },
)
