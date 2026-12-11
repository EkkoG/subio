import urllib.parse

from subio_v2.adapters.checks import TlsMode
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    add_tls_params,
    build_uri,
    decode_ech_token,
    encode_ech_opts,
    format_token_userinfo,
    normalize_sha256_pin,
    parse_bool_flag,
    parse_host_and_optional_port,
    parse_link_name,
    parse_single_query,
    require_sha256_pin,
)
from subio_v2.core.nodes import AnyTLSNode, Node, Protocol, TLSSettings
from subio_v2.core.results import IssueDraft, IssueSeverity

_ALLOWED_ANYTLS_QUERY_KEYS = frozenset({
    "sni", "peer", "insecure", "allowInsecure", "alpn", "fp", "ech", "pcs", "vcn",
})


def build_target(node: Node, target: str) -> str:
    assert isinstance(node, AnyTLSNode)
    params: dict[str, str] = {}
    add_tls_params(params, node.tls, insecure_key="insecure", include_alpn=(target == "v2rayn"))
    if target == "v2rayn":
        if node.tls.client_fingerprint:
            params["fp"] = node.tls.client_fingerprint
        if node.tls.certificate_sha256:
            params["pcs"] = require_sha256_pin(node.tls.certificate_sha256)
        if node.tls.verify_name:
            params["vcn"] = node.tls.verify_name
        if ech := encode_ech_opts(node.tls.ech_opts):
            params["ech"] = ech
    return build_uri(
        "anytls", node.server, node.port, node.name,
        userinfo=format_token_userinfo(node.password), path="/", params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlsplit(line)
        if url.path not in {"", "/"}:
            return None
        query = parse_single_query(url.query)
        if query is None or not (set(query) <= _ALLOWED_ANYTLS_QUERY_KEYS):
            return None
        auth = parse_host_and_optional_port(url.netloc, default_port=443)
        if auth is None:
            return None
        userinfo, server, port = auth
        if "sni" in query and "peer" in query and query["sni"] != query["peer"]:
            return None
        sni = query.get("sni", query.get("peer")) or None

        if "insecure" in query and "allowInsecure" in query and query["insecure"] != query["allowInsecure"]:
            return None
        insecure = parse_bool_flag(query.get("insecure", query.get("allowInsecure")))
        if insecure is None:
            return None

        alpn = query["alpn"].split(",") if "alpn" in query else None
        if alpn is not None and any(not value or value != value.strip() for value in alpn):
            return None

        certificate_sha256: str | None = None
        if "pcs" in query:
            certificate_sha256 = normalize_sha256_pin(query["pcs"])
            if certificate_sha256 is None:
                return None

        verify_name: str | None = None
        if "vcn" in query:
            if not query["vcn"] or any(c.isspace() for c in query["vcn"]):
                return None
            verify_name = query["vcn"]

        ech_opts = None
        if "ech" in query:
            ech_b64 = decode_ech_token(query["ech"])
            if ech_b64 is None:
                return None
            ech_opts = {"enable": True, "config": ech_b64}

        parsed_url = urllib.parse.ParseResult(url.scheme, "", url.path, "", url.query, url.fragment)
        return AnyTLSNode(
            name=parse_link_name(parsed_url, server, port),
            type=Protocol.ANYTLS,
            server=server,
            port=port,
            password=urllib.parse.unquote(userinfo) if userinfo else "",
            tls=TLSSettings(
                enabled=True,
                server_name=sni,
                skip_cert_verify=insecure,
                alpn=alpn,
                client_fingerprint=query.get("fp") or None,
                certificate_sha256=certificate_sha256,
                verify_name=verify_name,
                ech_opts=ech_opts,
            ),
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, _constraints: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, AnyTLSNode)
    if platform == "v2rayn" and node.tls.certificate_sha256 and normalize_sha256_pin(node.tls.certificate_sha256) is None:
        return [IssueDraft(
            IssueSeverity.ERROR,
            "Certificate SHA-256 pin must be 64 hexadecimal characters",
            "tls.certificate_sha256",
            code="conversion.invalid-value",
        )]
    return []


CODEC = LinkCodec(
    Protocol.ANYTLS,
    frozenset({"dae", "v2rayn"}),
    build_target=build_target,
    schemes=frozenset({"anytls"}),
    parse=parse,
    check=check,
    supported_fields=frozenset({"password"}),
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=frozenset({"server_name", "skip_cert_verify"}),
    supported_tls_fields_by_target={
        "v2rayn": frozenset({"alpn", "client_fingerprint", "ech_opts", "certificate_sha256", "verify_name"}),
    },
)
