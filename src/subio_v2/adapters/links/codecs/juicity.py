import urllib.parse

from subio_v2.adapters.checks import TlsMode
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    add_tls_params,
    build_uri,
    format_userinfo,
    parse_bool_flag,
    parse_host_and_optional_port,
    parse_link_name,
    parse_single_query,
)
from subio_v2.core.nodes import JuicityNode, Node, Protocol, TLSSettings
from subio_v2.core.results import IssueDraft, IssueSeverity

_ALLOWED_JUICITY_QUERY_KEYS = frozenset({
    "sni", "allow_insecure", "allowInsecure", "insecure",
    "congestion_control", "pinned_certchain_sha256",
})
_JUICITY_CC = frozenset({"cubic", "new_reno", "bbr"})


def build(node: Node) -> str:
    assert isinstance(node, JuicityNode)
    params: dict[str, str] = {}
    if node.congestion_controller:
        params["congestion_control"] = node.congestion_controller
    add_tls_params(params, node.tls, insecure_key="allow_insecure", include_alpn=False)
    if node.pinned_certchain_sha256:
        params["pinned_certchain_sha256"] = node.pinned_certchain_sha256
    return build_uri(
        "juicity", node.server, node.port, node.name,
        userinfo=format_userinfo(node.uuid, node.password),
        params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlsplit(line)
        if url.path not in {"", "/"}:
            return None
        query = parse_single_query(url.query)
        if query is None or not (set(query) <= _ALLOWED_JUICITY_QUERY_KEYS):
            return None
        auth = parse_host_and_optional_port(url.netloc)
        if auth is None:
            return None
        userinfo, server, port = auth
        if ":" not in userinfo:
            return None
        raw_uuid, raw_password = userinfo.split(":", 1)
        uuid = urllib.parse.unquote(raw_uuid)
        password = urllib.parse.unquote(raw_password)
        if not uuid or not password:
            return None

        insecure_vals = [query[k] for k in ("allow_insecure", "allowInsecure", "insecure") if k in query]
        parsed_insecures = [parse_bool_flag(v) for v in insecure_vals]
        if any(v is None for v in parsed_insecures) or len(set(parsed_insecures)) > 1:
            return None
        skip_cert_verify = parsed_insecures[0] if parsed_insecures else False

        cc = query.get("congestion_control") or None
        if cc is not None and cc not in _JUICITY_CC:
            return None
        pinned = query.get("pinned_certchain_sha256") or None
        if "pinned_certchain_sha256" in query and (not pinned or any(c.isspace() for c in pinned)):
            return None

        parsed_url = urllib.parse.ParseResult(url.scheme, "", url.path, "", url.query, url.fragment)
        return JuicityNode(
            name=parse_link_name(parsed_url, server, port),
            type=Protocol.JUICITY,
            server=server,
            port=port,
            uuid=uuid,
            password=password,
            congestion_controller=cc,
            pinned_certchain_sha256=pinned,
            tls=TLSSettings(
                enabled=True,
                server_name=query.get("sni") or None,
                skip_cert_verify=skip_cert_verify,
            ),
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, _constraints: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, JuicityNode)
    issues: list[IssueDraft] = []
    if node.congestion_controller is not None and node.congestion_controller not in _JUICITY_CC:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            f"Juicity congestion_controller '{node.congestion_controller}' is not supported by {platform}",
            "congestion_controller",
            code="conversion.invalid-value",
        ))
    if node.pinned_certchain_sha256 is not None and any(c.isspace() for c in node.pinned_certchain_sha256):
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            "Juicity pinned_certchain_sha256 must not contain whitespace",
            "pinned_certchain_sha256",
            code="conversion.invalid-value",
        ))
    return issues


CODEC = LinkCodec(
    Protocol.JUICITY,
    frozenset({"dae"}),
    build,
    schemes=frozenset({"juicity"}),
    parse=parse,
    check=check,
    supported_fields=frozenset({"uuid", "password", "congestion_controller", "pinned_certchain_sha256"}),
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=frozenset({"server_name", "skip_cert_verify"}),
)
