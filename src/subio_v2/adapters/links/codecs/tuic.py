import urllib.parse

from subio_v2.adapters.checks import TlsMode, check_tuic_version
from subio_v2.adapters.links.codecs._base import (
    LINK_TLS_FIELDS,
    LinkCodec,
    add_tls_params,
    build_uri,
    format_token_userinfo,
    format_userinfo,
    parse_bool_flag,
    parse_host_and_optional_port,
    parse_link_name,
    parse_single_query,
)
from subio_v2.core.dialect import DialectContext
from subio_v2.core.nodes import Node, Protocol, TLSSettings, TUICNode

_ALLOWED_TUIC_QUERY_KEYS = frozenset({
    "sni", "alpn", "allow_insecure", "allowInsecure", "insecure",
    "disable_sni", "congestion_control", "udp_relay_mode",
})
_TUIC_CC = frozenset({"cubic", "new_reno", "bbr"})
_TUIC_UDP_MODES = frozenset({"native", "quic"})


def build_target(node: Node, target: str) -> str:
    assert isinstance(node, TUICNode)
    params: dict[str, str] = {}
    add_tls_params(params, node.tls, insecure_key="allow_insecure")
    if target == "dae" and node.tls.sni_disabled:
        params["disable_sni"] = "1"
    if target == "v2rayn" and node.source_context == DialectContext("v2rayn", "text"):
        for extra_key in ("congestion_control", "udp_relay_mode"):
            if extra_val := node.extra.get(extra_key):
                params[extra_key] = str(extra_val)
    userinfo = (
        format_userinfo(node.uuid, node.password)
        if node.effective_version == 5
        else format_token_userinfo(node.token)
    )
    return build_uri("tuic", node.server, node.port, node.name, userinfo=userinfo, params=params)


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlsplit(line)
        if url.path not in {"", "/"}:
            return None
        query = parse_single_query(url.query)
        if query is None or not (set(query) <= _ALLOWED_TUIC_QUERY_KEYS):
            return None
        auth = parse_host_and_optional_port(url.netloc)
        if auth is None:
            return None
        userinfo, server, port = auth
        if not userinfo:
            return None
        if ":" in userinfo:
            raw_uuid, raw_password = userinfo.split(":", 1)
            uuid: str | None = urllib.parse.unquote(raw_uuid)
            password: str | None = urllib.parse.unquote(raw_password)
            token: str | None = None
            version = 5
        else:
            uuid = password = None
            token = urllib.parse.unquote(userinfo)
            version = 4

        insecure_vals = [query[k] for k in ("allow_insecure", "allowInsecure", "insecure") if k in query]
        parsed_insecures = [parse_bool_flag(v) for v in insecure_vals]
        if any(v is None for v in parsed_insecures) or len(set(parsed_insecures)) > 1:
            return None
        skip_cert_verify = parsed_insecures[0] if parsed_insecures else False

        disable_sni = parse_bool_flag(query.get("disable_sni"))
        if disable_sni is None:
            return None

        alpn = query["alpn"].split(",") if "alpn" in query and query["alpn"] != "" else None
        if "alpn" in query and (query["alpn"] == "" or any(not v or v != v.strip() for v in (alpn or ()))):
            return None

        extra: dict[str, str] = {}
        if (cc := query.get("congestion_control")) is not None and cc != "":
            if cc not in _TUIC_CC:
                return None
            extra["congestion_control"] = cc
        if (udp_mode := query.get("udp_relay_mode")) is not None and udp_mode != "":
            if udp_mode not in _TUIC_UDP_MODES:
                return None
            extra["udp_relay_mode"] = udp_mode

        parsed_url = urllib.parse.ParseResult(url.scheme, "", url.path, "", url.query, url.fragment)
        return TUICNode(
            name=parse_link_name(parsed_url, server, port),
            type=Protocol.TUIC,
            server=server,
            port=port,
            uuid=uuid,
            password=password,
            token=token,
            version=version,
            extra=extra,
            tls=TLSSettings(
                enabled=True,
                server_name=query.get("sni") or None,
                skip_cert_verify=skip_cert_verify,
                alpn=alpn,
                sni_disabled=disable_sni,
            ),
        )
    except Exception:  # noqa: BLE001
        return None


CODEC = LinkCodec(
    Protocol.TUIC,
    frozenset({"dae", "v2rayn"}),
    build_target=build_target,
    schemes=frozenset({"tuic"}),
    parse=parse,
    check=check_tuic_version,
    target_constraints={"dae": {"versions": {5}}, "v2rayn": {"versions": {5}}},
    supported_fields=frozenset({"token", "password", "uuid", "version"}),
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=LINK_TLS_FIELDS,
    supported_tls_fields_by_target={"dae": frozenset({"sni_disabled"})},
)
