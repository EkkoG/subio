import urllib.parse

from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    build_uri,
    decode_base64_unpadded,
    format_userinfo,
    parse_host_and_optional_port,
    parse_link_name,
)
from subio_v2.core.nodes import Node, Protocol, Socks5Node


def build(node: Node) -> str:
    assert isinstance(node, Socks5Node)
    return build_uri(
        "socks5", node.server, node.port, node.name,
        userinfo=format_userinfo(node.username, node.password),
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlsplit(line)
        if url.path not in {"", "/"} or url.query:
            return None
        auth = parse_host_and_optional_port(url.netloc)
        if auth is None:
            return None
        userinfo, server, port = auth
        username: str | None = None
        password: str | None = None
        if userinfo:
            if ":" in userinfo:
                raw_u, raw_p = userinfo.split(":", 1)
                username = urllib.parse.unquote(raw_u) if raw_u != "" else None
                password = urllib.parse.unquote(raw_p) if raw_p != "" else None
            else:
                decoded = decode_base64_unpadded(
                    urllib.parse.unquote(userinfo), urlsafe=True, validate=True,
                ).decode("utf-8")
                if ":" not in decoded:
                    return None
                raw_u, raw_p = decoded.split(":", 1)
                username = raw_u if raw_u != "" else None
                password = raw_p if raw_p != "" else None
        parsed_url = urllib.parse.ParseResult(url.scheme, "", url.path, "", url.query, url.fragment)
        return Socks5Node(
            name=parse_link_name(parsed_url, server, port),
            type=Protocol.SOCKS5,
            server=server,
            port=port,
            username=username,
            password=password,
        )
    except Exception:  # noqa: BLE001
        return None


CODEC = LinkCodec(
    Protocol.SOCKS5,
    frozenset({"dae", "v2rayn"}),
    build,
    schemes=frozenset({"socks5", "socks"}),
    parse=parse,
    supported_fields=frozenset({"username", "password"}),
)
