import base64
import urllib.parse

from subio_v2.adapters.checks import check_allowed_option, check_cipher
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    decode_base64_unpadded,
    format_authority,
    parse_single_query,
)
from subio_v2.core.nodes import Node, Protocol, ShadowsocksRNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_SSR_CIPHERS = frozenset({
    "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
    "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
    "rc4-md5", "chacha20", "chacha20-ietf", "xchacha20", "salsa20", "none",
})
_SSR_PROTOCOLS = frozenset({
    "origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1",
    "auth_chain_a", "auth_chain_b",
})
_SSR_OBFS = frozenset({
    "plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth",
})
_ALLOWED_SSR_QUERY_KEYS = frozenset({"obfsparam", "protoparam", "remarks", "group"})


def _b64url_unpadded(text: str) -> str:
    return base64.urlsafe_b64encode(text.encode("utf-8")).decode("ascii").rstrip("=")


def build(node: Node) -> str:
    assert isinstance(node, ShadowsocksRNode)
    authority = format_authority(node.server, node.port)
    params: dict[str, str] = {}
    if node.obfs_param:
        params["obfsparam"] = _b64url_unpadded(node.obfs_param)
    if node.protocol_param:
        params["protoparam"] = _b64url_unpadded(node.protocol_param)
    params["remarks"] = _b64url_unpadded(node.name)
    inner = (
        f"{authority}:{node.ssr_protocol}:{node.cipher}:{node.obfs}:"
        f"{_b64url_unpadded(node.password)}/?{urllib.parse.urlencode(params)}"
    )
    return f"ssr://{_b64url_unpadded(inner)}"


def parse(line: str) -> Node | None:
    try:
        raw_payload = line.removeprefix("ssr://").strip()
        if not raw_payload:
            return None
        decoded = decode_base64_unpadded(raw_payload, urlsafe=True, validate=True).decode("utf-8")
        if "/?" in decoded:
            main_part, _, query_part = decoded.partition("/?")
        elif "?" in decoded:
            main_part, _, query_part = decoded.partition("?")
        else:
            main_part, query_part = decoded.rstrip("/"), ""

        parts = main_part.rsplit(":", 5)
        if len(parts) != 6:
            return None
        raw_host, raw_port, ssr_protocol, cipher, obfs, b64_password = parts
        if not raw_host or not (raw_port.isascii() and raw_port.isdigit()):
            return None
        port = int(raw_port)
        if not 1 <= port <= 65535:
            return None
        server = raw_host[1:-1] if raw_host.startswith("[") and raw_host.endswith("]") else raw_host
        if not server or not ssr_protocol or not cipher or not obfs:
            return None
        password = decode_base64_unpadded(b64_password, urlsafe=True, validate=True).decode("utf-8")

        query = parse_single_query(query_part)
        if query is None or not (set(query) <= _ALLOWED_SSR_QUERY_KEYS):
            return None

        def _dec_opt(key: str) -> str | None:
            raw = query.get(key)
            if not raw:
                return None
            return decode_base64_unpadded(raw, urlsafe=True, validate=True).decode("utf-8")

        if "group" in query and query["group"]:
            decode_base64_unpadded(query["group"], urlsafe=True, validate=True).decode("utf-8")

        name = _dec_opt("remarks") or f"{server}:{port}"
        return ShadowsocksRNode(
            name=name,
            type=Protocol.SHADOWSOCKSR,
            server=server,
            port=port,
            cipher=cipher,
            password=password,
            ssr_protocol=ssr_protocol,
            obfs=obfs,
            obfs_param=_dec_opt("obfsparam"),
            protocol_param=_dec_opt("protoparam"),
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, ShadowsocksRNode)
    issues = check_cipher(node.cipher, proto_caps, platform, with_suggestion=True)
    if not node.ssr_protocol:
        issues.append(IssueDraft(IssueSeverity.ERROR, "SSR requires ssr_protocol", "ssr_protocol", code="conversion.invalid-value"))
    else:
        issues.extend(check_allowed_option(
            node.ssr_protocol, proto_caps, "protocols", label="SSR protocol", field="ssr_protocol", platform=platform, plural="protocols",
        ))
    if not node.obfs:
        issues.append(IssueDraft(IssueSeverity.ERROR, "SSR requires obfs", "obfs", code="conversion.invalid-value"))
    else:
        issues.extend(check_allowed_option(
            node.obfs, proto_caps, "obfs_modes", label="SSR obfs", field="obfs", platform=platform, plural="obfs modes",
        ))
    return issues


CODEC = LinkCodec(
    Protocol.SHADOWSOCKSR,
    frozenset({"dae"}),
    build,
    schemes=frozenset({"ssr"}),
    parse=parse,
    check=check,
    supported_fields=frozenset({"cipher", "password", "obfs", "ssr_protocol", "obfs_param", "protocol_param"}),
    target_constraints={
        "dae": {"ciphers": _SSR_CIPHERS, "protocols": _SSR_PROTOCOLS, "obfs_modes": _SSR_OBFS},
    },
)
