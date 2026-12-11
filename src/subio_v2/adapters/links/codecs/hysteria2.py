import re
import urllib.parse

from subio_v2.adapters.checks import TlsMode, check_hysteria2
from subio_v2.adapters.links.codecs._base import (
    LINK_TLS_FIELDS,
    LinkCodec,
    add_tls_params,
    build_uri,
    decode_ech_token,
    encode_ech_opts,
    format_authority,
    format_token_userinfo,
    normalize_sha256_pin,
    parse_bool_flag,
    parse_link_name,
    parse_single_query,
    quote_name,
    require_sha256_pin,
)
from subio_v2.core.nodes import Hysteria2Node, Node, Protocol, TLSSettings
from subio_v2.core.results import IssueDraft, IssueSeverity

_MBPS_RE = re.compile(r"^\s*([0-9]+)\s*(?:Mbps)?\s*$", re.IGNORECASE)
_ALLOWED_HY2_QUERY_KEYS = frozenset({
    "sni", "insecure", "allowInsecure", "alpn", "pinSHA256", "ech",
    "obfs", "obfs-password", "upmbps", "downmbps", "mport",
})


def _extract_mbps(raw: str | None) -> int | None:
    if raw is None:
        return None
    match = _MBPS_RE.fullmatch(raw)
    if match is None:
        return None
    val = int(match[1])
    return val if 0 < val <= 4_294_967_295 else None


def _normalize_ports_spec(raw: str) -> str | None:
    items = [part.strip() for part in raw.split(",")]
    if not items or any(not item for item in items):
        return None
    normalized: list[str] = []
    for item in items:
        parts = item.replace(":", "-").split("-")
        if len(parts) not in {1, 2} or not all(p.isascii() and p.isdigit() and len(p) <= 5 for p in parts):
            return None
        start, end = int(parts[0]), int(parts[-1])
        if not 1 <= start <= end <= 65535:
            return None
        normalized.append(str(start) if len(parts) == 1 else f"{start}-{end}")
    return ",".join(normalized)


def _parse_hy2_authority(netloc: str) -> tuple[str, str, int, str | None] | None:
    userinfo, has_at, hostport = netloc.rpartition("@")
    if not has_at:
        userinfo, hostport = "", netloc
    if not hostport:
        return None
    if hostport.startswith("["):
        end = hostport.find("]")
        if end <= 1:
            return None
        server = hostport[1:end]
        rest = hostport[end + 1 :]
        if rest == "":
            port_spec = ""
        elif rest.startswith(":"):
            port_spec = rest[1:]
        else:
            return None
    else:
        server, sep, port_spec = hostport.partition(":")
        if not server or (sep and not port_spec):
            return None

    if not port_spec:
        return userinfo, server, 443, None
    if port_spec.isascii() and port_spec.isdigit():
        port = int(port_spec)
        return (userinfo, server, port, None) if 1 <= port <= 65535 else None

    normalized = _normalize_ports_spec(port_spec)
    if normalized is None:
        return None
    segments = normalized.split(",")
    first = segments[0]
    primary_port = int(first.split("-", 1)[0])
    hop_ports = ",".join(segments[1:]) if (len(segments) > 1 and "-" not in first) else normalized
    return userinfo, server, primary_port, hop_ports


def build_target(node: Node, target: str) -> str:
    assert isinstance(node, Hysteria2Node)
    params: dict[str, str] = {}
    add_tls_params(params, node.tls, insecure_key="insecure")
    if node.tls.certificate_sha256:
        params["pinSHA256"] = require_sha256_pin(node.tls.certificate_sha256)
    if target == "v2rayn" and (ech := encode_ech_opts(node.tls.ech_opts)):
        params["ech"] = ech
    if node.obfs:
        params["obfs"] = node.obfs
        if node.obfs_password:
            params["obfs-password"] = node.obfs_password
    if node.up is not None:
        params["upmbps"] = str(_extract_mbps(node.up))
    if node.down is not None:
        params["downmbps"] = str(_extract_mbps(node.down))

    ports = _normalize_ports_spec(node.ports) if node.ports else None
    if ports and target == "v2rayn":
        params["mport"] = ports
    if ports and target == "dae":
        first_is_port = ports.split(",", 1)[0] == str(node.port)
        authority = f"{format_authority(node.server, node.port).rsplit(':', 1)[0]}:{ports}" if first_is_port else f"{format_authority(node.server, node.port)},{ports}"
        url = f"hysteria2://{format_token_userinfo(node.password)}{authority}/"
        if params:
            url += f"?{urllib.parse.urlencode(params)}"
        return f"{url}#{quote_name(node.name)}"

    return build_uri(
        "hysteria2", node.server, node.port, node.name,
        userinfo=format_token_userinfo(node.password), path="/", params=params,
    )


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlsplit(line)
        if url.path not in {"", "/"}:
            return None
        query = parse_single_query(url.query)
        if query is None or not (set(query) <= _ALLOWED_HY2_QUERY_KEYS):
            return None
        auth = _parse_hy2_authority(url.netloc)
        if auth is None:
            return None
        userinfo, server, port, authority_ports = auth
        if authority_ports is not None and "mport" in query:
            return None
        ports = authority_ports
        if "mport" in query and query["mport"]:
            ports = _normalize_ports_spec(query["mport"])
            if ports is None:
                return None

        if "insecure" in query and "allowInsecure" in query and query["insecure"] != query["allowInsecure"]:
            return None
        insecure = parse_bool_flag(query.get("insecure", query.get("allowInsecure")))
        if insecure is None:
            return None
        alpn = query["alpn"].split(",") if "alpn" in query else None
        if alpn is not None and any(not value or value != value.strip() for value in alpn):
            return None

        pin_sha256: str | None = None
        if "pinSHA256" in query and query["pinSHA256"]:
            pin_sha256 = normalize_sha256_pin(query["pinSHA256"])
            if pin_sha256 is None:
                return None
        elif "pinSHA256" in query:
            return None

        ech_opts = None
        if "ech" in query:
            ech_b64 = decode_ech_token(query["ech"])
            if ech_b64 is None:
                return None
            ech_opts = {"enable": True, "config": ech_b64}

        obfs = query.get("obfs") or None
        if obfs == "none":
            obfs = None
        obfs_password = query.get("obfs-password") or None
        if obfs_password and not obfs:
            return None

        up: str | None = None
        if "upmbps" in query and query["upmbps"]:
            if not (query["upmbps"].isascii() and query["upmbps"].isdigit()) or not 0 < int(query["upmbps"]) <= 4_294_967_295:
                return None
            up = f"{int(query['upmbps'])} Mbps"
        down: str | None = None
        if "downmbps" in query and query["downmbps"]:
            if not (query["downmbps"].isascii() and query["downmbps"].isdigit()) or not 0 < int(query["downmbps"]) <= 4_294_967_295:
                return None
            down = f"{int(query['downmbps'])} Mbps"

        parsed_url = urllib.parse.ParseResult(url.scheme, "", url.path, "", url.query, url.fragment)
        return Hysteria2Node(
            name=parse_link_name(parsed_url, server, port),
            type=Protocol.HYSTERIA2,
            server=server,
            port=port,
            password=urllib.parse.unquote(userinfo) if userinfo else "",
            ports=ports,
            up=up,
            down=down,
            obfs=obfs,
            obfs_password=obfs_password,
            tls=TLSSettings(
                enabled=True,
                server_name=query.get("sni") or None,
                skip_cert_verify=insecure,
                alpn=alpn,
                certificate_sha256=pin_sha256,
                ech_opts=ech_opts,
            ),
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, constraints: dict, target: str) -> list[IssueDraft]:
    assert isinstance(node, Hysteria2Node)
    issues = check_hysteria2(node, constraints, target, check_port_hopping=False)
    for field_name, raw in (("up", node.up), ("down", node.down)):
        if raw is not None and _extract_mbps(raw) is None:
            issues.append(IssueDraft(
                IssueSeverity.ERROR,
                f"Hysteria2 '{field_name}' must be a positive integer Mbps value for {target}",
                field_name,
                code="conversion.invalid-value",
            ))
    if node.ports is not None and _normalize_ports_spec(node.ports) is None:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            "Hysteria2 ports must be comma-separated ports or port ranges",
            "ports",
            code="conversion.invalid-value",
        ))
    if node.tls.certificate_sha256 and normalize_sha256_pin(node.tls.certificate_sha256) is None:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            "Certificate SHA-256 pin must be 64 hexadecimal characters",
            "tls.certificate_sha256",
            code="conversion.invalid-value",
        ))
    return issues


CODEC = LinkCodec(
    Protocol.HYSTERIA2,
    frozenset({"dae", "v2rayn"}),
    build_target=build_target,
    schemes=frozenset({"hysteria2", "hy2"}),
    parse=parse,
    check=check,
    target_constraints={
        "dae": {"features": {"obfs"}, "obfs_modes": {"salamander"}},
        "v2rayn": {"features": {"obfs"}, "obfs_modes": {"salamander"}},
    },
    supported_fields=frozenset({"password", "obfs", "obfs_password", "up", "down", "ports"}),
    tls_mode=TlsMode.REQUIRED,
    supported_tls_fields=LINK_TLS_FIELDS | frozenset({"certificate_sha256"}),
    supported_tls_fields_by_target={"v2rayn": frozenset({"ech_opts"})},
)
