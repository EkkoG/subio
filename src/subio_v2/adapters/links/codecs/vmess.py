import base64
import json
import urllib.parse

from subio_v2.adapters.checks import TlsMode, check_cipher, check_transport
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    add_transport_params,
    decode_base64_unpadded,
    join_comma_values,
    normalize_sha256_pin,
    parse_bool_flag,
    parse_link_name,
    parse_query_tls,
    parse_query_transport,
    parse_single_query,
    require_sha256_pin,
)
from subio_v2.core.nodes import GRPC_MODES, Network, Node, Protocol, TLSSettings, VmessNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_VMESS_CIPHERS = {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"}
_ALLOWED_VMESS_URI_QUERY_KEYS = frozenset({
    "type", "encryption", "security", "sni", "alpn", "fp",
    "allowInsecure", "insecure", "pcs", "vcn", "ech",
    "path", "host", "headerType", "serviceName", "mode", "authority",
})


def build_target(node: Node, target: str) -> str:
    assert isinstance(node, VmessNode)
    data: dict[str, str] = {
        "v": "2", "ps": node.name, "add": node.server, "port": str(node.port),
        "id": node.uuid, "aid": str(node.alter_id), "scy": node.cipher or "auto",
        "net": node.transport.network_value, "type": "none",
        "host": "", "path": "", "tls": "", "sni": "", "alpn": "",
    }
    add_transport_params(data, node.transport, include_http=True, grpc_service_key="path")
    if node.tls.enabled:
        data["tls"] = "tls"
        data["sni"] = node.tls.server_name or ""
        data["alpn"] = join_comma_values(node.tls.alpn or [], field="tls.alpn")
        if node.tls.client_fingerprint:
            data["fp"] = node.tls.client_fingerprint
        if target == "v2rayn":
            if node.tls.skip_cert_verify:
                data["insecure"] = "1"
            if node.tls.certificate_sha256:
                data["pcs"] = require_sha256_pin(node.tls.certificate_sha256)
            if node.tls.verify_name:
                data["vcn"] = node.tls.verify_name
    return "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()


def _parse_standard_uri(line: str) -> Node | None:
    url = urllib.parse.urlparse(line)
    query = parse_single_query(url.query)
    if query is None or not (set(query) <= _ALLOWED_VMESS_URI_QUERY_KEYS):
        return None
    tls = parse_query_tls(
        query, url.hostname, default_security="none",
        allowed_securities=frozenset({"none", "tls"}),
    )
    if tls is None:
        return None
    network = "tcp" if (raw_net := query.get("type", "tcp")) == "raw" else raw_net
    if network not in {
        Network.TCP.value, Network.WS.value, Network.H2.value,
        Network.HTTP.value, Network.GRPC.value, Network.HTTPUPGRADE.value,
    }:
        return None
    if query.get("headerType", "none") not in {"", "none"}:
        return None
    if network == "tcp" and any(k in query for k in ("host", "path")):
        return None
    if any(k in query for k in ("authority", "serviceName", "mode")) and network != "grpc":
        return None
    if "mode" in query and query["mode"] not in GRPC_MODES:
        return None
    cipher = query.get("encryption") or "auto"
    return VmessNode(
        name=parse_link_name(url, url.hostname, url.port),
        type=Protocol.VMESS,
        server=url.hostname,
        port=url.port,
        uuid=urllib.parse.unquote(url.username) if url.username else "",
        alter_id=0,
        cipher=cipher,
        transport=parse_query_transport(network, query, include_http=True),
        tls=tls,
    )


def parse(line: str) -> Node | None:
    try:
        body = line.removeprefix("vmess://")
        if "@" in body.partition("#")[0]:
            return _parse_standard_uri(line)
        data = json.loads(decode_base64_unpadded(body).decode())
        if not isinstance(data, dict):
            return None
        network = data.get("net", "tcp")
        if network == "tcp" and data.get("type", "none") not in {"", "none"}:
            return None
        transport = parse_query_transport(
            network, data, include_http=True, grpc_service_key="path", include_grpc_extra=False,
        )
        raw_port, raw_aid = data.get("port"), data.get("aid", 0)
        if type(raw_port) is bool or type(raw_aid) is bool:
            return None
        tls_enabled = data.get("tls") == "tls"
        raw_insecure = data.get("insecure", data.get("allowInsecure"))
        if isinstance(raw_insecure, bool):
            skip_cert_verify = raw_insecure
        elif type(raw_insecure) is int:
            if raw_insecure not in {0, 1}:
                return None
            skip_cert_verify = raw_insecure == 1
        else:
            parsed_insecure = parse_bool_flag(raw_insecure, default=False)
            if parsed_insecure is None:
                return None
            skip_cert_verify = parsed_insecure
        if skip_cert_verify and not tls_enabled:
            return None

        certificate_sha256: str | None = None
        if raw_pcs := data.get("pcs"):
            if not tls_enabled:
                return None
            certificate_sha256 = normalize_sha256_pin(raw_pcs)
            if certificate_sha256 is None:
                return None

        verify_name: str | None = None
        if raw_vcn := data.get("vcn"):
            if not tls_enabled or not isinstance(raw_vcn, str) or any(c.isspace() for c in raw_vcn):
                return None
            verify_name = raw_vcn

        raw_fp = data.get("fp")
        if raw_fp and (not tls_enabled or not isinstance(raw_fp, str)):
            return None

        return VmessNode(
            name=data.get("ps", "VMess"),
            type=Protocol.VMESS,
            server=data.get("add"),
            port=int(raw_port),
            uuid=data.get("id") or "",
            alter_id=int(raw_aid),
            cipher=data.get("scy", "auto"),
            transport=transport,
            tls=TLSSettings(
                enabled=tls_enabled,
                server_name=data.get("sni") or None,
                alpn=data["alpn"].split(",") if data.get("alpn") else None,
                client_fingerprint=raw_fp or None,
                skip_cert_verify=skip_cert_verify,
                certificate_sha256=certificate_sha256,
                verify_name=verify_name,
            ),
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, VmessNode)
    issues = check_cipher(node.cipher, proto_caps, platform) + check_transport(node, proto_caps, platform)
    if platform == "dae" and node.alter_id != 0:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            "VMess non-zero alter_id is not supported by dae",
            "alter_id",
            code="conversion.unsupported-platform-field",
        ))
    if platform == "v2rayn" and node.tls.certificate_sha256 and normalize_sha256_pin(node.tls.certificate_sha256) is None:
        issues.append(IssueDraft(
            IssueSeverity.ERROR,
            "Certificate SHA-256 pin must be 64 hexadecimal characters",
            "tls.certificate_sha256",
            code="conversion.invalid-value",
        ))
    return issues


CODEC = LinkCodec(
    Protocol.VMESS,
    frozenset({"dae", "v2rayn"}),
    build_target=build_target,
    schemes=frozenset({"vmess"}),
    parse=parse,
    check=check,
    supported_fields=frozenset({"uuid", "alter_id", "cipher"}),
    tls_mode=TlsMode.OPTIONAL,
    supported_tls_fields=frozenset({"server_name", "alpn", "client_fingerprint"}),
    supported_tls_fields_by_target={
        "v2rayn": frozenset({"skip_cert_verify", "certificate_sha256", "verify_name"}),
    },
    require_tls_enabled_for_subfields=True,
    supports_transport=True,
    target_constraints={
        "dae": {"ciphers": _VMESS_CIPHERS, "transports": {"tcp", "ws", "h2", "grpc", "httpupgrade"}},
        "v2rayn": {"ciphers": _VMESS_CIPHERS, "transports": {"tcp", "ws", "h2", "grpc", "http", "httpupgrade"}},
    },
)
