import base64
import json

from subio_v2.adapters.checks import check_cipher, check_reality, check_transport
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    add_transport_params,
    decode_base64_unpadded,
    join_comma_values,
    parse_query_transport,
)
from subio_v2.core.nodes import Node, Protocol, TLSSettings, VmessNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_VMESS_CIPHERS = {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"}


def build(node: Node) -> str:
    assert isinstance(node, VmessNode)
    data = {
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
    return "vmess://" + base64.b64encode(json.dumps(data).encode()).decode()


def parse(line: str) -> Node | None:
    try:
        data = json.loads(decode_base64_unpadded(line.removeprefix("vmess://")).decode())
        network = data.get("net", "tcp")
        if network == "tcp" and data.get("type", "none") not in {"", "none"}:
            return None
        transport = parse_query_transport(
            network, data, include_http=True, grpc_service_key="path", include_grpc_extra=False
        )
        raw_port, raw_aid = data.get("port"), data.get("aid", 0)
        if type(raw_port) is bool or type(raw_aid) is bool:
            return None
        return VmessNode(
            name=data.get("ps", "VMess"), type=Protocol.VMESS,
            server=data.get("add"), port=int(raw_port), uuid=data.get("id"),
            alter_id=int(raw_aid), cipher=data.get("scy", "auto"), transport=transport,
            tls=TLSSettings(
                enabled=data.get("tls") == "tls",
                server_name=data.get("sni") or None,
                alpn=data["alpn"].split(",") if data.get("alpn") else None,
            ),
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, VmessNode)
    warnings: list[IssueDraft] = []
    if node.tls.skip_cert_verify:
        warnings.append(IssueDraft(
            IssueSeverity.ERROR, "VMess links cannot preserve skipped certificate verification",
            "tls.skip_cert_verify", code="conversion.unsupported-platform-field",
        ))
    return (
        warnings
        + check_cipher(node.cipher, proto_caps, platform)
        + check_transport(node, proto_caps, platform)
        + check_reality(node, proto_caps, platform, protocol_label="VMess")
    )


CODEC = LinkCodec(
    Protocol.VMESS, frozenset({"dae", "v2rayn"}), build,
    schemes=frozenset({"vmess"}), parse=parse, check=check,
    target_constraints={
        "dae": {"ciphers": _VMESS_CIPHERS, "transports": {"tcp", "ws", "h2", "grpc"}},
        "v2rayn": {"ciphers": _VMESS_CIPHERS, "transports": {"tcp", "ws", "h2", "grpc", "http"}},
    },
)
