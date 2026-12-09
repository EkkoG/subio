import base64
import json

from subio_v2.adapters.checks import check_cipher, check_reality, check_transport
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    decode_base64_unpadded,
    join_comma_values,
)
from subio_v2.core.nodes import Network, Node, Protocol, TLSSettings, TransportSettings, VmessNode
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
    tr = node.transport
    if tr.network == Network.WS:
        data["path"] = tr.path or ""
        if tr.headers and "Host" in tr.headers:
            data["host"] = tr.headers["Host"]
    elif tr.network == Network.H2:
        data["path"] = tr.path or ""
        if tr.host:
            data["host"] = join_comma_values(tr.host if isinstance(tr.host, list) else [tr.host], field="transport.host")
    elif tr.network == Network.GRPC:
        data["path"] = tr.grpc_service_name or ""
    elif tr.network == Network.HTTP:
        data["path"] = join_comma_values([tr.path] if isinstance(tr.path, str) else tr.path or [], field="transport.path")
        if tr.headers and "Host" in tr.headers:
            data["host"] = tr.headers["Host"]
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
        try:
            network_value: Network | str = Network(network)
        except ValueError:
            network_value = network
        transport = TransportSettings(network=network_value)
        if network == Network.WS.value:
            transport.path = data.get("path")
            if data.get("host"):
                transport.headers = {"Host": data["host"]}
        elif network == Network.H2.value:
            transport.path = data.get("path")
            if data.get("host"):
                transport.host = data["host"].split(",")
        elif network == Network.GRPC.value:
            transport.grpc_service_name = data.get("path")
        elif network == Network.HTTP.value:
            transport.path = data["path"].split(",") if data.get("path") else None
            if data.get("host"):
                transport.headers = {"Host": data["host"]}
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
