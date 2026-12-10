from __future__ import annotations

from subio_v2.adapters.checks import TlsMode, check_hysteria2 as _check_hysteria2
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._shared import SurgeProtocolParseContext, _server_str
from subio_v2.core.nodes import Hysteria2Node, Node, Protocol
from subio_v2.core.results import IssueDraft


def parse_hysteria2(context: SurgeProtocolParseContext) -> Node | None:
    values = context.values
    salamander, gecko = values.get("salamander-password"), values.get("gecko-password")
    if salamander and gecko:
        return None
    if salamander:
        obfs, obfs_password = "salamander", salamander
    elif gecko:
        obfs, obfs_password = "gecko", gecko
    else:
        obfs, obfs_password = values.get("obfs"), values.get("obfs-password")
    return Hysteria2Node(
        name=context.record.name, type=Protocol.HYSTERIA2, server=context.server, port=context.port,
        password=values.get("password", ""),
        up=values.get("upload-bandwidth") or values.get("up"),
        down=values.get("download-bandwidth") or values.get("down"),
        ports=values.get("port-hopping"),
        hop_interval=context.get_int("port-hopping-interval"),
        obfs=obfs, obfs_password=obfs_password,
        tls=context.build_tls(enabled=True), udp=True,
    )


def check_hysteria2(node: Node, proto_caps: dict) -> list[IssueDraft]:
    return _check_hysteria2(node, proto_caps, "surge") if isinstance(node, Hysteria2Node) else []


def emit_hysteria2(node: Node, _: dict[int, str]) -> list[str]:
    assert isinstance(node, Hysteria2Node)
    parts = ["hysteria2", _server_str(node), str(node.port)]
    for key, val in (("password", node.password), ("download-bandwidth", node.down), ("upload-bandwidth", node.up)):
        if val:
            parts.append(f"{key}={val}")
    if node.obfs in {"salamander", "gecko"} and node.obfs_password:
        parts.append(f"{node.obfs}-password={node.obfs_password}")
    if node.ports:
        parts.append(f"port-hopping={node.ports}")
    if node.hop_interval is not None:
        parts.append(f"port-hopping-interval={node.hop_interval}")
    return parts


_HY2_EMITTED = (
    "password", "download-bandwidth", "upload-bandwidth",
    "salamander-password", "gecko-password", "port-hopping", "port-hopping-interval",
)

CODECS = (
    _spec(
        "hysteria2", protocol=Protocol.HYSTERIA2, check=check_hysteria2,
        udp=SurgeUdpBehavior.AUTOMATIC, parser=parse_hysteria2, emitter=emit_hysteria2,
        consumed=(*_HY2_EMITTED, "up", "down", "obfs", "obfs-password"),
        emitted=_HY2_EMITTED,
        normalized=(
            ("up", "upload-bandwidth"), ("down", "download-bandwidth"),
            ("obfs", "salamander-password/gecko-password"),
            ("obfs-password", "salamander-password/gecko-password"),
        ),
        constraints={"features": {"obfs"}, "obfs_modes": {"salamander", "gecko"}},
        supported_fields=("password", "ports", "hop_interval", "up", "down", "obfs", "obfs_password"),
        tls_mode=TlsMode.REQUIRED,
    ),
)
