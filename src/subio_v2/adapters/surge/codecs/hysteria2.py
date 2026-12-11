from __future__ import annotations

from typing import Any

from subio_v2.adapters.checks import TlsMode, check_hysteria2 as _check_hysteria2
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import (
    SurgeParseError,
    int_param,
    param_group,
    str_param,
    tls_param,
)
from subio_v2.adapters.surge.syntax import SurgeParameter, SurgeProxyRecord
from subio_v2.core.nodes import Hysteria2Node, Node, Protocol
from subio_v2.core.results import IssueDraft


def _parse_obfs(_record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
    salamander, gecko = values.get("salamander-password"), values.get("gecko-password")
    if salamander and gecko:
        raise SurgeParseError("Failed to parse Surge proxy line", code="parse.line", raw_message=True)
    if salamander:
        return {"obfs": "salamander", "obfs_password": salamander}
    if gecko:
        return {"obfs": "gecko", "obfs_password": gecko}
    return {"obfs": values.get("obfs"), "obfs_password": values.get("obfs-password")}


def _emit_obfs(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
    assert isinstance(node, Hysteria2Node)
    if node.obfs in {"salamander", "gecko"} and node.obfs_password:
        return [SurgeParameter(f"{node.obfs}-password", node.obfs_password)]
    return []


def _validate_raw_hysteria2(values: dict[str, str], _keyword: str) -> None:
    if values.get("port-hopping") and values.get("underlying-proxy"):
        raise ValueError("port-hopping cannot be combined with underlying-proxy")


def check_hysteria2(node: Node, proto_caps: dict) -> list[IssueDraft]:
    return _check_hysteria2(node, proto_caps, "surge") if isinstance(node, Hysteria2Node) else []


CODECS = (
    _spec(
        "hysteria2",
        protocol=Protocol.HYSTERIA2,
        check=check_hysteria2,
        raw_validator=_validate_raw_hysteria2,
        udp=SurgeUdpBehavior.AUTOMATIC,
        params=(
            str_param("password", default=""),
            str_param("download-bandwidth", "down", aliases=("down",)),
            param_group(
                consumed_keys=("salamander-password", "gecko-password", "obfs", "obfs-password"),
                parse_kwargs=_parse_obfs,
                emit_params=_emit_obfs,
            ),
            str_param("port-hopping", "ports"),
            int_param("port-hopping-interval", "hop_interval", strict_parse_error=False),
            tls_param(),
        ),
        constraints={"features": {"obfs"}, "obfs_modes": {"salamander", "gecko"}},
        supported_fields=("password", "ports", "hop_interval", "down", "obfs", "obfs_password"),
        dropped_warning_fields=("up", "handshake_timeout"),
        tls_mode=TlsMode.REQUIRED,
    ),
)
