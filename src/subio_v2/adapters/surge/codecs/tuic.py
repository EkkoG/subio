from __future__ import annotations

from typing import Any

from subio_v2.adapters.checks import TlsMode, check_tuic_version
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import int_param, param_group, str_param, tls_param
from subio_v2.adapters.surge.syntax import SurgeParameter, SurgeProxyRecord
from subio_v2.core.nodes import Node, Protocol, TUICNode
from subio_v2.core.results import IssueDraft


def _parse_tuic_auth(record: SurgeProxyRecord, values: dict[str, str]) -> dict[str, Any]:
    try:
        version = 5 if record.type.lower() == "tuic-v5" else (int(values["version"]) if values.get("version") else None)
    except (TypeError, ValueError):
        version = None
    return {
        "token": values.get("token"),
        "password": values.get("password"),
        "uuid": values.get("uuid"),
        "version": version,
    }


def _emit_tuic_auth(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
    assert isinstance(node, TUICNode)
    pairs = (
        (("password", node.password), ("uuid", node.uuid))
        if node.effective_version == 5
        else (("token", node.token), ("version", str(node.version) if node.version else None))
    )
    return [SurgeParameter(key, val) for key, val in pairs if val]


def _validate_raw_tuic(values: dict[str, str], _keyword: str) -> None:
    if values.get("port-hopping") and values.get("underlying-proxy"):
        raise ValueError("port-hopping cannot be combined with underlying-proxy")


def check_tuic(node: Node, proto_caps: dict) -> list[IssueDraft]:
    assert isinstance(node, TUICNode)
    return check_tuic_version(node, proto_caps, "surge", check_port_hopping=True)


CODECS = tuple(
    _spec(
        kw,
        protocol=Protocol.TUIC,
        check=check_tuic,
        raw_validator=_validate_raw_tuic,
        udp=SurgeUdpBehavior.AUTOMATIC,
        resolve_keyword=lambda node: "tuic-v5" if node.effective_version == 5 else "tuic",
        params=(
            param_group(
                consumed_keys=auth_keys,
                parse_kwargs=_parse_tuic_auth,
                emit_params=_emit_tuic_auth,
            ),
            str_param("port-hopping", "ports"),
            int_param("port-hopping-interval", "hop_interval", strict_parse_error=False),
            tls_param(),
        ),
        constraints={"versions": {4, 5}},
        supported_fields=("token", "password", "uuid", "version", "ports", "hop_interval"),
        tls_mode=TlsMode.REQUIRED,
    )
    for kw, auth_keys in (("tuic", ("token", "version", "uuid", "password")), ("tuic-v5", ("uuid", "password", "version")))
)
