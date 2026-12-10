from __future__ import annotations

from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import (
    SurgeEmissionError,
    int_param,
    param_group,
    str_param,
)
from subio_v2.adapters.surge.syntax import SurgeParameter
from subio_v2.core.nodes import Node, Protocol, SSHNode


def _emit_fingerprints(node: Node, _keystore: dict[int, str]) -> list[SurgeParameter]:
    assert isinstance(node, SSHNode)
    out: list[SurgeParameter] = []
    for fp in node.server_fingerprints or []:
        if not fp or "," in fp:
            raise SurgeEmissionError(
                "Surge server fingerprints cannot contain commas or empty elements",
                field="server_fingerprints",
                code="conversion.invalid-value",
            )
        out.append(SurgeParameter("server-fingerprint", fp))
    return out


CODECS = (
    _spec(
        "ssh",
        protocol=Protocol.SSH,
        udp=SurgeUdpBehavior.UNSUPPORTED,
        params=(
            str_param("username", default=""),
            str_param("password"),
            param_group(
                consumed_keys=("private-key",),
                parse_kwargs=lambda _r, values: {"private_key": None, "keystore_id": values.get("private-key") or None},
                emit_params=lambda node, keystore: (
                    [SurgeParameter("private-key", key_ref)]
                    if (key_ref := node.keystore_id or keystore.get(id(node)) or node.private_key)
                    else []
                ),
            ),
            int_param("idle-timeout", strict_parse_error=False),
            param_group(
                consumed_keys=("server-fingerprint",),
                multi_value_keys=("server-fingerprint",),
                parse_kwargs=lambda record, _v: {
                    "server_fingerprints": [
                        fp for val in record.parameters.get_all("server-fingerprint") for fp in val.split(",") if fp
                    ] or None
                },
                emit_params=_emit_fingerprints,
            ),
        ),
        constraints={"auth_methods": {"password", "private_key"}},
        supported_fields=("username", "password", "private_key", "keystore_id", "idle_timeout", "server_fingerprints"),
    ),
)
