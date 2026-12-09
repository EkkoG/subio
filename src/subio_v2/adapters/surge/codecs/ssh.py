from __future__ import annotations

from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._shared import SurgeProtocolParseContext, _server_str, _SurgeEmissionError
from subio_v2.core.nodes import Node, Protocol, SSHNode
from subio_v2.core.results import IssueDraft, IssueSeverity


def parse_ssh(context: SurgeProtocolParseContext) -> Node:
    values = context.values
    return SSHNode(
        name=context.record.name, type=Protocol.SSH, server=context.server, port=context.port,
        username=values.get("username", ""), password=values.get("password"),
        private_key=None, keystore_id=values.get("private-key") or None,
        idle_timeout=context.get_int("idle-timeout"),
        server_fingerprints=[
            fp for val in context.record.parameters.get_all("server-fingerprint") for fp in val.split(",") if fp
        ] or None,
        udp=False,
    )


def check_ssh(node: Node, proto_caps: dict) -> list[IssueDraft]:
    if not isinstance(node, SSHNode):
        return []
    warnings = [
        IssueDraft(IssueSeverity.ERROR, "Surge cannot preserve this SSH setting", attr, code="conversion.unsupported-platform-field")
        for attr in ("host_key", "host_key_algorithms", "private_key_passphrase")
        if getattr(node, attr)
    ]
    supported_auth = proto_caps.get("auth_methods", set())
    if node.private_key and "private_key" not in supported_auth:
        warnings.append(IssueDraft(IssueSeverity.ERROR, "SSH private key authentication is not supported by surge", "private_key"))
    if node.password and "password" not in supported_auth:
        warnings.append(IssueDraft(IssueSeverity.ERROR, "SSH password authentication is not supported by surge", "password"))
    return warnings


def emit_ssh(node: Node, node_keystore_map: dict[int, str]) -> list[str]:
    assert isinstance(node, SSHNode)
    parts = ["ssh", _server_str(node), str(node.port)]
    if node.username:
        parts.append(f"username={node.username}")
    if node.password:
        parts.append(f"password={node.password}")
    if key_ref := node.keystore_id or node_keystore_map.get(id(node)) or node.private_key:
        parts.append(f"private-key={key_ref}")
    if node.idle_timeout is not None:
        parts.append(f"idle-timeout={node.idle_timeout}")
    for fp in node.server_fingerprints or []:
        if not fp or "," in fp:
            raise _SurgeEmissionError(
                "Surge server fingerprints cannot contain commas or empty elements",
                field="server_fingerprints", code="conversion.invalid-value",
            )
        parts.append(f"server-fingerprint={fp}")
    return parts


CODECS = (
    _spec(
        "ssh", protocol=Protocol.SSH, check=check_ssh, udp=SurgeUdpBehavior.UNSUPPORTED,
        parser=parse_ssh, emitter=emit_ssh,
        consumed=("username", "password", "private-key", "idle-timeout", "server-fingerprint"),
        multi=("server-fingerprint",), constraints={"auth_methods": {"password", "private_key"}},
    ),
)
