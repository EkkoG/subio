from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import stash_fields
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field
from subio_v2.core.nodes import Node, Protocol, SSHNode
from subio_v2.core.results import IssueDraft, IssueSeverity


class SSHCodec(StructuredClashProtocolCodec):
    protocol = Protocol.SSH
    clash_dialects = frozenset({"mihomo", "stash"})
    stash_aliases = {"user": "username"}
    stash_lossless_defaults = {"udp": True}
    stash_dialect_fields = stash_fields(
        "user", "password", "private-key", "private-key-passphrase",
        exclude=("udp", "tfo"),
    )
    target_constraints = {
        target: {"auth_methods": {"password", "private_key"}}
        for target in ("mihomo", "stash")
    }
    fields = (
        scalar_field("username", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("password", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("private-key", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("private-key-passphrase", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("host-key", emit_policy=EmitPolicy.TRUTHY),
        scalar_field("host-key-algorithms", emit_policy=EmitPolicy.TRUTHY),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, SSHNode):
            return []
        warnings: list[IssueDraft] = []
        if node.idle_timeout is not None:
            warnings.append(IssueDraft(
                IssueSeverity.ERROR, "This target cannot preserve the SSH idle timeout",
                "idle_timeout", code="conversion.unsupported-platform-field",
            ))
        if platform == "stash":
            warnings.extend(
                IssueDraft(IssueSeverity.ERROR, "Stash cannot preserve this SSH host key requirement",
                           attr, code="conversion.unsupported-platform-field")
                for attr in ("host_key", "host_key_algorithms") if getattr(node, attr)
            )
        if node.server_fingerprints:
            warnings.append(IssueDraft(
                IssueSeverity.ERROR, "This target cannot preserve SSH server fingerprints",
                "server_fingerprints", code="conversion.unsupported-platform-field",
            ))
        supported_auth = proto_caps.get("auth_methods", set())
        for attr, label in (("private_key", "private key"), ("password", "password")):
            if getattr(node, attr) and attr not in supported_auth:
                warnings.append(IssueDraft(
                    IssueSeverity.ERROR, f"SSH {label} authentication is not supported by {platform}", attr,
                ))
        return warnings


CODEC = SSHCodec()
