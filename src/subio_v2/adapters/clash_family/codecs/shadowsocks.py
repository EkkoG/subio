from __future__ import annotations

from subio_v2.adapters.checks import check_allowed_option, check_cipher
from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._dialects import (
    SS_CIPHERS_2022,
    SS_CIPHERS_EXTENDED,
    SS_CIPHERS_STASH,
    stash_fields,
)
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group
from subio_v2.core.nodes import Node, Protocol, ShadowsocksNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_STASH_PLUGIN_FIELDS = {
    "obfs": frozenset({"mode", "host"}),
    "v2ray-plugin": frozenset({"mode", "tls", "skip-cert-verify", "host", "path", "headers"}),
    "shadow-tls": frozenset({"password", "host", "skip-cert-verify", "version"}),
}


class ShadowsocksCodec(StructuredClashProtocolCodec):
    protocol = Protocol.SHADOWSOCKS
    clash_dialects = frozenset({"mihomo", "clash", "stash"})
    clash_type = "ss"
    stash_dialect_fields = stash_fields("cipher", "password", "plugin", "plugin-opts")
    target_constraints = {
        "clash": {"ciphers": SS_CIPHERS_EXTENDED, "plugins": {"obfs", "v2ray-plugin"}},
        "mihomo": {
            "ciphers": SS_CIPHERS_EXTENDED | SS_CIPHERS_2022,
            "plugins": {"obfs", "v2ray-plugin", "shadow-tls", "restls"},
            "features": {"smux"},
        },
        "stash": {
            "ciphers": SS_CIPHERS_STASH,
            "plugins": {"obfs", "v2ray-plugin", "shadow-tls"},
        },
    }
    fields = (
        scalar_field("cipher", default="chacha20-ietf-poly1305", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("password", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("plugin", emit_policy=EmitPolicy.TRUTHY),
        scalar_field(
            "plugin-opts",
            emit_policy=EmitPolicy.TRUTHY,
            emit_if=lambda node, _value: bool(node.plugin),
        ),
        smux_group(),
    )

    def post_stash_emit(
        self, data: dict[str, object], node: Node
    ) -> tuple[dict[str, object], tuple[str, ...]]:
        options = data.get("plugin-opts")
        if not isinstance(options, dict) or (
            node.source_context is not None and node.source_context.dialect == "stash"
        ):
            return data, ()
        supported = _STASH_PLUGIN_FIELDS.get(str(data.get("plugin")), frozenset())
        dropped: list[str] = []
        for key in tuple(options):
            if key not in supported:
                options.pop(key)
                dropped.append(f"plugin-opts.{key}")
        if not options:
            data.pop("plugin-opts", None)
        return data, tuple(sorted(dropped))

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        if not isinstance(node, ShadowsocksNode):
            return []
        warnings: list[IssueDraft] = []
        if node.udp_port is not None:
            warnings.append(IssueDraft(
                IssueSeverity.ERROR,
                "This target cannot preserve a separate UDP port",
                "udp_port",
                code="conversion.unsupported-platform-field",
            ))
        warnings.extend(check_cipher(node.cipher, proto_caps, platform, with_suggestion=True))
        warnings.extend(
            check_allowed_option(
                node.plugin, proto_caps, "plugins",
                label="Plugin", field="plugin", platform=platform, plural="plugins",
            )
        )
        return warnings


CODEC = ShadowsocksCodec()
