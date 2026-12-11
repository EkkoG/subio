from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import EmitPolicy, scalar_field, smux_group
from subio_v2.core.nodes import Node, OpenVPNNode, Protocol
from subio_v2.core.results import IssueDraft, IssueSeverity
from subio_v2.protocols.validators import OPENVPN_CIPHERS as _CIPHERS


class OpenVPNCodec(StructuredClashProtocolCodec):
    protocol = Protocol.OPENVPN
    target_constraints = {"mihomo": {"features": {"smux"}}}
    fields = (
        scalar_field("proto", default="udp", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("dev", default="tun", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("cipher", default="AES-128-GCM", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("data-ciphers"),
        scalar_field("data-ciphers-fallback"),
        scalar_field("auth", default="SHA256", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("comp-lzo", default="no", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("ca", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("cert", "certificate"),
        scalar_field("key", "private_key"),
        scalar_field("tls-auth"),
        scalar_field("key-direction", decode=lambda v: None if v is None else str(v)),
        scalar_field("tls-crypt"),
        scalar_field("tls-crypt-v2"),
        scalar_field("username"),
        scalar_field("password"),
        scalar_field("peer-info"),
        scalar_field("ping", default=0, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("ping-restart", default=0, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("handshake-timeout", default=0, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("tran-window", default=3600, emit_if=lambda _n, v: v != 3600),
        scalar_field("mtu", default=1500, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("remote-dns-resolve", default=False, emit_policy=EmitPolicy.ALWAYS),
        scalar_field("dns", "dns_servers"),
        smux_group(),
    )

    def check(self, node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
        assert isinstance(node, OpenVPNNode)
        if not isinstance(node.data_ciphers, list):
            return []
        unsupported = [cipher for cipher in node.data_ciphers if cipher not in _CIPHERS]
        if not unsupported:
            return []
        return [
            IssueDraft(
                IssueSeverity.ERROR,
                "Unsupported OpenVPN data cipher(s): " + ", ".join(map(str, unsupported)),
                "data_ciphers",
            )
        ]


CODEC = OpenVPNCodec()
