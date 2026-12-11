from __future__ import annotations

from subio_v2.adapters.clash_family.codecs._base import StructuredClashProtocolCodec
from subio_v2.adapters.clash_family.codecs._fields import (
    EmitPolicy,
    scalar_field,
    smux_group,
)
from subio_v2.core.nodes import Protocol


class EasyTierCodec(StructuredClashProtocolCodec):
    protocol = Protocol.EASYTIER
    has_endpoint = False
    target_constraints = {"mihomo": {"features": {"smux"}}}
    fields = (
        scalar_field("network-name", default="", emit_policy=EmitPolicy.ALWAYS),
        scalar_field("network-secret"),
        scalar_field("hostname"),
        scalar_field("ipv4"),
        scalar_field("dhcp"),
        scalar_field("peers"),
        scalar_field("listeners"),
        scalar_field("no-listener", default=True, emit_if=lambda _n, v: v is not True),
        scalar_field("mapped-listeners"),
        scalar_field("exit-nodes"),
        scalar_field("proxy-networks"),
        scalar_field("instance-name"),
        scalar_field("state-dir"),
        scalar_field("accept-dns", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("enable-exit-node", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("enable-encryption", default=True, emit_if=lambda _n, v: v is not True),
        scalar_field("encryption-algorithm", default="aes-gcm", emit_if=lambda _n, v: v != "aes-gcm"),
        scalar_field("private-mode", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("latency-first", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("disable-p2p", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("enable-kcp-proxy", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("disable-kcp-input", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("enable-quic-proxy", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("disable-quic-input", default=False, emit_policy=EmitPolicy.TRUTHY),
        scalar_field("mtu", default=1380, emit_if=lambda _n, v: v != 1380),
        scalar_field("tld-dns-zone", default="et.net.", emit_if=lambda _n, v: v != "et.net."),
        scalar_field("secure-mode"),
        scalar_field("local-private-key"),
        scalar_field("local-public-key"),
        smux_group(),
    )


CODEC = EasyTierCodec()
