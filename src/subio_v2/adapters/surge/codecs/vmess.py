from __future__ import annotations

from subio_v2.adapters.checks import TlsMode, check_cipher, check_transport
from subio_v2.adapters.surge.codecs._base import SurgeUdpBehavior, _spec
from subio_v2.adapters.surge.codecs._fields import bool_param, str_param, tls_param, ws_transport_param
from subio_v2.adapters.surge.validation import SURGE_VMESS_CIPHERS, _error
from subio_v2.core.nodes import Node, Protocol, VmessNode
from subio_v2.core.results import IssueDraft


def check_vmess(node: Node, proto_caps: dict) -> list[IssueDraft]:
    assert isinstance(node, VmessNode)
    inapplicable = [
        _error("Surge VMess cannot preserve this transport field", f"transport.{attr}")
        for attr in node.transport.inapplicable_set_attrs(allowed_attrs=("path", "host", "headers"))
    ]
    return check_cipher(node.cipher, proto_caps, "surge") + check_transport(node, proto_caps, "surge") + inapplicable


CODECS = (
    _spec(
        "vmess",
        protocol=Protocol.VMESS,
        check=check_vmess,
        udp=SurgeUdpBehavior.AUTOMATIC,
        params=(
            str_param("username", "uuid", default="", emit_policy="always"),
            bool_param("vmess-aead"),
            str_param(
                "encrypt-method",
                "cipher",
                default="aes-128-gcm",
                emit_skip=frozenset({"aes-128-gcm", "auto", ""}),
                allowed=SURGE_VMESS_CIPHERS,
                allowed_error="Surge VMess encrypt-method must be aes-128-gcm or chacha20-ietf-poly1305",
            ),
            ws_transport_param(),
            tls_param(mode="optional"),
        ),
        constraints={"ciphers": {"auto", *SURGE_VMESS_CIPHERS}, "transports": {"tcp", "ws", "httpupgrade"}},
        supported_fields=("uuid", "alter_id", "cipher", "vmess_aead"),
        tls_mode=TlsMode.OPTIONAL,
        supports_transport=True,
        supported_transport_fields=("path", "host", "headers"),
    ),
)
