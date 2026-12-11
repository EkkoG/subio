from __future__ import annotations

from typing import Any

from subio_v2.adapters.singbox.codecs._base import SingBoxEndpointCodec
from subio_v2.adapters.singbox.codecs._fields import (
    _COMMON_KEYS,
    _ENDPOINT_COMMON_NODE_FIELDS,
    SingBoxCodecError,
    _common_kwargs,
    _is_inline_pem,
    _is_uint32,
    _optional_enum_string,
    _optional_int,
    _optional_string,
    _optional_uint32,
    _parse_duration_seconds,
    _prefix_codec_errors,
    _reject_unknown_keys,
    _required_string,
    _string_or_list,
)
from subio_v2.core.nodes import Node, OpenVPNNode, Protocol
from subio_v2.core.validation import is_valid_port
from subio_v2.protocols.validators import OPENVPN_CIPHERS, OPENVPN_COMP_LZO_MODES

_OPENVPN_KEYS = _COMMON_KEYS | frozenset({
    "server", "server_port", "mode", "network", "username", "password", "tls",
    "cipher", "data_ciphers", "data_ciphers_fallback", "auth", "compression_lzo",
    "mtu", "ping_interval", "ping_restart",
})
_OPENVPN_TLS_KEYS = frozenset({"certificate", "client_certificate", "client_key", "control_wrap"})
_CONTROL_WRAP_KEYS = frozenset({"type", "key", "direction"})
_CONTROL_WRAP_TYPES = frozenset({"tls-auth", "tls-crypt", "tls-crypt-v2"})
_OPENVPN_NETWORKS = frozenset({"udp", "udp4", "udp6", "tcp", "tcp4", "tcp6"})
_OPENVPN_NETWORK_TO_PROTO = {"udp": "udp", "udp4": "udp4", "tcp": "tcp-client", "tcp4": "tcp4-client"}
_OPENVPN_PROTO_TO_NETWORK = {v: k for k, v in _OPENVPN_NETWORK_TO_PROTO.items()}
_OPENVPN_STREAM_CIPHER_BASES = frozenset({
    "BF", "DES", "DES-EDE", "DES-EDE3", "CAST5",
    "AES-128", "AES-192", "AES-256", "ARIA-128", "ARIA-192", "ARIA-256",
    "CAMELLIA-128", "CAMELLIA-192", "CAMELLIA-256", "SEED", "SM4",
})
_OPENVPN_CANONICAL_DATA_CIPHERS = frozenset(
    {f"{base}-{mode}" for base in _OPENVPN_STREAM_CIPHER_BASES for mode in ("CBC", "CFB", "OFB")}
    | {"AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305", "NONE"}
)


def _is_valid_openvpn_server(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and not any(c.isspace() for c in value) and "[" not in value and "]" not in value


def _openvpn_tls(data: dict[str, Any]) -> dict[str, str | None]:
    value = data.get("tls")
    if not isinstance(value, dict):
        raise SingBoxCodecError("tls", "Sing-box OpenVPN client requires an inline TLS object", "parse.singbox.unsupported-protocol-variant")
    _reject_unknown_keys(value, _OPENVPN_TLS_KEYS, prefix="tls", label="Sing-box OpenVPN TLS")
    with _prefix_codec_errors("tls"):
        certificate = _optional_string(value, "certificate")
        client_certificate = _optional_string(value, "client_certificate") or None
        client_key = _optional_string(value, "client_key") or None
    if not certificate:
        raise SingBoxCodecError("tls.certificate", "Sing-box OpenVPN client requires an inline CA certificate", "parse.singbox.unsupported-protocol-variant")
    out: dict[str, str | None] = {
        "ca": certificate,
        "certificate": client_certificate,
        "private_key": client_key,
        "tls_auth": None,
        "tls_crypt": None,
        "tls_crypt_v2": None,
        "key_direction": None,
    }
    if (cw := value.get("control_wrap")) is not None:
        if not isinstance(cw, dict):
            raise SingBoxCodecError("tls.control_wrap", "Sing-box OpenVPN tls.control_wrap must be an object", "parse.singbox.invalid-field")
        _reject_unknown_keys(cw, _CONTROL_WRAP_KEYS, prefix="tls.control_wrap", label="Sing-box OpenVPN control_wrap")
        with _prefix_codec_errors("tls.control_wrap"):
            cw_type = _optional_enum_string(cw, "type", _CONTROL_WRAP_TYPES)
            cw_key = _optional_string(cw, "key")
            cw_dir = _optional_enum_string(cw, "direction", frozenset({"0", "1"}))
        if not cw_type or not cw_key or not _is_inline_pem(cw_key):
            raise SingBoxCodecError("tls.control_wrap.key", "Sing-box OpenVPN control_wrap requires inline PEM key", "parse.singbox.invalid-field")
        if cw_dir is not None and cw_type != "tls-auth":
            raise SingBoxCodecError("tls.control_wrap.direction", "OpenVPN direction is only valid for tls-auth", "parse.singbox.invalid-field")
        out[cw_type.replace("-", "_")] = cw_key
        out["key_direction"] = cw_dir
    return out


class SingBoxOpenVPNClientEndpointCodec(SingBoxEndpointCodec):
    singbox_type = "openvpn-client"
    protocol = Protocol.OPENVPN
    node_class = OpenVPNNode
    allowed_keys = _OPENVPN_KEYS
    allowed_node_fields = _ENDPOINT_COMMON_NODE_FIELDS | frozenset({
        "server", "port", "proto", "dev", "cipher", "data_ciphers", "data_ciphers_fallback",
        "auth", "comp_lzo", "ca", "certificate", "private_key",
        "tls_auth", "tls_crypt", "tls_crypt_v2", "key_direction",
        "username", "password", "mtu", "ping", "ping_restart",
    })
    expected_udp = True

    def parse(self, data: dict[str, Any]) -> OpenVPNNode:
        mode = _optional_enum_string(data, "mode", frozenset({"tls", "static_key"}))
        if mode not in {None, "tls"}:
            raise SingBoxCodecError("mode", "Sing-box OpenVPN static-key mode is not supported", "parse.singbox.unsupported-protocol-variant")
        network = _optional_enum_string(data, "network", _OPENVPN_NETWORKS) or "udp"
        if network not in _OPENVPN_NETWORK_TO_PROTO:
            raise SingBoxCodecError("network", f"Sing-box OpenVPN network '{network}' cannot be represented", "parse.singbox.unsupported-protocol-variant")
        port = _optional_int(data, "server_port")
        if not is_valid_port(port):
            raise SingBoxCodecError("server_port", "Sing-box OpenVPN server_port must be between 1 and 65535", "parse.singbox.invalid-field")
        mtu = _optional_uint32(data, "mtu", "Sing-box OpenVPN mtu")
        tls_kwargs = _openvpn_tls(data)
        server = _required_string(data, "server")
        if not _is_valid_openvpn_server(server):
            raise SingBoxCodecError("server", "Sing-box OpenVPN server must be a non-empty host without whitespace", "parse.singbox.invalid-field")
        cipher = _optional_enum_string(data, "cipher", frozenset(OPENVPN_CIPHERS)) or "AES-128-GCM"
        data_ciphers = _string_or_list(data, "data_ciphers")
        if data_ciphers is not None and any(v not in _OPENVPN_CANONICAL_DATA_CIPHERS for v in data_ciphers):
            raise SingBoxCodecError("data_ciphers", "Sing-box OpenVPN data_ciphers must use canonical cipher names", "parse.singbox.invalid-field")
        fallback = _optional_string(data, "data_ciphers_fallback") or None
        if fallback is not None and fallback not in _OPENVPN_CANONICAL_DATA_CIPHERS:
            raise SingBoxCodecError("data_ciphers_fallback", "Sing-box OpenVPN data_ciphers_fallback must use a canonical cipher name", "parse.singbox.invalid-field")
        ping = _parse_duration_seconds(data, "ping_interval", allow_zero=True) or 0
        ping_restart = _parse_duration_seconds(data, "ping_restart", allow_zero=True) or 0
        return OpenVPNNode(
            **_common_kwargs(data, udp=True, server=server, port=port),
            proto=_OPENVPN_NETWORK_TO_PROTO[network],
            cipher=cipher,
            data_ciphers=data_ciphers, data_ciphers_fallback=fallback,
            auth=_optional_string(data, "auth") or "SHA256",
            comp_lzo=_optional_enum_string(data, "compression_lzo", OPENVPN_COMP_LZO_MODES) or "no",
            **tls_kwargs,
            username=_optional_string(data, "username"), password=_optional_string(data, "password"),
            ping=ping, ping_restart=ping_restart,
            mtu=1500 if mtu is None else mtu,
        )

    def _check_protocol(self, node: Node) -> list[str]:
        assert isinstance(node, OpenVPNNode)
        unsupported = []
        if not _is_valid_openvpn_server(node.server):
            unsupported.append("server")
        if node.proto not in _OPENVPN_PROTO_TO_NETWORK:
            unsupported.append("proto")
        if node.cipher not in OPENVPN_CIPHERS:
            unsupported.append("cipher")
        if not node.ca:
            unsupported.append("ca")
        if node.data_ciphers is not None and any(v not in _OPENVPN_CANONICAL_DATA_CIPHERS for v in node.data_ciphers):
            unsupported.append("data_ciphers")
        if node.data_ciphers_fallback is not None and node.data_ciphers_fallback not in _OPENVPN_CANONICAL_DATA_CIPHERS:
            unsupported.append("data_ciphers_fallback")
        for field in ("certificate", "private_key"):
            if getattr(node, field) == "":
                unsupported.append(field)
        for cw_field in ("tls_auth", "tls_crypt", "tls_crypt_v2"):
            val = getattr(node, cw_field)
            if val is not None and not _is_inline_pem(val):
                unsupported.append(cw_field)
        if node.key_direction is not None and not node.tls_auth:
            unsupported.append("key_direction")
        if not _is_uint32(node.mtu):
            unsupported.append("mtu")
        if not _is_uint32(node.ping):
            unsupported.append("ping")
        if not _is_uint32(node.ping_restart):
            unsupported.append("ping_restart")
        return unsupported

    def _emit_protocol(self, out: dict[str, Any], node: Node) -> None:
        assert isinstance(node, OpenVPNNode)
        out.update(
            server=node.server, server_port=node.port, mode="tls",
            network=_OPENVPN_PROTO_TO_NETWORK[node.proto], auth=node.auth,
            compression_lzo=node.comp_lzo, mtu=node.mtu,
        )
        if node.cipher != "AES-128-GCM":
            out["cipher"] = node.cipher
        if node.ping > 0:
            out["ping_interval"] = f"{node.ping}s"
        if node.ping_restart > 0:
            out["ping_restart"] = f"{node.ping_restart}s"
        for field in ("username", "password", "data_ciphers_fallback"):
            if (val := getattr(node, field)) is not None:
                out[field] = val
        if node.data_ciphers is not None:
            out["data_ciphers"] = list(node.data_ciphers)
        tls: dict[str, Any] = {"certificate": node.ca}
        if node.certificate is not None:
            tls["client_certificate"] = node.certificate
        if node.private_key is not None:
            tls["client_key"] = node.private_key
        for cw_type, cw_attr in (("tls-auth", "tls_auth"), ("tls-crypt", "tls_crypt"), ("tls-crypt-v2", "tls_crypt_v2")):
            if cw_val := getattr(node, cw_attr):
                cw_dict: dict[str, Any] = {"type": cw_type, "key": cw_val}
                if cw_type == "tls-auth" and node.key_direction is not None:
                    cw_dict["direction"] = node.key_direction
                tls["control_wrap"] = cw_dict
                break
        out["tls"] = tls


CODEC = SingBoxOpenVPNClientEndpointCodec()
