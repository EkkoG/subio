_STASH_ENDPOINT_FIELDS = frozenset(
    {"name", "type", "server", "port", "udp", "tfo", "dialer-proxy", "interface-name"}
)
_STASH_TLS_FIELDS = frozenset(
    {"tls", "skip-cert-verify", "server-cert-fingerprint", "sni", "alpn"}
)
_STASH_TRANSPORT_FIELDS = frozenset(
    {"network", "ws-opts", "h2-opts", "http-opts", "grpc-opts", "xhttp-opts"}
)


def stash_fields(
    *fields: str,
    endpoint: bool = True,
    tls: bool = False,
    transport: bool = False,
    exclude: tuple[str, ...] = (),
) -> frozenset[str]:
    result = set(fields)
    if endpoint:
        result.update(_STASH_ENDPOINT_FIELDS)
    if tls:
        result.update(_STASH_TLS_FIELDS)
    if transport:
        result.update(_STASH_TRANSPORT_FIELDS)
    result.difference_update(exclude)
    return frozenset(result)


SS_CIPHERS_EXTENDED = {
    "aes-128-gcm",
    "aes-256-gcm",
    "chacha20-ietf-poly1305",
    "aes-128-cfb",
    "aes-192-cfb",
    "aes-256-cfb",
    "aes-128-ctr",
    "aes-192-ctr",
    "aes-256-ctr",
    "rc4-md5",
    "chacha20-ietf",
    "xchacha20",
    "xchacha20-ietf-poly1305",
}
SS_CIPHERS_2022 = {
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
}
SS_CIPHERS_STASH = SS_CIPHERS_EXTENDED | {
    "aes-192-gcm",
    "chacha20",
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
}

VMESS_CIPHERS = {"auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"}
VMESS_CIPHERS_STASH = VMESS_CIPHERS - {"zero"}
