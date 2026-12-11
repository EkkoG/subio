import base64
import urllib.parse

from subio_v2.adapters.checks import check_allowed_option, check_cipher
from subio_v2.adapters.links.codecs._base import (
    LinkCodec,
    LinkValueError,
    decode_base64_unpadded,
    format_authority,
    parse_link_name,
    quote_name,
)
from subio_v2.core.nodes import Node, Protocol, ShadowsocksNode
from subio_v2.core.results import IssueDraft, IssueSeverity

_SS_CIPHERS = frozenset({
    "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305",
    "aes-128-cfb", "aes-128-ctr", "aes-128-gcm",
    "aes-192-cfb", "aes-192-ctr", "aes-192-gcm",
    "aes-256-cfb", "aes-256-ctr", "aes-256-gcm",
    "chacha20-ietf", "chacha20-ietf-poly1305", "rc4-md5", "xchacha20", "xchacha20-ietf-poly1305",
})


def build(node: Node) -> str:
    assert isinstance(node, ShadowsocksNode)
    encoded = base64.urlsafe_b64encode(f"{node.cipher}:{node.password}".encode()).decode().rstrip("=")
    url = f"ss://{encoded}@{format_authority(node.server, node.port)}"
    if node.plugin:
        if ";" in node.plugin:
            raise LinkValueError("Plugin name is not representable in a share link", field="plugin")
        plugin = [node.plugin]
        for key, value in (node.plugin_opts or {}).items():
            if not isinstance(key, str) or not key or ";" in key or "=" in key:
                raise LinkValueError("Plugin option is not representable in a share link", field="plugin_opts")
            if isinstance(value, bool):
                if not value:
                    raise LinkValueError("Boolean false plugin option is not representable in a share link", field="plugin_opts")
                plugin.append(key)
            elif isinstance(value, (str, int, float)):
                if ";" in (text := str(value)):
                    raise LinkValueError("Plugin option is not representable in a share link", field="plugin_opts")
                plugin.append(f"{key}={text}")
            else:
                raise LinkValueError("Plugin option is not representable in a share link", field="plugin_opts")
        url += f"/?plugin={urllib.parse.quote(';'.join(plugin), safe='')}"
    return f"{url}#{quote_name(node.name)}"


def parse(line: str) -> Node | None:
    try:
        url = urllib.parse.urlparse(line)
        if "@" not in url.netloc:
            decoded = decode_base64_unpadded(urllib.parse.unquote(url.netloc + url.path), urlsafe=True).decode()
            if "@" not in decoded:
                return None
            userinfo, hostport = decoded.rsplit("@", 1)
            method, password = userinfo.split(":", 1)
            authority = urllib.parse.urlsplit("//" + hostport)
            server, port = authority.hostname, authority.port
        else:
            server, port = url.hostname, url.port
            if url.username and ":" not in url.username and not url.password:
                method, password = decode_base64_unpadded(urllib.parse.unquote(url.username), urlsafe=True).decode().split(":", 1)
            else:
                method = urllib.parse.unquote(url.username or "")
                password = urllib.parse.unquote(url.password or "")
        plugin = plugin_opts = None
        if plugin_value := urllib.parse.parse_qs(url.query).get("plugin", [None])[0]:
            parts = plugin_value.split(";")
            plugin, plugin_opts = parts[0], {}
            for part in parts[1:]:
                if not part:
                    return None
                key, sep, val = part.partition("=")
                plugin_opts[key] = val if sep else True
        return ShadowsocksNode(
            name=parse_link_name(url, server, port), type=Protocol.SHADOWSOCKS,
            server=server, port=port, cipher=method, password=password,
            plugin=plugin, plugin_opts=plugin_opts,
        )
    except Exception:  # noqa: BLE001
        return None


def check(node: Node, proto_caps: dict, platform: str) -> list[IssueDraft]:
    assert isinstance(node, ShadowsocksNode)
    issues = check_cipher(node.cipher, proto_caps, platform, with_suggestion=True) + check_allowed_option(
        node.plugin, proto_caps, "plugins", label="Plugin", field="plugin", platform=platform, plural="plugins",
    )
    if platform == "dae" and node.plugin == "v2ray-plugin":
        opts = node.plugin_opts or {}
        if opts.get("mode") not in {None, "websocket"}:
            issues.append(IssueDraft(
                IssueSeverity.ERROR,
                "dae v2ray-plugin only supports websocket mode",
                "plugin_opts",
                code="conversion.unsupported-platform-field",
            ))
    return issues


CODEC = LinkCodec(
    Protocol.SHADOWSOCKS, frozenset({"dae", "v2rayn"}), build,
    schemes=frozenset({"ss"}), parse=parse, check=check,
    supported_fields=frozenset({"cipher", "password", "plugin", "plugin_opts"}),
    target_constraints={
        "dae": {"ciphers": _SS_CIPHERS, "plugins": {"obfs", "obfs-local", "shadow-tls", "v2ray-plugin"}},
        "v2rayn": {"ciphers": _SS_CIPHERS, "plugins": {"obfs", "obfs-local", "v2ray-plugin"}},
    },
)
