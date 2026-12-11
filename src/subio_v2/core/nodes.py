from __future__ import annotations

from collections.abc import Callable, Collection, Mapping
from enum import StrEnum
from types import MappingProxyType
from typing import Annotated, Any, ClassVar, Dict, List, Optional, Union

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    StrictBool,
    StrictInt,
    StrictStr,
)

from subio_v2.core.dialect import DialectContext

GENERIC_IP_VERSION_ORDER = ("dual", "ipv4", "ipv6", "ipv4-prefer", "ipv6-prefer")
GENERIC_IP_VERSION_VALUES = frozenset(GENERIC_IP_VERSION_ORDER)
GRPC_MODES = ("gun", "multi")
TUIC_VERSIONS = (4, 5)
TRANSPORT_OPTION_ATTRS = (
    "path", "headers", "host", "method", "grpc_service_name",
    "grpc_mode", "grpc_authority", "xhttp_mode", "xhttp_extra",
    "max_early_data", "early_data_header_name",
)


def _enum_coercer(enum_cls: type[StrEnum]) -> Callable[[Any], Any]:
    def _coerce(value: Any) -> Any:
        if isinstance(value, enum_cls):
            return value
        if isinstance(value, str):
            return enum_cls(value)
        return value

    return _coerce


class Protocol(StrEnum):
    SHADOWSOCKS = "shadowsocks"
    SHADOWSOCKSR = "shadowsocksr"
    VMESS = "vmess"
    VLESS = "vless"
    TROJAN = "trojan"
    SOCKS5 = "socks5"
    HTTP = "http"
    WIREGUARD = "wireguard"
    HYSTERIA = "hysteria"
    HYSTERIA2 = "hysteria2"
    TUIC = "tuic"
    JUICITY = "juicity"
    ANYTLS = "anytls"
    NAIVE = "naive"
    SHADOWTLS = "shadowtls"
    SSH = "ssh"
    SNELL = "snell"
    MIERU = "mieru"
    GOST_RELAY = "gost-relay"
    REMATCH = "rematch"
    SHADOWQUIC = "shadowquic"
    SUDOKU = "sudoku"
    MASQUE = "masque"
    TRUSTTUNNEL = "trusttunnel"
    OPENCONNECT = "openconnect"
    OPENVPN = "openvpn"
    TAILSCALE = "tailscale"
    ZEROTIER = "zerotier"
    EASYTIER = "easytier"
    DIRECT = "direct"
    REJECT = "reject"
    DNS = "dns"
    SOURCE_PASSTHROUGH = "source-passthrough"


class Network(StrEnum):
    TCP = "tcp"
    WS = "ws"
    HTTP = "http"
    H2 = "h2"
    GRPC = "grpc"
    XHTTP = "xhttp"
    HTTPUPGRADE = "httpupgrade"


class HttpVariant(StrEnum):
    AUTO = "auto"
    HTTP = "http"
    HTTPS = "https"
    H2_CONNECT = "h2-connect"


class MasqueMode(StrEnum):
    FORWARD_PROXY = "forward-proxy"
    CONNECT_IP = "connect-ip"
    H3_L4_PROXY = "h3-l4proxy"


class MieruTransport(StrEnum):
    TCP = "TCP"
    UDP = "UDP"


class MieruMultiplexing(StrEnum):
    DEFAULT = "MULTIPLEXING_DEFAULT"
    OFF = "MULTIPLEXING_OFF"
    LOW = "MULTIPLEXING_LOW"
    MIDDLE = "MULTIPLEXING_MIDDLE"
    HIGH = "MULTIPLEXING_HIGH"


class MieruHandshakeMode(StrEnum):
    DEFAULT = "HANDSHAKE_DEFAULT"
    STANDARD = "HANDSHAKE_STANDARD"
    NO_WAIT = "HANDSHAKE_NO_WAIT"


class RejectMode(StrEnum):
    REJECT = "reject"
    DROP = "reject-drop"
    NO_DROP = "reject-no-drop"
    TINYGIF = "reject-tinygif"


def _coerce_network(value: Any) -> Any:
    if isinstance(value, str) and not isinstance(value, Network):
        try:
            return Network(value)
        except ValueError:
            return value
    return value


def _coerce_port_range(value: Any) -> Any:
    return str(value) if type(value) is int else value


_ProtocolField = Annotated[Protocol, BeforeValidator(_enum_coercer(Protocol))]
_NetworkField = Annotated[Union[Network, StrictStr], BeforeValidator(_coerce_network)]
_HttpVariantField = Annotated[HttpVariant, BeforeValidator(_enum_coercer(HttpVariant))]
_MasqueModeField = Annotated[MasqueMode, BeforeValidator(_enum_coercer(MasqueMode))]
_MieruTransportField = Annotated[MieruTransport, BeforeValidator(_enum_coercer(MieruTransport))]
_MieruMultiplexingField = Annotated[MieruMultiplexing, BeforeValidator(_enum_coercer(MieruMultiplexing))]
_MieruHandshakeField = Annotated[MieruHandshakeMode, BeforeValidator(_enum_coercer(MieruHandshakeMode))]
_RejectModeField = Annotated[RejectMode, BeforeValidator(_enum_coercer(RejectMode))]
_PortRangeField = Annotated[StrictStr, BeforeValidator(_coerce_port_range)]


class _IRModel(BaseModel):
    model_config = ConfigDict(
        strict=True,
        validate_assignment=True,
        arbitrary_types_allowed=True,
        extra="forbid",
        hide_input_in_errors=True,
    )


class TLSSettings(_IRModel):
    enabled: StrictBool = False
    server_name: Optional[StrictStr] = None
    alpn: Optional[List[StrictStr]] = None
    skip_cert_verify: StrictBool = False
    client_fingerprint: Optional[StrictStr] = None
    reality_opts: Optional[Dict[StrictStr, Union[StrictStr, StrictBool]]] = None
    ech_opts: Optional[Dict[StrictStr, Any]] = None
    certificate: Optional[StrictStr] = None
    private_key: Optional[StrictStr] = Field(default=None, repr=False)
    sni_disabled: StrictBool = False
    verify_name: Optional[StrictStr] = None
    certificate_sha256: Optional[StrictStr] = None
    client_cert_ref: Optional[StrictStr] = None


class ShadowTLSSettings(_IRModel):
    password: Optional[StrictStr] = Field(default=None, repr=False)
    server_name: Optional[StrictStr] = None
    version: StrictInt = 2

    @property
    def enabled(self) -> bool:
        return bool(self.password)


class SurgePolicyOptions(_IRModel):
    allow_other_interface: Optional[StrictBool] = None
    dns_follow_interface: Optional[StrictBool] = None
    no_error_alert: Optional[StrictBool] = None
    hybrid: Optional[StrictStr] = None
    tos: Optional[StrictStr] = None
    ecn: Optional[StrictStr] = None
    block_quic: Optional[StrictStr] = None
    test_url: Optional[StrictStr] = None
    test_timeout: Optional[StrictInt] = None
    test_udp: Optional[StrictStr] = None


class TransportSettings(_IRModel):
    ACTIVE_FIELDS_BY_NETWORK: ClassVar[Mapping[str, frozenset[str]]] = MappingProxyType({
        "tcp": frozenset(),
        "ws": frozenset({"path", "headers", "max_early_data", "early_data_header_name"}),
        "http": frozenset({"method", "path", "headers"}),
        "h2": frozenset({"host", "path"}),
        "grpc": frozenset({"grpc_service_name", "grpc_mode", "grpc_authority"}),
        "xhttp": frozenset({"xhttp_mode", "path", "host", "headers", "xhttp_extra"}),
        "httpupgrade": frozenset({"path", "host", "headers"}),
    })

    network: _NetworkField = Network.TCP
    path: Optional[Union[StrictStr, List[StrictStr]]] = None
    headers: Optional[Dict[StrictStr, Any]] = Field(default=None, repr=False)
    host: Optional[Union[StrictStr, List[StrictStr]]] = None
    method: Optional[StrictStr] = "GET"
    grpc_service_name: Optional[StrictStr] = None
    grpc_mode: Optional[StrictStr] = None
    grpc_authority: Optional[StrictStr] = None
    xhttp_mode: Optional[StrictStr] = None
    xhttp_extra: Optional[Dict[StrictStr, Any]] = Field(default=None, repr=False)
    max_early_data: Optional[StrictInt] = None
    early_data_header_name: Optional[StrictStr] = None
    extra: Dict[StrictStr, Dict[StrictStr, Any]] = Field(default_factory=dict, repr=False)

    @property
    def network_value(self) -> str:
        return self.network.value if isinstance(self.network, Network) else self.network

    @property
    def host_list(self) -> list[str]:
        return [self.host] if isinstance(self.host, str) else list(self.host or ())

    @property
    def path_list(self) -> list[str]:
        return [self.path] if isinstance(self.path, str) else list(self.path or ())

    def is_non_default_attr(self, attr: str) -> bool:
        value = getattr(self, attr)
        if attr == "method":
            return value not in {None, "GET"}
        return bool(value) if attr in {"headers", "host", "xhttp_extra"} else value is not None

    def non_default_attrs(self, *, exclude: Collection[str] = ()) -> tuple[str, ...]:
        return tuple(attr for attr in TRANSPORT_OPTION_ATTRS if attr not in exclude and self.is_non_default_attr(attr))

    def inapplicable_set_attrs(self, *, allowed_attrs: Collection[str] = TRANSPORT_OPTION_ATTRS) -> tuple[str, ...]:
        active = self.ACTIVE_FIELDS_BY_NETWORK.get(self.network_value, frozenset())
        return tuple(
            attr
            for attr in allowed_attrs
            if attr not in active
            and (getattr(self, attr) not in {None, "GET"} if attr == "method" else getattr(self, attr) is not None)
        )


class SmuxSettings(_IRModel):
    enabled: StrictBool = False
    protocol: StrictStr = "smux"
    max_connections: StrictInt = 4
    min_streams: StrictInt = 4
    max_streams: StrictInt = 0
    padding: StrictBool = False
    brutal_opts: Optional[Dict[StrictStr, Any]] = None
    extra: Dict[StrictStr, Any] = Field(default_factory=dict, repr=False)


class BaseNode(_IRModel):
    _EXCLUDED_COMPARE_FIELDS: ClassVar[frozenset[str]] = frozenset({
        "original_name", "extra", "source_extensions", "source_provider", "source_context",
    })

    name: StrictStr
    type: _ProtocolField
    server: Optional[Union[StrictStr, List[StrictStr]]] = Field(default=None, repr=False)
    port: Optional[StrictInt] = None
    udp: StrictBool = True
    ip_version: Optional[StrictStr] = None
    tfo: StrictBool = False
    mptcp: StrictBool = False
    dialer_proxy: Optional[StrictStr] = None
    users: Optional[Dict[StrictStr, Dict[StrictStr, Any]]] = Field(default=None, repr=False)
    interface_name: Optional[StrictStr] = None
    routing_mark: Optional[StrictInt] = None
    surge_options: SurgePolicyOptions = Field(default_factory=SurgePolicyOptions)
    shadow_tls: ShadowTLSSettings = Field(default_factory=ShadowTLSSettings)
    original_name: Optional[StrictStr] = Field(default=None, repr=False)
    extra: Dict[Any, Any] = Field(default_factory=dict, repr=False)
    source_extensions: Dict[StrictStr, Any] = Field(default_factory=dict, repr=False)
    source_provider: Optional[StrictStr] = Field(default=None, repr=False)
    source_context: Optional[DialectContext] = Field(default=None, repr=False)

    @property
    def protocol(self) -> str:
        return self.type.value

    def __eq__(self, other: object) -> bool:
        if type(self) is not type(other):
            return False
        assert isinstance(other, BaseNode)
        excluded = self._EXCLUDED_COMPARE_FIELDS
        return all(
            getattr(self, name) == getattr(other, name)
            for name in type(self).model_fields
            if name not in excluded
        )


class ShadowsocksNode(BaseNode):
    type: _ProtocolField = Protocol.SHADOWSOCKS
    cipher: StrictStr = "chacha20-ietf-poly1305"
    password: StrictStr = Field(default="", repr=False)
    udp_port: Optional[StrictInt] = None
    udp_over_tcp: Optional[StrictBool] = None
    udp_over_tcp_version: Optional[StrictInt] = None
    plugin: Optional[StrictStr] = None
    plugin_opts: Optional[Dict[StrictStr, Any]] = Field(default=None, repr=False)
    obfs_uri: Optional[StrictStr] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class ShadowsocksRNode(BaseNode):
    type: _ProtocolField = Protocol.SHADOWSOCKSR
    cipher: StrictStr = ""
    password: StrictStr = Field(default="", repr=False)
    obfs: StrictStr = ""
    ssr_protocol: StrictStr = ""
    obfs_param: Optional[StrictStr] = None
    protocol_param: Optional[StrictStr] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class VmessNode(BaseNode):
    type: _ProtocolField = Protocol.VMESS
    uuid: StrictStr = Field(default="", repr=False)
    alter_id: StrictInt = 0
    cipher: StrictStr = "auto"
    global_padding: StrictBool = False
    vmess_aead: StrictBool = False
    tls: TLSSettings = Field(default_factory=TLSSettings)
    transport: TransportSettings = Field(default_factory=TransportSettings)
    smux: SmuxSettings = Field(default_factory=SmuxSettings)
    packet_encoding: Optional[StrictStr] = None


class VlessNode(BaseNode):
    type: _ProtocolField = Protocol.VLESS
    uuid: StrictStr = Field(default="", repr=False)
    flow: Optional[StrictStr] = None
    encryption: Optional[StrictStr] = Field(default=None, repr=False)
    tls: TLSSettings = Field(default_factory=TLSSettings)
    transport: TransportSettings = Field(default_factory=TransportSettings)
    smux: SmuxSettings = Field(default_factory=SmuxSettings)
    packet_encoding: Optional[StrictStr] = None


class TrojanNode(BaseNode):
    type: _ProtocolField = Protocol.TROJAN
    password: StrictStr = Field(default="", repr=False)
    tls: TLSSettings = Field(default_factory=TLSSettings)
    transport: TransportSettings = Field(default_factory=TransportSettings)
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class Socks5Node(BaseNode):
    type: _ProtocolField = Protocol.SOCKS5
    username: Optional[StrictStr] = None
    password: Optional[StrictStr] = Field(default=None, repr=False)
    tls: TLSSettings = Field(default_factory=TLSSettings)


class HttpNode(BaseNode):
    type: _ProtocolField = Protocol.HTTP
    username: Optional[StrictStr] = None
    password: Optional[StrictStr] = Field(default=None, repr=False)
    headers: Optional[Dict[StrictStr, StrictStr]] = Field(default=None, repr=False)
    variant: _HttpVariantField = HttpVariant.AUTO
    always_use_connect: Optional[StrictBool] = None
    max_streams: Optional[StrictInt] = None
    tls: TLSSettings = Field(default_factory=TLSSettings)


class WireguardPeer(_IRModel):
    server: StrictStr = Field(repr=False)
    port: StrictInt
    public_key: StrictStr
    allowed_ips: List[StrictStr]
    preshared_key: Optional[StrictStr] = Field(default=None, repr=False)
    reserved: Optional[Union[List[Union[StrictInt, StrictStr]], StrictStr]] = None

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        if args:
            names = ("server", "port", "public_key", "allowed_ips", "preshared_key", "reserved")
            kwargs = {**dict(zip(names, args, strict=False)), **kwargs}
        super().__init__(**kwargs)


class WireguardNode(BaseNode):
    type: _ProtocolField = Protocol.WIREGUARD
    private_key: StrictStr = Field(default="", repr=False)
    public_key: StrictStr = ""
    preshared_key: Optional[StrictStr] = Field(default=None, repr=False)
    interface_ip: Optional[Union[StrictStr, List[StrictStr]]] = None
    interface_ipv6: Optional[Union[StrictStr, List[StrictStr]]] = None
    allowed_ips: Optional[List[StrictStr]] = None
    reserved: Optional[Union[List[Union[StrictInt, StrictStr]], StrictStr]] = None
    mtu: Optional[StrictInt] = None
    workers: Optional[StrictInt] = None
    persistent_keepalive: Optional[StrictInt] = None
    amnezia_wg_option: Optional[Dict[StrictStr, Any]] = None
    peers: Optional[List[WireguardPeer]] = None
    remote_dns_resolve: Optional[StrictBool] = None
    dns_servers: Optional[List[StrictStr]] = None
    refresh_server_ip_interval: Optional[StrictInt] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)

    def peer_entries(self) -> list[tuple[str, WireguardPeer]]:
        if self.peers:
            return [(f"peers[{idx}].", peer) for idx, peer in enumerate(self.peers)]
        return [(
            "",
            WireguardPeer(
                server=self.server if isinstance(self.server, str) else "",
                port=self.port or 0,
                public_key=self.public_key,
                allowed_ips=list(self.allowed_ips or ()),
                preshared_key=self.preshared_key,
                reserved=self.reserved,
            ),
        )]

    @property
    def effective_peers(self) -> list[WireguardPeer]:
        return [peer for _, peer in self.peer_entries()]


class TailscaleNode(BaseNode):
    type: _ProtocolField = Protocol.TAILSCALE
    hostname: Optional[StrictStr] = None
    auth_key: Optional[StrictStr] = Field(default=None, repr=False)
    interactive_login: StrictBool = False
    control_url: Optional[StrictStr] = None
    state_dir: Optional[StrictStr] = Field(default=None, repr=False)
    ephemeral: StrictBool = False
    accept_routes: StrictBool = False
    exit_node: Optional[StrictStr] = None
    exit_node_auto_fallback: StrictBool = False
    exit_node_allow_lan_access: StrictBool = False
    derp_only: StrictBool = False
    auto_add_magic_dns_rule: Optional[StrictBool] = None
    idle_keepalive: Optional[StrictInt] = None
    prefer_ipv6: StrictBool = False
    dns_servers: Optional[List[StrictStr]] = None
    mtu: Optional[StrictInt] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class MasqueNode(BaseNode):
    type: _ProtocolField = Protocol.MASQUE
    mode: _MasqueModeField = MasqueMode.FORWARD_PROXY
    transport: StrictStr = "h3"
    connect_uri: Optional[StrictStr] = None
    username: Optional[StrictStr] = None
    password: Optional[StrictStr] = Field(default=None, repr=False)
    private_key: Optional[StrictStr] = Field(default=None, repr=False)
    public_key: Optional[StrictStr] = None
    interface_ip: Optional[StrictStr] = None
    interface_ipv6: Optional[StrictStr] = None
    mtu: Optional[StrictInt] = None
    ports: Optional[StrictStr] = None
    hop_interval: Optional[StrictInt] = None
    remote_dns_resolve: StrictBool = False
    dns_servers: Optional[List[StrictStr]] = None
    congestion_controller: Optional[StrictStr] = None
    cwnd: Optional[StrictInt] = None
    bbr_profile: Optional[StrictStr] = None
    handshake_timeout: Optional[StrictInt] = None
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class TrustTunnelNode(BaseNode):
    type: _ProtocolField = Protocol.TRUSTTUNNEL
    username: StrictStr = ""
    password: StrictStr = Field(default="", repr=False)
    headers: Optional[StrictStr] = Field(default=None, repr=False)
    max_streams: Optional[StrictInt] = None
    quic: StrictBool = False
    websocket: StrictBool = False
    health_check: Optional[StrictBool] = None
    congestion_controller: Optional[StrictStr] = None
    cwnd: Optional[StrictInt] = None
    bbr_profile: Optional[StrictStr] = None
    max_connections: Optional[StrictInt] = None
    min_streams: Optional[StrictInt] = None
    client_random_auth_key: Optional[StrictStr] = Field(default=None, repr=False)
    client_random_prefix: Optional[StrictStr] = Field(default=None, repr=False)
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class DirectNode(BaseNode):
    type: _ProtocolField = Protocol.DIRECT
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class DNSNode(BaseNode):
    """Mihomo DNS outbound that redirects traffic to the internal DNS module."""

    type: _ProtocolField = Protocol.DNS
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class RematchNode(BaseNode):
    type: _ProtocolField = Protocol.REMATCH
    target_rematch_name: Optional[StrictStr] = None
    target_sub_rule: Optional[StrictStr] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class GostRelayNode(BaseNode):
    type: _ProtocolField = Protocol.GOST_RELAY
    forward: StrictBool = False
    mux: StrictBool = False
    username: Optional[StrictStr] = None
    password: Optional[StrictStr] = Field(default=None, repr=False)
    tls: TLSSettings = Field(default_factory=TLSSettings)
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class ShadowQUICNode(BaseNode):
    type: _ProtocolField = Protocol.SHADOWQUIC
    username: Optional[StrictStr] = None
    password: Optional[StrictStr] = Field(default=None, repr=False)
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))
    quic_versions: Optional[List[StrictStr]] = None
    udp_over_stream: StrictBool = False
    zero_rtt: StrictBool = False
    keep_alive_interval: Optional[StrictInt] = None
    congestion_controller: Optional[StrictStr] = None
    up: Optional[StrictStr] = None
    down: Optional[StrictStr] = None
    cwnd: Optional[StrictInt] = None
    bbr_profile: Optional[StrictStr] = None
    recv_window_conn: Optional[StrictInt] = None
    recv_window: Optional[StrictInt] = None
    disable_mtu_discovery: StrictBool = False
    max_datagram_frame_size: Optional[StrictInt] = None
    max_open_streams: Optional[StrictInt] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class OpenVPNNode(BaseNode):
    type: _ProtocolField = Protocol.OPENVPN
    proto: StrictStr = "udp"
    dev: StrictStr = "tun"
    cipher: StrictStr = "AES-128-GCM"
    data_ciphers: Optional[List[StrictStr]] = None
    data_ciphers_fallback: Optional[StrictStr] = None
    auth: StrictStr = "SHA256"
    comp_lzo: StrictStr = "no"
    ca: StrictStr = Field(default="", repr=False)
    certificate: Optional[StrictStr] = Field(default=None, repr=False)
    private_key: Optional[StrictStr] = Field(default=None, repr=False)
    tls_auth: Optional[StrictStr] = Field(default=None, repr=False)
    key_direction: Optional[StrictStr] = None
    tls_crypt: Optional[StrictStr] = Field(default=None, repr=False)
    tls_crypt_v2: Optional[StrictStr] = Field(default=None, repr=False)
    username: Optional[StrictStr] = None
    password: Optional[StrictStr] = Field(default=None, repr=False)
    peer_info: Optional[Dict[StrictStr, StrictStr]] = Field(default=None, repr=False)
    ping: StrictInt = 0
    ping_restart: StrictInt = 0
    handshake_timeout: StrictInt = 0
    tran_window: StrictInt = 3600
    mtu: StrictInt = 1500
    remote_dns_resolve: StrictBool = False
    dns_servers: Optional[List[StrictStr]] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class OpenConnectNode(BaseNode):
    type: _ProtocolField = Protocol.OPENCONNECT
    flavor: Optional[StrictStr] = None
    username: Optional[StrictStr] = None
    password: Optional[StrictStr] = Field(default=None, repr=False)
    auth_group: Optional[StrictStr] = None
    cookie: Optional[StrictStr] = Field(default=None, repr=False)
    mtu: Optional[StrictInt] = None


class SudokuHTTPMaskSettings(_IRModel):
    disable: Optional[StrictBool] = None
    mode: Optional[StrictStr] = None
    tls: Optional[StrictBool] = None
    host: Optional[StrictStr] = None
    path_root: Optional[StrictStr] = None
    multiplex: Optional[StrictStr] = None


class SudokuNode(BaseNode):
    type: _ProtocolField = Protocol.SUDOKU
    key: StrictStr = Field(default="", repr=False)
    aead_method: StrictStr = "chacha20-poly1305"
    padding_min: StrictInt = 10
    padding_max: StrictInt = 30
    table_type: StrictStr = "prefer_entropy"
    enable_pure_downlink: StrictBool = True
    multiplex: StrictStr = "off"
    httpmask: Optional[SudokuHTTPMaskSettings] = None
    custom_table: Optional[StrictStr] = None
    custom_tables: Optional[List[StrictStr]] = None
    legacy_http_mask: Optional[StrictBool] = None
    legacy_http_mask_mode: Optional[StrictStr] = None
    legacy_http_mask_tls: Optional[StrictBool] = None
    legacy_http_mask_host: Optional[StrictStr] = None
    legacy_path_root: Optional[StrictStr] = None
    legacy_http_mask_strategy: Optional[StrictStr] = None
    legacy_http_mask_multiplex: Optional[StrictStr] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class RejectNode(BaseNode):
    type: _ProtocolField = Protocol.REJECT
    mode: _RejectModeField = RejectMode.REJECT
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class AnyTLSNode(BaseNode):
    type: _ProtocolField = Protocol.ANYTLS
    password: StrictStr = Field(default="", repr=False)
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))
    reuse: StrictBool = True
    idle_session_check_interval: Optional[StrictInt] = None
    idle_session_timeout: Optional[StrictInt] = None
    min_idle_session: Optional[StrictInt] = None
    client_metadata: Optional[StrictStr] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class NaiveNode(BaseNode):
    type: _ProtocolField = Protocol.NAIVE
    username: Optional[StrictStr] = None
    password: Optional[StrictStr] = Field(default=None, repr=False)
    quic: StrictBool = False
    insecure_concurrency: Optional[StrictInt] = None
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))


class ShadowTLSNode(BaseNode):
    type: _ProtocolField = Protocol.SHADOWTLS
    version: StrictInt = 1
    password: Optional[StrictStr] = Field(default=None, repr=False)
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))


class HysteriaNode(BaseNode):
    type: _ProtocolField = Protocol.HYSTERIA
    ports: Optional[StrictStr] = None
    hysteria_protocol: Optional[StrictStr] = None
    obfs_protocol: Optional[StrictStr] = None
    up: Optional[StrictStr] = None
    down: Optional[StrictStr] = None
    up_speed: Optional[StrictInt] = None
    down_speed: Optional[StrictInt] = None
    auth_str: Optional[StrictStr] = Field(default=None, repr=False)
    auth: Optional[StrictStr] = Field(default=None, repr=False)
    obfs: Optional[StrictStr] = Field(default=None, repr=False)
    hop_interval: Optional[StrictInt] = None
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class Hysteria2Node(BaseNode):
    type: _ProtocolField = Protocol.HYSTERIA2
    password: StrictStr = Field(default="", repr=False)
    ports: Optional[StrictStr] = None
    hop_interval: Optional[StrictInt] = None
    up: Optional[StrictStr] = None
    down: Optional[StrictStr] = None
    obfs: Optional[StrictStr] = None
    obfs_password: Optional[StrictStr] = Field(default=None, repr=False)
    handshake_timeout: Optional[StrictInt] = None
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class SSHNode(BaseNode):
    type: _ProtocolField = Protocol.SSH
    username: StrictStr = ""
    password: Optional[StrictStr] = Field(default=None, repr=False)
    private_key: Optional[StrictStr] = Field(default=None, repr=False)
    private_key_passphrase: Optional[StrictStr] = Field(default=None, repr=False)
    keystore_id: Optional[StrictStr] = None
    host_key: Optional[List[StrictStr]] = None
    host_key_algorithms: Optional[List[StrictStr]] = None
    idle_timeout: Optional[StrictInt] = None
    server_fingerprints: Optional[List[StrictStr]] = None


class SnellNode(BaseNode):
    type: _ProtocolField = Protocol.SNELL
    psk: StrictStr = Field(default="", repr=False)
    version: Optional[StrictInt] = None
    reuse: Optional[StrictBool] = None
    udp_port: Optional[StrictInt] = None
    mode: Optional[StrictStr] = None
    userkey: Optional[StrictStr] = Field(default=None, repr=False)
    obfs: Optional[StrictStr] = None
    obfs_host: Optional[StrictStr] = None
    obfs_uri: Optional[StrictStr] = None
    obfs_opts: Optional[Dict[StrictStr, Any]] = None
    tls: TLSSettings = Field(default_factory=TLSSettings)
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class MieruNode(BaseNode):
    type: _ProtocolField = Protocol.MIERU
    port_range: Optional[_PortRangeField] = None
    transport: Optional[_MieruTransportField] = None
    username: StrictStr = ""
    password: StrictStr = Field(default="", repr=False)
    multiplexing: Optional[_MieruMultiplexingField] = None
    handshake_mode: Optional[_MieruHandshakeField] = None
    traffic_pattern: Optional[StrictStr] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class JuicityNode(BaseNode):
    type: _ProtocolField = Protocol.JUICITY
    uuid: StrictStr = Field(default="", repr=False)
    password: StrictStr = Field(default="", repr=False)
    ports: Optional[StrictStr] = None
    hop_interval: Optional[StrictInt] = None
    congestion_controller: Optional[StrictStr] = None
    pinned_certchain_sha256: Optional[StrictStr] = None
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))


class TUICNode(BaseNode):
    type: _ProtocolField = Protocol.TUIC
    token: Optional[StrictStr] = Field(default=None, repr=False)
    password: Optional[StrictStr] = Field(default=None, repr=False)
    uuid: Optional[StrictStr] = Field(default=None, repr=False)
    version: Optional[StrictInt] = None
    ports: Optional[StrictStr] = None
    hop_interval: Optional[StrictInt] = None
    tls: TLSSettings = Field(default_factory=lambda: TLSSettings(enabled=True))
    smux: SmuxSettings = Field(default_factory=SmuxSettings)

    @property
    def effective_version(self) -> int | None:
        if self.version is not None:
            return self.version
        if self.uuid or self.password:
            return 5
        return 4 if self.token else None


class SourcePassthroughNode(BaseNode):
    """Opaque source record that may only be emitted back to its source dialect."""

    _EXCLUDED_COMPARE_FIELDS: ClassVar[frozenset[str]] = BaseNode._EXCLUDED_COMPARE_FIELDS | frozenset({
        "original_type", "raw",
    })

    type: _ProtocolField = Protocol.SOURCE_PASSTHROUGH
    original_type: StrictStr = Field(default="", repr=False)
    raw: Any = Field(default=None, repr=False)


class ZeroTierOrbit(_IRModel):
    world: StrictStr
    seed: StrictStr


class ZeroTierNode(BaseNode):
    type: _ProtocolField = Protocol.ZEROTIER
    network: StrictStr = ""
    state_dir: Optional[StrictStr] = None
    identity_secret: Optional[StrictStr] = Field(default=None, repr=False)
    planet: Optional[StrictStr] = None
    mtu: Optional[StrictInt] = None
    physical_mtu: StrictInt = 1432
    remote_dns_resolve: StrictBool = False
    dns_servers: Optional[List[StrictStr]] = None
    low_bandwidth: StrictBool = False
    encrypted_hello: StrictBool = False
    primary_port: Optional[StrictInt] = None
    secondary_port: Optional[StrictInt] = None
    tcp_fallback_mode: StrictStr = "auto"
    tcp_fallback_relay: StrictStr = "204.80.128.1:443"
    orbit: Optional[List[ZeroTierOrbit]] = None
    remote_trace_target: Optional[StrictStr] = None
    remote_trace_level: StrictInt = 0
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


class EasyTierNode(BaseNode):
    type: _ProtocolField = Protocol.EASYTIER
    network_name: StrictStr = ""
    network_secret: Optional[StrictStr] = Field(default=None, repr=False)
    hostname: Optional[StrictStr] = None
    ipv4: Optional[StrictStr] = None
    dhcp: Optional[StrictBool] = None
    peers: Optional[List[StrictStr]] = None
    listeners: Optional[List[StrictStr]] = None
    no_listener: StrictBool = True
    mapped_listeners: Optional[List[StrictStr]] = None
    exit_nodes: Optional[List[StrictStr]] = None
    proxy_networks: Optional[List[StrictStr]] = None
    instance_name: Optional[StrictStr] = None
    state_dir: Optional[StrictStr] = None
    accept_dns: StrictBool = False
    enable_exit_node: StrictBool = False
    enable_encryption: StrictBool = True
    encryption_algorithm: StrictStr = "aes-gcm"
    private_mode: StrictBool = False
    latency_first: StrictBool = False
    disable_p2p: StrictBool = False
    enable_kcp_proxy: StrictBool = False
    disable_kcp_input: StrictBool = False
    enable_quic_proxy: StrictBool = False
    disable_quic_input: StrictBool = False
    mtu: StrictInt = 1380
    tld_dns_zone: StrictStr = "et.net."
    secure_mode: Optional[StrictBool] = None
    local_private_key: Optional[StrictStr] = Field(default=None, repr=False)
    local_public_key: Optional[StrictStr] = None
    smux: SmuxSettings = Field(default_factory=SmuxSettings)


Node = BaseNode
