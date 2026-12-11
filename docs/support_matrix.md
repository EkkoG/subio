# SubIO v2 支持矩阵

本文记录当前代码和测试能够证明的输入、输出与协议范围。这里的“支持”表示 SubIO 的 parser、
target codec 和 emitter 能生成目标格式；同名协议的具体 method、transport、认证和字段仍会逐节点
校验。目标客户端理论上支持、但 SubIO 尚无 serializer 或 round-trip 证据的能力不在矩阵内。

每个输出目标的实际 codec 绑定同时选择检查与编码；支持视图从这些绑定派生，不从同名协议
或独立能力表推导。规范依据、已实现范围与转换策略的 owner 见 `docs/DEV.md` 的“可执行目标契约”。
Mihomo 依据固定 `304a668` 快照，sing-box 依据 v1.14.9 稳定版，Surge 依据已采集官方 fixture 和明确
版本的协议文档（至 Surge 6.0–6.13），Stash 依据官方 wiki 与 3.6–5.1 发行记录，dae 依据 v2.1.3，
v2rayN 依据 8.0.4；其余范围以现有 serializer/contract 证据为限。通过校验不承诺完整官方符合性，
也不会自动获得平台新版本能力。

## 1. 节点格式

### 1.1 输入

| `provider.type` | 状态 | 输入 |
|---|---|---|
| `mihomo` | 推荐 | 现代 Mihomo YAML 节点 |
| `clash-meta` | 兼容别名 | 与 `mihomo` 完全相同，加载配置时提示替换为 `mihomo` |
| `clash` | 已废弃但仍支持 | 原版 Clash YAML 节点；加载配置时提示改用 `mihomo` |
| `stash` | 支持 | Stash YAML 节点 |
| `surge` | 支持 | Surge Proxy 内容，以及节点实际引用的 Keystore/WireGuard/Tailscale 附件 |
| `sing-box` | 支持 | sing-box JSON 中当前 codec 支持的 `outbounds` 与 `endpoints`；不是完整客户端配置导入 |
| `v2rayn` | 支持 | v2rayN 分享链接/订阅 |
| `subio` | 推荐用于自建节点 | SubIO 节点文件 v2：`version = 2` + `nodes`，支持 TOML、JSON、JSON5、YAML；v1 与旧 `proxies` 明确拒绝，不提供迁移或 fallback |

### 1.2 输出协议

| `artifact.type` | 状态 | 当前协议能力 |
|---|---|---|
| `mihomo` | 推荐 | 固定 schema 快照中的 28 种结构化 type：SS、SSR、VMess、VLESS、Trojan、HTTP、SOCKS5、Hysteria、Hysteria2、TUIC、Gost Relay、Snell、WireGuard、SSH、AnyTLS、Mieru、Rematch、Sudoku、MASQUE、TrustTunnel、OpenVPN、Tailscale、ShadowQUIC、ZeroTier、EasyTier、Direct、Reject、DNS；其他未建模 type 仅允许 Mihomo 同方言透传 |
| `clash-meta` | 兼容别名 | 与 `mihomo` 使用同一 target codec、emitter 和规则输出，加载配置时产生替代提示 |
| `clash` | 已废弃但仍支持 | SS、VMess、Trojan、HTTP、SOCKS5；保持原版 Clash 的独立能力边界 |
| `stash` | 支持 | SS、SSR、VMess、VLESS、Trojan、HTTP、SOCKS5、Snell、WireGuard、Hysteria、Hysteria2、TUIC、SSH、AnyTLS、Direct、Mieru、Juicity、Tailscale、MASQUE、TrustTunnel |
| `surge` | 支持 | SS、VMess、VLESS、Trojan、HTTP/HTTPS/H2 CONNECT、SOCKS5、Snell、TUIC、Hysteria2、SSH、AnyTLS、WireGuard、Tailscale、MASQUE、TrustTunnel、Direct、Reject |
| `sing-box` | 支持 | JSON outbounds：AnyTLS、Block、Direct、HTTP、Hysteria、Hysteria2、Naive、SS、ShadowTLS、Snell、SOCKS、SSH、Trojan、TUIC、VLESS、VMess；endpoints：`openconnect`、`openvpn-client`、`tailscale`、`wireguard` |
| `dae` | 支持 | SS、SSR、VMess、VLESS、Trojan、HTTP/HTTPS、SOCKS5、Hysteria2、TUIC、Juicity、AnyTLS、Naive |
| `v2rayn` | 支持 | SS、VMess、VLESS、Trojan、SOCKS5、WireGuard、Hysteria2、TUIC、AnyTLS、Naive |

补充约束：

- SubIO v2 可直接构造当前 29 种公开具体 Node IR，不调用 Mihomo parser；`source-passthrough`
  和运行期来源/保真字段不属于该格式，完整契约见 `docs/subio_node_format.md`；
- Stash target codec 当前开放 20 种协议；Stash-only 的 Juicity 不会伪装成 Mihomo 强类型协议；
- 固定 schema 基线中的 Mihomo type 均使用强类型 IR 和结构化 codec；实际数量由 schema fixture
  与 codec registry 不变量核对，不维护独立手写计数；`dns` 只表示
  内部 DNS 模块出站，不扩展为 DNS section 转换；ZeroTier `planet` / `state-dir` 与 EasyTier `state-dir`
  对远程来源实施本地路径门禁；
- Mieru 是 Mihomo/Stash 共享强类型协议（Stash 现已支持 TCP/UDP 与 `port-range`）；
- Tailscale、MASQUE、TrustTunnel 按 selection/profile/transport/auth 分型，不因协议同名而互转；
- sing-box 节点能力固定以官方 v1.14.9 稳定版 schema/行为为基线，只实现上表 codec。`openvpn-server`、
  `bridge`、`tor`、`selector`、`urltest`、1.15 pre-release 新增类型（如 `tailcat`、`masque-client`、
  `masque-server`）和其他未知类型均产生结构化 unsupported issue，不视为完整 sing-box 支持或透传能力；
- sing-box Snell 只支持 v4/v6 的已实现字段组合；Block 只对应 `RejectMode.REJECT`。OpenConnect 只接受
  显式 `https://` URL 与有效 authority（可含数字端口），拒绝空白、userinfo、query 和 fragment；
- Surge External Proxy Program 不支持；任意本地或远程来源遇到 `external` 均产生不支持协议错误并拒绝；
- 同方言未知安全字段可保真，跨方言未消费字段产生结构化 issue，不直接泄漏到目标。

`artifact.type = "sing-box"` 必须指定 JSON Jinja `template`，可调用
`nodes.outbounds()`、`nodes.endpoints()`，并组合可分享规则集生成完整客户端 JSON。模板负责完整配置
中的其他部分；这不是完整 sing-box 配置导入、全量配置 IR 或无损往返能力。路由规则只输出能够
精确表示的 sing-box client matcher，并使用 sing-box `route` action；不支持的 matcher/option 会产生
conversion issue，默认阻止产物发布。

### 1.3 Surge VLESS 与平台协议细节

依据 [Surge VLESS 官方文档](https://manual.nssurge.com/policies/vless.html) 与 Surge 6.0–6.13 更新，要求 Surge iOS 6.0.0
或 Mac 6.12.0 及以上版本。支持 TCP 明文/TLS/REALITY、WebSocket 明文/TLS、HTTPUpgrade（`ws=true, ws-http-upgrade=true`）、
gRPC TLS/REALITY 以及 XHTTP（`xhttp=true` 及 `xhttp-*` 参数集）；支持 VLESS Encryption（`mlkem768x25519plus.*`）与
REALITY ML-DSA-65 公钥验签（`reality-mldsa65-verify`）。无 VLESS Encryption 时，`xtls-rprx-vision` 和
`xtls-rprx-vision-udp443` 要求 TCP + TLS/REALITY；启用 VLESS Encryption 时，Vision 可用于 TCP、WebSocket、
HTTPUpgrade 或 XHTTP。不支持 mKCP。

Surge `username` 接受 UUID 或 1..30 UTF-8 字节短 ID；短 ID 按 Xray 的全零 namespace UUIDv5
规范化，输出文本可以变化，认证身份保持不变。REALITY 校验 X25519 公钥、short ID 和 SNI；
源 Surge 配置中无效的证书校验参数会带诊断省略，跨平台明确请求无法应用的证书保证则拒绝。
Surge 6 TLS-over-TCP 策略支持枚举型 `client-fingerprint`（`auto`、`apple-26`、`chromium-155`、`none`），
TLS/QUIC 策略支持 `ech-config`（Base64/Base64URL 或 `ECH CONFIGS` PEM 互转）；不在此枚举内的通用指纹名仍返回诊断。

gRPC 保留完整 `grpc_service_name`（含 `/` 开头的自定义路径）、`grpc_mode`（`gun` / `multi`）和
`grpc_authority`；authority 不推断为 SNI。`grpc_mode`/`grpc_authority` 当前可输出到 Surge VLESS、VLESS 分享链接
及 v2rayN Trojan 分享链接，其他目标或协议产生字段级 ERROR。VLESS 链接保留 ALPN，`type=raw` 规范化为 TCP；
v2rayN 分享链接支持 VLESS `encryption`、`pcs`、`vcn`、`ech`、`pqv`、`spx`、`httpupgrade` 和 `xhttp`（含 `extra` JSON），
并因 Xray/v2rayN 8.0.4 移除 `vless://` 的 `allowInsecure` 而拒绝 `tls.skip_cert_verify=true`；重复参数、
未知/空 `security`、非法 `encryption`/证书指纹/ECH 及未建模参数（如 `fm`）继续产生 parse issue，不能降级输出。

Surge 自动使用 XUDP，输出不写 `udp-relay`；只接受省略或 `xudp` 的 packet encoding。
Surge 没有 VLESS 逐节点关闭 UDP 的参数，`udp = false` 会收到明确诊断，实际仍为自动 XUDP。
TCP-based VLESS 可使用现有 Shadow TLS 字段及共用校验。

WS/HTTP/HTTPUpgrade 分享链接的 transport header 当前只能表示精确键名为 `Host` 的单个字符串值
（v2rayN VLESS XHTTP 可通过 `extra.headers` 表示字符串键值对）；其他 header、大小写不同或冲突的 Host
会产生 `transport.headers` ERROR。Surge 的 `sni=off` 可保留到 Surge、sing-box 以及 dae TUIC（`disable_sni=1`）；
Mihomo（非 TUIC）、Stash 及其他链接目标无法表示该语义时产生 `tls.sni_disabled` ERROR，不输出语义改变的节点。

所有分享链接目标均按各自平台实际解析契约检查 TLS 证书固定（`pcs` / `pinSHA256`）、验证名（`vcn`）、客户端证书/私钥和
内联 Base64 ECH 等字段，无法表示时给出字段级 ERROR；dae VMess 拒绝非零 `alter_id`，dae AnyTLS 拒绝被忽略的 `alpn`。
Hysteria2 分享链接统一使用 `upmbps`/`downmbps` 正整数 Mbps 参数，端口跳跃在 dae 输出为多端口 authority、在 v2rayN 输出为 `mport`
（`hop_interval` 在链接格式中无表示，仍返回字段级 ERROR）。sing-box Direct/AnyTLS/Naive 的 `udp` 能力按协议语义严格检查
（Hysteria/Hysteria2 可用 `"network": "tcp"` 表示 `udp = false`），不能静默启用或关闭 UDP。

Clash-family 仅从活动 transport 块提取模型字段，其他块只按同方言保留。Sudoku HTTP-mask 和 WireGuard peer
未知嵌套字段绑定来源方言，模型值优先；跨方言有 issue。Surge 多 peer 不同 keepalive 在同方言保留，
不能表达差异的目标拒绝。Stash Tailscale 的 `exit-node: none` 无已证明的选择语义，拒绝输出。

Mihomo Hysteria2 和 TrustTunnel 保留已启用的 SMUX。SMUX 和 Snell obfs 的未知子字段仅在同方言
保留，模型覆盖优先；跨方言产生未消费字段 issue。未来 transport 只允许已证明的 Mihomo 同方言回放。
Clash-family SSH 无法表示 `idle_timeout` 时返回 ERROR；Stash Snell 省略版本按 v1 检查，不能绕过
v3/v4 限制。MASQUE `h3-l4proxy` 要求 h3；当前固定规范未定义 MASQUE 跳跃端口，`ports` 和
`hop_interval` 返回字段级 ERROR。WireGuard 显式非列表 `allowed-ips` 产生逐项 parse issue。

VLESS XHTTP 输入保留 path、Host 和 mode，输出仍按目标能力检查。VMess TCP HTTP 伪装当前明确拒绝；
HTTP 路径列表按逗号列表往返，单个路径含逗号时拒绝。传输 Host 列表不会被当作显式 TLS SNI。
Trojan gRPC mode/authority 保留到目标检查，当前无法表示的目标返回字段级 ERROR。
分享链接无法表示的 IP 版本限制、已启用 SMUX、UDP 禁用、封装参数、非默认 HTTP method 和 WS early data
均明确拒绝；HTTP 节点不套用 UDP 禁用检查。DAE TUIC 跳跃和 AnyTLS 会话字段同样返回 ERROR。
Surge 对已发现的对应 SMUX、握手、AnyTLS 会话和 VMess 封装字段返回 ERROR；自动 UDP 协议无法关闭
UDP 时拒绝，Surge VLESS 继续使用已记录的自动 XUDP warning 策略。

sing-box AnyTLS 使用协议实际的 TCP/UDP 能力；当前无等价 UDP 禁用字段时拒绝 `udp = false`。
Hysteria v1 必须有正数上下行带宽，使用现有 `up`/`down` 单位字符串或 `up_speed`/`down_speed`
Mbps 整数字段；sing-box 输入对应 `up_mbps`/`down_mbps`。VLESS 保留空 `packet_encoding`（关闭封装），
sing-box flow 只允许 `xtls-rprx-vision`；Vision 要求 TCP + TLS，链接 REALITY 必须有公钥。
sing-box WireGuard `allowed_ips` 必须是 IP prefix，非空 `reserved` 必须包含三个字节。

Surge TUIC 省略版本时按凭据推断 v4/v5，校验和输出使用同一版本。Surge 只接受单地址端点；
MASQUE 跳跃间隔、TrustTunnel max-streams 必须为正整数，Tailscale MTU 范围为 576..1420。
MASQUE 无法表示的 CONNECT-IP/平台专属字段、SSH 私钥解密口令与 AmneziaWG 选项返回字段级 ERROR。
Surge 序列化拒绝所有会被文档解析器拆行的物理行分隔符。
Surge WireGuard client-id 的三段字节和三字节 Base64 表示进入同一 reserved 模型；其他来源表示
仅同方言保留，跨目标与未知 peer 字段一样给出来源字段诊断。共享 keepalive 应用到所有显式 peers，
模型未覆盖时保留来源异构值。已消费参数只使用最终规范值，未知重复参数继续同方言保留。

## 2. 可分享规则集输入

| `ruleset.type` | `behavior` | `format` |
|---|---|---|
| `mihomo` | `classical` | `text`、`yaml` |
| `mihomo` | `domain`、`ipcidr` | `text`、`yaml`、`mrs` |
| `stash` | `classical` | `text`、`yaml` |
| `stash` | `domain`、`ipcidr` | `text`、`yaml`、`mrs` |
| `surge` | `classical` | `text` |
| `surge` | `domain` | `text` |
| `sing-box` | `classical` | `source`（官方 Source JSON v1-v5） |

`type`、`behavior`、`format` 都未声明时，固定使用 `mihomo + classical + text`。SubIO 不根据 URL、
扩展名或解析失败切换 codec。MRS 只承载 domain/ipcidr，不支持 classical；sing-box Source 不接受
SRS 或完整客户端配置。

本地 snippet 使用同一 Mihomo classical grammar，只额外提供参数声明和最外层 policy binding。
数字字面 policy 必须加引号，以区别于端口 matcher 列表。Mihomo/Stash 与 sing-box 逻辑规则的实现深度上限为 64，
Surge 输入与输出的上限均为 10；超限返回解析或转换错误。
`SCRIPT`、脚本快捷方式、脚本 provider 和其他完整配置依赖不会被下载、执行或转换。

### 2.1 解析范围

| 输入方言 | 可进入 RuleSet IR 的 classical 语义 | 规则内选项 |
|---|---|---|
| Mihomo | 官方 classical provider 中除 `RULE-SET`、`SUB-RULE` 外的 predicate、`MATCH`、`AND`/`OR`/`NOT` | 目标 IP 类规则的 `no-resolve`、`src` |
| Stash | 官方 classical provider 的自包含 predicate（含 `SRC-PORT`）、`MATCH`、`AND`/`OR`/`NOT` | IP 类规则的 `no-resolve`；任意规则的 `no-track` |
| Surge | 官方 Rule Set 的自包含 predicate、`AND`/`OR`/`NOT`，逻辑嵌套最多 10 层 | `no-resolve`、`extended-matching`、`include-children`（进程规则）、notification 与 `always-capture` 参数 |
| sing-box Source | Source v1-v5 中可无损进入当前 RuleSet IR 的 default/logical matcher | `invert`；IR 无法表达的已知或未来字段整条产生 parse issue |

这里的“自包含”表示 matcher 和 option 都在规则集文件内。Stash/Surge `SCRIPT` 依赖完整配置中的
脚本定义；Stash/Surge `RULE-SET`、Surge `DOMAIN-SET` 依赖其他资源，因此会生成结构化 parse issue
并跳过，不会建立 Script IR 或递归下载依赖。Surge `FINAL` 和 `pre-matching` 不是合法 Rule Set
文件内容，继续拒绝。

### 2.2 IR 规范化

`Predicate` 与 `LogicalExpression` 保留完整 matcher、option、逻辑树和来源行号。转换时执行以下有
明确语义等价关系的 lowering：

- Mihomo `MATCH` 与 Surge `FINAL`；Mihomo/Stash `DST-PORT` 与 Surge `DEST-PORT`；
- Mihomo `NETWORK,tcp|udp` 与 Stash/Surge `PROTOCOL,tcp|udp`；其他 `PROTOCOL` 值不伪装成 Mihomo `NETWORK`；
- Mihomo `SRC-IP-CIDR`、Mihomo `IP-CIDR/IP-CIDR6 + src` 与 Stash/Surge `SRC-IP`；
- Surge/Stash `PROCESS-NAME` 的文件名、通配符、完整路径和 app bundle 前缀语义，与 Mihomo
  `PROCESS-NAME[-WILDCARD]`、`PROCESS-PATH[-WILDCARD]`；
- domain behavior 中 Mihomo/Stash 与 Surge 对前导点的不同含义，以及可精确表示的域名通配符。

不存在可证明等价关系时不猜测近似规则，交给目标 renderer 产生
`ruleset.unsupported-target-rule` 或 `ruleset.unsupported-target-option`。

## 3. 规则输出

现有 renderer 可为 `mihomo`、`clash`、`stash`、`surge` 和 `dae` 模板生成带 policy 的规则片段；
`clash-meta` 是 `mihomo` 的兼容别名。sing-box 规则只在完整客户端 JSON 模板中输出为 `route.rules`；
不提供节点-only JSON 或独立 Source ruleset artifact。目标无法表示的规则类型、option 或逻辑表达式会生成
结构化 conversion issue，并在未显式放行时阻止 staging、上传和 manifest 发布。

DAE 输出已验证的 domain/IP/端口/L4 协议/进程名/DSCP matcher、多条件复合规则（`&&` / `!`）和 policy 标识符；结构符号、空白或 IPv6 scope 等
未证明可安全表达的值以及 `no-resolve` 选项产生规则级 ERROR。YAML payload 的每个字符串必须是单行，注释也不能夹带额外物理行。
Mihomo/Clash/Stash 在需要时对完整规则作 YAML 标量编码，保留内部 CSV/逻辑语法和 Unicode 值；
Stash `MATCH` 保留 `no-track`，跨不支持目标继续产生 option issue。

| 目标 | 输出边界 |
|---|---|
| `mihomo` / `clash-meta` | Mihomo 官方规则、options 和高级逻辑；不接收 User-Agent、URL 等 Mihomo 无对应语义的规则 |
| `stash` | Stash 官方自包含规则、`no-track` 和高级逻辑 |
| `surge` | Surge 官方自包含规则、Rule Set 内合法 options 和高级逻辑 |
| `clash` | 原版 Clash 的有限规则子集；不继承 Mihomo 新规则 |
| `dae` | 经校验的 domain/IP/端口/L4 协议/进程名/DSCP/复合逻辑与 fallback 模板片段子集 |
| sing-box JSON template | 必须通过完整客户端 JSON 模板输出；规则集 callable 生成 `route.rules` 对象数组，不提供节点-only 或独立 Source/SRS 产物 |

### 3.1 Surge Policy Groups 边界

SubIO v2 不建立 `[Proxy Group]` 的通用 IR。Surge `select`、`url-test`、`fallback`、
`load-balance`、`smart` 和 `subnet` 组，以及 `policy-path`、`include-*` 和组级
`underlying-proxy`，继续由目标模板维护；SubIO 不解析组成员、策略选择或循环语义。
节点自身的 `underlying-proxy` 可以引用模板中已有的静态组名，但 SubIO 不校验该组是否存在、
成员是否有效或是否形成循环。

## 4. 兼容性

`subio init [DIRECTORY]` 提供 basic/merge/chain 配方，可重复 `--target` 生成 Mihomo、Surge、
sing-box 的普通配置与模板；只写新建或空目录，不扩大协议支持范围。
`subio links [CONFIG] --base-url URL` 仅从配置生成固定输出 URL，支持具体 `--artifact`、字面
`--param`、text/json 和私有文件输出；可选 `qr` extra 在本地生成单输出 SVG。它不读取源或模板、
不改变认证或目标，完整配置导入 URI 仅用于有模板且未加密的 Mihomo/Clash、Surge。
操作与限制见 [常用订阅配方](recipes.md)。

### 4.1 convert 参数化生成

`subio convert CONFIG --param NAME=VALUE` 可重复传入最多 32 个字面参数，按第一个 `=` 分割，
保留空值、空白、Unicode 与后续符号，不做 URL 解码。无声明时为 string，`artifact.params` 可补充
integer/boolean、默认值和约束；同一输入按每个 artifact 独立归一化，不传选项也应用各自默认值。
参数化源范围与 GET 相同，最终模板使用相同的不可变 `params`。CLI 无 token 认证，`token` 仍为保留名。
非法或缺失引用在发布前失败；完整生成成功后才入队上传和发布，`--dry-run` 仍写本地产物。
参数化转换沿原有流程即时输出详细日志，出口遮蔽已知参数值、默认值、上传 token 和 Age 私钥；
manifest 逐输出记录源哈希与实际解析/选择计数，不含参数值。
产物与上传结果包含绑定值，命令行值可能进入 shell 历史与进程列表。

### 4.2 可选 GET/HEAD 渲染

| 能力 | 当前范围 |
|---|---|
| 服务入口 | 可选 `server` extra；`subio serve CONFIG [--host 127.0.0.1] [--port 8000] [--log-level info] [--refresh-interval 300] [--max-snapshot-age 900]`；可绑定其他网卡、`0.0.0.0` 或 IPv6 |
| 认证 | URL 中唯一 `token`，来自 `SUBIO_RENDER_TOKEN`；无需附加头，一个 token 授权全部已配置 artifact |
| 参数化源 | 显式 `parameterized = true` 的本地 `mihomo` / `clash-meta` / `clash` YAML 与 `subio` v2 TOML/JSON/JSON5/YAML |
| 参数值 | 无需逐个声明，默认 string；`artifact.params` 可补充 integer/boolean、默认值或约束；引用缺失参数返回 400，token 仅用于鉴权 |
| 输出 | `GET /subscription/<file_name>` 和同路径 HEAD 直接使用已有输出文件名；固定 `user`、批量 `users` 展开后的单文件及 Age 均支持 |
| 浏览与订阅名称 | 成功响应为 UTF-8 纯文本原文，浏览器 inline 显示；`Content-Disposition` 中的安全 ASCII `filename` 和 UTF-8 `filename*` 携带输出文件名，包括展开的用户名；Age 显示文本密文 |
| 生成策略 | 所有现有 artifact 类型沿用静态生成策略；全局或 artifact 级 `allow_conversion_errors`、`allow_empty` 生效，显式放行的转换错误记录安全 WARNING |
| 资源快照 | 启动/后台准备静态节点、规则/snippet、未绑定参数化文档和模板；warm GET/HEAD 无源 I/O、源解码或静态解析，每次请求使用一个完整版本 |
| 订阅用量 | 成功 GET/HEAD 从同一 artifact 快照返回规范 `Subscription-Userinfo`；按精确 URL/有效显式 UA 去重，只汇总远程来源的完整流量组与已知 expiry，不推算本地或未知用量；无有效字段和错误响应省略 |
| HEAD | 同 GET 的鉴权、参数、转换、快照和名额限制，完整渲染但所有响应无正文；Content-Length 为本次 GET 表示长度，不节省渲染 CPU |
| 刷新与过期 | interval 默认 300 秒，完成后等待，不重叠；max age 默认 900 秒；均为正整数且 max age >= interval；monotonic 年龄从成功轮次开始时计量，失败不更新，过期返回 503 |
| 就绪与错误 | 至少一个输出准备成功可启动，未就绪路由 503，全部未就绪则安全启动失败；返回 ParseResult ERROR/fatal_result 属成功获取并更新年龄，由既有 artifact 策略决定是否拒绝，默认 422 |
| 模板 | 可信最终 Jinja 获得不可变 `params`；有限内存命名空间含现有 loader 枚举名称及配置根模板，不递归目录 symlink 查找 helper；provider 只支持一次标量替换，不执行 Jinja |
| 缓存与更新 | 服务仅内存快照，远程磁盘缓存/stale fallback 关闭；`remote.cache` 保持静态 CLI 策略；本地源/snippet/模板成功刷新后更新，配置/token 须重启 |
| 并发与关闭 | 一个独立刷新 worker、四个渲染 worker；取消/断连不提前释放实际工作名额，关闭等待实际线程结束，无硬性期限 |
| 服务日志 | UTC 时间、生命周期、准备/刷新、配置的 provider/artifact/模板名称、请求状态/耗时、错误码和安全异常诊断；`--log-level` 为 debug/info/warning/error/critical，默认 info；所有级别均不记录请求 URL/参数、provider URL、token、源路径或结果 |
| HTTP 副作用 | 无文件发布、上传、manifest、请求报告、参数或结果持久化；不缓存目标编码结果 |

远程 provider、Stash/Surge/sing-box/link 输入不支持源参数化；query 不能改变文档结构、键、源路径、
URL、配置的根模板、target 或用户选择。原生 v2 字段/节点与目标校验仍生效，参数化不会扩大协议矩阵或建立
完整客户端 IR。无法忠实表示的 URI authority、Surge/dae 等目标值仍被编码器拒绝；默认返回 422，
显式允许转换错误时可返回其余可生成内容。请求鉴权、参数输入和结构检查始终执行，URL 不能修改生成策略。
获取、空正文、解密/解码等异常不替换旧快照；已有版本可服务到过期，成功刷新后自动恢复。
独立 provider/根模板故障按 artifact 隔离，全部配置 rulesets 和本地 snippets 仍是共享依赖。
模板的 fallback/ignore-missing 只跳过真正不存在的名称；捕获时发现但无法读取/解码的文件被访问时返回
固定 500，未使用的坏 helper 不阻断其他 artifact。可信模板仍可执行程序行为，没有严格执行期限。

`check/inspect` 不接受 `--param`，参数化源配置仍于 provider/ruleset I/O 前拒绝，包括全部有默认值的情况。
普通源的最终模板也可使用自身 params 默认值，引用缺失值会阻止发布；无声明和输入时 params 为空 mapping。源替换只覆盖节点子树标量，
YAML 循环和会产生 tuple 的 `!!pairs` / `!!omap` 拒绝。部署、编码、限额和 GET 凭据暴露风险见
[GET 渲染指南](get_rendering.md) 与 [离线示例](../example/render/README.md)。

### 4.3 既有配置与接口

原生 HTTP 的 `variant = "auto"` 由 `tls.enabled` 决定连接方式；显式 `http` 必须关闭 TLS，
显式 `https` / `h2-connect` 必须启用 TLS。两者冲突时返回字段级 ERROR；省略 TLS 不会为显式 HTTPS
自动启用 TLS，需配置 `tls.enabled = true`。

- provider/user/global filter/selector 删除已知 dialer 上游时，产物在选择阶段失败；目标编码失败导致的
  悬空依赖会级联淘汰并产生 ERROR，允许转换错误时也不会保留这些节点或附件。未知名称仍可由模板
  静态策略组提供；dae 链与 sing-box endpoint 的更严格限制保持不变。
- Surge 先检查目标与已知 dialer 依赖，再按源顺序合并附件；冲突导致依赖淘汰时重新评估候选，
  每轮移除失去依赖的节点。仅存活节点拥有最终附件，同键同值合并，异值保留源顺序优先项。
- `match_original_name = true` 对未改名节点使用当前名称，对已改名节点使用保存的原名。

- CLI 命令、已有 provider/ruleset/artifact 配置结构、模板 callable 和输出文件组织不变；
- 新配置应使用 `mihomo`；旧 `clash-meta` 配置继续工作并产生配置级替代提示，内部 issue
  target 统一为 `mihomo`；
- `clash` 继续表示原版 Clash，并在 provider/artifact 配置级产生废弃提示；它不会自动升级为
  Mihomo，也不会获得 Mihomo-only 能力；
- 模板名、artifact 文件名和上传文件名中的 `clash` 是用户自定义文本，不自动重命名；
- Stash 节点输入新增 `provider.type = "stash"`，现有配置无需修改；
- `provider.type = "subio"` 只接受 `version = 2` + `nodes` 和 snake_case 原生字段；v1 与顶层
  `proxies` 返回结构化 ERROR，不回退到 Mihomo parser；
- Parser/Emitter 结构化结果不提供通用文档资源 API；Surge Keystore 和命名 section
  仅作为节点附件随成功节点流转；
- `EmissionResult.emitted_policy_names` 已移除；Python API 消费者应从 `supported_nodes` 读取成功
  节点名称，模板上下文使用 `extras["template_context"]`；
- 为避免生成目标官方不接受的字段，部分旧 Stash 输出会被裁剪或拒绝。这是无效输出修正，不是
  对有效配置格式的兼容性破坏。
