# SubIO v2 平台与协议支持矩阵

本文档记录当前代码与自动化测试已证明的**代理节点**与**可独立分享规则集**支持范围。

- **何为“支持”**：SubIO 的 Parser、Target Codec 与 Emitter 均具备显式实现，并逐节点/逐规则校验加密算法、传输层、TLS 身份、认证组合及值域。
- **不静默降级原则**：目标客户端无法忠实表达某个协议参数或规则语义时，SubIO 会产生精确到字段的结构化 `ConversionIssue`（默认阻断发布），不会悄悄删除安全选项或猜测近似规则。

---

## 0. 平台对齐基线

| 平台 | 当前契约基线 | 说明 |
| :--- | :--- | :--- |
| **Mihomo** | [`meta-json-schema` `304a668`](../tests/fixtures/mihomo/schema/README.md) | 覆盖全部 28 种官方结构化出站类型；未知未来类型仅限同方言透传 |
| **Stash** | [官方 Wiki（2026-12-01）与 Stash 3.6–5.1](../tests/fixtures/stash/official/README.md) | 开放 20 种官方协议与自包含规则集（含 `SRC-PORT`、`no-track`） |
| **Surge** | [官方手册与 Surge 6.0–6.13](../tests/fixtures/surge/official/README.md) | 含 VLESS（Encryption / XHTTP / REALITY ML-DSA-65）、TLS ECH/指纹、Trust Tunnel、WireGuard/Tailscale 命名段与 Keystore 附件 |
| **sing-box** | [官方稳定版 `v1.14.9`](../tests/fixtures/singbox/schema/type-disposition-v1.14.9.json) | 覆盖稳定版客户端 `outbounds`、`endpoints` 与 Source Ruleset v1–v5（1.15 预发布类型显式报错） |
| **dae** | `v2.1.3` | 覆盖 12 种节点链接协议、链式拨号（`->`）及复合路由规则渲染 |
| **v2rayN** | `8.0.4`（及 Xray 分享链接契约） | 覆盖 10 种输出链接协议与全部已注册输入 URI scheme 解析 |

---

## 1. 代理节点支持矩阵

### 1.1 输入格式

| `provider.type` | 状态 | 支持内容 |
| :--- | :--- | :--- |
| `subio` | **自建首选** | [SubIO 原生节点文件 v2](subio_node_format.md)（`version = 2` + `nodes`，支持 TOML / YAML / JSON / JSON5，覆盖 29 种公开协议） |
| `mihomo` | **推荐** | 现代 Mihomo YAML `proxies` 列表 |
| `clash-meta` | 兼容别名 | 与 `mihomo` 完全一致，加载配置时提示改写为 `mihomo` |
| `stash` | 支持 | Stash YAML `proxies` 列表（独立方言归一化，不与 Mihomo 混同） |
| `surge` | 支持 | Surge `[Proxy]` 节点，以及被节点实际引用的 `[Keystore]`、`[WireGuard <name>]`、`[Tailscale <name>]` 附件 |
| `sing-box` | 支持 | sing-box JSON 中当前已实现 Codec 的 `outbounds` 与 `endpoints`（非完整客户端配置导入） |
| `v2rayn` | 支持 | 明文或 Base64 订阅链接：`ss://`、`ssr://`、`vmess://`（JSON v2 与 Xray `#716` URI）、`vless://`、`trojan://`、`socks5://`/`socks://`、`http://`/`https://`、`wireguard://`/`wg://`、`hysteria2://`/`hy2://`、`tuic://`、`juicity://`、`anytls://`、`naive://`/`naive+https://`/`naive+quic://` |
| `clash` | 已废弃 | 原版 Clash YAML（仅维持旧版 5 种协议范围，配置加载时提示废弃） |

### 1.2 输出协议

| `artifact.type` | 状态 | 已实现输出协议 |
| :--- | :--- | :--- |
| `mihomo` / `clash-meta` | **推荐** | **28 种**：SS、SSR、VMess、VLESS、Trojan、HTTP、SOCKS5、Hysteria、Hysteria2、TUIC、Gost Relay、Snell（v1–v6）、WireGuard、SSH、AnyTLS、Mieru、Rematch、Sudoku、MASQUE、TrustTunnel、OpenVPN、Tailscale、ShadowQUIC、ZeroTier、EasyTier、Direct、Reject、DNS（仅内部 DNS 模块出站） |
| `stash` | 支持 | **20 种**：SS、SSR、VMess、VLESS、Trojan、HTTP、SOCKS5、Snell、WireGuard、Hysteria、Hysteria2、TUIC、SSH、AnyTLS、Direct、Mieru（TCP/UDP 及 `port-range`）、Juicity、Tailscale、MASQUE、TrustTunnel |
| `surge` | 支持 | **18 种**：SS、VMess、VLESS、Trojan、HTTP / HTTPS / H2 CONNECT、SOCKS5、Snell（v1–v6）、TUIC（v4/v5）、Hysteria2、SSH、AnyTLS、WireGuard、Tailscale、MASQUE、TrustTunnel、Direct、Reject（永远拒绝 `external` 外部进程代理） |
| `sing-box` | 支持 | **16 种 Outbounds**：AnyTLS、Block（仅 `RejectMode.REJECT`）、Direct、HTTP、Hysteria、Hysteria2、Naive、SS、ShadowTLS、Snell（v4/v6）、SOCKS、SSH、Trojan、TUIC、VLESS、VMess；<br>**4 种 Endpoints**：`openconnect`、`openvpn-client`、`tailscale`、`wireguard`（**必须**配合 JSON 模板输出） |
| `dae` | 支持 | **12 种**：SS、SSR、VMess（要求 `alter_id = 0`）、VLESS、Trojan、HTTP/HTTPS、SOCKS5、Hysteria2、TUIC（v5）、Juicity、AnyTLS、Naive（仅 TCP `naive+https://`） |
| `v2rayn` | 支持 | **10 种**：SS、VMess、VLESS、Trojan、SOCKS5、WireGuard（单 Peer 全路由）、Hysteria2、TUIC（v5）、AnyTLS、Naive（`naive+https://` 与 `naive+quic://`） |
| `clash` | 已废弃 | **5 种**：SS、VMess、Trojan、HTTP、SOCKS5 |

### 1.3 Surge VLESS

依据 [Surge VLESS 官方手册](https://manual.nssurge.com/policies/vless.html) 及 Surge 6.0–6.13 更新（要求 Surge iOS 6.0.0+ / Mac 6.12.0+）：

- **传输层**：支持 TCP（明文 / TLS / REALITY）、WebSocket（明文 / TLS）、HTTPUpgrade（`ws=true, ws-http-upgrade=true`）、gRPC（TLS / REALITY，完整保留 `grpc_service_name`、`grpc_mode`、`grpc_authority`）以及 XHTTP（`xhttp=true` 及全部 29 项 `xhttp-*` 核心、混淆与 XMUX 参数）。不支持 mKCP。
- **加密与流控**：支持 VLESS Encryption（`mlkem768x25519plus.*`）。未启用 VLESS Encryption 时，`xtls-rprx-vision` 与 `xtls-rprx-vision-udp443` 仅限 TCP + TLS/REALITY；启用 VLESS Encryption 后可用于 TCP、WebSocket、HTTPUpgrade 或 XHTTP。
- **身份与 TLS/REALITY**：`username` 支持标准 UUID 或 1–30 UTF-8 字节短 ID（短 ID 按 Xray 全零命名空间 UUIDv5 规范化）；REALITY 校验 X25519 公钥、十六进制 `short-id`、SNI 及可选 `reality-mldsa65-verify`（ML-DSA-65 公钥验签）。
- **自动 XUDP**：Surge VLESS 自动启用 XUDP，不支持逐节点关闭 UDP；输入节点若显式设 `udp = false` 会产生明确告警诊断。

### 1.4 跨平台传输层、TLS 与多路复用对照

| 能力维度 | Mihomo | Stash | Surge 6 | sing-box v1.14.9 | dae v2.1.3 | v2rayN 8.0.4 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **V2Ray 传输层** | `tcp` / `ws` / `http` / `h2` / `grpc` / `httpupgrade` / `xhttp` | 按各协议官方支持子集（含 VLESS `xhttp`、`httpupgrade`） | `tcp` / `ws` / `httpupgrade` / `grpc`（VLESS 额外支持 `xhttp`） | `tcp` / `ws` / `grpc` / `httpupgrade` / `http`（无 TLS）/ `h2`（需 TLS） | `tcp` / `ws` / `h2` / `grpc` / `httpupgrade`（按协议） | `tcp` / `ws` / `h2` / `http` / `grpc` / `httpupgrade` + VLESS `xhttp`（含 `extra` JSON） |
| **gRPC `mode` / `authority`** | 不支持（报错） | 不支持（报错） | VLESS 支持 | 不支持（报错） | VLESS 支持 | VLESS 与 Trojan 支持 |
| **`client_fingerprint` (uTLS)** | 通用指纹名 | 通用指纹名（含 AnyTLS） | TLS-over-TCP 枚举：`auto` / `apple-26` / `chromium-155` / `none` | TCP TLS 出站支持标准 uTLS 指纹枚举 | VLESS / VMess / Trojan 支持 `fp` | VLESS / VMess / Trojan / AnyTLS 支持 `fp` |
| **REALITY** | `public-key` / `short-id` / `spider-x` / `support-x25519mlkem768` | VLESS 支持 | VLESS 支持（含 `reality-mldsa65-verify`） | VLESS / VMess / Trojan 支持（自动配合 `utls`） | VLESS 支持（含 `spx`） | VLESS 支持（含 `spx` 与 `pqv` ML-DSA-65） |
| **ECH (`ech_opts`)** | 支持（含 `query-server-name`） | TLS/QUIC 协议支持 | TLS/QUIC 协议支持 `ech-config`（Base64 / PEM 互转） | 支持 PEM `ECH CONFIGS` 与 `query_server_name` | 不支持（报错） | VLESS / Trojan / Hysteria2 / AnyTLS 支持内联 Base64 `ech` |
| **证书指纹 / 验证名** | `fingerprint` (SHA-256) | 按协议契约支持 | `server-cert-fingerprint-sha256` / `server-cert-verify-name` | 不支持（报错） | Hysteria2 `pinSHA256`；Juicity `pinned_certchain_sha256` | VLESS / VMess / Trojan / AnyTLS 支持 `pcs` & `vcn`；Hysteria2 `pinSHA256` |
| **禁用 SNI (`sni_disabled`)** | TUIC `disable-sni` | TUIC `disable-sni` | `sni=off` | `tls.disable_sni` | TUIC `disable_sni=1` | 不支持（报错） |
| **mTLS 内联客户端证书** | `certificate` + `private-key` | 按协议契约支持 | 仅同方言 `client-cert` Keystore 引用 | 内联 PEM `client_certificate` + `client_key` | 不支持（报错） | 不支持（报错） |
| **SMUX (`smux`)** | 支持（含 `brutal-opts`） | 不支持（报错） | 不支持（报错） | VLESS / VMess / Trojan / SS 支持 `smux` / `yamux` / `h2mux` + `brutal` | 不支持（报错） | 不支持（报错） |

补充链接保真契约：
- **v2rayN VLESS `allowInsecure` 已废弃**：因 Xray 与 v2rayN `8.0.4` 已移除 `vless://` 的 `allowInsecure`，`tls.skip_cert_verify = true` 的 VLESS 节点输出到 `v2rayn` 会明确报错（输出到 `dae` 仍支持）。
- **Hysteria2 带宽与端口跳跃**：链接格式统一输出正整数 Mbps 的 `upmbps` / `downmbps`（非 Mbps 单位报错）；端口跳跃 `ports` 在 `dae` 编码为多端口 authority（`host:443,5000-6000`），在 `v2rayn` 编码为 `mport=5000-6000`；`hop_interval` 在分享链接中无表示，统一报错。
- **dae AnyTLS `alpn` 与 VMess `alter_id`**：`dae` 忽略 AnyTLS `alpn` 且拒绝非零 VMess `alter_id`，SubIO 均在转换期提前拦截报错。

### 1.5 特定协议与远程来源安全门禁

- **同名异构协议严格分型**：Tailscale（认证方式 / `exit_node` 语义 / Surge 6 监听与路由通告选项）、MASQUE（`forward-proxy` / `connect-ip` / `h3-l4proxy` 与传输层）、Trust Tunnel（QUIC / WebSocket / `client-random-*`）与 WireGuard（单/多 Peer、Surge 无端点 `listen-port`、异构每 Peer keepalive、sing-box 显式 `peers` 契约）均按语义维度逐项校验，绝不因协议同名而带病互转。
- **远程来源文件与进程隔离**：远程订阅或来源未知的输入一律禁止携带本地路径字段（如 sing-box `*_path` / `config_path` / `state_directory`、ZeroTier `planet` / `state-dir`、EasyTier `state-dir`、Surge `interactive-login=true` 或非内联 PEM 证书路径），所有来源均拒绝 `external` 外部程序代理。
- **同方言未知字段保真**：源与目标属于同一平台方言时，安全但尚未建模的扩展字段原样往返保留；跨方言转换时若存在未消费的来源语义字段，统一产生结构化告警或错误，绝不泄漏到异构目标。

---

## 2. 可分享规则集输入与降级

### 2.1 支持的规则集输入（`[[ruleset]]`）

| `ruleset.type` | 支持的 `behavior` | 支持的 `format` |
| :--- | :--- | :--- |
| `mihomo` | `classical` | `text`、`yaml` |
| `mihomo` | `domain`、`ipcidr` | `text`、`yaml`、`mrs`（进程内安全解码，不依赖外部 CLI） |
| `stash` | `classical` | `text`、`yaml` |
| `stash` | `domain`、`ipcidr` | `text`、`yaml`、`mrs` |
| `surge` | `classical`、`domain` | `text`（官方 Rule Set 与 Domain Set） |
| `sing-box` | `classical` | `source`（官方 Source JSON v1–v5，RE2 兼容正则校验） |

未显式指定 `type` / `behavior` / `format` 时固定为 `mihomo + classical + text`。本地 `snippet/` 使用参数化 Mihomo `classical` 语法。逻辑嵌套深度上限：Mihomo / Stash / sing-box 为 64 层，Surge 为 10 层。

### 2.2 解析边界（仅限自包含规则）

| 输入方言 | 可进入 RuleSet IR 的语义 | 支持的规则内选项 |
| :--- | :--- | :--- |
| **Mihomo** | 官方 `classical` 除外部引用（`RULE-SET`、`SUB-RULE`）外的条件与 `MATCH`、`AND`/`OR`/`NOT` | IP 规则 `no-resolve`、`src` |
| **Stash** | 官方自包含条件（含 `SRC-PORT`）、`MATCH`、`AND`/`OR`/`NOT` | IP 规则 `no-resolve`；任意规则 `no-track` |
| **Surge** | 官方 Rule Set 自包含条件与 `AND`/`OR`/`NOT`（深度 `<= 10`） | `no-resolve`、`extended-matching`、进程规则 `include-children`、通知与 `always-capture` 参数 |
| **sing-box Source** | Source v1–v5 中可无损进入 RuleSet IR 的基础与逻辑条件 | `invert` |

依赖完整客户端配置的 `SCRIPT`、`RULE-SET`、`DOMAIN-SET` 以及非法出现在 Surge Rule Set 中的 `FINAL` / `pre-matching` 均会产生结构化解析 issue，不会递归下载或执行脚本。

### 2.3 跨平台语义等价降级（Lowering）

仅在语义严格等价时自动转换，无法等价表达的规则或选项产生 `ruleset.unsupported-target-rule` / `ruleset.unsupported-target-option`：

- `MATCH`（Mihomo / Stash） ↔ `FINAL`（Surge）
- `DST-PORT`（Mihomo / Stash） ↔ `DEST-PORT`（Surge） ↔ `dport`（dae）
- `SRC-PORT`（Mihomo / Stash / Surge） ↔ `sport`（dae）
- `NETWORK,tcp|udp`（Mihomo） ↔ `PROTOCOL,tcp|udp`（Stash / Surge） ↔ `l4proto`（dae）
- `SRC-IP-CIDR` 或 `IP-CIDR[6] + src`（Mihomo） ↔ `SRC-IP`（Stash / Surge） ↔ `sip`（dae）
- `PROCESS-NAME` 在 Surge / Stash 中的文件名、通配符、完整路径与 App Bundle 前缀语义 ↔ Mihomo `PROCESS-NAME[-WILDCARD]` / `PROCESS-PATH[-WILDCARD]` ↔ `pname`（dae 简单进程名）
- `domain` 行为下 Mihomo / Stash 与 Surge 对前导 `.` 及通配符的不同前缀语义自动精确换算。

---

## 3. 规则输出边界与模板职责

| 渲染目标 | 输出范围与边界 |
| :--- | :--- |
| `mihomo` / `clash-meta` | Mihomo 官方规则、选项与嵌套逻辑；拒绝 `URL-REGEX`、`USER-AGENT` 等 Mihomo 无对应语义的规则 |
| `stash` | Stash 官方自包含规则、`SRC-PORT`、`no-track` 与嵌套逻辑 |
| `surge` | Surge 官方自包含规则、Rule Set 合法选项（含 `include-children`）与 10 层以内逻辑 |
| `sing-box` | 仅在客户端 JSON 模板中输出为 `route.rules` 对象数组（不生成独立 Source/SRS 文件） |
| `dae` | 经安全语法校验的域名、IP、端口（`dport`/`sport`）、协议（`l4proto`）、进程名（`pname`）、`dscp`、复合条件（`&&` / `!`）与 fallback；显式拒绝不支持的 `no-resolve` |
| `clash` | 原版 Clash 有限规则子集，不继承任何 Mihomo 扩展规则 |

**策略组边界**：SubIO 不建立 `[Proxy Group]` / `proxy-groups` / `selector` 出站组的通用 IR；策略组结构由各目标模板维护。节点自身的 `dialer_proxy` / `underlying-proxy` 可引用模板中定义的静态策略组名。

---

## 4. 平台命名兼容与级联依赖淘汰

- **`mihomo` / `clash-meta` / `clash`**：新配置统一推荐使用 `mihomo`；`clash-meta` 作为无损兼容别名保留并在加载时给出一次替换提示；`clash` 始终严格代表已废弃的原版 Clash，不会自动升级为 Mihomo。
- **已知代理链依赖级联保护**：若同一个产物配置中已知的 `dialer_proxy` 上游节点在过滤/选择器阶段被剔除，产物在预检阶段直接报错；若上游节点在目标平台编码阶段失败，所有依赖它的下游节点及关联 Surge 附件会自动级联淘汰并记录 ERROR，绝不输出断链节点。
