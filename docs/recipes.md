# 常见场景配方

本文档按实际使用场景提供可直接复用的配置范例。完整字段定义请查阅 [配置、模板与 CLI 参考](configuration.md)。

---

## 从可编辑项目开始

使用 `subio init` 创建不同结构的起始项目（目标目录必须为空或尚不存在，自动以 `0700`/`0600` 私有权限写入）：

```bash
# 单来源基础项目（默认输出 Mihomo）
subio init my-subio

# 双来源合并，同时生成 Mihomo、Surge 与 sing-box 配置
subio init my-merge --preset merge --target mihomo --target surge --target sing-box

# 校验配置并试生成到 dist/
subio check my-merge/config.toml
subio convert my-merge/config.toml --dry-run
```

> [!NOTE]
> 在源码仓库内直接运行时，在命令前加上 `uv run`（如 `uv run subio check ...`）。脚手架中的 `.test` 域名与密码仅为离线占位符，投入客户端使用前请替换为真实节点或订阅 URL。

---

## 多份来源一次生成多种客户端配置

在 `config.toml` 中声明多个 `[[provider]]`（支持混合不同订阅格式），然后在各 `[[artifact]]` 的 `providers` 数组中按顺序组合：

```toml
[[provider]]
name = "airport-a"
type = "mihomo"
url = "https://sub-a.example.com/clash"
[provider.rename]
add_prefix = "A-"

[[provider]]
name = "airport-b"
type = "surge"
url = "https://sub-b.example.com/surge.conf"
[provider.rename]
add_prefix = "B-"

[[provider]]
name = "self-hosted"
type = "subio"
file = "nodes.toml"

[[artifact]]
name = "mihomo.yaml"
type = "mihomo"
template = "mihomo.yaml"
providers = ["self-hosted", "airport-a", "airport-b"]
on_duplicate_name = "keep_first" # 默认 "error" 遇到重名报错；设为 "keep_first" 按源顺序保留首个

[[artifact]]
name = "surge.conf"
type = "surge"
template = "surge.conf"
providers = ["self-hosted", "airport-a", "airport-b"]
```

每个输出产物都会按其目标平台的真实能力独立校验所有节点；某个目标不支持的协议或字段会报错拦截，而不会静默输出损坏的配置。

---

## 节点清洗重命名与按地区/协议筛选

### 1. 清洗机场节点名称（`[provider.rename]`）

先执行 `replace`（支持 Python 正则与捕获组，TOML 单引号字符串无需双重转义反斜杠），再附加前后缀：

```toml
[provider.rename]
add_prefix = "主力-"
replace = [
  { old = '\s*\[倍率:\d+(\.\d+)?x\]', new = "", regex = true },
  { old = '^香港\s*0*(\d+).*$', new = 'HK-\1', regex = true },
  { old = "Hong Kong", new = "HK" },
]
```

### 2. 按名称、协议与来源筛选排序（`[selectors]`）

在顶层定义可复用的命名选择器，既可用于裁剪整个 `[[artifact]]` 的节点集，也可在模板中按策略组分别调用：

```toml
[selectors.clean]
exclude_name_regex = '到期|剩余流量|官网|测试'

[selectors.hk-fast]
all_of = ["clean"]
name_regex = '香港|Hong Kong|\bHK\b'
protocols = ["vless", "hysteria2", "shadowsocks"]
sort_by = ["protocol", "name"]
limit = 10
```

- 在 `[[artifact]]` 中设置 `selector = "clean"` 可直接过滤该产物的全部节点；
- 在 Jinja2 模板中调用 `{{ nodes.names('hk-fast', fallback=['DIRECT']) }}` 可为特定策略组提取匹配的节点名列表；
- 若希望基于改名前的原名匹配，可在选择器中加上 `match_original_name = true`。

---

## 机场入口加落地节点

当自建落地机需要通过机场节点中转连接时，可通过脚手架 `subio init my-chain --preset chain --target mihomo --target surge --target sing-box` 生成模板，或在落地 `[[provider]]` 上直接指定 `dialer_proxy`（也可在原生 v2 单节点上配置 `dialer_proxy`）：

```toml
[[provider]]
name = "entry"
type = "mihomo"
url = "https://airport.example.com/sub"
[provider.filters]
include = "^HK-IEPL-01$"

[[provider]]
name = "landing"
type = "subio"
file = "landing.toml"
dialer_proxy = "HK-IEPL-01" # 指向入口节点的最终名称
```

SubIO 会自动映射为各目标平台的原生链式代理语法：
- **Mihomo / Stash**：输出 `dialer-proxy: HK-IEPL-01`
- **Surge**：输出 `underlying-proxy=HK-IEPL-01`
- **sing-box**：输出 `"detour": "HK-IEPL-01"`
- **dae**：输出链式拨号 `'landing-node': 'vless://... -> ss://...'`

> [!IMPORTANT]
> 如果上游入口节点被 `filters`/`selector` 筛掉或因目标平台不支持而淘汰，SubIO 会主动报错（或级联淘汰依赖它的落地节点并报告错误），防止生成悬空的代理链。

---

## 多用户专属订阅与凭据覆盖

在 [SubIO 原生 v2 节点文件](subio_node_format.md) 中为节点配置 `[nodes.users.<user>]`，即可在同一套节点拓扑下为不同家庭成员或设备分配独立密码/UUID 与节点可见范围：

```toml
# provider/team.toml
version = 2

# 未写 users 的公共节点：所有用户均可见
[[nodes]]
name = "Public-HK"
type = "shadowsocks"
server = "hk.example.com"
port = 8388
cipher = "aes-256-gcm"
password = "shared-password"

# 写了 users 的专属节点：仅名单内用户可见，并自动应用各自凭据
[[nodes]]
name = "Dedicated-JP"
type = "vless"
server = "jp.example.com"
port = 443
[nodes.tls]
enabled = true
server_name = "jp.example.com"
[nodes.users.alice]
uuid = "11111111-1111-4111-8111-111111111111"
[nodes.users.bob]
uuid = "22222222-2222-4222-8222-222222222222"
```

在 `config.toml` 中通过 `users` 一次展开多份独立产物：

```toml
[[artifact]]
name = "sub-{user}.yaml"
type = "mihomo"
template = "mihomo.yaml"
providers = ["team"]
users = ["alice", "bob"] # 自动生成 dist/sub-alice.yaml 与 dist/sub-bob.yaml
```

---

## 生成订阅链接与本地二维码

配合 [`subio serve` HTTP 动态订阅服务](get_rendering.md) 使用时，`subio links` 可根据配置文件与环境变量 `SUBIO_RENDER_TOKEN` 一键输出完整订阅地址、客户端导入 URI（适用于有模板且未加密的 Mihomo/Clash 与 Surge 产物）以及离线 SVG 二维码：

```bash
export SUBIO_RENDER_TOKEN="你的32至128位服务Token"

# 列出所有产物的订阅链接与一键导入链接
subio links config.toml --base-url https://sub.example.com

# 为单个产物绑定查询参数，并生成权限为 0600 的链接文件与本地 SVG 二维码（需 subio[qr]）
subio links config.toml \
  --base-url https://sub.example.com \
  --artifact mihomo.yaml \
  --param 'region=HK' \
  --output links.txt \
  --qr mihomo-qr.svg
```

> [!WARNING]
> 导出的链接与二维码内含访问 Token 及显式参数，持有者可直接拉取订阅配置，请按敏感凭据妥善保管。二维码全程在本机离线生成，不会请求任何第三方二维码服务。

---

## 发布与加密

### 1. Age 端到端加解密

推荐使用本地身份文件管理 X25519 私钥，避免在 shell 历史中暴露密钥：

```bash
umask 077
# 1. 生成私钥身份文件
subio age keygen > identity.txt

# 2. 查看对应的公钥（age1...），填入 config.toml 的 age_public_key
subio age convert --identity-file identity.txt

# 3. 加密上游节点文件，或解密已加密的产物
subio age encrypt age1xxxxxx... nodes.toml nodes.toml.age
subio age decrypt --identity-file identity.txt dist/mihomo.yaml.age mihomo.yaml
```

### 2. GitHub Gist 同步与本地旧产物清理

```toml
[[uploader]]
name = "my-gist"
type = "gist"
id = "0123456789abcdef0123456789abcdef"
token = "ENV_SUBIO_GIST_TOKEN" # 从环境变量 SUBIO_GIST_TOKEN 读取 GitHub Token
clean = true

[[artifact]]
name = "mihomo.yaml"
type = "mihomo"
template = "mihomo.yaml"
providers = ["entry"]
[[artifact.upload]]
to = "my-gist"
```

先用 `--dry-run` 检查无误，再正式发布；配合 `--clean-dist` 可自动清理上次 Manifest 记录但本次已移除的旧产物文件：

```bash
export SUBIO_GIST_TOKEN="ghp_..."
subio convert config.toml --dry-run
subio convert config.toml --clean-dist
```
