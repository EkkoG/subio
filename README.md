# SubIO v2

SubIO 是一个面向多客户端的代理订阅与规则集转换工具。它可以读取本地节点文件或远程订阅，完成过滤、重命名、多来源合并、代理链绑定与多用户分流，并一次性生成 **Mihomo、Stash、Surge、sing-box、dae、v2rayN** 等客户端可直接使用的配置文件或动态 HTTP 订阅。

## 设计原则

- **职责清晰**：SubIO 只转换**代理节点**与平台官方定义的**可独立分享规则集**；DNS、入站端口、策略组、MITM 等客户端配置由各目标的 Jinja2 模板维护。
- **绝不静默降级**：当目标平台无法忠实表达某个协议版本、传输层、TLS 证书校验或规则语义时，SubIO 会报告精确到字段的结构化错误并默认终止生成，不会悄悄丢弃安全参数。
- **安全默认**：远程订阅中的本地路径引用与外部命令执行一律阻断；支持 Age（X25519）端到端加解密，日志与报错自动脱敏敏感凭据。

[安装](#安装) · [3 分钟快速开始](#3-分钟快速开始) · [支持格式总览](#支持格式总览) · [CLI 命令速览](#cli-命令速览) · [文档导航](#文档导航)

---

## 安装

环境要求：**Python 3.11+**。推荐使用 [`uv`](https://docs.astral.sh/uv/) 安装命令行工具：

```bash
# 基础 CLI（静态转换、检查、Age 加解密）
uv tool install git+https://github.com/EkkoG/subio.git

# 如需 HTTP 动态订阅服务（subio serve）与本地 SVG 二维码（subio links --qr）
uv tool install "subio[server,qr] @ git+https://github.com/EkkoG/subio.git"
```

使用 `pip` 安装（需先激活虚拟环境）：

```bash
python -m pip install "subio[server,qr] @ git+https://github.com/EkkoG/subio.git"
```

---

## 3 分钟快速开始

### 1. 初始化项目并试运行

使用内置脚手架创建一个同时输出 Mihomo 与 Surge 配置的项目：

```bash
subio init my-subio --target mihomo --target surge
cd my-subio

# 仅校验配置、节点兼容性与模板，不写任何文件
subio check

# 本地生成产物到 dist/（跳过远程上传）
subio convert --dry-run
```

运行后会生成 `dist/mihomo.yaml` 与 `dist/surge.conf`。

### 2. 接入你的真实节点或订阅

脚手架默认在 `provider/nodes.toml` 中生成仅供测试的 `.test` 示例节点。你可以直接按 [SubIO v2 节点格式](docs/subio_node_format.md) 编辑该文件，也可以将 `config.toml` 中的 `[[provider]]` 替换为已有远程订阅：

```toml
[[provider]]
name = "entry"
type = "mihomo" # 填写原订阅的格式（如 mihomo、surge、v2rayn、stash、sing-box、subio）
url = "https://subscription.example.com/your-nodes"
```

保持 `name = "entry"`，所有引用它的 `[[artifact]]` 就会自动读取该订阅并按各自的目标格式输出。策略组、DNS 等客户端设置在 `template/` 目录下按需调整。

---

## 支持格式总览

| 类别 | 支持的平台与格式 |
| :--- | :--- |
| **节点输入 (`provider.type`)** | `mihomo`（兼容别名 `clash-meta`）、`stash`、`surge`、`sing-box`、`v2rayn`（分享链接 / Base64 订阅）、[`subio`（原生 v2 节点文件：TOML / YAML / JSON / JSON5）](docs/subio_node_format.md)、`clash`（已废弃，仅保留旧版兼容） |
| **节点输出 (`artifact.type`)** | `mihomo`、`stash`、`surge`、`sing-box`（通过 JSON 模板组装 `outbounds` / `endpoints`）、`dae`、`v2rayn`、`clash`（已废弃） |
| **规则集输入 (`ruleset.type`)** | `mihomo` / `stash`（`classical`、`domain`、`ipcidr`；支持 `text`、`yaml`、二进制 `mrs`）、`surge`（`classical` Rule Set、`domain` Domain Set）、`sing-box`（官方 Source JSON v1–v5）；以及本地 `snippet/` 参数化规则片段 |
| **规则渲染目标** | `mihomo`、`stash`、`surge`、`sing-box`（`route.rules` JSON 数组）、`dae`、`clash` |

各平台具体支持的协议、传输层、TLS 特性及规则转换细节见 **[平台与协议支持矩阵](docs/support_matrix.md)**。

---

## CLI 命令速览

`CONFIG` 参数省略时，自动在当前目录查找 `config.toml` / `config.yaml` / `config.yml` / `config.json` / `config.json5`。

| 命令 | 用途 |
| :--- | :--- |
| `subio init [DIR]` | 创建起始项目（支持 `--preset basic\|merge\|chain`，可重复 `--target mihomo\|surge\|sing-box`） |
| `subio check [CONFIG]` | 完整执行加载、转换校验与模板渲染，输出文本或 JSON 报告，不写盘、不上传 |
| `subio convert [CONFIG]` | 生成所有产物到 `dist/` 并执行配置的上传（`--dry-run` 仅本地写盘，支持 `--param NAME=VALUE`） |
| `subio inspect providers\|artifacts` | 查看各输入源节点数、HTTP 缓存/用量元数据或各输出产物的详细诊断报告 |
| `subio serve [CONFIG]` | 启动带 URL Token 鉴权与内存热快照刷新的 HTTP 动态订阅服务（需 `subio[server]`） |
| `subio links [CONFIG] --base-url URL` | 生成 HTTP 订阅链接、Clash/Surge 一键导入 URI 及本地 SVG 二维码（`--qr` 需 `subio[qr]`） |
| `subio age keygen\|convert\|encrypt\|decrypt` | 生成 Age X25519 密钥对、推导公钥或加解密订阅文件 |

---

## 文档导航

| 文档 | 内容说明 |
| :--- | :--- |
| **[文档索引](docs/README.md)** | 全部文档的阅读路径与维护说明 |
| **[配置、模板与 CLI 参考](docs/configuration.md)** | `config.toml` 全字段说明、`snippet/` 语法、Jinja2 模板 API 与 CLI 参数手册 |
| **[常见场景配方](docs/recipes.md)** | 多订阅合并、正则改名、地区/协议筛选、落地代理链、多用户分发、Age 加密与 Gist 发布 |
| **[HTTP 动态订阅服务](docs/get_rendering.md)** | `subio serve` 部署、本地源参数化替换、`Subscription-Userinfo` 流量头与 Nginx 反代安全配置 |
| **[SubIO 原生节点格式 v2](docs/subio_node_format.md)** | 自建节点首选的 `provider.type = "subio"` 完整字段参考与 29 种协议 TOML 示例 |
| **[平台与协议支持矩阵](docs/support_matrix.md)** | 各平台基线版本、协议/传输层/TLS/SMUX 支持范围及规则集跨方言降级契约 |
| **[可运行示例说明](example/README.md)** | 仓库内置离线示例（多平台转换、sing-box 模板、远程 Gist/Age、HTTP 动态渲染）运行指南 |
| **[架构与开发指南](docs/DEV.md)** | 核心数据流、目录职责、正向字段投影 `FieldProjection`、新增协议清单与测试规范 |

---

## 从源码运行与开发

```bash
git clone https://github.com/EkkoG/subio.git
cd subio
uv sync --dev --extra server --extra qr

# 运行仓库内置的离线全平台示例
uv run subio convert example/config.toml --dry-run
uv run subio convert example/config.singbox-nodes.toml --dry-run
```

项目灵感来自 [Surgio](https://surgio.js.org/)。
