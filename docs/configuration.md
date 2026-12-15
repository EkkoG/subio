# 配置、模板与 CLI 参考

本文档汇总 SubIO v2 的主配置文件结构、本地规则片段语法、Jinja2 模板上下文 API 以及全部命令行参数。

---

## 1. 项目目录约定

一个典型的 SubIO 项目目录结构如下：

```text
my-subio/
├── config.toml          # 主配置文件（也支持 .yaml / .yml / .json / .json5）
├── provider/            # 本地节点源文件（provider.file 优先在此目录查找，其次相对 config 所在目录）
├── template/            # Jinja2 客户端配置模板（若无此目录则回退到 config 所在目录）
├── snippet/             # 本地参数化规则片段（自动按文件名注册为模板函数）
└── dist/                # subio convert 输出目录（权限 0600，切勿提交敏感产物到公开仓库）
```

省略 CLI 的 `CONFIG` 参数时，SubIO 按 `.toml` → `.yaml` → `.yml` → `.json` → `.json5` 顺序在当前工作目录查找 `config.*`。

---

## 2. 主配置参考（`config.toml`）

所有结构化区段（`provider`、`artifact`、`ruleset`、`uploader`、`selectors`、`filters`、`options`、`remote`）均不允许写显式 `null` 值；不需要时直接省略。

### 2.1 顶层与远程拉取（`[remote]`）

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `log_level` | string | `"INFO"` | CLI 日志级别：`DEBUG`、`INFO`、`WARNING`、`ERROR`、`CRITICAL` |
| `allow_conversion_errors` | boolean | `false` | 全局放行节点/规则转换错误并输出其余可用内容（仅建议调试时开启） |
| `age_secret_key` | string | `""` | 全局默认 Age 私钥（`AGE-SECRET-KEY-1...`），供未单独配置私钥的加密输入源解密使用 |
| `age_public_key` | string | `""` | 全局默认 Age 公钥（`age1...`），加密所有未单独配置公钥的输出产物 |
| `[options]` | table | `{}` | 传给所有 Jinja2 模板的全局自定义键值（可被 `[artifact.options]` 同名键覆盖） |
| `[filters]` | table | 无 | 全局节点名称正则过滤：`include`（白名单）与 `exclude`（黑名单） |
| `remote.timeout_seconds` | integer | `10` | 远程订阅与规则集单次 HTTP 请求超时秒数（正整数） |
| `remote.max_bytes` | integer | `16777216` | 单个远程资源解压后最大字节数（默认 16 MiB） |
| `remote.cache.enabled` | boolean | `false` | 启用静态 CLI 跨运行期的用户私有磁盘缓存（含 ETag / `304 Not Modified` 协商，`0600` 权限；对 `subio serve` 不生效） |
| `remote.cache.ttl_seconds` | integer | `21600` | 磁盘缓存有效期（默认 6 小时） |
| `remote.cache.stale_if_error` | boolean | `false` | 远程拉取失败时是否允许回退到已过期的本地缓存 |

### 2.2 节点来源（`[[provider]]`）

每个 `[[provider]]` 必须具有唯一 `name`，且**必须二选一**配置 `file` 或 `url`。

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `name` | string | **必填** | 来源唯一名称，供 `artifact.providers` 与 `selectors` 引用 |
| `type` | string | **必填** | 来源格式：`mihomo`（别名 `clash-meta`）、`stash`、`surge`、`sing-box`、`v2rayn`、`subio`、`clash`（已废弃） |
| `file` | string | 无 | 本地节点文件路径（与 `url` 互斥） |
| `url` | string | 无 | 远程订阅 HTTP/HTTPS 地址（与 `file` 互斥） |
| `user_agent` | string | 无 | 拉取远程订阅时发送的自定义 `User-Agent` |
| `age_secret_key` | string | 无 | 解密该来源的专属 Age 私钥（优先于顶层 `age_secret_key`） |
| `dialer_proxy` | string | 无 | 为该来源的所有节点统一设置前置代理节点名称（代理链） |
| `parameterized` | boolean | `false` | 启用 `{{ params.NAME }}` 标量占位符替换（仅限本地 `file` 且 `type` 为 `mihomo`/`clash-meta`/`clash` 或 `subio`） |
| `[provider.filters]` | table | 无 | 单源名称正则过滤：`include = "..."`、`exclude = "..."` |
| `[provider.rename]` | table | 无 | 节点重命名规则，见下表 |

**`[provider.rename]` 执行顺序**：先按声明顺序依次执行 `replace` 列表，再拼接 `add_prefix` 与 `suffix`。同一 `provider` 内部的 `dialer_proxy` 引用会随改名自动同步。

```toml
[provider.rename]
add_prefix = "edge-"
suffix = "-vip"
replace = [
  { old = '^HK-0*(\d+).*$', new = 'HK-\1', regex = true },
  { old = "Hong Kong", new = "HK" }, # regex 默认为 false（字面替换）
]
```

### 2.3 远程可分享规则集（`[[ruleset]]`）与本地 `snippet/`

#### 远程规则集（`[[ruleset]]`）

每个 `[[ruleset]]` 在模板中自动注册为名为 **`remote_<name>`** 的可调用函数（需满足标识符命名规范）。

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `name` | string | **必填** | 规则集名称；模板中通过 `remote_<name>("PolicyName")` 调用 |
| `url` | string | **必填** | 远程规则集 URL |
| `type` | string | `"mihomo"` | 规则集方言：`mihomo`、`stash`、`surge`、`sing-box` |
| `behavior` | string | `"classical"` | 规则行为：`mihomo`/`stash` 支持 `classical`、`domain`、`ipcidr`；`surge` 支持 `classical`、`domain`；`sing-box` 仅支持 `classical` |
| `format` | string | `"text"` | 序列化格式：`mihomo`/`stash` 支持 `text`、`yaml`、`mrs`（`mrs` 仅用于 `domain`/`ipcidr`）；`surge` 为 `text`；`sing-box` 为 `source`（Source JSON v1–v5） |
| `user_agent` | string | 无 | 自定义 HTTP `User-Agent` |

> [!IMPORTANT]
> SubIO 严格按显式声明的 `type + behavior + format` 解析规则集，不会根据 URL 后缀或解析报错猜测格式。全部省略时固定为 `mihomo + classical + text`。

#### 本地参数化规则片段（`snippet/<name>`）

放置在 `snippet/` 目录下的普通文件（不带以 `.` 开头的文件名，文件名须为合法标识符，如 `snippet/workflow_rules`）会自动在模板中注册为同名函数 `workflow_rules(...)`：

1. **第一行**：逗号分隔的策略参数名列表（如 `primary, fallback`）；
2. **后续行**：符合 Mihomo `classical` 语法的自包含规则。可通过 `{{ 参数名 }}` 绑定策略；若某条规则省略策略列，则自动绑定**第一个参数**；写死的字符串（如 `DIRECT`；纯数字策略名需加引号如 `"0"`）则作为固定策略。

```text
primary, fallback
DOMAIN-SUFFIX,example.com,{{ primary }}
IP-CIDR,192.0.2.0/24,{{ primary }},no-resolve
AND,((DOMAIN-SUFFIX,media.example.com),(NETWORK,udp)),{{ primary }}
MATCH,{{ fallback }}
```

### 2.4 命名选择器（`[selectors.<name>]`）

选择器基于非敏感节点摘要（名称、原名、协议、来源 provider）对节点做声明式过滤、布尔组合、排序和截断，可用于 `artifact.selector` 以及模板中的 `nodes.names('selector_name')`。

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `name_regex` | string 或 string[] | `[]` | 节点名称必须匹配的正则（多项时需全部满足） |
| `exclude_name_regex` | string 或 string[] | `[]` | 节点名称不得匹配的正则（任一匹配即排除） |
| `protocols` | string 或 string[] | `[]` | 允许的 SubIO 规范协议名列表（如 `["vless", "hysteria2", "shadowsocks"]`） |
| `providers` | string 或 string[] | `[]` | 允许的来源 `provider.name` 列表 |
| `all_of` | string 或 string[] | `[]` | 必须同时满足的其他选择器名称（交集，禁止循环引用） |
| `any_of` | string 或 string[] | `[]` | 满足其中任一即可的其他选择器名称（并集） |
| `not` | string 或 string[] | `[]` | 必须排除的其他选择器名称（差集） |
| `sort_by` | string 或 string[] | `[]` | 排序键：`source_order`、`name`、`protocol`、`source_provider` |
| `limit` | integer | 无 | 最多保留前 N 个节点（正整数） |
| `match_original_name` | boolean | `false` | 使用 `provider.rename` 之前的原始节点名称进行正则匹配 |

### 2.5 输出产物（`[[artifact]]`）与参数声明

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `name` | string | **必填** | 输出文件名（写入 `dist/<name>` 或作为 `/subscription/<name>` 路由；禁止含路径分隔符，使用 `users` 时必须包含 `{user}`） |
| `type` | string | **必填** | 目标平台：`mihomo`（别名 `clash-meta`）、`stash`、`surge`、`sing-box`、`dae`、`v2rayn`、`clash`（已废弃） |
| `providers` | string[] | `[]` | 按顺序合并的 `provider.name` 列表 |
| `template` | string | 无 | `template/` 下的 Jinja2 模板路径。**`type = "sing-box"` 必填 JSON 模板**；其余平台省略时直接输出该平台的纯节点列表/片段 |
| `selector` | string | 无 | 应用顶层 `[selectors.<name>]` 筛选节点 |
| `on_duplicate_name` | `"error"` \| `"keep_first"` | `"error"` | 合并后出现同名节点的处理策略：报错终止，或保留首个并产生 warning |
| `user` | string | 无 | 生成单用户专属配置，激活原生节点中的 `nodes.users.<user>` 白名单与凭据覆盖（与 `users` 互斥） |
| `users` | string[] | `[]` | 批量为多个用户生成多份独立文件，`name` 中须含 `{user}`（如 `"client-{user}.yaml"`） |
| `age_public_key` | string | 无 | 加密该产物的专属 Age 公钥（优先于顶层 `age_public_key`） |
| `allow_conversion_errors` | boolean | `false` | 仅对该产物放行节点/规则转换错误 |
| `allow_empty` | boolean | `false` | 允许在可用节点数为 0 时仍输出产物 |
| `[artifact.options]` | table | `{}` | 传给该产物模板的自定义变量（覆盖顶层 `[options]` 同名键） |
| `[artifact.params.<param>]` | table | `{}` | 参数化渲染的类型、默认值与取值约束声明，见下表 |
| `[[artifact.upload]]` | table[] | `[]` | 上传目标列表：`to = "<uploader_name>"`，可选 `file_name = "远端文件名"`（支持 `{user}`） |

**`[artifact.params.<param>]` 字段**（`token` 为保留鉴权名，不可声明为参数；参数名须为 1–64 位 ASCII 标识符，单产物最多声明 32 个）：

| 字段 | 类型 | 说明 |
| :--- | :--- | :--- |
| `type` | `"string"` \| `"integer"` \| `"boolean"` | 默认 `"string"` |
| `default` | 与 `type` 一致 | 调用方未传该参数时使用的默认值 |
| `choices` | 非空数组 | 允许的枚举值白名单 |
| `min` / `max` | integer | 仅用于 `type = "integer"` 的闭区间上下界 |

### 2.6 远端上传器（`[[uploader]]`）

当前内置 GitHub Gist 批量上传器（同一 Gist 的多个产物会在整轮全部生成成功后合并为一次 Git 推送）：

| 字段 | 类型 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `name` | string | **必填** | 上传器唯一名称，供 `[[artifact.upload]]` 的 `to` 引用 |
| `type` | `"gist"` | **必填** | 上传器类型 |
| `id` | string | **必填** | 目标 GitHub Gist ID |
| `token` | string | `""` | GitHub Personal Access Token；强烈建议写成 `"ENV_GITHUB_GIST_TOKEN"` 从环境变量读取，避免明文落盘 |
| `clean` | boolean | `false` | 推送前清空该 Gist 中非本次产物的旧文件 |

---

## 3. Jinja2 模板上下文 API

模板默认使用严格未定义变量检查（`StrictUndefined`）。在模板中可直接使用以下变量、方法与过滤器：

### 3.1 `nodes` 对象（推荐首选 API）

`nodes` 封装了当前产物成功通过目标能力检查的所有节点：

| 调用方式 | 返回类型 | 说明 |
| :--- | :--- | :--- |
| `nodes.render()` | `str` | 当前目标平台格式化后的节点正文（如 Mihomo YAML 节点列表、Surge `[Proxy]` 行、dae `node` 行） |
| `nodes.outbounds()` | `str` | **仅 `sing-box`**：JSON 数组文本，包含全部成功编码的 `outbounds` |
| `nodes.endpoints()` | `str` | **仅 `sing-box`**：JSON 数组文本，包含全部成功编码的 `endpoints`（如 WireGuard、Tailscale、OpenVPN、OpenConnect） |
| `nodes.names(selector=None, *, prepend=None, fallback=None, **filters)` | `list[str]` | 返回节点名列表。可传入命名 `selector`，或内联传入 `include`、`exclude`、`protocols`、`providers` 等过滤条件；结果为空时若指定了 `fallback=['DIRECT']` 则返回回退列表，`prepend=['AUTO']` 可在非空结果前追加固定策略名 |
| `nodes.count(selector=None, **filters)` | `int` | 返回匹配节点的数量 |
| `nodes.exists(selector=None, **filters)` | `bool` | 是否至少存在一个匹配节点（常用于 `{% if nodes.exists('hk') %}` 动态生成地区策略组） |

> [!TIP]
> 在 YAML 模板中直接输出 Python 列表（如 `proxies: {{ nodes.names(fallback=['DIRECT']) }}`）会自动格式化为单行 Unicode 安全的 YAML 流式序列，也可配合 `| to_yaml` 或 `| tojson` 过滤器精确控制缩进。

### 3.2 其他上下文变量与过滤器

| 名称 | 说明 |
| :--- | :--- |
| `remote_<ruleset>(policy)` | 渲染远程 `[[ruleset]]` 为当前目标平台的规则语法，如 `{{ remote_ads("REJECT") }}` |
| `<snippet>(arg1, arg2, ...)` | 按位置或关键字参数渲染 `snippet/<snippet>` 规则片段，如 `{{ workflow_rules("DIRECT", "Proxy") }}` |
| `options` | 合并了顶层 `[options]` 与当前 `[artifact.options]` 的字典 |
| `params` | 当前请求或 CLI `--param` 传入的只读参数映射（建议用 `params["key"]` 访问；访问缺失且无默认值的键会立即报错） |
| `user` | 当前产物的用户名（未配置 `user`/`users` 时为 `None`） |
| `to_yaml` / `tojson` | 安全序列化过滤器。将任意参数或列表写入 YAML/JSON 时务必使用 `{{ params["secret"] \| tojson }}` 等序列化器防止语法注入 |
| `filter.*` | 节点名列表辅助函数：地区预设 `hk_filter` / `tw_filter` / `sg_filter` / `jp_filter` / `kr_filter` / `us_filter`，正则 `regex_filter(list, pat)` / `exclude(list, pat)`，以及高阶组合子 `filter.union(...)`、`filter.intersect(...)`、`filter.chain(...)` |
| 兼容旧变量 | `proxies`（等价于 `nodes.render()`）、`proxies_names`（目标传统格式的节点名串或列表）、`subscription`（dae 纯文本 URL 列表）、`list`（v2rayN 明文 URL 列表） |

---

## 4. CLI 子命令与参数参考

### `subio init [DIRECTORY]`
创建离线可运行的起始项目（目标目录必须不存在或为空，自动设置目录 `0700`、文件 `0600` 权限）：
- `--preset basic|merge|chain`：项目布局预设（默认 `basic`；`merge` 含双源合并；`chain` 含入口 + 落地代理链）。
- `--target mihomo|surge|sing-box`：要生成的目标模板，可重复指定多次（默认 `mihomo`）。

### `subio convert [CONFIG]`
执行完整转换流水线，写出 `dist/` 并推送远端上传器：
- `--dry-run`：本地校验并写出 `dist/` 文件，跳过所有远端上传。
- `--param NAME=VALUE`：可重复传入最多 32 个字面渲染参数（按首个 `=` 分割，不做 URL 解码）。
- `--write-manifest`：在 `dist/.subio-manifest.json` 记录本次受管产物清单与哈希（不含敏感参数值）。
- `--clean-dist`：依据上一份 Manifest 清理本次不再生成的旧受管文件（不会误删手写文件），并更新 Manifest。
- `--clean-gist`：推送前清空目标 Gist 中的既有文件。
- `-v, --verbose`：输出逐节点诊断与上传详情（所有敏感值自动遮蔽为 `<redacted>`）。

### `subio check [CONFIG]` 与 `subio inspect providers|artifacts [CONFIG]`
只读预检与诊断，不写 `dist/`、不触发上传（不支持含 `parameterized = true` 的源）：
- `--format text|json`：报告格式（默认 `text`；选 `json` 且未指定 `--output` 时自动静默进度日志，方便管道调用 `jq`）。
- `--output FILE`：将报告原子写入指定文件。
- `--compare-dist`（仅 `subio check`）：额外比对本次生成哈希与现有 `dist/` 文件是否一致。

### `subio serve [CONFIG]`
启动 HTTP 动态订阅渲染服务（需安装 `subio[server]` 且在环境变量中设置 32–128 位 `SUBIO_RENDER_TOKEN`）：
- `--host HOST`：绑定地址（默认 `127.0.0.1`；监听全部网卡用 `0.0.0.0` 或 `::`）。
- `--port PORT`：监听端口 `1..65535`（默认 `8000`）。
- `--log-level LEVEL`：服务日志级别（默认 `info`，排查准备耗时可用 `debug`，任何级别均不记录 URL query 或 Token）。
- `--refresh-interval SECONDS`：每轮后台资源刷新完成后的等待秒数（默认 `300`）。
- `--max-snapshot-age SECONDS`：内存快照最大允许年龄（默认 `900`，必须 `>= refresh-interval`）。

### `subio links [CONFIG] --base-url URL`
基于配置文件与环境变量 `SUBIO_RENDER_TOKEN` 生成客户端订阅 URL（只读配置，不发起网络请求）：
- `--base-url URL`（必填）：对外服务根地址（可含反代路径前缀，不可含账密、query 或 `#`）。
- `--artifact NAME`：只输出指定文件名（含 `{user}` 展开后的文件名，如 `user-alice.yaml`）。
- `--param NAME=VALUE`：附加并自动 URL 编码查询参数（可重复）。
- `--format text|json`：输出文本（对有模板且未加密的 Mihomo/Clash 与 Surge 自动附带客户端一键导入 URI）或 JSON。
- `--output FILE`：写入权限为 `0600` 的本地文件（省略时输出到终端）。
- `--qr SVG_FILE`：为选定的单个 `--artifact` 在本机离线生成权限为 `0600` 的 SVG 二维码（需安装 `subio[qr]`）。

### `subio age`
Age（X25519）密钥与文件加解密工具：
- `subio age keygen`：生成新的 X25519 密钥对并输出到标准输出（建议配合 `umask 077` 重定向保存为 `identity.txt`）。
- `subio age convert --identity-file FILE`：从身份文件提取对应的 `age1...` 公钥。
- `subio age encrypt PUBLIC_KEY SOURCE [TARGET]`：使用公钥加密文件（`SOURCE` 或 `TARGET` 填 `-` 代表标准输入/输出）。
- `subio age decrypt --identity-file FILE SOURCE [TARGET]`：使用身份文件解密产物。
