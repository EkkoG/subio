# HTTP 动态订阅与参数化渲染

`subio serve` 提供轻量、只读内存热快照驱动的 HTTP 订阅服务，暴露 `GET /subscription/<file_name>` 与同路径 `HEAD` 接口。它既可以直接托管常规订阅产物，也支持通过 URL 查询参数动态替换本地节点文件与 Jinja2 模板中的占位符，实时返回客户端配置。

离线可运行示例见 [`example/render/`](../example/render/README.md)。

---

## 1. 安装与启动

HTTP 服务依赖可选的 `server` 组件（Starlette + Uvicorn），鉴权密钥通过环境变量 `SUBIO_RENDER_TOKEN` 注入（**必须为 32–128 位 ASCII 字母、数字、`_` 或 `-`**，切勿写入 `config.toml`）：

```bash
# 源码环境安装与启动
uv sync --extra server
export SUBIO_RENDER_TOKEN="$(uv run python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run --extra server subio serve example/render/config.toml --host 127.0.0.1 --port 8000
```

使用已安装的全局 CLI 时，安装 `subio[server]` 后直接执行 `subio serve config.toml`。

### Docker 容器运行

仓库自带的 `Dockerfile` 默认挂载只读配置目录 `/config/config.toml` 并监听 `0.0.0.0:8000`：

```bash
docker build -t subio:local .
docker run --rm \
  -e SUBIO_RENDER_TOKEN="${SUBIO_RENDER_TOKEN}" \
  -v "$PWD:/config:ro" \
  -p 8000:8000 \
  subio:local
```

### 服务参数与日志级别

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--host` | `127.0.0.1` | 监听地址（全部 IPv4 用 `0.0.0.0`，IPv6 用 `::`） |
| `--port` | `8000` | 监听端口（`1..65535`） |
| `--refresh-interval` | `300` | 每轮后台资源准备完成后等待的刷新间隔（秒，正整数） |
| `--max-snapshot-age` | `900` | 快照最大有效年龄（秒，正整数，必须 `>= --refresh-interval`） |
| `--log-level` | `info` | `debug`、`info`、`warning`、`error`、`critical`（UTC 时间戳） |

> [!IMPORTANT]
> 服务日志采取严格的隐私保护设计：即便在 `--log-level debug` 下，也只会记录配置中的 provider / artifact / 模板名称、错误码计数、耗时与 HTTP 状态码，**绝不记录**请求 URL、查询参数、客户端 IP、Token 或节点/规则正文。

---

## 2. 路由映射与参数声明

### 路由规则
- 每个 `[[artifact]]` 的输出文件名自动成为路由 `/subscription/<artifact.name>`（若配置了 `users = ["alice", "bob"]` 与 `name = "sub-{user}.yaml"`，则自动展开为 `/subscription/sub-alice.yaml` 与 `/subscription/sub-bob.yaml`）。
- 仅精确匹配已配置的文件名，不提供文件列表枚举接口，也不会读取磁盘上的 `dist/` 目录。

### 参数化配置示例

```toml
[[provider]]
name = "dynamic-nodes"
type = "subio" # 仅支持本地 file，且 type 为 subio 或 mihomo / clash-meta / clash
file = "nodes.toml"
parameterized = true

[[artifact]]
name = "client.yaml"
type = "mihomo"
providers = ["dynamic-nodes"]
template = "client.yaml"

[artifact.params.host]
default = "edge.example.com"

[artifact.params.port]
type = "integer"
default = 443
min = 1
max = 65535

[artifact.params.udp]
type = "boolean"
default = true

[artifact.params.tier]
choices = ["standard", "premium"]
default = "standard"
```

参数校验规则：
- **免声明字符串**：未在 `[artifact.params]` 声明的查询参数（如 `username`、`password`）自动按 `string` 接收；但一旦节点源文件或模板实际引用了某个参数且该参数既无请求值也无 `default`，请求立即返回 `400 invalid_request`（即使模板写了 Jinja `| default` 过滤器也不会放行缺失键）。
- **严格类型与限额**：`boolean` 仅接受小写 `true` / `false`；`integer` 仅接受十进制整数文本。参数名为 1–64 位 ASCII 标识符（`token` 为保留鉴权字段），原始路径 + 查询总长上限 8 KiB，最多 32 个业务参数 + 1 个 `token`，单字符串解码后上限 1024 UTF-8 字节，拒绝控制字符与换行分隔符。
- **单次 URL 解码**：查询串按 `application/x-www-form-urlencoded` 只解码一次（原始 `+` 为空格，字面加号需编码为 `%2B`）。推荐使用 `subio links` 或 `curl --get --data-urlencode` 构造请求：

```bash
curl --get 'http://127.0.0.1:8000/subscription/client.yaml' \
  --data-urlencode "token=${SUBIO_RENDER_TOKEN}" \
  --data-urlencode 'host=hk.example.com' \
  --data-urlencode 'port=8443' \
  --data-urlencode 'password=a+b&c=1'
```

---

## 3. 本地源标量替换与可信模板

### 本地源 `{{ params.NAME }}` 标量替换
设置 `parameterized = true` 的本地源在解码结构后，仅对节点子树（`nodes` 或 `proxies`）内的标量值执行**单遍字面替换**：
- 当整个标量恰好为 `"{{ params.port }}"` 或 `"{{ params.udp }}"` 时，替换后会还原为声明的 `integer` 或 `boolean` 类型；
- 内嵌拼接（如 `"hk-{{ params.tier }}"`）仅支持 `string` 参数；
- **不支持也绝不执行** Jinja 表达式、循环或过滤器；参数不能修改文档结构、字典键名或 `version`，替换后的节点仍须完整通过 SubIO Schema、语义校验与目标平台能力检查。

### 最终 Jinja2 模板中的 `params`
最终模板是本地操作者维护的可信代码，通过只读映射 `params["key"]` 读取参数。向 YAML/JSON 写入任意字符串参数时，请始终通过序列化过滤器输出，避免破坏配置结构：

```jinja
secret: {{ params["controller_secret"] | tojson }}
proxies:
{{ nodes.render() | indent(2, true) }}
```

### CLI 静态参数化生成（`subio convert --param`）
同一份参数化配置也可在离线 CLI 下使用 `--param NAME=VALUE` 生成静态文件（按首个 `=` 切分并保留完整字面值，**不做** URL 解码，无需 `SUBIO_RENDER_TOKEN`）：

```bash
subio convert config.toml --dry-run --param 'host=hk.example.com' --param 'password=a+b&c=1'
```

---

## 4. 快照刷新、并发与响应契约

### 内存快照与容错机制
- **零热路径源 I/O**：启动与后台单线程刷新器负责拉取远程订阅/规则集、读取本地源与预编译模板，按每个 `artifact` 原子发布内存快照。常规 `GET`/`HEAD` 请求只在内存中绑定参数并渲染，不写任何磁盘文件或上传 Gist（`remote.cache` 磁盘缓存在 `serve` 模式下始终关闭）。
- **部分就绪与过期保护**：只要至少一个 `artifact` 准备成功服务即可启动，未就绪路由返回 `503 not_ready`。后续刷新若遇网络超时或源解码异常，未过期的旧快照继续正常服务；一旦单调时钟年龄超过 `--max-snapshot-age`，新请求返回 `503 snapshot_expired`，直至下次刷新成功自动恢复。
- **并发上限**：服务内置 1 个后台刷新线程与 **4 个同步渲染工作线程**；超出并发时立即返回 `503 busy`，不建立无界排队。

### 响应头与 `HEAD` 行为
成功响应统一返回 `200 OK`、`Content-Type: text/plain; charset=utf-8`、`Cache-Control: no-store, private`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`，并通过 `Content-Disposition: inline; filename="..."; filename*=UTF-8''...` 携带输出文件名供 Clash / Surge 等客户端自动识别订阅名称。`HEAD` 请求执行完全相同的鉴权与渲染检查，返回一致的 `Content-Length` 等响应头但不发正文。

### 订阅用量响应头

当某个 `artifact` 实际引用的远程 `provider` 上游返回了合法的 `Subscription-Userinfo` 响应头时，成功的 `GET`/`HEAD` 会自动汇总并输出规范化的 `Subscription-Userinfo`：

```http
Subscription-Userinfo: upload=1024; download=2048; total=10737418240; expire=1893456000
```

- **去重与流量汇总**：按精确的 `(url, user_agent)` 去重；仅 `upload`、`download`、`total` 三项齐全的远程源参与流量累加（任一源 `total=0` 表示不限量，汇总 `total` 即为 `0`）。本地源与规则集不参与计算。
- **到期时间汇总**：`expire` 独立取所有已知正整数时间戳中的**最早到期时间**；无正数但存在显式 `0` 时输出 `expire=0`。无任何有效字段或发生错误时不返回此响应头。

### HTTP 状态码速查

错误响应体固定为只含安全错误码的 JSON `{"error": "<code>"}`，不回显用户输入或内部堆栈：

| 状态码 | JSON `error` | 触发原因 |
| :--- | :--- | :--- |
| `400` | `invalid_request` | URL 编码非法、参数名/类型/范围不合法，或缺少被引用的必填参数 |
| `401` | `unauthorized` | `token` 缺失、为空、重复或不匹配（采用常量时间比较） |
| `404` | `not_found` | 鉴权通过后未找到匹配的 `artifact` 输出文件名 |
| `405` | `method_not_allowed` | 对已知订阅路径使用了 `GET`/`HEAD` 之外的 HTTP 方法 |
| `413` | `request_too_large` | 请求路径与查询总长、参数个数或单参数字节数超限 |
| `422` | `conversion_rejected` | 节点或规则未通过目标平台能力校验（且未开启 `allow_conversion_errors`） |
| `500` | `internal_error` | 本地模板编译/渲染故障或内部错误 |
| `502` | `upstream_error` | 渲染期传播的上游异常 |
| `503` | `not_ready` / `snapshot_expired` / `busy` | 目标快照尚未就绪、快照超龄过期，或 4 个渲染线程均处于繁忙状态 |

---

## 5. URL Token 安全与 Nginx TLS 反向代理

- **权限范围**：单个 `SUBIO_RENDER_TOKEN` 授权访问当前实例配置的全部 `artifact`（含多用户展开路由）。如需轮换 Token，更新环境变量并重启服务即可。
- **传输与日志防护**：由于订阅客户端普遍要求将 Token 与参数放在 GET URL 中，公网部署**必须**置于由你控制的 HTTPS/TLS 反向代理之后，并在反代、WAF 与监控层**关闭访问日志与响应缓存**，防止 URL 中的 Token 与凭据被写入日志。

推荐的专用主机 Nginx 配置示例：

```nginx
server {
    listen 443 ssl;
    server_name sub.example.com;

    ssl_certificate     /etc/nginx/tls/sub.example.com.crt;
    ssl_certificate_key /etc/nginx/tls/sub.example.com.key;

    # 关闭访问日志与常规错误日志，防止记录含 token/参数的请求 URL
    access_log off;
    error_log  /dev/null crit;

    location ^~ /subscription/ {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_cache off;
        proxy_no_cache 1;
        proxy_cache_bypass 1;
    }

    location / {
        return 404;
    }
}
```
