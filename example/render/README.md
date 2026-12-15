# 离线 HTTP 参数化渲染示例

本目录演示如何通过 `subio serve`（HTTP 动态订阅）或 `subio convert --param`（命令行静态渲染），把外部参数动态注入本地节点文件与 Jinja2 模板。

包含两个输出路由，均不依赖外网或 Gist 上传器：
- `/subscription/yaml-client.yaml`：基于参数化 Mihomo YAML 源（`provider/nodes.yaml`）渲染；
- `/subscription/native-client.yaml`：基于参数化 SubIO 原生 v2 TOML 源（`provider/nodes.toml`）渲染。

## 1. 启动本地 HTTP 订阅服务

在仓库根目录安装 `server` 可选依赖，生成随机鉴权 Token 并启动服务：

```bash
uv sync --extra server
export SUBIO_RENDER_TOKEN="$(uv run python -c 'import secrets; print(secrets.token_urlsafe(32))')"
uv run --extra server subio serve example/render/config.toml
```

服务启动时会将本地源与模板预热到内存快照中，默认监听 `http://127.0.0.1:8000`，后台每 300 秒刷新一次本地资源。

## 2. 使用 `curl` 请求订阅

打开另一个设置了相同 `SUBIO_RENDER_TOKEN` 的终端发起请求（推荐使用 `--data-urlencode` 让 `curl` 自动处理 `+`、`&`、`%`、`#` 等特殊字符的 URL 编码）：

```bash
# 请求路由 1：覆盖全部可选参数与未声明的凭据参数
curl --get 'http://127.0.0.1:8000/subscription/yaml-client.yaml' \
  --data-urlencode "token=${SUBIO_RENDER_TOKEN}" \
  --data-urlencode 'name=local-example' \
  --data-urlencode 'host=proxy.example.test' \
  --data-urlencode 'port=1081' \
  --data-urlencode 'udp=false' \
  --data-urlencode 'username=example-user' \
  --data-urlencode 'password=example + & = % # value' \
  --data-urlencode 'controller_secret=example-only'

# 请求路由 2：仅传入必填凭据，其余字段使用 config.toml 中声明的默认值
curl --get 'http://127.0.0.1:8000/subscription/native-client.yaml' \
  --data-urlencode "token=${SUBIO_RENDER_TOKEN}" \
  --data-urlencode 'username=example-user' \
  --data-urlencode 'password=example-only'
```

要点说明：
- `username` 与 `password` 未在 `artifact.params` 中声明，默认作为字符串参数接收；由于节点源文件引用了它们，省略时返回 `400 invalid_request`。
- `port` 与 `udp` 在 `artifact.params` 中声明为 `integer` 和 `boolean`，替换源文件占位符后会还原为真实的整数与布尔类型。
- `HEAD` 请求（附加 `--head`）会执行同样的鉴权、参数校验与完整渲染，返回一致的状态码与响应头（不含正文）。

## 3. 使用 CLI 静态参数化生成

同一份 `config.toml` 也可直接用 `subio convert --param` 在本地生成 `dist/` 文件（CLI 参数按字面值解析，**不做** URL 解码，且无需 `SUBIO_RENDER_TOKEN`）：

```bash
uv run subio convert example/render/config.toml --dry-run --write-manifest \
  --param 'username=example-user' \
  --param 'password=example + & = % # value' \
  --param 'port=1081' \
  --param 'udp=false'
```

> [!NOTE]
> `subio check` 与 `subio inspect` 不接受 `--param`，遇到 `parameterized = true` 的源会直接拒绝。完整参数限制、响应头与反向代理安全部署请阅读 **[HTTP 动态订阅与参数化渲染指南](../../docs/get_rendering.md)**。

## 4. 运行对应集成测试

```bash
uv run --extra server python -m pytest tests/test_example_render_e2e.py -v
```
