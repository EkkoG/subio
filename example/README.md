# 可运行示例说明

`example/` 目录提供了开箱即用的离线配置、合成节点与模板，无需真实订阅地址或网络访问即可完整体验 SubIO v2 的各项能力。所有示例中的主机名（`.example.test`）、IP（文档保留网段）与密钥均为测试占位数据，不可用于实际翻墙连接。

## 1. 全平台综合离线示例：`example/config.toml`

默认主示例，一次运行覆盖了：
- **多种输入源**：Mihomo YAML、Stash YAML、Surge 配置、v2rayN 分享链接、SubIO 原生 v2（TOML、JSON5 及多用户 YAML）；
- **节点处理流水线**：全局与单源正则过滤（`filters`）、正则与前缀重命名（`rename`）、落地代理链（`dialer_proxy`）；
- **多目标产物输出**：`mihomo`（含模板与纯节点输出）、`stash`、`surge`、`dae`（配置块与纯文本订阅）、`v2rayn` 以及按 `users = ["alice", "bob"]` 展开的多用户配置；
- **规则集跨平台降级**：`example/snippet/workflow_rules` 演示域名、IP、端口、进程及 `AND`/`OR`/`NOT` 复合逻辑规则在不同客户端上的自动转换。

在仓库根目录运行：

```bash
uv run subio check example/config.toml
uv run subio convert example/config.toml --dry-run
```

生成结果位于根目录下的 `dist/`。

## 2. sing-box 节点输入与客户端模板示例：`example/config.singbox-nodes.toml`

演示如何导入 `sing-box` 的 `outbounds` 与 `endpoints` 节点文件（`example/provider/singbox-nodes.json`），使用命名选择器（`[selectors]`）与模板 API（`nodes.outbounds()`、`nodes.endpoints()`、`nodes.names()`、`filter.*`）结合本地规则片段 `singbox_rules`，渲染出完整的 `sing-box` 客户端 JSON 配置：

```bash
uv run subio convert example/config.singbox-nodes.toml --dry-run
```

## 3. 远程订阅、Age 加密与 Gist 发布参考：`example/config.remote.toml`

展示生产环境中常见的远程配置写法：
- 拉取经 Age 加密的远程订阅（`age_secret_key`）并设置自定义 `user_agent`；
- 显式声明 Mihomo 与 Surge 远程规则集（`[[ruleset]]`）；
- 使用公钥加密最终产物（`age_public_key`），并将同一产物同步上传到 GitHub Gist 的多个文件名（`[[artifact.upload]]`）。

该配置中的本地回环端口与密钥为占位符，由自动化测试 `tests/test_example_e2e.py` 启动临时本地 HTTP 服务与临时密钥对完成端到端闭环验证；手工使用前请替换为真实 URL 与密钥。

## 4. HTTP 动态参数化渲染示例：`example/render/`

独立演示 `subio serve` 与 `subio convert --param`：将请求参数安全注入本地 Mihomo YAML 或原生 SubIO v2 TOML 节点文件并实时返回配置。详见 [`example/render/README.md`](render/README.md)。
