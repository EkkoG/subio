# SubIO v2 测试指南

`tests/` 目录包含 SubIO v2（`src/subio_v2/`）的单元测试、协议往返契约测试与 CLI / HTTP 端到端集成测试。

---

## 1. 测试模块分布

| 文件模式 | 覆盖范围 |
| :--- | :--- |
| `test_subio_v2_parser_*.py` | Mihomo / Clash / Stash、Surge、SubIO 原生 v2 等输入解析与非法结构拦截 |
| `test_subio_v2_singbox_*.py` | sing-box `v1.14.9` `outbounds` / `endpoints` 编解码、类型基线与本地路径安全门禁 |
| `test_subio_v2_surge_*.py` | Surge 6 协议词法、TLS/VLESS/Section 编解码、Keystore 与命名段附件生命周期 |
| `test_subio_v2_link_codecs.py` / `test_subio_v2_emitter_dae.py` | v2rayN 与 dae 分享链接编解码、URI 边界转义与链式拨号 |
| `test_subio_v2_capability_invariants.py` / `test_subio_v2_tls_fidelity.py` | 跨平台能力正向投影、TLS 身份不静默降级与同方言未知字段保真 |
| `test_ruleset.py` / `test_subio_v2_template_ruleset*.py` | 四方言可分享规则集解析、MRS 二进制解码、跨平台降级与模板渲染 |
| `test_subio_v2_workflow_*.py` / `test_subio_v2_convert_parameters.py` | `WorkflowEngine`、选择器、远程缓存、发布事务、Gist 批量上传与 `--param` 参数绑定 |
| `test_subio_v2_server.py` / `test_subio_v2_serve_cli.py` | `subio serve` 内存快照刷新、鉴权、限额、`Subscription-Userinfo` 与日志脱敏 |
| `test_subio_v2_subio_format_docs.py` | 自动提取并解析 `docs/subio_node_format.md` 中全部公开协议 TOML 示例，确保文档与真实解析器同步 |
| `test_example_e2e.py` / `test_example_render_e2e.py` | 随仓离线示例与 HTTP 动态渲染服务的端到端闭环验证（详见 [`docs/e2e_testing.md`](../docs/e2e_testing.md)） |

---

## 2. 环境准备与标准验证顺序

首次检出仓库或更新依赖后，安装完整开发与可选依赖（`server` 与 `qr`），确保没有任何测试因缺少可选包而被跳过：

```bash
uv sync --dev --extra server --extra qr
```

每次代码或文档变更提交前，请按与 GitHub Actions CI 完全一致的顺序运行：

```bash
# 1. Ruff 静态检查
uv run ruff check .

# 2. 离线综合示例与 sing-box 示例试运行
uv run subio convert example/config.toml --dry-run
uv run subio convert example/config.singbox-nodes.toml --dry-run

# 3. 全量测试套件
uv run --extra server --extra qr python -m pytest tests/ -q
```

---

## 3. 常用定向测试命令

```bash
# 仅跑对外契约测试集（conftest.py 自动标记）
uv run --extra server --extra qr python -m pytest -m contract tests/ -q

# 定向调试单个平台族或规则集
uv run python -m pytest tests/test_subio_v2_parser_clash*.py -v
uv run python -m pytest tests/test_subio_v2_*surge*.py -v
uv run python -m pytest tests/test_subio_v2_singbox_*.py -v
uv run python -m pytest tests/test_subio_v2_link_codecs.py tests/test_subio_v2_emitter_dae.py -v
uv run python -m pytest tests/test_ruleset.py tests/test_subio_v2_template_ruleset*.py -v

# 原生 v2 节点文档示例与 JSON Schema 一致性检查
uv run python -m pytest tests/test_subio_v2_parser_subio.py tests/test_subio_v2_subio_format_docs.py -v

# 代码覆盖率报告
uv run --extra server --extra qr python -m pytest tests/ --cov=subio_v2 --cov-report=term-missing
```

开发规范与架构约束见仓库根目录 [`AGENTS.md`](../AGENTS.md) 与 [`docs/DEV.md`](../docs/DEV.md)。
