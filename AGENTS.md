# Repository Guidelines

- 只维护 SubIO v2；实施前先读 `docs/DEV.md` 和 `docs/support_matrix.md`。
- 项目只转换节点和平台官方可分享规则集，不建立完整平台配置 IR。
- `adapters/*/codecs/` 保持“一协议一文件”，共享逻辑放入同目录 `_base.py` / `_fields.py`。
- 边界输入/IR 结构校验优先使用严格 Pydantic 模型（`strict=True`、`extra="forbid"`）；目标能力检查使用声明式字段规格与正向投影 `FieldProjection`，从架构根源消除分支而非将 `if` 换成复杂分发语法，也不在公共服务层拼装 `平台 × 协议 × 字段` 条件链。
- Mihomo 字段以 `vendor/meta-json-schema/` 为参考；`vendor/` 不提交。
- 变更公开 Node IR 或 `ProtocolSpec` 字段时，同步运行 `uv run python -m subio_v2.adapters.subio.schema schemas/subio-node-v2.schema.json` 并更新 `docs/subio_node_format.md`、`docs/support_matrix.md`、`docs/DEV.md`。
- 提交前按 CI 顺序执行验证：`uv run ruff check .`、`uv run subio convert example/config.toml --dry-run`、`uv run subio convert example/config.singbox-nodes.toml --dry-run`，再跑目标测试与 `uv run --extra server --extra qr python -m pytest tests/ -q`。
- 测试聚焦业务行为、往返等价、跨平台不静默降级与安全门禁；不新增锁死 AST 导入拓扑、自指镜像注册表或日志装饰文案的元测试。
- 保留用户已有改动；不要提交 `dist/`、凭据或无关格式化。
- 按独立可 review 的边界及时提交，避免特大提交；提交正文写明问题/功能、方案和验证。
- 可用时最多启用 3 个 subagent 做相互独立的只读审查或实现任务。
