# 端到端验证说明

SubIO v2 通过“离线可运行示例 + 真实 CLI 进程级集成测试”构建端到端安全网，确保架构演进与协议扩展不会破坏用户工作流或发布事务安全性。

---

## 1. 两层离线端到端保护

1. **随仓离线示例（`example/config.toml` 与 `example/config.singbox-nodes.toml`）**
   - 完全基于仓库内的合成节点与本地规则片段运行，不依赖外网或任何真实凭据；
   - 覆盖 Mihomo、Stash、Surge、sing-box、dae、v2rayN 多目标输出、过滤与重命名、链式代理 `dialer_proxy`、多用户 `{user}` 展开以及复杂布尔规则降级。
2. **CLI 进程与语义级集成测试（`tests/test_example_e2e.py` 与 `tests/test_example_render_e2e.py`）**
   - 直接调用已安装的 `subio` 命令行入口或 ASGI 应用，而非只测内部函数；
   - 将生成的 YAML、JSON、Surge 配置与分享链接**重新解析回语义模型**，核对协议集合、节点引用、规则降级结果与文件权限（`0600`），而不仅检查文件是否存在；
   - 在本地临时回环 HTTP 服务器与临时 Age 密钥对上验证远程加密订阅拉取、`Subscription-Userinfo` 流量汇总、Gist 批量入队及加解密闭环。

---

## 2. 事务与安全不变量验证

端到端测试重点守护以下生产级边界：

- **失败零污染**：任一产物转换失败、缺少必填参数或用户覆盖非法时，进程返回非零退出码，不得写出半成品或临时文件（`.*.tmp`），且已有 `dist/` 目录中的历史文件必须保持原样。
- **凭据零泄露**：CLI 参数报错、配置语法报错、节点校验诊断与 `subio serve` 各级别日志均经过脱敏检查，确保密码、Token、Age 私钥与节点正文不会出现在终端错误或日志输出中。
- **Manifest 精确清理**：`--clean-dist` 仅移除上一份 `dist/.subio-manifest.json` 记录但本次已删除的受管产物，绝不误删用户手放在 `dist/` 中的其他文件。
