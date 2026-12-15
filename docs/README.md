# SubIO v2 文档索引

欢迎查阅 SubIO v2 文档。建议按你的目标选择阅读入口：

## 1. 入门与配置使用

- **[项目主页 (`README.md`)](../README.md)**：项目定位、安装方式、3 分钟快速开始与 CLI 命令速览。
- **[配置、模板与 CLI 完整参考 (`docs/configuration.md`)](configuration.md)**：`config.toml` 所有配置段字段表、本地 `snippet/` 规则语法、Jinja2 模板上下文 API（`nodes.*`、`filter.*`、规则集函数）以及 CLI 子命令参数详解。
- **[常见场景指南 (`docs/recipes.md`)](recipes.md)**：多订阅合并、正则重命名、按地区与协议筛选排序、机场入口 + 落地节点代理链、多用户专属配置、Age 加密、GitHub Gist 同步与订阅二维码生成。
- **[可运行示例说明 (`example/README.md`)](../example/README.md)**：无需联网即可在本地直接试跑的多平台配置、sing-box 完整模板与 [HTTP 动态渲染示例 (`example/render/README.md`)](../example/render/README.md)。

## 2. HTTP 服务、原生节点格式与兼容性

- **[HTTP 动态订阅与参数化渲染 (`docs/get_rendering.md`)](get_rendering.md)**：`subio serve` 部署指南、URL Token 鉴权、本地源 `{{ params.NAME }}` 标量替换、`Subscription-Userinfo` 流量汇总、HTTP 错误码与 Nginx TLS 反向代理配置。
- **[SubIO 原生节点格式 v2 (`docs/subio_node_format.md`)](subio_node_format.md)**：`provider.type = "subio"` 完整规范、共享嵌套对象（`tls`、`transport`、`smux` 等）、多用户覆盖以及全部 29 种公开协议的完整 TOML 示例。机器可读 Schema 位于 [`schemas/subio-node-v2.schema.json`](../schemas/subio-node-v2.schema.json)。
- **[平台与协议支持矩阵 (`docs/support_matrix.md`)](support_matrix.md)**：Mihomo、Stash、Surge、sing-box、dae、v2rayN 当前对齐的基线版本、节点协议与传输层/TLS 能力边界、可分享规则集跨平台转换矩阵。

## 3. 架构设计与开发测试

- **[架构与开发指南 (`docs/DEV.md`)](DEV.md)**：项目边界、节点与规则双主线数据流、目录职责、声明式 `FieldProjection` 目标契约、新增协议/字段的标准流程与提交规范。
- **[端到端验证说明 (`docs/e2e_testing.md`)](e2e_testing.md)**：离线示例安全网与 CLI 事务级端到端验证设计。
- **[测试套件指南 (`tests/README.md`)](../tests/README.md)**：测试文件分层、契约测试标记与 CI 标准验证命令。
