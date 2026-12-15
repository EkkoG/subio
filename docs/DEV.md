# SubIO v2 架构与开发指南

本文档说明 SubIO v2 的架构边界、模块职责、声明式目标契约机制以及新增协议/字段的标准流程。当前各平台已落地的能力范围以 **[平台与协议支持矩阵](support_matrix.md)** 为准。

---

## 1. 项目边界与核心契约

SubIO v2 只转换两类对象：
1. **代理节点**（Proxy Nodes）；
2. **平台官方定义的可独立分享规则集**（Mihomo、Stash、Surge、sing-box Source）。

SubIO **不是**完整客户端配置中转器。策略组、DNS 模块、MITM、脚本（`SCRIPT`）、入站监听与客户端运行状态不得进入通用 IR，继续由各目标的 Jinja2 模板维护。对于 Surge `[Keystore]`、`[WireGuard <name>]`、`[Tailscale <name>]` 这类把单个节点拆分到多处的格式，仅允许将**被节点实际引用**的部分作为节点附件绑定，随节点一同过滤、改名、校验与淘汰，不建立独立于节点的全局文档资源层。

所有转换严格遵守三条契约：
- **同方言保真**：源与目标同属一个配置方言时，安全但尚未建模的节点字段应原样往返保留；
- **跨平台显式**：目标无法忠实表达的字段或规则语义必须产出精确到字段的结构化 `ConversionIssue`，绝不静默降级或猜测近似语义；
- **危险输入失败关闭**：远程或未知来源输入按不可信数据处理，阻断本地文件路径引用、交互式登录与外部进程执行，且所有异常与日志自动脱敏凭据。

---

## 2. 数据流与目录职责

### 双主线数据流

节点与规则集共享方言上下文（`DialectContext`）、结构化诊断（`ConversionIssue`）、模板渲染和发布事务，但各自拥有独立的轻量 IR：

```text
节点主线：
  Config -> ProviderLoaderService -> Parser -> Node IR (Pydantic _IRModel)
         -> Provider 变换 (filter / rename / dialer_proxy)
         -> TargetValidationService.encode_node (ProtocolSpec 校验 + FieldProjection + Codec 编码)
         -> Target Emitter (文档组装 / 代理链与附件冲突级联淘汰)
         -> Template / Age -> ArtifactPublisher & GistBatchUploader

规则集主线：
  Config [[ruleset]] / 本地 snippet/
         -> RuleSetInputCodec (mihomo / stash / surge / sing-box)
         -> HeadlessRuleSet -> ParameterizedRuleSet (策略参数绑定)
         -> RuleOutputDialect.render_ruleset (跨方言等价降级与目标语法渲染)
         -> Template 注入
```

### 代码目录映射

| 路径 | 职责说明 |
| :--- | :--- |
| `src/subio_v2/core/` | 严格 Pydantic 节点 IR（`nodes.py`）、规则模型（`rule_model.py`）、方言上下文、结构化结果、参数标量绑定与通用校验入口 |
| `src/subio_v2/protocols/` | 全部协议的 `ProtocolSpec` 声明（`spec.py`、`specs.py`）、协议语义校验器（`validators.py`）、多用户克隆（`user_overrides.py`）；**严禁反向导入 `adapters/`** |
| `src/subio_v2/adapters/catalog.py` | 平台命名规范化（`mihomo` / `clash-meta` / `clash`）、Parser/Emitter/Target 工厂注册（每次调用返回无共享可变状态的新实例） |
| `src/subio_v2/adapters/checks.py` | 声明式正向字段投影 `FieldProjection`、`project_node_fields()` 及跨平台复用检查函数 |
| `src/subio_v2/adapters/target.py` | `TargetValidationService`：编排通用语义校验、目标 Codec 绑定查找、来源未消费扩展诊断与单次受检编码 |
| `src/subio_v2/adapters/subio/` | 原生 v2 节点解析器与公开 JSON Schema 生成器（`schema.py` -> `schemas/subio-node-v2.schema.json`） |
| `src/subio_v2/adapters/clash_family/` | Mihomo / Stash / 原版 Clash 共享解析器、发射器与 `codecs/<protocol>.py` 一协议一文件注册表 |
| `src/subio_v2/adapters/surge/` | Surge 词法器（`syntax.py`）、节点附件管理（`resources.py`）、公共校验与 `codecs/<protocol>.py` |
| `src/subio_v2/adapters/singbox/` | sing-box JSON 节点解析/发射器与 `codecs/<protocol>.py`（区分 `outbounds` 与 `endpoints`） |
| `src/subio_v2/adapters/links/` | v2rayN / dae 文档适配器与 `codecs/<protocol>.py` 逐协议 `LinkCodec` |
| `src/subio_v2/rules/` | 可分享规则集语法解析、进程内 MRS 解码、RE2 正则检查、跨方言降级与各目标规则渲染器 |
| `src/subio_v2/workflow/` | Pydantic 配置模型（`config.py`）、选择器（`selectors.py`）、参数归一化、模板上下文、快照预热、本地原子发布与 Gist 批量上传 |
| `src/subio_v2/server.py` | 可选 `server` 组件：基于内存快照的 `GET`/`HEAD` 动态订阅 ASGI 服务（仅由 `subio serve` 惰性导入） |
| `src/subio_v2/infrastructure/` | Age 加解密、有界流式 HTTP 拉取与单文件 JSON 缓存（`remote.py`）、安全文件写入与自动脱敏日志 |
| `vendor/meta-json-schema/` | 本地参考用 Mihomo JSON Schema 仓库检出（**仅本地开发对照，严禁提交入库**） |

---

## 3. 核心架构机制

### 3.1 严格 Pydantic IR 与 `ProtocolSpec`

- **边界与 IR 强类型化**：`core/nodes.py` 中的 `_IRModel` 统一开启 `strict=True`、`validate_assignment=True`、`extra="forbid"`、`hide_input_in_errors=True`，在入口即消除手写 `isinstance` / `type(x) is bool` 防御分支，并防止校验异常回显敏感输入。
- **语义化命名**：IR 字段名表达协议真实语义而非照搬单一平台命名（例如严格区分客户端指纹 `tls.client_fingerprint` 与服务端证书指纹 `tls.certificate_sha256`）。
- **单一协议规格权威**：`protocols/specs.py` 为每种协议定义唯一的 `ProtocolSpec`，集中声明节点类、是否需要 `server`/`port`、必填字段、协议组合校验器、允许按用户覆盖的字段（`user_override_fields`）以及是否公开至原生 v2 格式（`terminal_native_fields` / `native_public`）。

### 3.2 可执行目标契约与正向字段投影 `FieldProjection`

为从架构根源避免在公共层拼装 `平台 × 协议 × 字段` 的庞大 `if` 条件链，目标能力检查采用**正向白名单投影**：

1. 每个目标平台由 `FormatSpec.target_factory` 构造 `TargetAdapter`，其 `codecs` 字典只注册该平台真正实现了编码器的 `NodeTargetCodec`（支持视图直接由此派生，不维护独立的手写平台协议集合）。
2. 每个协议 Codec 声明自己的 `FieldProjection`（支持的顶层字段、TLS 子字段、传输层子字段、等价默认值 `equivalent_defaults`、`UdpMode`、`TlsMode`、`smux_mode`）。
3. `project_node_fields(node, projection, target)` 自动将节点的非默认活跃字段与目标正向投影比对，对任何未覆盖的活跃字段自动生成结构化 ERROR 或 WARNING；协议特有的值域约束（如允许的加密套件、流控、版本范围）留在各协议 Codec 本地的 `check()` 中处理。

| 目标族 | 绑定与检查 Owner | 离线契约基线与 Fixture |
| :--- | :--- | :--- |
| **Mihomo / Stash / Clash** | `adapters/clash_family/target.py` 与 `clash_family/codecs/` | Mihomo `tests/fixtures/mihomo/schema/proxies-304a668.json`；Stash `tests/fixtures/stash/official/` |
| **Surge** | `adapters/surge/target.py`、`validation.py` 与 `surge/codecs/` | `tests/fixtures/surge/official/` |
| **sing-box** | `adapters/singbox/target.py` 与 `singbox/codecs/` | `tests/fixtures/singbox/schema/type-disposition-v1.14.9.json` |
| **dae / v2rayN** | `adapters/links/target.py` 与 `links/codecs/` | `LinkCodec` 逐目标投影（`supported_*_by_target`）与支持矩阵 |

### 3.3 各平台 Codec 组织规范（一协议一文件）

所有 `adapters/*/codecs/` 目录均保持**一协议一文件**（`<protocol>.py`），共享声明式字段辅助函数放入同目录 `_base.py` 与 `_fields.py`，在 `__init__.py` 中显式汇总注册：

- **Clash-family**：继承 `StructuredClashProtocolCodec`，由 `ClashFieldSpec` 同时驱动 `consumed_keys`、解析与发射（只有已进入 IR 且能重新输出的键才能列入 `consumed_keys`，未建模字段留在 `extra` 供同方言保真）。`clash-meta` 在入口统一规范化为 `mihomo`，业务代码禁止出现 `platform == "clash-meta"`；原版 `clash` 与 `stash` 保持各自独立的方言边界，Mihomo `extra` 不得跨方言泄漏到 Stash。
- **Surge**：不能使用简单的 `split(",")` 解析代理行，必须经由 `surge/syntax.py` 词法器处理引号、嵌套键值与重复参数；由 `_fields.py` 中的 `SurgeParamSpec` 驱动参数消费与序列化。`[Keystore]` 与命名 Section 仅按节点引用由 `surge/resources.py` 绑定与去重。
- **sing-box**：按 `SingBoxOutboundCodec` 与 `SingBoxEndpointCodec` 分类注册；严格拦截 `_UNSAFE_FIELDS` 及 `*_path` 本地路径字段（返回 `parse.singbox.unsafe-field`）。复现 Mihomo Schema 基线命令：`git clone https://github.com/dongchengjie/meta-json-schema.git vendor/meta-json-schema && git -C vendor/meta-json-schema checkout --detach 304a668`。
- **Share Links（`dae` & `v2rayn`）**：每个协议定义单一 `LinkCodec`，同时承载 URI `schemes` 输入解析与目标输出。凡 `dae` 与 `v2rayn` 支持能力存在差异的协议（如 VLESS、VMess、Trojan、Hysteria2、TUIC、AnyTLS、Naive），必须通过 `supported_*_by_target` 与 `build_target(node, target)` 精确区分，禁止跨目标静默混用。
- **SubIO 原生 v2**：由 `adapters/subio/schema.py` 依据 `ProtocolSpec` 单一事实源直接驱动解析与 JSON Schema 生成，不借道 Clash 解析器。

### 3.4 Workflow 与 HTTP 服务运行期边界

- **应用层解耦**：`workflow/` 仅通过 `adapters.catalog` 的 `get_parser()`、`get_emitter()`、`get_representation()` 访问平台适配器，不直接导入具体平台模块。
- **准备与发布分离**：`WorkflowEngine.prepare()` 完成加载、解析、选择、目标编码校验与模板渲染，供 `check` / `inspect` 只读消费；只有 `convert` 会在**全部产物生成成功**后进入 `ArtifactPublisher` 本地原子替换与 `GistBatchUploader` 批量推送。
- **热快照隔离**：`subio serve` 通过 `workflow.rendering.prepare_resources()` 在后台单线程构建逐 `artifact` 的不可变内存快照（含预编译模板命名空间与去重汇总的 `Subscription-Userinfo`）；每次 HTTP 请求克隆私有状态完成绑定与渲染，热路径零磁盘/网络源 I/O。完整服务契约见 [HTTP 动态订阅与参数化渲染](get_rendering.md)。

---

## 4. 新增或扩展协议 / 字段标准清单

1. **核实官方依据**：查阅目标平台官方文档、Schema 或上游源码确认字段名、默认值与协议组合限制，不从其他平台的同名字段臆测。
2. **更新核心 IR 与 `ProtocolSpec`**：
   - 在 `src/subio_v2/core/nodes.py` 更新对应 `*Node` 或共享设置模型；
   - 在 `src/subio_v2/protocols/specs.py` 与 `validators.py` 更新必填字段、语义校验、`user_override_fields` 及 `terminal_native_fields`（或 `terminal_native_excluded_fields` / `native_public=False`）。
3. **同步原生 v2 Schema 与格式文档**（若公开字段有变化）：
   ```bash
   uv run python -m subio_v2.adapters.subio.schema schemas/subio-node-v2.schema.json
   ```
   同步更新 [docs/subio_node_format.md](subio_node_format.md) 中的字段表与 `<!-- subio-example:<protocol> -->` 示例。
4. **实现各平台 Codec**：按“一协议一文件”在真正支持该能力的 `clash_family`、`surge`、`singbox`、`links` Codec 中补齐解析、正向投影、`check()` 与编码；若新增 `links` 协议，同步在 `tests/test_subio_v2_capability_invariants.py` 的 `_base_node_factories()` 注册基线节点工厂。
5. **编写高价值测试**：覆盖解析/发射往返等价、非法值域拦截、同方言未知字段保真、跨不支持目标时的显式字段级 ERROR 以及远程来源安全门禁。**禁止**新增锁死 AST 导入拓扑、自指镜像注册表或日志装饰文案的脆弱元测试。
6. **同步支持矩阵**：更新 [docs/support_matrix.md](support_matrix.md) 及相关离线 Fixture Provenance。

---

## 5. 验证与提交规范

每次提交前请按 CI 完全一致的顺序执行本地验证：

```bash
# 1. 代码风格与静态检查
uv run ruff check .

# 2. 离线全平台与 sing-box 示例试运行
uv run subio convert example/config.toml --dry-run
uv run subio convert example/config.singbox-nodes.toml --dry-run

# 3. 目标模块测试与完整测试套件（启用 server 与 qr 可选依赖，确保无跳过）
uv run --extra server --extra qr python -m pytest tests/ -q

# 4. 空白字符与工作区状态检查（确保未混入 dist/、vendor/ 或临时文件）
git diff --check
git status --short
```

提交规范：
- 按可独立解释、独立验证的逻辑边界及时拆分提交，避免特大提交；
- 提交说明正文清晰写明 **问题 / 功能**、**实现方案** 与 **验证命令及结果**。
