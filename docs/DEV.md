# SubIO v2 开发指南

本文档描述当前有效的架构边界和扩展方法。当前能力见 `docs/support_matrix.md`；历史实施过程不作为当前
架构入口，新增工作只依据本文、支持矩阵、公开资料和可复现测试。

## 1. 项目边界

SubIO v2 只转换两类内容：

1. 代理节点；
2. Mihomo、Stash、Surge 和 sing-box 官方定义的可独立分享规则集。

协议和字段实现必须基于当前工作区、本文、support matrix、官方资料和可复现测试独立完成；不得
对照、复制、cherry-pick 或反向推断其他分支的实现。缺少官方资料的平台只维持现有 serializer
与 contract 已证明的能力，不从其他平台的同名字段推导支持。

SubIO 不是完整配置文件中转器。策略组、DNS、MITM、脚本、通用 section、客户端运行状态
等内容，不应为了“无损转换”进入通用 IR 或 workflow。

有些平台把一个节点拆到多个位置，例如 Surge 的 `[Proxy]`、`[Keystore]`、
`[WireGuard <name>]` 和 `[Tailscale <name>]`。Parser 可以读取重建节点所需的附属内容，但只能
把被该节点实际引用的部分绑定为节点附件。附件必须随节点一起被过滤、改名、能力检查和
丢弃，不能拥有独立生命周期。

转换遵循三条契约：

- **同方言保真**：源和目标属于同一配置方言时，未知但安全的节点字段应尽量往返保留；
- **跨平台显式**：目标不能表达的语义必须产生结构化 issue，不能静默改写成近似语义；
- **危险输入失败关闭**：远程内容不能获得模板执行、本地程序执行或凭据引用权限。

## 2. 数据流

节点主线：

```text
Config
  -> Provider
  -> Parser
  -> Node IR
  -> provider-owned transforms (filter / rename / dialer relation)
  -> TargetValidationService.encode_node (semantic + target codec validation/encode)
  -> Target Emitter
  -> Artifact
  -> Uploader
```

规则集主线已经收口为唯一语义路径：

```text
Config / local snippet
  -> Mihomo / Stash / Surge / sing-box RuleSetInputCodec
  -> HeadlessRuleSet
  -> ParameterizedRuleSet (policy binding)
  -> target rule renderer -> Template / node Artifact
  -> Uploader
```

两条主线共享方言上下文、结构化 issue、模板和发布边界，但不共享 Node IR 与 RuleSet IR，
也不扩展为完整平台配置 AST。

`artifact.type = "sing-box"` 可使用 JSON Jinja 模板：模板组合节点 emitter 的 `outbounds`、
`endpoints` 片段和规则 renderer 生成的 sing-box client route-rule 数组，其他客户端配置由用户模板
维护。该能力不改变 provider 仅解析节点的边界，也不引入完整 sing-box 配置 IR。

主要目录：

| 路径 | 职责 |
|---|---|
| `src/subio_v2/core/` | 跨平台节点语义、共享设置、结构化结果和目标无关校验 |
| `src/subio_v2/infrastructure/` | Age、remote loader 和日志等低层外部副作用 |
| `src/subio_v2/adapters/` | 格式 catalog、target validation、checked emitter 和各格式 family adapter |
| `src/subio_v2/protocols/` | 逐协议 SPEC、公共语义校验、native 字段策略与独立语义注册表 |
| `src/subio_v2/adapters/clash_family/codecs/` | 逐协议 Clash-family 编解码、目标约束、Stash 字段合同与 codec 注册表 |
| `src/subio_v2/adapters/links/` | v2rayN/dae document adapter 与逐协议 link codec |
| `src/subio_v2/adapters/clash_family/` | Clash-family parser、emitter、共享字段和嵌套 transport/smux 辅助函数 |
| `src/subio_v2/adapters/surge/` | Surge document adapter、词法、codec 规格、安全门禁和节点附件 |
| `src/subio_v2/adapters/surge/codecs/` | Surge 逐协议解析、目标检查、编码与规格，显式注册 |
| `src/subio_v2/adapters/singbox/codecs/` | sing-box 逐协议实现、共享字段与两组 section 注册 |
| `src/subio_v2/adapters/catalog.py` | 格式名称、alias/deprecation、输入/输出 factory 和公共 target policy |
| `src/subio_v2/protocols/values.py` | 不带 target 语义的共享协议值域常量 |
| `src/subio_v2/adapters/target.py` | 从实际 target codec 派生支持并返回 checked encode result |
| `src/subio_v2/rules/` | 可分享规则集 grammar、输入 codec、不可变 output dialect、IR runtime 和 renderer |
| `src/subio_v2/workflow/` | typed config、provider/artifact 编排、模板和发布事务 |
| `vendor/meta-json-schema/` | Mihomo 字段参考；仅本地依赖，不提交 |

`adapters.catalog.get_parser()` 和 `adapters.catalog.get_emitter()` 每次返回新实例。Parser、Emitter、Uploader 的可变状态不得
跨 provider、artifact 或两次运行共享。

### 2.1 可执行目标契约

`FormatSpec.target_factory` 创建本次转换的 `TargetAdapter`；其 `codecs` 直接注册
`NodeTargetCodec`。一个绑定拥有目标协议的前置检查、协议表示检查、目标公共检查和编码函数。
前置 ERROR 会短路后续目标检查；这个顺序同时用于直接 `binding.check(node)` 和实际输出，
避免两条入口报告不同的认证或字段问题。目标无关的必需字段与组合语义仍先由 `ProtocolSpec` 校验。

`TargetValidationService` 只负责通用语义、绑定查找、来源边界、issue 上下文和 checked encode
编排，不按具体协议、Node 类型或字段名拼装平台能力，也不接受外部任意 encoder/check callback。
Emitter 消费绑定返回的编码结果，继续拥有文档组装、dialer 淘汰与节点附件冲突处理；同一节点
不会为验证而重复编码。Surge 每次输出的资源上下文显式传给所选绑定，不存入共享 codec。

| 目标 | 实际绑定与协议检查 owner | 既有规范依据与实现范围 |
|---|---|---|
| Mihomo / Clash / Stash | `adapters/clash_family/target.py` 与 `adapters/clash_family/codecs/` | Mihomo 快照 `tests/fixtures/mihomo/schema/README.md` 的 `88d5239`；Clash/Stash 按支持矩阵和现有合同 |
| Surge | `adapters/surge/target.py`、`SurgeCodecSpec` 与同目录协议检查/校验函数 | `tests/fixtures/surge/official/README.md`；VLESS 的版本范围见支持矩阵 |
| dae / v2rayN | `adapters/links/target.py` 与 `links/codecs/` 的逐协议 `LinkCodec` | 支持矩阵、现有分享链接 serializer/contract；不推断其他客户端同名字段 |
| sing-box | `adapters/singbox/target.py` 与 `adapters/singbox/codecs/` 的 outbound/endpoint codec | `tests/fixtures/singbox/` 的 v1.14.3 provenance；仅已实现字段组合 |

Surge 与分享链接不借用 Clash 目标检查。跨目标可复用的纯语义留在既有语义 owner，目标
TLS、transport、认证和来源可表示性留在相应绑定。协议本地为真实目标差异保留条件判断，
不以消除所有 `if` 为目标；禁止在通用服务重建平台×协议×字段条件链或另建能力表。
测试支持视图同样由 `get_target()` 的实际绑定派生。

这里区分三类信息：规范/fixture 是依据，绑定的 check/encode 是 SubIO 已实现范围，
同方言回放、跨方言 issue 与发布 gate 是转换策略。通过检查只证明满足当前实现契约，
不代表完整符合某平台的所有版本；Surge 的内部 `latest` 标签也不作这样的承诺。

`FormatSpec.representation_factory` 另行提供 `FormatRepresentation`：格式 owner 负责节点
序列化、legacy names、允许访问的模板片段和渲染后格式校验。`TemplateNodeSet` 与 artifact
编排只消费这些函数；安全摘要、选择器与公共 callable 仍由 workflow 构建，平台附件不进入
模板上下文。规则使用自己的 `RuleOutputDialect.render_ruleset()` 和目标值检查函数；
DAE 值检查、sing-box route-rule JSON 序列化均属于规则目标，不建立节点/规则通用配置 IR。

## 3. IR 与扩展字段

### 3.1 强类型语义

会被多个目标平台使用、参与校验或需要改名/过滤的字段，应进入 `BaseNode`、具体 `*Node`、
`TLSSettings`、`TransportSettings` 或 `SmuxSettings`。

字段名应描述协议语义，不应直接复用某个平台碰巧使用的名称。例如：

- 客户端 TLS 指纹和服务端证书 SHA-256 指纹是不同语义；
- MASQUE method/profile、传输和认证材料是不同维度；
- Tailscale 的 exit-node 选择策略与失败回退不是一个魔法字符串。

不能证明语义等价时，不要为了“支持转换”互相推导凭据、地址、默认值或协议变体。

### 3.2 同方言保真数据

- `BaseNode.source_context` 是节点及其未建模字段的唯一来源方言；
- `BaseNode.extra` 当前用于 Clash-family codec 未建模字段的同方言往返；
- `TransportSettings.extra` 保存 `ws-opts`、`grpc-opts` 等嵌套块中的未建模字段；
- `SourcePassthroughNode.raw` 只保存真正未知 YAML type 或 Surge External 的完整来源记录；
- `BaseNode.source_extensions[<dialect>]` 保存来源方言专属字段和节点附件。

Clash-family 输入先经过 `pre_descriptor_normalize()`，共享 codec 输出后再经过
`post_descriptor_emit()`。未知字段只有来源和目标 dialect 相同时才能合并；跨方言未消费字段必须
产生 `conversion.unconsumed-source-field`，不能依赖 target validation 日志后仍写入结果。

这些数据不是通用语义。Emitter 只能消费属于自己目标方言的扩展；跨方言未消费内容必须
产生 `conversion.unconsumed-source-field`，不能直接合并进目标配置。

`ParseResult` 只承载节点和解析问题，`EmissionResult` 只承载输出、成功节点、问题和有界的
`EmissionFragments`。不提供通用文档资源旁路。`EmissionResult.emitted_policy_names` 已删除；
成功生成的节点名称以 `supported_nodes` 为准，模板上下文由 workflow-owned
`TemplateContextBuilder` 统一构造，不读取 emitter 私有字典。

### 3.3 节点附件

Surge 节点附件定义在 `src/subio_v2/adapters/surge/resources.py`。约束如下：

1. Parser 的 Keystore/section catalog 只在一次输入解析期间存在；
2. 只复制当前节点实际引用的条目；
3. 未引用内容不进入 `ParseResult`；
4. Emitter 只从成功生成的最终节点收集附件；
5. 同键同值去重，同键异值只淘汰后出现的冲突节点；
6. issue、日志和 `repr` 不得包含私钥、密码、auth-key 或完整 section；
7. 通用 workflow 不得导入或合并 Surge 附件。

其他平台若出现同类需求，应复用“节点所有权”原则，而不是创建通用文档资源层。

### 3.4 方言上下文

节点和规则集使用同一个轻量 `DialectContext` 契约描述来源或目标方言。来源与目标分别传入上下文
实例，不创建 `RuleSetSourceContext`、`NodeDialectContext` 或平台专属 context 等平行类型。

- RuleSet input codec 负责最先定义并使用该契约；
- Node Parser/Emitter、现有规则 renderer 和 extension 消费检查随后接入同一契约；
- 通用 hook 只规定 normalizer、codec 和 emitter 的调用位置；
- Stash 等平台的具体字段映射只在对应 parser/emitter 方言模块实现；
- 新工作不得重新设计已经验收的 RuleSet codec 接口。

### 3.5 原生 SubIO 节点格式

`provider.type = "subio"` 只有一条原生输入路径：

```text
version = 2 + nodes
  -> serialization decoder
  -> SubioNodeCodec
  -> concrete Node IR
```

原生路径使用 `Protocol.value` 和 snake_case IR 字段，不调用 `parse_clash()`，也不接受单字段
Mihomo alias。`src/subio_v2/adapters/subio/schema.py` 是公开字段 allowlist 与确定性 JSON Schema 的
来源；`schemas/subio-node-v2.schema.json` 是提交仓库的机器可读快照。修改其中任一侧时必须运行
schema 生成命令，并由测试证明快照、协议注册表和 runtime 字段一致。

JSON Schema 只描述结构、允许字段、基础类型和 enum，不为组合校验建立复杂 conditional 生成器。
required、范围和协议组合以 `validate_node()` 及 `ProtocolSpec.validate()` 为准；用户文档必须明确这
两层职责，不能把 schema 单独描述为完整语义验证器。

公开格式只包含 concrete Node、公开 dataclass 嵌套设置和受限 mapping。Reality、ECH、Brutal、
AmneziaWG、Shadowsocks plugin、Snell obfs 与 header mapping 的 native key/type 契约集中在
`adapters/subio/schema.py`；codec 负责把 snake_case native key 归一化为现有 Node IR 的内部键。
`source_context`、`source_provider`、
`original_name`、`extra`、`source_extensions`、`transport.extra`、`SourcePassthroughNode` 和 Surge
External 固定排除。`SSH.keystore_id`、`TLSSettings.client_cert_ref` 和 Tailscale
`interactive_login` 依赖本机 Surge 资源或状态，也固定排除。不要为了原生输入再建立一套 protocol
codec；native codec 从 `ProtocolSpec` 取得 Node class，但不能借用 Clash 字段规格。

目标无关语义由 `src/subio_v2/core/validation.py` 调用逐协议 `ProtocolSpec` 校验，通用必需字段与组合规则
直接声明在协议本地，不从 Clash 字段规格推导。定义注册与 Clash codec 注册独立；Naive、OpenConnect、
ShadowTLS 只注册定义，不提供占位 Clash codec。`TargetValidationService.encode_node()` 随后调用实际
target codec 完成支持、约束检查和编码。含 `users` 的原生节点按每个声明用户应用 override 后校验，允许凭据只存在于用户级；
native override 字段由逐协议 `ProtocolSpec.user_override_fields` 明确列出，并且必须仍是 Node
模型与通用 clone 机制支持的字段，不能再依靠全局字段名交集推断。新协议或字段进入 Node IR 时，
必须明确选择加入 terminal native policy 或排除，并更新 schema、用户文档和注册表不变量测试。

原生格式目前只有输入 codec，不增加 `artifact.type = "subio"`。版本兼容规则和公开字段说明见
`docs/subio_node_format.md`。

## 4. Clash / Mihomo

### 4.1 平台命名边界

公开配置和内部注册表使用以下固定契约：

| 名称 | 状态 | 语义 |
|---|---|---|
| `mihomo` | 规范名称 | 现代 Mihomo YAML |
| `clash-meta` | 兼容别名 | 与 `mihomo` 完全相同，配置级提示替换为规范名称 |
| `clash` | 已废弃但仍支持 | 原版 Clash YAML，保持独立 codec 和规则范围 |

所有 parser、emitter 和规则 renderer 的公开入口必须先通过
`src/subio_v2/adapters/catalog.py` 规范化。内部 codec registry、`DialectContext` 和结构化
issue 只使用 `mihomo` 规范名称；不得在 target constraints、规则输出表或业务代码中
新增独立 `clash-meta` authority，也不得增加散落的 `platform == "clash-meta"` 分支。

`clash` 不得规范化为 `mihomo`。废弃状态只影响配置级提示和文档推荐，不得放宽原版 Clash 的
协议、transport、cipher、feature 或规则能力。`ClashParser`、`ClashEmitter` 和
`src/subio_v2/adapters/clash_family/` 是 Clash-family 共享实现名，不因公开平台命名而机械搬迁；模板文件名、
artifact 文件名和上传文件名中的 `clash` 也不自动改写。

`clash-meta` 不是废弃平台，也不改变转换结果；Workflow 只在 provider/artifact 配置级各提示
一次改用 `mihomo`。Parser、Emitter、target codec 和逐节点转换不得重复提示。

### 4.2 Schema 基线

Clash/Mihomo 改动以 `vendor/meta-json-schema` 为字段参考。已归档项目计划的可复现审查基线是
`88d5239`；开始新的 schema 对齐工作时应先更新到当时最新版本，记录新 commit，并同步离线快照。
代理类型入口：

```text
vendor/meta-json-schema/src/modules/config/proxies.json
```

协议字段：

```text
vendor/meta-json-schema/src/modules/adapter/outbound/<protocol>.json
```

审查基线 `88d5239` 的 `proxies.json` 包含 26 个已知 type。不要维护脱离 commit 的手写数量；
数量和字段应由带来源 commit 的 schema fixture 与注册表不变量生成或核对。

复现该审查基线：

```bash
git clone https://github.com/dongchengjie/meta-json-schema.git vendor/meta-json-schema
git -C vendor/meta-json-schema checkout --detach 88d5239
```

需要核对更新时再 fetch 最新提交，并在审计记录与 fixture 中显式记录新 hash。`vendor/` 不进入
主仓库提交。

### 4.3 Clash codec 注册表

`ClashParser` 和 `ClashEmitter` 通过 `src/subio_v2/adapters/clash_family/codecs/` 分发。
各协议模块引用 `protocols/<protocol>.py` 中唯一的公共 `SPEC`；语义注册表不导入 adapter。
Clash codec 的基类、字段规格和方言合同也由该 family 维护：

- 强类型协议继承 `StructuredClashProtocolCodec`；
- `ClashFieldSpec` 同时驱动 consumed keys、parse 和 emit；
- 通用语义由协议本地 `SPEC.required_fields` 和 validator 定义；平台表示差异使用 codec hook 或 `check()`，
  不要在 document Parser/Emitter 重建协议分支；
- 固定 schema 中的全部已知 type 都使用结构化 codec，即使当前只有 Mihomo 能输出；
- 未来未知 type 不进入 codec 注册表，由 Parser 创建 `SourcePassthroughNode`，且只能回到
  `source_context` 所记录的规范来源平台。

`consumed_keys` 只能包含已经写入 IR、并能从同一规格重新生成的字段。未强类型化字段应留给
`extra`，否则会出现“解析时消费、生成时丢失”。

目标支持由实际 target codec 派生；不建立独立 capability snapshot 或手写平台协议集合。目标特定的组合条件
与对应 target codec 共置，编码和诊断通过同一 checked encode result 返回。

未知 transport 和非 active transport option block 必须完整保留，不能降级为 TCP，也不能
因为提取了一个子字段而删除整个嵌套配置。

### 4.4 新增或完善协议

1. 从官方文档建立字段矩阵；没有官方资料的平台只维持现有 serializer/contract 已证明的能力；
2. 判断字段属于跨平台语义、来源 preservation 还是平台附件；
3. 在 semantic Node/共享 value object 增加字段，并在 `protocols/<protocol>.py` 的唯一 `ProtocolSpec`
   明确 terminal native public/excluded 与 user override 决策；新增协议定义时加入
   `protocols/__init__.py` 的显式语义注册，公共协议模块不得导入 adapter；
4. 更新实际支持该字段的 Clash/Surge/Link/sing-box target codec；目标支持由实际 codec 派生，不新增全局
   target protocol set；
5. 为字段增加 parse/emit、值域/组合、same-dialect preservation 和 cross-target issue tests；
6. 若终态 native contract 公开该字段，重新生成 v2 schema 并更新 `docs/subio_node_format.md`；
7. 先跑 example、targeted/contract tests，再跑全量测试。

官方 schema 已定义且影响运行的稳定语义应进入具体 Node，即使当前只有一个目标平台支持；目标不支持
时由 target codec 产生精确 issue。纯序列化信息和真正未知的新字段留在同方言 `extra`，不要把所有
schema 元数据机械复制进 IR。

sing-box 的实现位于 `adapters/singbox/codecs/<protocol>.py`：协议的 parse/check/emit、常量和 `CODEC`
在同一个模块；公共字段处理在 `_fields.py`，既有 outbound/endpoint 两类契约在 `_base.py`。
`codecs/__init__.py` 显式维护两组 codec 并派生 protocol/type 索引，`target.py` 绑定对应 section。
新增实现时明确加入 outbound 或 endpoint；共享函数不得从另一个具体协议模块借用。
文档 parser/emitter 继续负责 section 组装、endpoint detour 及失败节点淘汰。

## 5. Surge

### 5.1 语法与 codec

Surge 代理行不能使用普通 `split(",")`。值可以包含逗号、等号、引号和重复参数。
`src/subio_v2/adapters/surge/syntax.py` 负责 tokenizer/serializer，
`src/subio_v2/adapters/surge/codecs/<protocol>.py` 集中维护该协议的解析、检查、编码、typed precheck
和 `SurgeCodecSpec`，包含 keyword、参数集合、UDP 行为和 target constraints。
`codecs/__init__.py` 只显式汇总这些规格并派生查询索引；基类与共享编解码 helper 分别在
`codecs/_base.py` 和 `codecs/_shared.py`。参数语法安全和目标公共校验仍由 `validation.py` 维护。

新增或修改 Surge 协议时：

1. 在 `adapters/surge/codecs/<protocol>.py` 更新该协议实现及对应 `SurgeCodecSpec`；
2. 在同模块的 `CODECS` 中绑定 callable；新增协议模块时加入 `codecs/__init__.py` 的显式汇总；
3. 更新官方离线 fixture 和 codec invariant；不要把 Surge constraints 放回 Clash protocol codec；
4. 运行 `tests/test_subio_v2_surge_codec_invariants.py`。

Codec registry 是实际 parser/emitter/target 支持入口，不允许再建立平行 handler map；协议特殊资源仍由
document adapter 按节点附件所有权处理。External 的来源授权和透传仍属于 document adapter，
不进入 codec registry。

分享链接位于 `src/subio_v2/adapters/links/codecs/`。每种协议拥有独立 `LinkCodec`；支持输入的 codec 同时声明
scheme parser、dae/v2rayN 输出能力和 target constraints，均由 codec target registration 派生。不要在 document parser、
dae emitter 或 v2rayN emitter 中新增 scheme/protocol 分支。

### 5.2 UDP 与跨平台协议

UDP 参数必须按协议定义生成，不能仅依据 `BaseNode.udp` 统一输出。HTTP/HTTPS 不支持
`udp-relay`；HTTP/2 CONNECT、SOCKS5、Shadowsocks 和 External 等协议按各自文档处理；
Snell 等协议的 UDP 能力可能由版本派生。

Tailscale、MASQUE 和 Trust Tunnel 是跨平台协议，应使用强类型节点。相同协议名称不代表
两端支持相同 method/profile：

- Tailscale 需要区分登录方式、exit-node 选择和平台运行状态；
- MASQUE 需要区分 forward proxy、CONNECT-IP、`h3-l4proxy`、H2/H3 传输和认证模型；
- Trust Tunnel 的公共认证/TLS 可映射，平台扩展按 target codec 诊断。

External Proxy Program 的本地 `file` provider 默认允许 Surge -> Surge 同平台透传；远程 URL
provider 默认忽略，只有显式设置 `allow_unsafe_external = true` 才允许同平台透传并记录高可见度
安全 WARNING。该开关只对远程 Surge provider 有意义，External 跨平台始终 WARNING 后跳过。
直接调用 Parser 时，`source_kind = "unknown"` 按不可信输入处理，只有显式 `local` 使用本地语义。

catalog 将来源权限传给 Clash-family、SubIO v2、sing-box 和 Surge parser。远程或未知来源的
TLS 证书、TLS/SSH 私钥必须是明确的内联 PEM 材料；模糊字符串和本地文件引用返回解析 ERROR。
检查包括同一节点的用户覆盖和 Surge Keystore 解码值。WireGuard/MASQUE 协议密钥不按文件引用处理。
Surge `interactive-login=true` 仅允许本地来源；远程 Tailscale 必须携带认证材料。

## 6. Stash

Stash 属于 Clash-family，但不是 Mihomo 字段的无差别子集。它需要独立方言上下文：

- `get_parser("stash")` 提供 Stash parser，调用方不应把 Stash 输入当作普通 Clash；
- 输入归一化必须发生在 codec 前，并记录原始方言；
- Emitter 只生成 Stash 官方字段和值域；
- Mihomo `extra` 不得直接泄漏到 Stash；
- Stash 专属未知字段只在 Stash -> Stash 往返时保留；
- 协议名相同但字段、枚举大小写或认证模型不同的情况必须显式适配。

Stash 当前开放 20 种协议。具体输入、目标协议和跨平台限制见 `docs/support_matrix.md`。

## 7. Rules 与 Workflow

### 7.1 可分享规则集

以下是当前已经实施并由测试固定的规则集契约。旧宽松 parser、URL/扩展名嗅探、policy 猜测和
脚本处理路径均不属于兼容 API。

SubIO 只解析 Mihomo、Stash、Surge 和 sing-box 官方定义的可独立分享规则集，不解析完整配置中的
`rules`、`[Rule]`、script provider 或其他外部依赖资源。

统一术语如下：

- `RuleSetInputCodec`：按来源方言、format 和 behavior 解析输入；
- `HeadlessRuleSet`：不带 policy 的有序规则语义；
- `ParameterizedRuleSet`：在规则语义外增加参数声明和逐条 policy binding；
- rule renderer：为现有目标配置模板生成带 policy 的规则片段；
- sing-box route-rule renderer：把规则集 callable 编码为完整客户端模板中的 route-rule JSON 数组。

远程 `[[ruleset]]` 通过 `type = "mihomo" | "stash" | "surge" | "sing-box"` 声明输入方言；未声明 `type`
时精确定义为 `mihomo + classical + text`。显式声明方言时使用对应 codec，不根据 URL、文件名
或解析失败结果切换方言。不得保留 legacy parser、宽松 fallback 或根据逗号位置猜 policy。

Mihomo 和 Stash 的 YAML/text 支持 `domain`、`ipcidr`、`classical`；MRS 当前只支持 `domain`、
`ipcidr`。远程加载必须保留原始 bytes，由 codec 选择文本解码或 MRS 解码；运行时不得依赖外部
Mihomo CLI 或系统 `zstd`。MRS 使用进程内 `zstandard` 和带输入/解压上限的 data-only decoder，
校验内嵌 behavior、长度、trie/range 结构和尾部数据。Surge 输入只覆盖外部 Rule Set、Domain Set
和已抽取的 inline Ruleset 内容。sing-box 输入只接受 `classical + source`，解析官方 Source JSON
v1-v5；它不是完整 sing-box 客户端配置输入。

本地 snippet 是参数化的 Mihomo classical 规则集：第一行声明参数，后续规则不写 policy 时绑定
第一个参数，`{{ name }}` 只能引用已声明参数，`DIRECT` 等值是固定 policy。移除 binding 后，
规则本身必须通过同一 Mihomo classical grammar，不能把 snippet 当作任意文本或通用 Jinja 源码。

远程 matcher、policy、comment 中的模板表达式一律作为普通数据。Stash 或 Surge 规则集中出现的
`SCRIPT,name` 只代表完整配置中的外部依赖，必须产生结构化 unsupported issue；不得下载、保存、
执行或转换脚本。

规则 IR 使用 `Predicate` 和 `LogicalExpression` 表示三平台自包含规则。来源方言只在 matcher 或
option 语义确实不同处参与 lowering，例如 `MATCH`/`FINAL`、`DST-PORT`/`DEST-PORT`、
`NETWORK`/`PROTOCOL`、`SRC-IP-CIDR`/`SRC-IP`，以及 Stash/Surge `PROCESS-NAME` 的文件名、
通配符、完整路径和 app bundle 前缀模式。Stash `no-track` 只输出回 Stash；Surge
`extended-matching`、notification 和 capture 参数只输出到 Surge。无法证明等价时生成稳定 issue，
不得因 rule type 字符串相同而直接透传成不同语义。

sing-box Source JSON 只作为规则集输入，不发布为独立 Source 或 SRS artifact。完整客户端 JSON 模板中的
规则集 callable 输出 route-rule 对象数组，并将 policy 参数解析为 outbound tag；只输出能够精确表示的
matcher 和 option。不支持的顶层或嵌套规则产生结构化 issue，并在 staging 前由现有 artifact gate 阻止。
Source 输入使用 Go/RE2 兼容语法校验器，不调用 Go 引擎编译；不支持的表达式会产生规则诊断。

“输出保持兼容”只表示现有目标平台、模板 callable、policy 参数、artifact 文件组织和文本格式
不新增另一套 API；已经确认会生成错误字段或静默丢失语义的行为必须修正，不能用 golden 固化。

### 7.2 Workflow

运行期责任边界如下：

- `ConfigLoader` 读取 TOML/YAML/JSON/JSON5，`ConfigValidator` 在构造 runtime config 前完成语义验证；
- `RunConfig` 暴露 typed `ProviderConfig`、`ArtifactConfig`、`UploaderConfig` records；
- `ProviderLoaderService` 负责 provider IO、remote dedup、Age/UTF-8、parser 和 `workflow.transforms`；
- `SelectorEngine` 是 Artifact 选择和模板节点查询的唯一选择语义权威；命名 Selector 只访问安全节点摘要，
  不执行用户代码，也不暴露凭据或原始 source extension；
- `ArtifactGenerationService` 负责 emitter、用户覆盖、filter、Selector、issue policy、template/ruleset、Age，并只返回
  `ArtifactDraft` 与 `ArtifactUploadRequest`；不直接访问 uploader 或本地文件；
- `TemplateContextBuilder` 负责统一提供 `nodes.render()`、`nodes.names()`、`nodes.count()` 和 `nodes.exists()`，
  旧 `proxies`、`proxies_names`、`subscription` 和 `filter.*` 仅作为兼容模板入口；
- `WorkflowEngine.prepare()` 负责完整加载、解析、选择、目标检查和模板渲染，但不写文件、不上传；
  `subio check` 和 `subio inspect` 只消费该准备结果，`convert` 才进入现有本地写入和 Gist 队列；
- `RunRemoteLoader` 在一次 run 内复用 HTTP Session，并以 `max_bytes` 限制响应大小；跨 run 磁盘缓存默认关闭，
  显式开启后使用用户私有目录、hash 文件名和 `0600` 文件权限，默认不使用 stale 内容；
- Provider 的 ETag、Last-Modified、响应长度和 Subscription-Userinfo 形成结构化 inspect/report 元数据；
  serve 仅将所引用远程 provider 的有效数值用量汇总为成功 GET/HEAD 的规范响应头，与 artifact 候选同生共灭。
  元数据不进入模板，不转发原始响应或下游请求信息；
- `dist/.subio-manifest.json` 只有在显式使用 `--write-manifest` 或 `--clean-dist` 时才生成；清理只针对上一份
  Manifest 记录的受管文件，默认不删除旧文件或手工文件。
- `ArtifactPublisher` 负责本地文件发布事务；
- `WorkflowEngine` 是薄 run service，只规定 ruleset/provider/artifact/publish/upload 的顺序和失败边界；
  artifact builder 返回 typed draft/result，所有 issue 在单一 artifact gate 决策后才进入 staging，
  完整生成成功后才由入口统一校验并入队 upload request。

application service 只通过 `adapters.catalog.get_parser()`、`adapters.catalog.get_emitter()` 和窄结果类型访问 adapter，不导入具体
Surge/Clash/link 实现。一次 run 的 loader、parser、emitter 和 uploader 状态不得泄漏到下一次运行。

Provider 结果只保留改名后、过滤前的已知节点名称，供 artifact 在 provider/user/global filter/selector
之后检查内部 dialer 引用；该集合不进入模板或 manifest。选择阶段删除已知上游会在 preflight 失败，
与是否启用 selector 无关。Emitter 在实际编码后级联移除依赖失败上游的节点及其附件，并产生 ERROR；
即使允许转换错误也不输出已确认悬空的节点。同名成功节点仍可提供上游。
未知名称留给模板定义，特别是 Surge 静态策略组；不解析完整配置或新增通用循环检查。
dae 完整链和 sing-box endpoint 必须引用成功 outbound 的既有约束仍生效。
`match_original_name` 在节点尚未改名时使用当前名称。

`ProviderLoaderService.load()` 与 `prepare()` 共用单 provider 获取/解码/解析实现。`load()` 每次重新读取
本地文件，远程去重由本轮 `RunRemoteLoader` 持有；`prepare()` 在同一 service 实例内复用本地 bytes，
每轮准备必须创建新实例。准备结果不持有 loader；warm 请求只对私有快照执行 bind。
`rename_nodes` 和 `set_dialer_proxy` 就地修改 parser/binder 本轮私有节点，`filter_nodes` 只选择节点。
Artifact 把传入 provider 节点视为只读，用户 override 使用独立 clone；`PreparedProvider.bind()` 每次返回
独立可变状态。这里不承诺节点不可变或变换是纯函数。

模板使用严格未定义变量；provider、parse、artifact 和 upload 的必需步骤失败时，CLI 返回非零并
阻止部分发布。

Artifact 应先全部生成成功，再开始发布。每个本地文件使用原子替换，但多文件整批不保证原子，
远程上传也不属于同一个全局事务。日志、异常、命令参数和 Git 配置不得泄露订阅正文、token、
age key、密码或私钥。

`allow_conversion_errors = true` 会放行全部 conversion error，只适合已审阅的调试配置。
新增 issue 时应使用稳定 code，为后续按 code allowlist 做准备。

`convert --param NAME=VALUE` 可重复，按第一个 `=` 分割并保留字面值，不做 URL 解码。
入口先用现有 normalizer 检查全部输入，即使没有 artifact 也不能跳过名称、重复或限额校验；
`WorkflowEngine` 的显式 `parameter_pairs` 上下文（包括空 tuple）再由 artifact owner 独立应用声明和默认值。
普通源沿用 run loader；参数化源每次运行准备一次未绑定文档，每个输出私有绑定，随后进入原有生成链。
相同不可变参数 mapping 进入 provider 和最终模板。参数化源的哈希、实际解析/选择计数属于输出摘要和
manifest 的 `parameterized_providers`，不写入全局普通 provider 计数，不保存参数或 issue message。
convert 在原有流程位置即时打印进度、warning、逐项问题和异常原因，不在末尾收集或重新分类错误。
日志出口按已知字面值遮蔽 CLI 参数、声明默认值、上传 token 和 Age 私钥，包括 repr/JSON 转义形式；
日志不是任意变换内容的凭据识别器，模板和扩展仍不得主动打印凭据或正文。
配置语法错误保留可安全显示的原因和行列号。argparse 报告缺少的参数或无法识别的选项；
`convert`、`links` 和 `age` 遮蔽多余的参数值及已识别的敏感值。命令参数仍可能被 shell 历史和进程列表记录，
产物和配置的上传内容按设计包含绑定值。

### 7.3 GET/HEAD 参数化渲染

可选 `server` extra 的 `server.py` 仅由 `serve` 入口惰性导入，Starlette/Uvicorn 负责 HTTP 传输。
默认绑定 `127.0.0.1`，`--host` 可指定其他网卡、`0.0.0.0` 或 IPv6 地址。
`GET /subscription/<file_name>` 和同路径 HEAD 按已配置输出文件名精确匹配，无需路由声明；
请求参数默认按字符串处理，`artifact.params` 可选地补充类型、默认值和约束；
`workflow.parameters` 统一检查参数名、重复值、类型、默认值和请求限额。
启动时从同一已验证配置快照构建文件名索引，批量用户按已有命名规则展开并在请求中固定用户；
`SUBIO_RENDER_TOKEN` 独立于配置参数，原始解码/大小检查后、
路由查询和渲染前认证，不进入工作流或模板。运行说明与精确限制见 `docs/get_rendering.md`。

成功响应以 `text/plain; charset=utf-8` 和 `Content-Disposition: inline` 显示产物原文，
包括 Age 文本密文；安全 ASCII `filename` 与 UTF-8 百分号编码的 `filename*` 携带匹配的
配置输出文件名，供客户端提取订阅名称。保留 nosniff、no-store 和 no-referrer；错误体仍为固定 JSON。

```text
ASGI startup / sequential refresh worker
    -> prepare_resources -> providers + rulesets/snippets + finite template bundle
    -> publish complete per-artifact in-memory snapshots

GET/HEAD -> raw decode/limits -> URL token authentication -> route parameter validation
    -> capture one available, unexpired artifact snapshot -> render worker
    -> bind/clone -> ArtifactGenerationService -> validation/emission/template/Age
    -> HTTP response (HEAD suppresses body, retaining representation headers)
```

`workflow.rendering.prepare_resources()` 只加载已配置 artifact 引用的 providers，并保留全部已配置
rulesets 及本地 snippets 的共享依赖。静态 provider 在准备时完成读取/下载、Age/UTF-8 解码、解析和
provider transforms；请求只克隆节点等可变状态。规则集和 snippets 在准备时解析，使用不可变模型，
每次请求创建自己的 callable 和 issue collector。每轮独占并最终关闭一个 `RunRemoteLoader`/Session，
成功快照不保留 loader、参数、目标编码结果或发布能力。

每个 `PreparedArtifact` 在构造时从自己的 providers 计算一次不可变 `subscription_user_info`，以
精确 URL 和有效显式 User-Agent 去重（空值等价于未设置），不按正文哈希或推测的账号归并。
只有完整的 upload/download/total 才参与流量求和；total=0 表示不限量，汇总溢出则省略流量三字段。
expire 独立取最早正数（含已过期值），没有正数时才保留显式零。新候选无元数据会移除旧用量，失败刷新
及过期沿用整个快照的已有规则，不另建 TTL。HTTP 仅按固定字段顺序输出规范整数；字段、单位和已知信息
覆盖范围见 `docs/get_rendering.md`。

本地 `parameterized = true` provider 仅允许 Mihomo/Clash YAML 与 native SubIO v2。准备时由 adapter
原有 decoder 解码并私有保存未绑定文档；请求调用 `core.parameters.bind_document_parameters()`，
再进入同一 node codec 和 provider transforms。
共享 binder 只复制文档和替换节点子树标量，保留静态形状/键，独立展开非循环 YAML alias，拒绝循环
及 tuple-bearing `!!pairs` / `!!omap`。Native schema 继续描述替换后的正常 v2 对象，不增加模板语法类型。

`PreparedArtifact.render()` 为一个固定文件名/user 创建请求专属 typed mapping、节点、options、
parser/emitter 和 Jinja 状态，复用现有 `ArtifactGenerationService`。每次请求只持有一个完整版本；
刷新不会混合该请求的节点、规则和模板。正常 warm GET 不读取 provider/snippet/template 文件、下载源、
解密/解码源序列化或解析静态 provider/规则集，不经过 `WorkflowEngine`。
provider 和最终模板直接引用缺失参数时抛出 `MissingParameterError`，HTTP 沿异常原因链返回固定 400，
不回显键或值。最终 Jinja 的 `params` 缺失键在过滤器执行前失败；未使用的类型声明无需请求值。
HEAD 经过相同检查、完整渲染和名额限制，warm 路径同样没有源 I/O；只在 Response 构造后清空实际发送
正文（含错误），保留本次 GET 表示的 Content-Length。Age 的随机填充可能使独立请求的密文长度不同。
最终 Jinja 始终获得单一不可变 `params` 命名空间；convert 使用 CLI 值和 artifact 默认值，无声明和输入时为空。
模板仍是可信代码，任意值须由 `tojson`、`to_yaml`
或目标 serializer 写入合适上下文。该路径禁止发布、上传、manifest 和请求报告/结果缓存，
所有 artifact 类型沿用静态生成的转换策略，包括全局或 artifact 级 `allow_conversion_errors`、
`allow_empty`、用户选择、preflight 和模板检查。默认 conversion ERROR 阻断响应；显式允许时，
返回剩余可生成内容并以安全 WARNING 记录错误码/计数。被 parser、codec 或规则 renderer 拒绝的
节点/规则不会因该选项而直接输出。请求参数不能改变这些配置策略；鉴权、参数输入和结构检查仍然执行。

模板准备沿用 `template/` 目录优先、否则配置目录的选择。`PreparedTemplates` 捕获现有
`FileSystemLoader.list_templates()` 枚举的有限名称及显式配置的根模板，预编译根模板；请求的 loader
只访问内存，helper 可在请求时从已捕获文本编译。枚举不递归目录 symlink；只经此类目录可达且未配置
为根模板的 helper 在 serve 中不可用，须放入可枚举目录。显式根模板仍沿用原 loader 的解析权限。
`include`/`extends`/`import`、fallback 列表和 `ignore missing` 在此命名空间内沿用 Jinja 运行语义。
不存在的名称是 `TemplateNotFound`；发现但无法读取/解码的名称保留安全失败标记，访问时为模板错误，
不能由 `ignore missing` 吞掉。坏的未使用 helper 不阻断其他 artifact，坏的根模板只阻断依赖它的候选；
helper 缺失、不可读或编译错误在实际访问时返回固定 500。根模板准备成功不保证所有条件分支都能渲染。

配置、路由和 token 仍只在启动时读取。ASGI lifespan 在独立的单线程 refresh executor 完成首次准备，
至少一个输出准备成功即可启动；未就绪路由返回固定 503，全部未就绪则以安全且可操作的提示启动失败。
刷新私下构造候选，按 artifact 原子替换完整快照；批量 user 输出共享所属 artifact 的候选。
独立 provider 或根模板故障只影响依赖它的 artifact，全部配置 rulesets 仍是共享依赖。

`--refresh-interval` 默认 300 秒，`--max-snapshot-age` 默认 900 秒，均为正整数且后者不得小于前者。
单一循环每次准备完成后才等待 interval，不重叠、不积压。年龄使用 monotonic 时间，从该 artifact
最近一次成功准备的轮次开始时计量，慢 I/O 也计入年龄；失败不延长旧版本的期限。
新请求在年龄达到 max age 时返回固定 `503 snapshot_expired`，尚无快照返回 `503 not_ready`，
四个渲染名额占满才返回 `503 busy`；这些错误码仅在鉴权成功后返回。已有请求可完成；成功刷新后自动恢复。
解析返回 `ParseResult`（包括 ERROR 或无节点的 `fatal_result`）属于成功获取，发布新内容及原有 issues
并更新年龄，随后由既有 artifact 策略决定是否拒绝，默认返回 422；不得因新内容无效而继续提供旧的正常输出。
显式允许转换错误时可返回剩余结果；后续获取失败不更新年龄，过期转为 503。空正文、获取/解密/UTF-8/
序列化解码等异常不发布。参数化源的节点解析/issue gate 仍在请求绑定后执行。

serve 只使用内存资源快照和每轮内存去重，显式关闭远程磁盘缓存与 stale fallback，避免以旧缓存
重新计龄；`remote.cache` 仍只控制静态 CLI 的原有磁盘缓存策略，不删除已有缓存。
本地源、snippet、模板变化在下次成功刷新后可见；配置或 token 变化须重启。本地多文件读取不是文件系统
事务；旧版本在已有请求结束前仍可留在内存，包括其源凭据。

`convert` 支持本地参数化源；无参数选项也建立 artifact 上下文，使用各自默认值。
`check/inspect` 不接受参数选项，在加载 provider/ruleset 前拒绝参数化源，即使 artifact 声明了默认值。
普通源的最终模板也可以使用所属 artifact 的参数默认值，引用缺失值在发布前失败。
参数声明只包含 `type/default/choices/min/max`，字符串统一允许空值。远程输入和其他输入族不能启用替换。

专用服务生命周期静默 workflow 日志并关闭框架访问日志；独立 Logger 实例输出带 UTC 时间的生命周期、
准备/刷新、请求状态与耗时和安全诊断。`--log-level` 默认 info，debug 增加逐项准备和已鉴权 artifact
名称，warning/error 可减少输出。日志只输出配置名称、固定错误码、异常类型、数字状态、有限的安全原因和解析行列，
不输出请求 URL/参数、token、源文件路径、节点/规则正文或原始异常消息。Logger 的级别在 serve 结束后恢复；服务
日志不会启用原 workflow/第三方的详细日志。Uvicorn startup 完成实际 socket 绑定后才报告可请求的
监听地址，不将资源准备完成误报为端口监听成功。独立的一个刷新 worker 不占用四个同步渲染
worker；渲染名额直到工作实际结束才释放，包括断连后的任务。关闭时停止调度和接收渲染，等待实际刷新
及渲染线程结束，没有硬性关闭期限，也不提供可信模板的严格 wall-time 或全局传输内存上限。
`RunRemoteLoader` 保留 Requests Session，从关闭自动解码的 raw 流有界读取，按 `max_bytes` 限制解码输出。
支持 identity、gzip、deflate 和 zstd；其他编码及编码链拒绝。gzip/deflate 每次解码输出有预算，deflate
首次格式探测最多保留 64 KiB 后安全拒绝；zstd 解码窗口上限为 8 MiB，并检查各帧完整性。
重定向中间正文在 Requests 自动消费前关闭；状态重试先关闭正文，与连接重试共享 Retry 总预算和退避历史。
这些是单资源读取/解码边界，不是整个服务、模板执行或所有并发请求的全局内存上限。

磁盘缓存使用版本化的单 JSON 记录，将 Base64 正文和元数据一次原子替换；读取有记录和解码大小上限。
旧 `.bin` + `.json` 双文件缓存、损坏或超限记录均视为未命中，不迁移或自动删除。首次使用需重新获取；
离线时旧格式不能作为 stale 数据。新格式保留 TTL、ETag/304、stale-if-error 和私有权限，正文磁盘开销约增三分之一。
缓存落盘失败只报告安全 warning，不改变成功网络或 304 结果。

CLI 配置语法诊断报告类别、安全原因和可用行列；provider YAML 诊断报告类别和可用行列。两者都不回显原始源行。动态日志按字面文本显示，
不解释节点名等外部字符串中的 Rich markup。显式 null collection 和非法枚举类型按 ConfigError 拒绝。
`clean-dist` 以 manifest 原子发布为提交点：此前捕获的同步中断恢复旧文件，此后保留已提交的新状态并重抛中断。
不保证 SIGKILL、断电或多进程清理恢复；提交后可能留下私有临时备份。同一 Gist 的有效 clean 设置冲突时拒绝排队，
请求文件按 literal pathspec 强制暂存并验证跟踪状态。

## 8. 测试与提交

先运行示例：

```bash
uv run subio convert example/config.toml --dry-run
uv run subio convert example/config.singbox-nodes.toml --dry-run
```

再运行目标测试，例如 Clash：

```bash
uv run python -m pytest tests/test_subio_v2_parser_clash*.py -v
```

SubIO 原生节点格式：

```bash
uv run python -m pytest tests/test_subio_v2_parser_subio.py -v
uv run python -m subio_v2.adapters.subio.schema schemas/subio-node-v2.schema.json
```

Surge：

```bash
uv run python -m pytest tests/test_subio_v2_*surge*.py -v
```

最后运行全量测试：

```bash
uv run python -m pytest tests/
```

提交前至少检查：

```bash
git diff --check
git status --short
git -C vendor/meta-json-schema status --short
```

按能够独立解释、独立验证和方便 review 的边界及时提交，避免特大提交，不机械要求一阶段只有一个
提交。问题修复的提交正文写明“问题、方案、验证”；新功能的提交正文写明“功能、实现、验证”。
不要把 `vendor/`、生成的 `dist/` 或无关格式化混入提交。
