# XOps v2 配置架构收敛与原生复用设计规范（ADR-021）

> **关联架构文档**：[工程宪法（AGENTS.md）](../../AGENTS.md) · [XOps v2 全新架构定稿规范（RFC）](./v2-architecture-rfc.md) · [OpenSSH 兼容设计规范（ADR-019）](./v2-openssh-compat-design.md) · [全功能对等设计规范（ADR-020）](./v2-feature-parity-design.md) · [本规范配套分阶段实施计划](./v2-config-convergence-implementation-plan.md)  
> **核验基线**：统一 DNS 与解析层基线 `357e8fba`（`refactor/v2-architecture`，原锁 `core/v1.4.0`，2026-12-02）→ Phase 4 全仓闭环 `fa478bab`（2026-12-03）→ 完工锁版 `core/v1.5.0`  
> **文档状态**：**已实施完工（`core/v1.5.0` — v2.1，已锁定全部 4 项架构拍板决策，完成双路源码对抗评审校准 `R-B1..R-B8`/`R-M1..R-M6` 与 Phase 4 实施期跨层校准 `R-B9`/`R-B10`/`R-M7`）**

> [!IMPORTANT]
> **架构宪法与零退让安全底线**
> 本规范执行**彻底移除运行期 OpenSSH 动态节点解析（方案 B）**并原生吸收 5 大高价值配置改进，同时恪守既有工程宪法：
> 1. **0 新增三方依赖**：`core/go.mod` 与根 `go.mod` 不引入任何新外部库（CIDR 复用已白名单的纯数学 `net/netip.Prefix`）；
> 2. **0 `xopsvet` 安全与特权护栏放宽**：10 大分析器零放宽、零新增 `//nolint:`、零 `replace`；4 个容量预拆子包（`core/domain/inventory/invval`、`core/internal/mcpruntime/tools/internal/nodeops`、`internal/host/store/yamlcodec/internal/ymlval`、`internal/entry/cli/cmdasset/internal/assetprof`）均按 `vetutil/pkgclass.go` 原生归入既有架构层；
> 3. **安全边界净增强**：彻底删除 `cmd/xops/adapters_wire.go:156-166` 中的 MCP `-F` `OperatorReadFS` 侧门，构建独立 `InventoryService.ForMCPSandbox()`，并封堵 `AdHocRules` 叠加 CLI/DNS 覆写及 MCP `update_profile`/`apply_import(sync)` 的全部跨界投毒路径；
> 4. **保留全部高价值 OpenSSH 协议与 CLI 互操作**：线缆协议（`ControlMaster` / Unix `SCM_RIGHTS` 原生 mux、L3 TUN 4B AF 帧头、`ForwardAgent`、`IdentitiesOnly` + `-cert.pub`、`SSH_ASKPASS`、`-W`/`-L`/`-R`/`-D` 隧道、转义序列 `~.`/`~^Z`/`~#`/`~?`）、其余 **52 项** 选项代数、CLI 短参数肌肉记忆（不含运行期 `-F`）与 `xops ssh -G` 完整保留。

---

## 1. 架构背景与范式冲突裁决

### 1.1 根本范式冲突

运行期动态解析 `~/.ssh/config` 虚拟节点与 XOps v2 核心资产体系之间存在不可调和的底层范式冲突：

- **OpenSSH `ssh_config(5)` 是“开放世界（Open-World）的顺序重写规则引擎”**：主机集合无限、位置敏感（First-Wins）、支持两轮重算（Pass-1/Pass-2 `Canonicalize*` + `Match canonical/final`）与外部脚本条件（`Match exec`），天然不可枚举、无法挂载 CAS 版本锁与凭据引用计数；
- **XOps v2 `config.yaml` 是“封闭世界（Closed-World）的强类型关系资产图”**：三范式解耦（`Host`/`Identity`/`Node`）、外键完整性、Tarjan 跳板 DAG、Vault 凭据多位置引用计数安全 GC、`guardrail.node_overrides` 确定性风控、两步加密审批与 MCP 沙箱物理隔离。

在旧基线中强行将开放规则引擎焊入封闭资产图热路径，直接导致 **41 个生产包** 耦合动态解析符号，演化出 4 态 `NodeOrigin`、3 代 `OpenSSHConfigSource` 端口接口、Tier-4 裁剪矩阵、合成 `NodeID` 与 6 变体 `PolicySubjects` 补丁、MCP `-F` `OperatorReadFS` 侧门、N+1 重复读盘解析以及 CLI/TUI/MCP 资产视图割裂，同时因安全红线封禁 `Match exec` 仍无法达成 100% OpenSSH 等价。

### 1.2 战略收敛决策（方案 B + 吸收 5 大改进）

**彻底切割运行期 OpenSSH 规则解析范式**，将 OpenSSH 兼容精准收口于“**线缆协议互操作 + CLI 参数肌肉记忆 + 离线幂等导入/同步**”；同时把 OpenSSH 真正解决得最好的 5 类高频工程问题，以符合 XOps 声明式与 Fail-Closed 安全哲学的方式原生内化：

| 编号 | 改进主题 | 吸收的 OpenSSH 优势 | XOps v2 原生设计 |
| :---: | :--- | :--- | :--- |
| **C1** | 声明式复用模板 | 规则批量复用连接/跳板/认证参数 | `inventory.profiles`（有序去重列表 `profiles: []ProfileID`，上限 8，左高右低，Profile 间禁嵌套无环），纳入 `inventory.Graph` 统一 CAS/DAG/GC/门控管理 |
| **C2** | 临时主机自动路由 | 网段/域名通配符即插即用 | 顶层只读 `adhoc_rules`（纯数学 CIDR 最长前缀 + 标签边界域名最长后缀 → 命名 `Profile`），**仅 CLI 末跳 `OriginAdHoc` 生效**，托管节点 100% 免疫，MCP 物理禁用 |
| **C3** | 离线模块化与同步 | `Include conf.d/*.conf` 与外部生成生态 | `internal/host/openssh` 瘦身为纯离线内核；`OpenSSHImporter` 实现 `FileFormatImporter` 支撑 `--follow-includes`（仅 CLI）；实体携纯元数据 `SyncSource` 支撑幂等 `--sync [--prune]` |
| **C4** | 低摩擦建档 | 极简书写一台新主机 | `inventory.default_identity` + `Node.IdentityRef` 可选化（静态必解）+ `xops hosts quick-add` + TUI 简化表单 |
| **C5** | 统一 DNS 收敛 | 短主机名补全与分流 | 删除 5 项 `Canonicalize*` 与两轮回算，统一收敛至顶层 `dns:`（`servers` + `routes` + `search_domains`），拨号期多 IP 容错 + `hosts resolve` 只读诊断探针 |

### 1.3 已拍板用户决策清单（4/4 锁定）

1. **工作区基线**：先将原工作区未提交的统一 DNS / `resolver` 改动提交为独立基线 commit（`357e8fba`），再按 Phase 0–5 推进。
2. **`profiles` 形态**：节点采用有序去重切片 `profiles: []ProfileID`（最多 8 个、左高右低，Profile 间禁止嵌套继承，物理无环）。
3. **`adhoc_rules` 边界**：顶层只读配置；CIDR 仅匹配字面 IP、域名后缀仅匹配输入主机名（零隐式 DNS 反查）；MCP 下物理恒禁且不提供 `allow_mcp` 字段。
4. **`xops-migrate` 对旧版 `canonicalize_*` 处置**：在 `legacyschema` 标回 `SupportedInV2: false`，在 `optxform` 降级为非阻塞 `IncompatIgnoredField` 告警（提示迁移至 `dns.search_domains`），不阻断存量迁移。

---

## 2. 双路源码对抗评审与实施期校准记录（v2.1）

设计定稿前经两路独立源码对抗评审（安全不变量/循环依赖/`xopsvet` 视角 + DNS/离线同步/全仓边界用例视角），定位并闭环 **8 项 `[Blocker]`**（`R-B1..R-B8`）与 **6 项 `[Major]`**（`R-M1..R-M6`）；Phase 4 独立评审熔断后追加跨层契约与安全校准 **1 项 `[Blocker]`**（`R-B9`）与 **2 项 `[Major]`**（`R-B10`、`R-M7`），合计 17 项均严格遵循 §1.3 已锁定的 4 项用户决策：

| 编号 | 级别 | 源码实证隐患 | 最终定稿裁决 |
| :---: | :---: | :--- | :--- |
| **R-B1** | `Blocker` | `invval` 若放 `Profile` 而将 `IdentityID`/`Tag`/`PrivilegePolicy` 留父包会产生循环依赖；跨包直接访问未导出字段（`refs.go:416`, `import_bundle.go:120`, `inventory_codec.go:359`）违反 `failclosed/opaque.go:165-174`；`sumexhaust/sealed.go:51-71` 要求封闭和类型留原包。 | 将 `ids.go`、`privilege.go`（含 `//xops:canonicalhash` + `WriteCanonical`）、共享哨兵、叶子 Import 类型与新增 `Profile`/`SyncSource`/`AdHocRule`/`AdHocRuleSet` **整体落位 `core/domain/inventory/invval`**（不导入 `core/domain/dns`）；封闭和类型（`NodeOrigin`/`AuthMethod`/`ChallengeRule`）与 `Host`/`Identity`/`Node`/`Graph`/`ImportBundle` 留父包，通过 `invval_aliases.go` 零破坏别名重导出并替换父包 3 处内部字段访问；`//xops:opaque`/`failclosed`/`canonicalhash` 仅标原定义。 |
| **R-B2** | `Blocker` | 计划期对常规直连/代理目标执行 `LookupIP` 并冻结单 IP 至 `HopSpec.ResolvedEndpoint` 会：① 击穿 `ProxyJump`/`ProxyCommand` 内网域名（`dialer.go:173-188`）；② 绕过 `dialTCPViaDNSResolver`（`dialer.go:229-244`）破坏多 IP/双栈回退；③ 违反 `hop.go:193` 成对约束并与 `hostkey_cb.go`/`sshfp.go`、`INV-E2` 冲突。 | **计划期严禁对常规直连或代理目标做 `LookupIP` 冻结单 IP**：`ProbeDNSAddress`（`resolver/dns_bridge.go:46-94`）严格作为 `hosts resolve` 只读诊断探针；连接期由 `dialer.go:236` 经 `d.dnsResolver.LookupIP` 执行多 IP/双栈拨号与 `dns.search_domains` 展开；`OriginManaged` 端点与 HostKey 锚点恒不可变。 |
| **R-B3** | `Blocker` | `AdHocRule -> Profile` 注入的 Vault `IdentityRef`/`PrivilegePasswordRef` 若不走 `INV-E2`，`-o HostName=evil.com`、`-l`、`-p` 或 `--dns-server` 会盗取凭据；现存 `resolve_helpers.go:134` 在 `finalHost.Equal(boundEP.Host())` 早返回跳过了 `hasDNSOverride` 检查；`depth > 0` 中间跳亦可能误触 `AdHocRules`。 | ① 彻底删除 `AllowMCP` 字段；② `AdHocRules` 仅在 `depth == 0 && cliOpts.HostName().IsNone()` 生效；③ 命中带凭据/提权密码的 `Profile` 时构造 `credentialScopeBinding` 强制走 `resolveScopedHopAuth`，并将 `hasDNSOverride && boundEP.Host().IsDNS()` 提前至 `ManagedCredentialScopeMatches` 早返回之前；④ `AdHocRule -> Profile` 未设 `IdentityRef` 时**严禁**回落 `Graph.DefaultIdentity`；⑤ `t3Profile` 显式合成 `User` 与 `Proxy`。 |
| **R-B4** | `Blocker` | ① `DisallowAdHocRules` 零值为 fail-open；② `Engine.NewMCPServer` 共享 `e.inventory`（`automation_obs_mcp.go:195`）会向 MCP 泄露 `AdHocRules` 与持有 `OperatorReadFS` 的 `FileFormatImporter`；③ MCP `update_profile` 可投毒被顶层只读 `adhoc_rules` 引用的 `Profile` 危害人类 CLI；④ `UpdateIdentity`/`SetDefaultIdentity` 漏护间接继承节点。 | ① 反转为正向 fail-closed `AllowAdHocRules bool`；② 新增 `InventoryService.ForMCPSandbox()`（共享 `pendingMu`/`activePins`/`activeEnrollNodes`，锁定 `allowAdHocRules=false`、`adHocRules=empty`、剥离 `FileFormatImporter`）；③ `AdHocRules` 入 `invmutate.GuardInput`：`DeleteProfile` 拒删被引用 Profile，`strict_agent`/MCP 禁改被 `adhoc_rules` 引用的 Profile；④ `nodesReferencingIdentity` 改按 `EffectiveIdentityRef` 计算，`UpdateIdentity`/`UpdateProfile`/`SetDefaultIdentity` 全量执行 `CheckAffectedNodesMutationGuard`。 |
| **R-B5** | `Blocker` | `ImportGateParams`（`invmutate/params.go:206`）未绑定 `sync_mode`/`sync_source`/`follow_includes` 存在 `INV-E4` 审批重放漏洞；`execApplyImport`（`import.go:104, 149-171`）对 `Update`/`Prune` 绕过 `node_overrides` 与 `ActiveEnrollNodes`；且 `import.go:158` 写死 `report.AddCount == 0` 导致纯 `update`/`prune` 同步静默空跑。 | ① `ImportGateParams` 绑定 `sync_mode`/`sync_source`/`follow_includes`；② `execApplyImport` 对所有直接/间接 `Update`/`Prune` 节点跑 `CheckAffectedNodesMutationGuard`、对裁剪节点跑 `CheckDeleteNodeGuards`，MCP 禁 `sync_mode=prune` 与 `FilePath`；③ 修复 `import.go:158` 为 `AddCount == 0 && UpdateCount == 0 && PruneCount == 0`；④ 经 `ImportPlanOptions` 传入外部受保护引用（`GlobalProxy`/`ActiveEnrollNodes`/`AdHocRules`）。 |
| **R-B6** | `Blocker` | 全仓 9 处 `NewGraph` / 15 处 `NewNode` 重建点（含 `cmdasset/vault_enroll.go:154,263,281`、`credutil/graph.go`、`creddoctor/fix_exec.go:259`、`invmutate/rename.go:383`、`hosts_probe.go:168`、`challenge_enroll.go:140`、`tuiform/node_form_merge.go:42`）会静默擦除 `Profiles`/`DefaultIdentity`/`SyncSource`；`rename-node` 漏改 `Profile.Proxy`；`pruneOrphans`（`sync_ids.go:332`）和 `tuiform.detectSharedRefs`（`node_form_merge.go:217`）漏查 `Profiles`/`DefaultIdentity` 误删在用 Identity；`resolver/exclude.go:172` 导致 `--exclude user@host` 对继承身份节点失效。 | 全部重建点纳入强制改造清单 + 专项防擦除回归测试；`invmutate.MutationOutcome` 扩展 `Profiles`/`DefaultIdentity`；`ApplyBatchNodeRename`/`ApplyUpdateNodeWithAliasCascade`/`FindNodeReferences`/`FindAliasReferences` 全量覆盖 `Profile.Proxy`；`anyNodeUsesIdentity`、`tuiform.detectSharedRefs`、`resolver/exclude.go:172` 全走 `EffectiveNodeIdentity` / `Profiles` / `DefaultIdentity`。 |
| **R-B7** | `Blocker` | `UpsertManagedNodeBundleRequest.Identity`（`bundle_remember.go:28`）必填且 `ManagedGraphIndex`（`resolve_helpers.go:17-66, 165-172`）未索引 `profiles`/`defaultIdentity`，直接阻断 `hosts quick-add`、`--verify` 与 TUI 快捷建档。 | `UpsertManagedNodeBundleRequest.Identity` 改为 `algebraic.Option[inventory.Identity]`（`Node.IdentityRef().IsSome()` 时必填）；`ManagedGraphIndex` 索引 `profiles` + `defaultIdentity` 并透传于 `OverlayStagedEntities`，`hydrateNode` 按 `EffectiveIdentityRef` 求解。 |
| **R-B8** | `Blocker` | `--follow-includes` 按子文件记 `SourceKey` 会导致删子文件时 `--prune` 失效；`PlanImport` 先判 `Hosts/Identities` 后判 `Nodes` 致 `--prune` 假冲突；盲目 `--prune` 误删含 Vault 凭据实体；用户手工改绑 `IdentityRef` 被 `--sync` 冲掉；裸 IP 重映射 `ssh-<8hex>` 改名/位移失步；漏掉 `importer_csv.go` 适配与 `openssh/parser.go` 诊断采集。 | ① `SyncSource` 拆分为 **`(Format, SourceKey, ExternalID)` + 展示字段 `OriginFile`**，`SourceKey` 恒为规范根同步作用域；② 同源匹配优先按 `(Format, SourceKey, ExternalID)` 再回退 ID；③ `Update` 保留用户改绑的 `IdentityRef` 并拒改被人工节点共享的 `Host`/`Identity`；④ `Prune` 严格两阶段序（先裁 `Nodes`，再在剪后图裁 `Hosts`/`Identities`），携带 Vault `SecretRef` 实体标 `Conflict`（`"entity_has_vault_secrets"`），空源恒 fail-closed；⑤ 同步升级 `importer_csv.go`（格式感知合并）与 `openssh.ParseConfigFile` 跨文件诊断聚合。 |
| **R-M1** | `Major` | 多 Profile `[p1, p2]` 独立折叠 `(Privilege, PrivilegePasswordRef)` 产生跨层混配；孤立 `Profile.Proxy` 未验 `maxDepth`。 | `(Privilege, PrivilegePasswordRef)` 在 `[Node, Profiles[0..k-1]]` 上**成对原子选取**首个声明 `Privilege` 的层（`Node` 仅设 `Ref` 而继承 `PrivilegePolicyNone` 时强制清零 `Ref`；`NewProfile` 禁 `None + Ref`）；孤立 `Profile.Proxy` 作为无入边虚拟顶点入 `ValidateProxyDAG` 一并验 `maxDepth`。 |
| **R-M2** | `Major` | `IPPrefix.ContainsHost` 调 `addr.Unmap()` 违背 `netaddr/host.go:59-60` IPv4-mapped IPv6 不变量且使 32/128 位 `Bits()` 不可比。 | 直接 `p.prefix.Contains(addr)`（严格 AF 隔离，不调 `Unmap()`），明确文档化带 zone IPv6 返回 `false`。 |
| **R-M3** | `Major` | `ImportSyncMode` 零值若非 fail-closed 词根违反 `failclosed/zerovalue.go:105-125`；`SecretLocProfilePrivilege` 不可插入 `AuthPassword..ChallengeSecret` 区间（`graph_crud.go:166`）。 | 零值定为 `ImportSyncInvalid = iota`；`SecretLocProfilePrivilege` 排在 `SecretLocNodePrivilege` 之后并新增 `ProfilePrivSecretRefs`。 |
| **R-M4** | `Major` | `MatchAdHocRule` 缺合法 `ResolutionTier`（`trace.go:38-44`）；删除 `canonicalize_cname.go` 后 `MatchDNSCNAME`/`AppendCanonicalDNSTrace` 成死代码。 | `ResolutionTier` 定为 `TierManaged \| TierAdHocRule \| TierCustomDNS \| TierSystemDNS`；同步删除 `MatchDNSCNAME` 与 `AppendCanonicalDNSTrace`。 |
| **R-M5** | `Major` | `xops ssh <adhoc> --remember` 命中含 Vault 认证的 `AdHocRule` Profile 时会被 `IsSafeRememberAuth` 拒载；`RememberTargetResult.IsValid()` 硬要求 `r.identity.IsValid()`。 | `ResolvedTarget` 透出 `MatchedAdHocProfile Option[ProfileID]` 供 `--remember` 优先绑定 `Profiles: [matched]` + `IdentityRef: None`；`RememberTargetResult.Identity` 适配可选或有效 Identity。 |
| **R-M6** | `Major` | 遗漏 `assetfmt.FilterNodesByEffectiveTag`、`format_inventory.go`、`tuiform.hostItemFromNode`/`filter.go`、`muxwire/vault_filter.go`、`muxdaemon/handshake_codec.go`、`cmd/xops-migrate/e2e*_test.go`（`"-F", "none"`）、`clikit/lang_scan_spec.go`。 | 全部纳入 Phase 4 改造明细；`HandshakeVersion` 升 `1 -> 2`；`Doctor` 增 `ProfileCount`/`unused_profile`/`adhoc_rule_missing_profile` 及 `FindIdentityReferences` 防误报。 |
| **R-B9** | `Blocker` | `ports.FileImportOptionsSpec` 与 `engine.ImportRequest` 缺失请求级 `SymlinkPolicy`，迫使 `OpenSSHImporterSpec`/`CSVImporterSpec` 持有构造期静态策略且 `cmd/xops/adapters_wire.go` 硬编码 `SymlinkFollowOperatorSource`，导致 CLI `--file` 路径静默丢弃 `--symlink-policy` 且 `simports.FileFormatImporter` 硬编码放行软链，形成全链路 Fail-Open。 | `ports.FileImportOptionsSpec`、`engine.ImportRequest`、`invmutate.ImportSourceRequest` 与 `ImportGateParamsSpec` 统一承载请求级 `SymlinkPolicy`（零值 `SymlinkReject`，`INV-E4` 审批参数恒定绑定 `"symlink_policy"`，MCP 与流/包互斥路径禁非 `SymlinkReject`）；移除 `OpenSSHImporterSpec`/`CSVImporterSpec` 静态策略字段与 `adapters_wire.go` 硬编码 `SymlinkFollowOperatorSource`；`tck.RunFileFormatImporterSuite`（`SymlinkPath`）与 `sim.FileFormatImporter` 同步强制校验请求级软链策略。 |
| **R-B10** | `Major` | `ResolvedTarget` 仅暴露 `MatchedAdHocProfile` 未表达该 Profile 是否实际提供本次认证身份，`invresolve.resolveRememberInheritedIdentity` 隐式回落 `Graph.DefaultIdentity` 违反 R-B3，`rememberUsesProfileInheritedIdentity` 未校验 `!req.User.IsValid()`，导致 `clikit/remember.go` 靠试错重试触发身份错绑与门控/审计污染。 | `ResolvedTarget` 新增 `MatchedAdHocProfileProvidesIdentity() bool`（构造与 `IsValid()` 强制不变量 `!provides \|\| MatchedAdHocProfile.IsSome()`，仅命中含 `IdentityRef` 模板、通过 `INV-E2` 未被剥离且无 `ExplicitAuth`/CLI `IdentityFile` 覆写时为 `true`）；Core `RememberTarget`（`resolveRememberInheritedIdentity`）彻底禁止隐式回落 `Graph.DefaultIdentity` 且收紧 `rememberUsesProfileInheritedIdentity` 要求 `!req.User.IsValid()`；`clikit/remember.go` 去除试错重试，单次精确提交。 |
| **R-M7** | `Major` | `hosts probe --privilege --save` 未对齐 R-M1 成对原子提权语义：当节点 `Privilege == None` 继承 Profile 提权与 `PrivilegePasswordRef` 时直接写入 `Node.Privilege` 会静默切断模板密码引用；且已有节点从 `su` 探测切换为 `sudo` 时未按 `AllowsPromptPattern()` 清理旧 `PromptPattern` 并吞错。 | `hosts probe --privilege --save` 严格对齐 R-M1 成对原子提权语义：节点已有 `Privilege` 时仅在 `cur.Method() == probedKind && probedKind.AllowsPromptPattern()` 保留 `PromptPattern`（零吞错）；节点 `Privilege == None` 继承 Profile 提权时，探测方法与模板一致则保持 `Node.Privilege == None` 不遮蔽模板；不一致且节点无自有 `PrivilegePasswordRef` 但模板持有 `PrivilegePasswordRef` 时失败关闭报错（`KeyCLIHostsProbeSavePrivProfileConflict`），杜绝静默断链或跨层拼接。 |

---

## 3. 目标系统架构与数据流

```mermaid
flowchart LR
    subgraph Offline["离线导入 / 幂等同步边界（--follow-includes 仅 CLI）"]
        SSHCFG["~/.ssh/config + Include"] -->|"--follow-includes"| IMP["OpenSSHImporter (openssh 离线核)"]
        IMP -->|"ImportBundle + SyncScope"| SYNC["PlanImport / ApplyImport (--sync / --prune)"]
    end

    subgraph Config["单一事实源 (~/.xops/config.yaml, version: 2)"]
        INV["inventory: hosts + identities + profiles + default_identity + nodes (OriginManaged)"]
        ADHOC["顶层只读 adhoc_rules: CIDR/Suffix -> Profile (仅 CLI 末跳 AdHoc, MCP 物理禁)"]
        DNS["顶层统一 dns: servers + routes + search_domains"]
        GLOB["顶层 global: options (52项) + execution + policy"]
    end

    SYNC -->|"NodeOverrides校验 + CAS"| INV

    subgraph Resolve["统一目标解析与拨号链路"]
        T1["Tier 1: Managed (Node > Profiles > DefaultIdentity > Global)"]
        T2["Tier 2: OriginAdHoc (+ CLI 末跳 AdHocRules -> Profile + INV-E2)"]
        T3["拨号期 / 只读探测: Unified DNS (Custom DNS -> System DNS, 多 IP 容错)"]
        T1 -->|"未命中"| T2 -->|"DNS 主机"| T3
        T1 -->|"直连 DNS 主机"| T3
    end

    INV --> T1
    ADHOC --> T2
    GLOB --> T1
    GLOB --> T2
    DNS --> T3
```

---

## 4. `config.yaml` Schema v2 演进规范（Clean-Break）

```yaml
version: 2
revision: 1

# 顶层统一 DNS（取代原 5 项 Canonicalize* 选项）
dns:
  servers: ["10.0.0.53"]
  routes:
    - domains: ["corp.internal"]
      servers: ["10.10.0.53:53"]
  search_domains: ["corp.internal"]
  timeout: 3s
  fallback_to_system: true

# 顶层只读 AdHoc 匹配规则（仅 CLI 末跳 OriginAdHoc 生效；托管节点免疫；MCP 物理禁用）
adhoc_rules:
  - name: corp-vpc-net
    cidrs:
      - "10.20.0.0/16"
      - "fd00:20::/48"
    domains:
      - "prod.internal"
    profile: prod-bastion

# 顶层全局选项（52 项，移除 5 项 canonicalize_*）
options:
  connect_timeout: 15s
  server_alive_interval: 30s

inventory:
  default_identity: id-agent         # 可选：节点与 Profiles 均未指定 identity 时的静态兜底
  known_stores: [offline]

  profiles:                          # 命名复用模板（Profile 间禁嵌套，物理无环）
    base-corp:
      identity: id-agent
      execution:
        launch_dialect: posix
        interpreter: bash
        login: disabled
      options:
        server_alive_interval: 20s
      tags: [corp]
    prod-bastion:
      proxy:
        kind: jump
        hops: [bastion]
      privilege:
        method: sudo
      privilege_password_ref:
        store: offline
        item: prod-sudo
      tags: [prod]

  hosts:
    h-web1:
      address: 10.20.1.10
      port: 22
      sync_source:                   # 纯声明式同步元数据（运行期 0 触盘）
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
        origin_file: "/home/ops/.ssh/config.d/prod.conf"

  identities:
    id-agent:
      user: deploy
      auth:
        kind: agent

  nodes:
    web-01:
      host: h-web1
      # identity 省略：静态校验按 Node > Profiles[0..k-1] > default_identity 解析为 id-agent
      profiles: [prod-bastion, base-corp]   # 有序去重（上限 8），左侧优先级高于右侧
      sync_source:
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
        origin_file: "/home/ops/.ssh/config.d/prod.conf"
      tags: [web]
```

> [!WARNING]
> **破坏性契约（Strict `KnownFields(true)`）**：移除 `options.canonicalize_*`（5 项）与 `node.origin.kind: openssh_virtual | openssh_derived`（连带 `NodeOriginDTO` 的 `host_pattern`/`base_alias`/`source_file`）。包含上述废弃键的旧 `config.yaml` 将在解码期严格 fail-closed 报错。

---

## 5. 核心领域模型、代数律与安全不变量精确契约

### 5.1 `core/domain/netaddr`：`IPPrefix` 纯数学 CIDR
- 封装 `net/netip.Prefix`（`//xops:opaque` + `//xops:failclosed`），构造期执行 `p.Masked()` 并拒绝 zone 与非法位数；
- `ContainsHost(h CanonicalHost) bool` 直接调用 `p.prefix.Contains(addr)`（**绝不调用 `addr.Unmap()`**），严格保持 IPv4 / IPv6 地址族隔离（IPv4-mapped IPv6 如 `::ffff:192.0.2.1` 归属 IPv6），带 zone IPv6 地址明确返回 `false`。

### 5.2 `core/domain/option`：52 项选项、二态 `OriginKind` 与 4 槽原生求解
- 删除 `KeyCanonicalizeHostname`、`KeyCanonicalDomains`、`KeyCanonicalizeMaxDots`、`KeyCanonicalizeFallbackLocal`、`KeyCanonicalizePermittedCNAMEs`（总选项 57 → **52 项**，`WithoutEntityTargetAndProxyFields` 保留 **47 项** = 52 减 `hostname`/`port`/`user`/`proxy_jump`/`proxy_command` 5 键）；
- `OriginKind` 收敛为 `OriginInvalid | OriginManaged | OriginAdHoc`；删除 `FilterForNonOpenSSHOrigin()`、`PolicyResolveOptions`、`allowsFullTier4`、`allowManagedCanon`；
- 唯一求解入口签名重定义 4 层槽位：
  ```go
  func ResolveEffectivePolicy(origin OriginKind, endpoint netaddr.Endpoint, cliOpts, nodeOpts, profileOpts, globalOpts OptionLayer) (EffectivePolicy, error)
  func ResolveEffectivePolicyWithOriginalHost(origin OriginKind, originalHost OriginalHostSpec, defaultPort uint16, cliOpts, nodeOpts, profileOpts, globalOpts OptionLayer) (EffectivePolicy, error)
  ```
  - 托管节点（`OriginManaged`）：`CLI > Node.Options > Fold(Node.Profiles.Options) > GlobalOptions > DefaultOptionLayer()`；
  - 临时目标（`OriginAdHoc`）：`CLI > Unset > MatchedAdHocRule.Profile.Options > GlobalOptions > DefaultOptionLayer()`。

### 5.3 `core/domain/inventory`（+ 无环叶包 `invval`）：`Profile`、`AdHocRule`、`SyncSource` 与组合代数

1. **包切分边界（R-B1）**：
   - `core/domain/inventory/invval`（`LayerCoreDomain`，不导入 `core/domain/dns`）：承载 `ids.go`、`privilege.go`（`//xops:canonicalhash` + `WriteCanonical`）、共享哨兵、叶子 Import 类型（`ImportWarning`/`ImportActionKind`/`ImportSyncMode`/`ImportEntry`/`ImportReport`）以及 `ProfileID`/`Profile`/`SyncSource`/`AdHocRule`/`AdHocRuleSet`；
   - `core/domain/inventory`：保留封闭和类型（`NodeOrigin` 收敛为 `*OriginManaged | *OriginAdHoc`、`AuthMethod`、`ChallengeRule`）与 `Host`/`Identity`/`Node`/`Graph`/`ImportBundle`/`PlanImport*`，经 `invval_aliases.go` 零破坏重导出。
2. **多 Profile 组合代数（设序列为 `L = [Node, Profiles[0], ..., Profiles[k-1]]`，`k <= 8`）**：
   - **Identity**：`L` 中首个 `IdentityRef.IsSome()`，若均空则取 `Graph.DefaultIdentity`；`NewGraph` 静态强制每节点必解出存在且有效的 `IdentityID`；
   - **Proxy**：`ComposeProxyRoute(Node.Proxy, Profiles[0].Proxy, ..., Profiles[k-1].Proxy)`（注意 `ProxyDisabled` 全屏蔽、`ProxyJumpDisabled` 仅清跳板）；
   - **Options**：`FoldOptionLayers(Node.Options, Profiles[0].Options, ..., Profiles[k-1].Options)`；`NewProfile` 与 `NewNode` 同等禁止设置 `hostname`/`port`/`user`/`proxy` 四项主字段；
   - **Execution**：`L` 中首个 `Execution.IsSome()`，输出至 `ResolvedTarget.NodeExecution()` 接入既有 7 级执行链（`CLI > PlaybookStep > PlaybookSettings > Node > Profiles > Global > server`）；
   - **Privilege + PrivilegePasswordRef（成对原子选取，R-M1）**：`L` 中首个 `Privilege.IsSome()` 的层同时决定 `(Privilege, PrivilegePasswordRef)`，绝不从更低层拼接 `PrivilegePasswordRef`；若 `Node` 未设 `Privilege` 仅设 `Ref` 而胜出 Profile 为 `PrivilegePolicyNone`，强制清零 `Ref`；`NewProfile` 禁止 `PrivilegePolicyNone` 与 `PrivilegePasswordRef.IsSome()` 同设；
   - **Tags**：`Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags`。
3. **静态全图不变量（`NewGraph`）**：
   - 删除跨命名空间 `NamespaceOpenSSH` / `OpenSSHJumpNode` / `Graph.OpenSSHNodes` / `AssetRefOpenSSHProxyJump`；
   - **Tarjan DAG + `maxDepth`**：每个节点按组合后 `EffectiveProxy` 构边校验无环与深度上限；每个带 `ProxyJumpChain` 的 `Profile` 作为无入边虚拟顶点入图，确保孤立 Profile 的跳板存在性与深度同样在提交期被拦截；
   - **6 处持久化凭据引用（`SecretRefLocation`）**：在 `SecretLocNodePrivilege` 之后新增 `SecretLocProfilePrivilege`（严守 `AuthPassword..ChallengeSecret` 连续区间不动摇），补齐 `ValidateSecretStores`/`FindSecretReferences`/`FindStoreReferences`/`CanGCSecret`/`ProfilePrivSecretRefs` 与 `credutil.ReplaceSecretRefInGraph` 凭据轮换；
   - **资产引用与删除保护**：新增 `AssetRefNodeProfile`、`AssetRefProfileIdentity`、`AssetRefProfileProxyJump`、`AssetRefGraphDefaultIdentity`、`AssetRefAdHocRuleProfile`，补全 `FindNodeReferences`/`FindAliasReferences`/`FindIdentityReferences`/`CanDeleteIdentity`/`CanDeleteNode`/`CanDeleteProfile`。
4. **`AdHocRuleSet.Match(host netaddr.CanonicalHost)` 确定性算法**：
   - `host.IsIP()`：在所有规则的 `CIDRs` 中选 `ContainsHost(host) == true` 且 `Bits()` 最大者；平局按规则声明序首条胜出；
   - `host.IsDNS()`：在所有规则的 `Domains` 中选标签边界后缀匹配且后缀最长者；平局按规则声明序首条胜出；
   - 100% 纯内存计算，零 DNS 调用。

### 5.4 `INV-E2` 凭据防线、MCP 物理沙箱与门控闭环（R-B3 / R-B4 / R-B5）

1. **`AdHocRule` 作用域与 `INV-E2`**：
   - `ServiceConfig.AllowAdHocRules bool` 采用正向 fail-closed（零值 `false`）；
   - 仅当 `s.allowAdHocRules && req.AllowAdHocRules && depth == 0 && cliOpts.HostName().IsNone()` 且命中 `AdHocRule` 时加载对应 `Profile`（Profile 缺失时 fail-closed 返回 `ErrMissingAssetRef`）；
   - 若 `Profile` 未设 `IdentityRef`，**严禁**回落 `Graph.DefaultIdentity`；
   - 若 `Profile` 带有 `IdentityRef` 或 `PrivilegePasswordRef`，构造 `credentialScopeBinding{host: matchedCanonicalHost, port: DefaultSSHPort, user: ident.User()}` 经 `resolveScopedHopAuth` 守卫：任何 `(host, port, user)` 偏离或 `s.hasDNSOverride && matchedHost.IsDNS()` 立即剥离 Vault 认证与提权密码；
   - 同步加固托管节点的 `ManagedCredentialScopeMatches`：将 `if hasDNSOverride && boundEP.Host().IsDNS() { return false }` 提前至 `finalHost.Equal(boundEP.Host())` 早返回之前。
2. **MCP 物理沙箱隔离**：
   - 删除 `cmd/xops/adapters_wire.go:156-166` 中的 MCP `-F` `OperatorReadFS` 侧门；
   - `core/engine/internal/assembly/services.go` 通过 **`InventoryService.ForMCPSandbox()`** 为 `mcpruntime.NewServer` 构建独立受限实例（共享 `pendingMu`/`activePins`/`activeEnrollNodes`，强制 `allowAdHocRules=false`、`adHocRules=empty`，并剥离所有 `ports.FileFormatImporter` 仅保留纯流 `ports.FormatImporter`）；
   - `invmutate.GuardInput` 持有 `AdHocRules`：`DeleteProfile` 拒删被 `adhoc_rules` 引用的 Profile；`strict_agent`/MCP 下的 `UpdateProfile` 一律拒绝修改被 `adhoc_rules` 引用的 Profile，阻断跨界投毒人类 CLI；
   - `UpdateIdentity`、`UpdateProfile`、`SetDefaultIdentity` 全量按 `EffectiveIdentityRef` 计算受影响节点并执行 `CheckAffectedNodesMutationGuard`。

### 5.5 离线导入器与声明式幂等同步（R-B5 / R-B8 / R-B9）

1. **`ports.FileFormatImporter` 具名可选扩展与请求级 `SymlinkPolicy`**：
   ```go
   type FileFormatImporter interface {
       FormatImporter
       ImportFile(ctx context.Context, path pathalg.LocalSourcePath, opts FileImportOptions) (inventory.ImportBundle, error)
   }
   ```
   - `FileImportOptions.SymlinkPolicy()` 为离线文件读取符号链接策略的单一事实源：零值即最严失败关闭 **`SymlinkReject`**（`DefaultFileImportOptions()` 同步满足该零值语义，且 `FileImportOptionsSpec.SymlinkPolicy` 采用 `omitzero` 编解码），由 `ImportFile` 统一透传至根文件与全部递归 Include 文件读取；`OpenSSHImporterSpec`/`CSVImporterSpec` 与组合根均不持有构造期静态 `SymlinkPolicy`；MCP 沙箱与流/包导入互斥路径严禁非 `SymlinkReject` 请求；
   - CLI 下向 `OpenSSHImporter` 注入 `OperatorReadFS` + `ScopedRootFS` + `HomeDir` 支撑 `--follow-includes`（`CSVImporter` 注入 `OperatorReadFS`）；MCP 下为 `nil`，调用即返 `ports.ErrUnsupported`；
   - `tck.FileFormatImporterFixture` 提供可选 `SymlinkPath`，非空时 `tck.RunFileFormatImporterSuite` 强制校验 `DefaultFileImportOptions()`（`SymlinkReject`）返回 `ports.ErrSymlinkRejected` 而 `SymlinkFollowOperatorSource` 返回有效 `ImportBundle`（与 `sim.FileFormatImporter` 及宿主 `OpenSSHImporter`/`CSVImporter` 契约全量对齐）；
   - `openssh.ParseConfigFile` 跨全部 Include 文件聚合 `[]StreamDiagnostic`，遇原配置 `Canonicalize*`/`Match canonical`/`Match exec` 发射结构化非致命告警；空源导入恒 fail-closed，严禁清空已有资产。
2. **同步语义与两阶段安全裁剪（`ImportSyncMode`: `Invalid | AddOnly | Upsert | Prune`）**：
   - `SyncSource{Format, SourceKey, ExternalID, OriginFile}` 中 `SourceKey` 恒为规范根同步作用域（`--sync-source` 或规范根路径），`OriginFile` 仅为展示字段；
   - 同源匹配优先按 `(Format, SourceKey, ExternalID)` 匹配（保证裸 IP 重映射 `ssh-<8hex>` 与重命名节点稳定对账），再回退 ID；
   - `Update`（格式感知）：仅针对匹配同源实体，人工实体恒标 `Conflict`；OpenSSH 同步无条件保留用户手工维护的 `Node` `Tags`/`Aliases`/`Profiles`/`Execution`/`Privilege`/`PrivilegePasswordRef`/`Description` 及用户手工改绑的 `IdentityRef`；遇已被人工节点共享引用的同源 `Host`/`Identity` 标 `Conflict` 防串改；CSV 同步兼容原生 `tags`/`aliases`/`description` 列；
   - `Prune` 两阶段序：先对 `Nodes` 判裁剪（校验 `GlobalProxy`/`ActiveEnrollNodes`/非裁剪 `Node.Proxy`/`Profile.Proxy`/`OriginAdHoc.ParentNode`），再在**剪后节点图**上对 `Hosts`/`Identities` 判裁剪（保护 `Profiles`/`DefaultIdentity`）；**任何携带 Vault `SecretRef` 的待裁剪或待降级 `Identity`/`Node` 强制标 `Conflict`（`"entity_has_vault_secrets"`）**；
   - 门控绑定：`ImportGateParams` 恒定绑定 `sync_mode`/`sync_source`/`follow_includes`/`symlink_policy`（`INV-E4` 防审批令牌跨软链策略重放）；`execApplyImport` 对所有直接/间接 `Update`/`Prune` 节点执行 `CheckAffectedNodesMutationGuard` 与 `CheckDeleteNodeGuards`，MCP 禁 `Prune` 与非 `SymlinkReject`。

### 5.6 统一 DNS 与拨号职责划界（R-B2 / R-M4）

- `core/domain/dns.ResolutionTier` 收敛为 **`TierManaged | TierAdHocRule | TierCustomDNS | TierSystemDNS`**；删除 `TierOpenSSH`、`MatchOpenSSHLiteral`、`MatchOpenSSHPattern`、`MatchDNSCNAME` 与 `resolver.AppendCanonicalDNSTrace`；
- 计划期不对常规直连或代理目标执行 `LookupIP` 冻结单 IP：`ProbeDNSAddress` 仅服务 `hosts resolve` 只读溯源；实际拨号由 `sshnet/dial/dialer.go:236` 经统一 `ports.DNSResolverPort` 执行多 IP/双栈拨号、`dns.routes` 权威分流与 `dns.search_domains` 展开；`OriginManaged` 端点与 HostKey 锚点恒不可变。
