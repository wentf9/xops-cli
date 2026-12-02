# XOps v2 配置架构收敛分阶段实施计划（ADR-021）

> **关联设计规范**：[XOps v2 配置架构收敛与原生复用设计规范（ADR-021）](./v2-config-convergence-design.md)  
> **关联工程宪法**：[AGENTS.md](../../AGENTS.md) · [Architecture RFC](./v2-architecture-rfc.md) · [本地多平台 CI 指南](./v2-local-multiplatform-ci.md)  
> **核验基线**：`357e8fba`（`refactor/v2-architecture`，锁 `core/v1.4.0`，2026-12-02）→ 预期完工锁版 **`core/v1.5.0`**  
> **计划状态**：**已定稿待实施（v2.0 — 经双路源码对抗评审校准）**

> [!IMPORTANT]
> **执行铁律与锁版时机**
> 1. 全流程严守 **Go 1.27+**（`CGO_ENABLED=0`）、三模块 0 `replace`、外层不设 `GOWORK=off`（由 [`scripts/ci/verify.go`](../../scripts/ci/verify.go) 管控）、0 `xopsvet` 安全护栏放宽、非特权包与全仓测试 0 `//nolint:`、包 prod `<= 3,000 LOC`、逻辑单文件 `<= 500 LOC`、`gocognit <= 15`、改逻辑必同步简体中文注释；
> 2. **Phase 0** 为零行为变更的临界包容量预拆解，先行腾出 `core/domain/inventory`、`core/internal/mcpruntime/tools`、`internal/host/store/yamlcodec`、`internal/entry/cli/cmdasset` 的安全余量；
> 3. **延后至 Phase 5 实测收敛后再打 `core/v1.5.0` Tag**：Phase 1–4 期间在 `go.work` 下完成全仓演进与联合验收（`Gate G3`），待 Phase 5 真实 `sshd`/MCP/TUI E2E 收敛全部 `core/` 边界修复后，再正式打 **`core/v1.5.0`** Tag、更新根 `go.mod` 并通过 `Gate G4`（`--gowork-off`）。

---

## 1. 阶段依赖拓扑（Phase 0 – Phase 5，15 工作包，5 道硬门禁 + 锁版里程碑）

```mermaid
flowchart TD
    P0A["P0-T1: 核心临界包预拆 (inventory/invval + mcpruntime/tools/internal/nodeops)"] --> G0{"Gate G0: 零行为变更 verify(xopsvet/all)"}
    P0B["P0-T2: 根模块临界包预拆 (yamlcodec/internal/ymlval + cmdasset/internal/assetprof)"] --> G0

    G0 --> P1A["P1-T1: netaddr IPPrefix + option 52项/二态Origin/4槽求解 + dns 3级+TierAdHocRule"]
    G0 --> P1B["P1-T2: inventory/invval Profile/AdHocRule/SyncSource/DefaultIdentity/6位Secret/两阶段Sync + corecatalog"]
    G0 --> P1C["P1-T3: core/ports 删3代OpenSSHConfigSource/VirtualHost + 增FileFormatImporter + TCK"]
    P1A --> G1{"Gate G1: verify(core+cross) + Option Fuzz"}
    P1B --> G1
    P1C --> G1

    G1 --> P2A["P2-T1: usecase/inventory 删两轮Canonicalize/OpenSSH + Profile继承/AdHocRules+INV-E2/Sync门控/重命名级联"]
    G1 --> P2B["P2-T2: usecase/{resolver,automation,credential} 适配EffectiveIdentity/Profile.Tags/6位轮换"]
    G1 --> P2C["P2-T3: core/engine ForMCPSandbox + mcpruntime Profile/Sync工具 + sim 清理与10k DST"]
    P2A --> G2{"Gate G2: verify(core+cross+dst) + 50轮竞态"}
    P2B --> G2
    P2C --> G2

    G2 --> P3A["P3-T1: internal/host/openssh 瘦身纯离线核 (删ConfigSource/explicit_match + ParseConfigFile诊断聚合)"]
    G2 --> P3B["P3-T2: internal/host/store OpenSSH/CSV FileFormatImporter + yamlcodec/store CAS保底"]
    P3A --> P4A["P4-T1: internal/entry/cli+sftpshell+muxdaemon (删-F/AllowFullAdHocTier4 + quick-add/profiles/sync + vault_enroll/probe/remember/muxwire修复)"]
    P3B --> P4A
    P3B --> P4B["P4-T2: internal/entry/tui 单一视图/Profile表单 + cmd/xops 删MCP侧门与env_dirs + migrate canonicalize告警 + i18n 100%双射"]
    P4A --> G3{"Gate G3: go.work 全仓 verify(all+cross+dst) + 专项竞态"}
    P4B --> G3

    G3 --> P5A["P5-T1: 真实 sshd/DNS/Sync/MCP/TUI E2E + 全仓防擦除回归"]
    P5A --> LOCK{"锁版里程碑: 打 core/v1.5.0 Tag + 锁根 go.mod + verify --gowork-off"}
    LOCK --> P5B["P5-T2: RFC ADR-021登记 + AGENTS.md + 双语用户文档/Skill同步"]
    P5B --> G4{"Gate G4: verify(all+cross+dst --gowork-off) + docs:check + 体量复检"}
```

---

## 2. 临界包容量基线与预拆账本（基线 `357e8fba` 实测）

| 包路径 | 当前 prod LOC | 预拆 / 瘦身策略（0 `xopsvet` 变更） | 目标上限 |
| :--- | :---: | :--- | :---: |
| `core/domain/inventory` | 2,859 | 新建公开叶包 `core/domain/inventory/invval`（承接 `ids.go`、`privilege.go`、共享哨兵、叶子 Import 类型 + 新增 `Profile`/`SyncSource`/`AdHocRule`/`AdHocRuleSet`）+ 删 OpenSSH Origin/JumpNode | `inventory` ~2,150 / `invval` ~1,150 |
| `core/internal/mcpruntime/tools` | 2,971 | 新建内部叶包 `core/internal/mcpruntime/tools/internal/nodeops` 承接 Profile CRUD、`set_default_identity` 与 Sync 编排（保持 `toolutil` 2,900 → `< 2,800`） | `tools` ~2,820 / `nodeops` ~450 |
| `internal/host/store/yamlcodec` | 2,688 | 新建内部叶包 `yamlcodec/internal/ymlval` 承接新增校验辅助；删 `Canonicalize*` 压低 `option_codec.go`（509 → `< 430`） | `yamlcodec` ~2,720 / `ymlval` ~300 |
| `internal/entry/cli/cmdasset` | 2,944 | 新建内部叶包 `cmdasset/internal/assetprof` 承接 `hosts profiles` CRUD、`set-default-identity` 与 `quick-add` | `cmdasset` ~2,850 / `assetprof` ~420 |
| `core/internal/usecase/inventory` | 2,990 | Phase 2 删两轮 `Canonicalize*` / OpenSSH / `ListOpenSSHVirtualHosts` / `doctorCheckOpenSSH` 先减 ~500 行；新增逻辑优先入 `invmutate` | `< 2,750` |
| `core/internal/usecase/inventory/internal/invresolve` | 2,974 | 删 `canonicalize.go`(379) + `canonicalize_cname.go`(204) + OpenSSH 辅助先减 ~700 行 | `< 2,500` |
| `core/internal/usecase/inventory/internal/invmutate` | 1,987 | 删 `doctor_checks.go` OpenSSH 扩展 + `guard.go` OpenSSH 逻辑先降至 ~1,650，承接 Profile/Sync 守卫与级联 | `< 2,600` |
| `internal/entry/tui` | 2,958 | 删 `OpenSSHVirtualHostClient`/`appendOpenSSHVirtualHosts` 先减 ~110 行；新表单落位 `tuiform`（现 1,980） | `tui` ~2,850 / `tuiform` ~2,150 |
| `internal/migrate/transform` | 2,986 | `canonicalize_*` 拦截改在既有 `internal/optxform` 内完成，主包净增 `<= 0` | `< 2,986` |

---

## 3. 分阶段工作包与验收门禁明细

### Phase 0：临界包容量预拆解（零行为变更）

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P0-T1`** | **核心临界包零语义预拆**：① 新建 `core/domain/inventory/invval`（`LayerCoreDomain`），迁入 `ids.go`、`privilege.go`（含 `//xops:canonicalhash` + `WriteCanonical`）、共享哨兵与叶子 Import 类型（`ImportWarning`/`ImportActionKind`/`ImportEntry`/`ImportReport`），在 `core/domain/inventory/invval_aliases.go` 以精确类型别名、单行转发器与合法跨包哨兵重导出（`//xops:opaque`/`failclosed`/`canonicalhash` 仅标原定义），将父包 3 处内部字段访问（`refs.go:416`、`import_bundle.go:120`、`inventory_codec.go:359`）改为只读方法；② 新建 `core/internal/mcpruntime/tools/internal/nodeops`（`LayerCoreMCPRuntime`），抽取 `tool_nodes.go` 中独立节点导入/查询辅助函数腾出余量。 | `core/domain/inventory/**`, `core/internal/mcpruntime/tools/**` | 0 API 与行为变更；`invval` 零反向导入；`xopsvet` 10 大分析器全绿。 |
| **`P0-T2`** | **根模块临界包零语义预拆**：① 新建 `internal/host/store/yamlcodec/internal/ymlval`（`LayerHostOther`），抽取通用 DTO 校验辅助并将 `option_codec.go`（509 LOC）拆减至 `<= 430`；② 新建 `internal/entry/cli/cmdasset/internal/assetprof`（`LayerEntry`），建立独立子包骨架。 | `internal/host/store/yamlcodec/**`, `internal/entry/cli/cmdasset/**` | 0 行为变更；受拆包留足安全余量，单文件 `<= 430 LOC`。 |

**`Gate G0`**：
```bash
go run ./scripts/ci/verify.go --stage=xopsvet
go run ./scripts/ci/verify.go --stage=all
```

---

### Phase 1：`core/domain/**` 与 `core/ports/**` 契约收敛

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P1-T1`** | **CIDR、52 项选项代数与 3 级 DNS 枚举**：① 新建 `core/domain/netaddr/prefix.go`（`IPPrefix` 封装 `netip.Prefix`，严格 AF 隔离不调 `addr.Unmap()`，带 zone IPv6 返回 `false`）；② `core/domain/option` 删除 `optval/canonicalize_{policy,parse}.go` 与 5 个 `KeyCanonicalize*`（57 → **52 项**），收敛 `OriginKind` 为 `OriginManaged \| OriginAdHoc`，删除 `FilterForNonOpenSSHOrigin`/`PolicyResolveOptions`/`allowsFullTier4`/`allowManagedCanon`，将 `ResolveEffectivePolicy*` 4 槽重定义为 `CLI > Node > Profile > Global > Default`；③ `core/domain/dns/enums.go` 删除 `TierOpenSSH`/`MatchOpenSSHLiteral`/`MatchOpenSSHPattern`/`MatchDNSCNAME`，新增 `TierAdHocRule` 与 `MatchAdHocRule`；④ 更新 `core/domain/plan/hop.go` 注释。 | `core/domain/{netaddr,option,dns,plan}/**` | `IPPrefix` IPv4/IPv6/IPv4-mapped/zone 矩阵测试；52 项选项幺半群属性测试与 Fuzz；`digestcover` 0 违例。 |
| **`P1-T2`** | **资产图 `Profile`/`AdHocRule`/`SyncSource`/`DefaultIdentity` 与声明式 Sync**：① 在 `inventory/invval` 新增 `ProfileID`/`Profile`（禁 `None+Ref`、禁 4 主字段）、`SyncSource`（`Format`/`SourceKey`/`ExternalID`/`OriginFile`）、`AdHocRule`/`AdHocRuleSet`（不含 `AllowMCP`、不导 `core/domain/dns`）、`ImportSyncMode`（零值 `ImportSyncInvalid`）与 `ImportActionUpdate`/`ImportActionPrune`；② `inventory` 收敛 `NodeOrigin` 为 `*OriginManaged \| *OriginAdHoc`，`Node.IdentityRef` 改为 `Option[IdentityID]` 并增 `Profiles`（有序去重上限 8）与 `SyncSource`（同步加至 `Host`/`Identity`），实现原子组合（含 `(Privilege, PrivilegePasswordRef)` 成对选取与 `EffectiveNodeIdentity`）；③ `Graph` 删 `OpenSSHNodes`/`NamespaceOpenSSH`/`OpenSSHJumpNode`/`AssetRefOpenSSHProxyJump`，增 `Profiles`/`DefaultIdentity`，升级 `NewGraph` Tarjan（含孤立 `Profile.Proxy` `maxDepth`）、`SecretLocProfilePrivilege`（排 `SecretLocNodePrivilege` 之后）与 5 类新 `AssetRefLocation`；④ `PlanImportWithOptions` 落地两阶段裁剪、`(Format, SourceKey, ExternalID)` 匹配、手工字段保留与 Vault 实体冲突保护；⑤ 同步清理/补齐 `core/domain/i18n`（删 9 键、改 3 键、增新键）。 | `core/domain/{inventory,i18n}/**` | Profile 组合代数（含 `ProxyDisabled` vs `ProxyJumpDisabled` 与多 Profile 提权原子性）单测；6 位置凭据与孤立 Profile DAG 测试；两阶段 Sync/Prune 与 Vault 冲突矩阵测试。 |
| **`P1-T3`** | **端口契约清理与 `FileFormatImporter`**：① 删除 `core/ports/store.go` 中的 3 代 `OpenSSHConfigSource`/`Tier4ResolveOptions`/`OpenSSHMatchResult*` 与 `portval/store.go` 中的 `OpenSSHVirtualHost*`；② 新增具名可选接口 `ports.FileFormatImporter`（`ImportFile(ctx, path, opts)`）；③ 删除 `tck/store.go` `RunOpenSSHConfigSourceSuite` 与 `tck/openssh_compat.go` `verifyCanonicalOpenSSHExtension`；更新 `tckutil.GraphsEqual` 比对 `Profiles`/`DefaultIdentity`/`SyncSource`。 | `core/ports/**` | `tck` 全套编译与单测通过；0 匿名接口断言（`noimplicit`）。 |

**`Gate G1`**：
```bash
go run ./scripts/ci/verify.go --stage=core
go run ./scripts/ci/verify.go --stage=cross
(cd core && GOWORK=off go test -run='^$' -fuzz='^FuzzParseOption$' -fuzztime=5s ./domain/option)
(cd core && GOWORK=off go test -run='^$' -fuzz='^FuzzResolveEffectivePolicy$' -fuzztime=5s ./domain/option)
```

---

### Phase 2：`core/internal/**` 用例、MCP 沙箱、引擎与仿真

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P2-T1`** | **`usecase/inventory` 3 级收敛、Profile/AdHocRules、`INV-E2` 硬化与 Sync 门控**：① 删 `invresolve/canonicalize{,_cname}.go`（重命名 `canonicalize_budget.go` → `dns_budget_diag.go`）、`ListOpenSSHVirtualHosts`、`doctorCheckOpenSSH`、全部 OpenSSH DAG/Guard 接线；② `ServiceConfig` 用正向 fail-closed `AllowAdHocRules bool` + `AdHocRules`；`ManagedGraphIndex` 索引 `profiles`+`defaultIdentity`（透传 `OverlayStagedEntities`）并按 `EffectiveIdentityRef` 水化；③ 托管分支走 4 槽求解；临时分支仅 `depth == 0 && cliOpts.HostName().IsNone()` 命中 `AdHocRule`（缺失 Profile 返 `ErrMissingAssetRef`，不回落 `DefaultIdentity`，带凭据 Profile 强走 `INV-E2`；常规连接不做计划期单 IP 冻结，保留 `ProbeDNSAddress` 仅作只读探测）；修复 `ManagedCredentialScopeMatches` 将 `hasDNSOverride && boundEP.Host().IsDNS()` 提前至早返回之前；④ 落地 Profile CRUD、`SetDefaultIdentity`、`invmutate.GuardInput.AdHocRules`（`DeleteProfile` 拒删、`strict_agent` 禁改被引用 Profile）、`EffectiveIdentityRef` 全量影响面门控、`ApplyBatchNodeRename`/`ApplyUpdateNodeWithAliasCascade`/`rebuildNodeWith` 级联 `Profile.Proxy` 并保留 `Profiles`/`SyncSource`、`pruneOrphans` 检查 `Profiles`/`DefaultIdentity`；⑤ `UpsertManagedNodeBundleRequest.Identity` 改 `Option[Identity]`，`ResolvedTarget` 透出 `MatchedAdHocProfile` 供 `--remember`；⑥ `ImportGateParams` 绑定 `sync_mode`/`sync_source`/`follow_includes`，`execApplyImport` 修复 `AddCount==0 && UpdateCount==0 && PruneCount==0` 并加节点门控与裁剪保护；`Doctor` 补 `ProfileCount`/`unused_profile`/`adhoc_rule_missing_profile`。 | `core/internal/usecase/inventory/**` | `AdHocRule` 遇 `-o HostName`/`-l`/`-p`/`--dns-server` 触发 `INV-E2` 剥离测试；`depth>0` 不触规则测试；`ImportGateParams` 防重放与 `Update`/`Prune` 门控测试；重命名级联 `Profile.Proxy` 与孤儿清理保底测试。 |
| **`P2-T2`** | **`usecase/{resolver,automation,credential}` 全量适配**：① `resolver` 删 `AllowFullAdHocTier4`/`AppendCanonicalDNSTrace`、增 `AllowAdHocRules`/`AssetKindProfile`、`EffectiveNodeTags` 含 `Profile.Tags`、**修复 `exclude.go:172` 走 `g.EffectiveNodeIdentity(n)`**、删 `synth_id.go` `"ssh-"` 分支；② `automation` 删 `AllowFullAdHocTier4` 并按 `!in.DisallowForwardAgent` 关 `AllowAdHocRules`；③ `credential/internal/credutil/graph.go` 与 `creddoctor/fix_exec.go:259` 删 `OpenSSHNodes`，全量保留 `Profiles`/`DefaultIdentity`/`SyncSource` 并轮换 `Profile.PrivilegePasswordRef`。 | `core/internal/usecase/{resolver,automation,credential}/**` | `--exclude user@host` 命中继承身份节点测试；`ReplaceSecretRefInGraph` 6 位置轮换保底测试。 |
| **`P2-T3`** | **`core/engine`、`mcpruntime` 与 `sim` 封板**：① `InventoryService.ForMCPSandbox()`（共享 `pendingMu`/`activePins`/`activeEnrollNodes`，锁死 `allowAdHocRules=false`/`adHocRules=empty` 并剥离 `FileFormatImporter`），由 `assembly/services.go` 专供 `NewMCPServer`；删 `engine.Config.OpenSSH`、`OpenSSHVirtualHost*`、`ListOpenSSHVirtualHosts`、`ErrCanonicalizeFailed`、`AllowFullAdHocTier4`；暴露 Profile CRUD / `SetDefaultIdentity` / Sync Facade；② `mcpruntime` 经 `tools/internal/nodeops` 扩 `nodes`（Profile CRUD + `set_default_identity` + `sync_mode`/`sync_source`，物理拒 `follow_includes`/`prune`），强制 `AllowDNSResolve=false, AllowAdHocRules=false`；③ `sim` 删除 `simports/openssh_source.go`/`SimOpenSSHConfigSource`/`ResolveSimTier4`，升级 10k DST。 | `core/engine/**`, `core/internal/mcpruntime/**`, `core/internal/sim/**` | MCP 对抗测试（`update_profile` 投毒 `adhoc_rules` 拒载、`apply_import` 禁 `prune`/`follow_includes`、AdHoc 零命中规则）；10k DST 与 50 轮竞态全绿。 |

**`Gate G2`**：
```bash
go run ./scripts/ci/verify.go --stage=core
go run ./scripts/ci/verify.go --stage=cross
go run ./scripts/ci/verify.go --stage=dst --dst-seeds=10000
(cd core && GOWORK=off go test -race -shuffle=on -count=50 ./conc/... ./internal/foundation/...)
```

---

### Phase 3：`internal/host/**` 宿主适配器与持久化层

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P3-T1`** | **`internal/host/openssh` 瘦身纯离线核**：删除 `explicit_match.go`、`ConfigSource`、`NewConfigSource`、`ListVirtualHosts`、`ResolveTier4*` 与 `CanonicalPass` 分支；保留 `parser.go` + `include.go`，暴露 `ParseConfigStream` 与 `ParseConfigFile(ctx, FileParseSpec)`（支持 `FollowIncludes` 并跨所有 Include 文件聚合 `[]StreamDiagnostic`，遇 `Canonicalize*` 发 `canonicalize_option_ignored` 非致命告警）；产出包内不可变 `ParsedHost`。 | `internal/host/openssh/**` | 离线递归 Include 环路/深度/大小/glob、`Canonicalize*`/`Match exec`/`Match canonical` 非致命诊断全覆；0 `//nolint:`。 |
| **`P3-T2`** | **`internal/host/store` 与 `yamlcodec`**：① `OpenSSHImporter` 实现 `ports.FileFormatImporter`（仅注入 `Reader`/`ScopedFS`/`HomeDir` 时允许 `ImportFile`），产出 `OriginManaged` + `SyncSource{Format, SourceKey, ExternalID, OriginFile}`，空源 fail-closed；② 同步升级 `CSVImporter`（`IdentityRef: Some` + `SyncScope`/`SyncSource` + 格式感知合并）；③ `yamlcodec`（+ `internal/ymlval`）扩展 `ConfigDocument.AdHocRules`、`InventoryConfigDTO.{DefaultIdentity,Profiles}`、`NodeDTO.{Profiles,SyncSource}`（`Identity` 可省）、`HostDTO/IdentityDTO.SyncSource`，删除 `NodeOriginDTO` OpenSSH 分支与 `OptionLayerDTO` 5 项 `canonicalize_*`；④ 同步更新 `inventory_store.go:207-217`（`commitLocked`）与 `vault_config_sync.go:94-104`（`syncVaultUnlockModeLocked`）复制 `AdHocRules` 防 CAS 擦除；同步 `codec_api.go`。 | `internal/host/store/**` | `KnownFields(true)` 往返与废弃键拒载测试；CAS 提交与 Vault 解锁同步保留 `AdHocRules`/`Profiles`/`DefaultIdentity` 测试；OpenSSH `--follow-includes` 与 CSV 导入回归。 |

---

### Phase 4：入口层、组合根、`xops-migrate` 与双语 `i18n`

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P4-T1`** | **CLI / SFTPShell / MuxDaemon 全面收敛与防擦除修复**：① 全局删除 `-F`/`--ssh-config`/`ConfigFile`/`OpenSSHConfigFile`/`AllowFullAdHocTier4`/`"openssh:"` 前缀（含 `clikit`、`cmdssh`、`cmdtransfer`、`cmdasset`、`cmdops`、`sftpshell`、`muxdaemon`、`assetresolve/resolve.go:144`），`clikit/lang_scan_spec.go` 删 `'F'`/`"ssh-config"` 并补 `"profile"`/`"profiles"`/`"sync-source"`；② `ssh -G`（`sshfmt/config_dump.go`）更新为 52 项；CLI/TUI/SFTP/Mux 显式路径置 `AllowAdHocRules: true`；`muxdaemon/handshake_codec.go` 删 `SSHConfigPath` 并升 `HandshakeVersion 1 -> 2`；`cmd/xops/internal/muxwire/vault_filter.go:154-165` 切为 `AllowAdHocRules: true`；③ **强制防擦除修复**：`cmdasset/vault_enroll.go:154-160,257-288`、`hosts_probe.go:162-181`（走 `EffectiveNodeIdentity`）、`assetfmt.ProbeSaveScopeMatches`、`assetfmt.FilterNodesByEffectiveTag`（含 `Profile.Tags`）、`format_inventory.go`（可选 `IdentityRef` + `Profiles`/`DefaultIdentity`/`SyncSource` + `UpdateCount`/`PruneCount`）、`clikit/remember.go`（优先透传 `MatchedAdHocProfile`）；④ 新增 `config import --follow-includes --sync --prune --sync-source`、`hosts quick-add`、`hosts profiles {list\|get\|add\|update\|delete}`、`hosts set-default-identity`（下沉 `cmdasset/internal/assetprof`）。 | `internal/entry/{cli,sftpshell,muxdaemon}/**`, `cmd/xops/internal/muxwire/**` | 解析器 vs `lang_scan` 一致性表测；`vault set-password`/`set-node-privilege`/`hosts probe --save` 防擦除单测；`quick-add`/`profiles`/`sync` CLI 覆盖。 |
| **`P4-T2`** | **TUI 统一视图、`cmd/xops` 关侧门、`xops-migrate` 与 `i18n` 双射**：① TUI 删 `OpenSSHVirtualHostClient`/`BuildOpenSSHVirtualHostItems`/`MergeHostItems`/`appendOpenSSHVirtualHosts`/`IsOpenSSHVirtual`/`OriginOpenSSHDerived`；`tuiform/{hosts,filter,node_form*}.go` 适配 `EffectiveNodeIdentity`/`Profile.Tags`/`Profiles`/`SyncSource` 及 `detectSharedRefs` 查 `Profiles`+`DefaultIdentity`；② `cmd/xops/adapters_wire.go` **删 MCP `-F` `OperatorReadFS` 侧门**与 CLI `buildOpenSSHSource`，`buildFormatImporters(mode, ...)` 仅 CLI 注入 `readFS`/`scopedFS`/`homeDir`，重命名 `env_openssh.go` → `env_dirs.go`，装配 `AdHocRules`；③ `internal/migrate/legacyschema/ssh_options_spec.go:102-106` 5 项 `canonicalize_*` 置 `SupportedInV2: false`，`optxform/options.go` 降级为非阻塞 `IncompatIgnoredField` 告警；清 `cmd/xops-migrate/e2e*_test.go` `"-F", "none"`，更 `decode_config_options_test.go:53`（`57 -> 52`）；④ `internal/i18n/**` 删 6 Root 键 + 9 Core 键镜像、改 3 文案键与 `cli_help.yaml`、补新双语词条。 | `internal/entry/tui/**`, `cmd/xops/**`, `internal/migrate/**`, `cmd/xops-migrate/**`, `internal/i18n/**` | `TestAllRootKeyConstantsBijection`、`TestEmbeddedCatalogBijectionAndFallbackParity`、`cross_layer_render_test.go` 与 `i18nguard` 规则 1–5 100% 全绿；`cmd/xops` 0 导入 `internal/host/openssh`。 |

**`Gate G3`**（`go.work` 全仓联调过闸）：
```bash
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
go run ./scripts/ci/verify.go --stage=dst --dst-seeds=10000
go test -race ./internal/i18n/... ./internal/host/openssh/... ./internal/host/store/... ./internal/migrate/... ./cmd/xops/... ./cmd/xops-migrate/...
```

---

### Phase 5：端到端验收、`core/v1.5.0` 锁版与文档同步

| 任务 ID | 工作包内容 | 目标路径 | 验收重点 |
| :--- | :--- | :--- | :--- |
| **`P5-T1`** | **真实环境 E2E 与全仓防擦除回归**：① 重构 `cmd/xops/unified_dns_e2e_test.go`（3 级解析 + `profiles` + `adhoc_rules` + `INV-E2` + MCP 隔离）；② 重构 `openssh_sshd_{features,detach,mux}_e2e_unix_test.go`（去 `xops` 侧 `-F`，验证 52 项 `ssh -G`、`-f` 含 `AdHocRule` Vault 预解锁、`ControlPersist`、`SCM_RIGHTS`、TUN、`ForwardAgent`）；③ 新增离线 `--follow-includes --sync --prune` 全场景 E2E（含删子文件、Vault 凭据保护、手工改绑保护、裸 IP 重映射稳定对账、空源 fail-closed）与 9 处 `NewGraph`/15 处 `NewNode` 防擦除回归测试。 | `cmd/xops/*_test.go` | 真实 `sshd`、MCP 与离线同步全链路 `-race` 零失败。 |
| **`LOCK`** | **发版锁 `core/v1.5.0`**：在 `P5-T1` 全绿后打 `git tag core/v1.5.0`，更新根 `go.mod` 至 `github.com/wentf9/xops-cli/core v1.5.0`（0 `replace`）。 | `go.mod` | `verify.go --stage=all --gowork-off` 全绿。 |
| **`P5-T2`** | **架构文档、宪法与双语用户文档同步**：在 `v2-architecture-rfc.md` 正式登记 **ADR-021** 并修订 ADR-004 / `INV-D2`；同步 `AGENTS.md`、`README.md`、`README_en.md`、`docs/reference/config.md`、`docs/en/reference/config.md`、`docs/reference/index.md`、`docs/en/reference/index.md`、`docs/guide/hosts.md`、`docs/en/guide/hosts.md`、`skills/xops-agent/references/inventory.md` 与 `docs/development/v2-config-convergence-*.md` 状态。 | `AGENTS.md`, `README*.md`, `docs/**`, `skills/**` | `npm run docs:check` 与 `npm run docs:build` 全绿。 |

**`Gate G4`**（终验）：
```bash
go run ./scripts/ci/verify.go --stage=all --gowork-off
go run ./scripts/ci/verify.go --stage=cross --gowork-off
go run ./scripts/ci/verify.go --stage=dst --gowork-off --dst-seeds=10000
npm run docs:check
```

---

## 4. 全仓防静默擦除重建点核对清单（R-B6 强制逐项勾销）

实施 Phase 2–4 时须逐一核对以下实证重建点，确保绝不丢失 `Profiles`、`DefaultIdentity` 或 `SyncSource`：

1. `internal/entry/cli/cmdasset/vault_enroll.go:154-160, 257-288`（`upsertPasswordIdentityInGraph` / `bindNodePrivilegeInGraph`）
2. `core/internal/usecase/credential/internal/credutil/graph.go:21, 39, 113, 143, 269`（`RebuildGraph*` / `ReplaceSecretRefInGraph` / `replaceSecretIn*`）
3. `core/internal/usecase/credential/internal/creddoctor/fix_exec.go:259`（`PlanKeyFingerprintBackfills`）
4. `core/internal/usecase/inventory/service.go:258`（`buildValidatedGraph`）与 `pending_enroll_fsm.go:164`
5. `core/internal/usecase/inventory/key_enroll.go:215` 与 `invresolve/challenge_enroll.go:140`
6. `core/internal/usecase/inventory/internal/invmutate/rename.go:158-256, 312-397`（`rebuildNodeWith` / 批量重命名 / 别名级联）
7. `internal/entry/cli/cmdasset/hosts_probe.go:162-181`（`saveOneProbedNode`）
8. `internal/entry/cli/cmdasset/internal/assetresolve/mutate.go:111-124, 313-338`（`BuildDirectNodeMutationRequest` / `buildNodeEntity`）
9. `internal/entry/tui/internal/tuiform/node_form_merge.go:42-55, 102, 142` 与 `node_form_build.go:234`
10. `internal/host/store/inventory_store.go:207-217`（`commitLocked`）与 `vault_config_sync.go:94-104`（`syncVaultUnlockModeLocked`）复制顶层 `AdHocRules`
