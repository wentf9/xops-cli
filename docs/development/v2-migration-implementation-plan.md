# XOps v2 能力回补与旧版配置迁移分阶段实施计划

> **关联设计规范**：[XOps v2 能力回补与旧版配置迁移设计规范（ADR-018）](./v2-migration-design.md)  
> **关联工程宪法**：[AGENTS.md](../../AGENTS.md) · [Architecture RFC](./v2-architecture-rfc.md) · [v2 主实施计划](./v2-implementation-plan.md) · [多平台 CI 指南](./v2-local-multiplatform-ci.md)  
> **计划状态**：**Phase M0–M3 已完成实施并锁定 `core/v1.2.0`（Gate GM0–GM3 落地），当前执行 Phase M4 双二进制打包卫生、规范回填与双语文档/Skill 收口**

> [!IMPORTANT]
> **执行铁律与演进边界**
> 全流程严格遵守 **Go 1.27+**（`CGO_ENABLED=0`）、三模块 0 `replace`、外层不设 `GOWORK=off`（由 `scripts/ci/verify.go` 管控）与全量过闸纪律。**`M0-T2` 合入 `LayerMigrate*` 代码的同一提交必须同步更新 `AGENTS.md` §2/§4**；`M1` 严禁混入根模块改动，确保 `Gate GM1` 为 100% 纯 `core/` `GOWORK=off` 门禁；`M3` 零修改 `core/`、零新增 `CoreKeys`，防止锁 `core/v1.2.0` 后返工。

---

## 1. 阶段依赖拓扑（Phase M0 – Phase M4，13 工作包，5 道硬门禁）

```mermaid
flowchart TD
    M0A["M0-T1: 全量满载包与10临界单文件LOC预拆解 (9主拆+2观察, 守sealed与digestcover双铁律)"] --> GM0{"Gate GM0: 零语义变更拆解 + xopsvet与ci_changes护栏全绿"}
    M0B["M0-T2: xopsvet 6处演进 + depguard + ci_changes前置 + AGENTS.md §2/§4同步"] --> GM0

    GM0 --> M1A["M1-T1: core/domain/execution + sshnet/probe (fish/csh/tcsh方言、探针与Argv边界)"]
    GM0 --> M1B["M1-T2: core/domain/option + core/domain/plan (27项选项 + 10项入TransportPolicySpec + INV-D2)"]
    GM0 --> M1C["M1-T3: core/domain/{secret,inventory,security,playbook} + core/ports/osfs (Verifier + ReadVerifiedPrivateFile + Glob黑名单 + Node.privilege + 安全重试)"]
    M1A --> M1D["M1-T4: core/internal/{gate,usecase,sshnet,mcpruntime} + core/engine (CommandTexts + 4KiB提权窗口 + env LC_ALL=C + PasswordCallback + Bearer回调 + 门控激活防线)"]
    M1B --> M1D
    M1C --> M1D
    M1D --> GM1{"Gate GM1: core/ 独立 GOWORK=off 全量单测/Fuzz/10k DST/xopsvet 过闸"}

    GM1 --> M2A["M2-T1: internal/host/vault (offline key_file HKDF + Clock注入 + 多库VaultControlPort + 全后端read_only + 三平台旧键只读方法 + TCK)"]
    GM1 --> M2B["M2-T2: internal/host/{openssh,store/yamlcodec} + cmd/xops (27项OpenSSH解析与ssh -G差分 + CommitCAS保留Execution/MCP + 修critical + 沙箱互斥 + xops_config只读Stat)"]
    M2A --> M2C["M2-T3: internal/entry/** + internal/i18n (CLI/TUI/MCP参数合并 + doctor共存巡检 + CoreKeys冻结与YAML 100%双射)"]
    M2B --> M2C
    M2C --> GM2{"Gate GM2: 三模块 verify + cross + dst + 打 Tag 锁 core/v1.2.0 与 verify-release 验收"}

    GM2 --> M3A["M3-T1: internal/migrate/{legacyschema,legacyvault} + rootcatalog/migrate (旧Schema v2 + 无锁快照读XOPSCURR/XOPSMETA/XOPSMANF + 过期过滤 + 零新增CoreKeys)"]
    M3A --> M3B["M3-T2: internal/migrate/{transform,apply,wizard} (ID重映射 + pub优先指纹 + 6态SudoMode + Playbook模板/sudo检测 + 引擎级Dry-Load + TTY/CI Fail-Closed)"]
    M3B --> M3C["M3-T3: cmd/xops-migrate + feat/openssh-compatibility 真实样本E2E回归 + cross验证"]
    M3C --> GM3{"Gate GM3: xops-migrate 全量单测/跨平台xopsvet/三OS原生验收"}

    GM3 --> M4A["M4-T1: Makefile / release.yml(排除xopsvet保留xops.exe+checksums) / verify.go 双二进制打包收口"]
    GM3 --> M4B["M4-T2: RFC ADR-018 索引回填 / 中英双语用户迁移指南 / skills/xops-agent 契约同步"]
    M4A --> GM4{"Gate GM4: make verify-release + cross + dst + docs:build 最终发布验收"}
    M4B --> GM4
```

---

## 2. 分阶段工作包与验收门禁明细

### Phase M0：满载核心包 LOC 预拆解与护栏/CI 前置演进

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 必须联动项与验收重点 |
| :--- | :--- | :--- | :--- |
| **`M0-T1`** | **全量满载包与临界单文件零语义变更预拆解**：将实测逼近 3,000 LOC 的 **9 个主拆包**（`core/osfs` 2,999、`core/engine` 2,986、`core/ports` 2,973、`usecase/session` 2,971、`gate` 2,958、`domain/option` 2,945、`domain/security` 2,937、`domain/inventory` 2,925、`cli/cmdasset` 2,918）、**2 个观察包**（`mcpruntime/tools` 2,817、`usecase/automation` 2,783）与 **10 个临界单文件**（含 `tck/system.go` 500/500、`transport_http.go` 487、`playbook.go` 485、`playbook_steps.go` 481、`server.go` 480、`service.go` 465、`escalator.go` 462、`facade_spec.go` 755、`config_codec.go` 611、`option_codec.go` 559）按设计规范 §3.7 拆解出无环 `internal/` 叶包或内聚文件。 | `core/{osfs,ports,domain/{option,security,inventory},internal/{gate,usecase/{session,automation},mcpruntime,sshnet/priv},engine}/**`, `internal/{host/store/yamlcodec,entry/cli/cmdasset}/**` | 严守双铁律（`sealed*()` 变体同包、`//xops:canonicalhash` + `WriteCanonical` 同包）；拆后全包生产 LOC 留足 ≥ 500 行余量，零对外行为变更。 |
| **`M0-T2`** | **`tools/xopsvet` 6 处演进 + `depguard` + `ci_changes` 前置 + `AGENTS.md` §2/§4 同提交同步**：① `vetutil/pkgclass.go` 增 `LayerMigrate`/`LayerMigrateVault`/`LayerCmdMigrate`，`AllowSecretPlaintext` 仅加 `LayerMigrateVault`，**`AllowNolint` 显式排除全部 `LayerMigrate*`**；② `archbound/rules.go` 配只出不进迁移层规则，并为 `core/domain/secret` 独占放行 `"crypto/hmac"`；③ `secrettaint/sinks.go:taintsOnlyFirstResult` 补 `crypto/hkdf.{Extract,Expand,Key}`、`crypto/pbkdf2.Key`、`scrypt.Key`；④ `secrettaint/sinks_narrow.go` 为 `LayerCoreSSHNetDial` 补 `ssh.PasswordCallback` 槽 0 窄钩子（**零改动 `sinks_narrow_vault.go`**）；⑤ `noimplicit/pkgvars.go` 为 `cmd/xops-migrate` 放行六重门控 `//xops:buildvar`；⑥ 同步 `.golangci.yml`（`depguard`）、`scripts/ci_changes.py`（`CROSS_PLATFORM_PREFIXES` 纳入迁移目录 + `test_ci_changes.py`）与 **`AGENTS.md` §2/§4**。 | `tools/xopsvet/**`, `.golangci.yml`, `scripts/{ci_changes.py,test_ci_changes.py}`, `AGENTS.md` | 补齐 `tools/xopsvet` 正负例 `testdata`（重点验 `AllowNolint` 阻断 `LayerMigrateVault`、`hkdf.Key` 返回 `err` 零误报、`PasswordCallback` 槽 1 染毒必报）。 |

**`Gate GM0` 硬验收**：
```sh
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
python3 -m unittest discover -s scripts -p test_ci_changes.py -v
```

---

### Phase M1：纯 `core/` 六大能力内核与 `osfs` 原语回补（100% 限于 `core/`）

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 必须联动项与验收重点 |
| :--- | :--- | :--- | :--- |
| **`M1-T1`** | **远端 Shell 执行兼容性（`fish`/`csh`/`tcsh`）**：`core/domain/execution` 增补 `DialectFish`/`DialectCsh` 与 `InterpreterFish`/`InterpreterCsh`/`InterpreterTcsh`（`IsPOSIXBourne()` 不变，守 `INV-E4`；锁定 `csh`/`tcsh` 带非空 `Argv` 脚本 fail-closed 契约）；`core/internal/sshnet/probe/dialect.go` 增补 `stage1ProbeFish`/`stage1ProbeCsh` 与 Stage-2 枚举推荐。 | `core/domain/execution/**`, `core/internal/sshnet/probe/**`, `core/domain/i18n/**` | 补齐 `execution` 转义属性测试与 Fuzz、`probe` 多 Shell 仿真回归。 |
| **`M1-T2`** | **27 项 OpenSSH 选项代数与 `TransportPolicySpec` 摘要隔离**：`core/domain/option` 补齐 4 簇 27 项（传输/网络 2、主机信任/DNS 3、认证控制 5、转发/隧道 10、会话/终端 7，总计 52/57；不补 `canonicalize_*`）；`core/domain/plan/hop.go` 将 10 项传输/信任/认证选项纳入 `TransportPolicySpec` 与 `WriteCanonical`；强化中间跳 `INV-D2` 剥离全部 `Forward`/`Session`/`LocalExec`。 | `core/domain/option/**`, `core/domain/plan/**`, `core/domain/i18n/**` | 结合律/单位元/吸收律属性测试与 Fuzz；`digestcover` 0 违例；不同认证/信任策略必产出不同 `PlanDigest`。 |
| **`M1-T3`** | **领域核、端口与 `osfs` 私密文件原语**：① `core/domain/secret` 新增并发安全零明文 **`secret.Verifier`**（显式注入 32B 随机密钥 + `HMAC-SHA256` + `subtle.ConstantTimeCompare`）；② `core/osfs` 新增跨平台句柄级原子私密文件读取 **`ReadVerifiedPrivateFile`**（Unix `O_NOFOLLOW`+`fstat` owner & `0077`；Windows 句柄 `GetSecurityInfo` Owner-Only DACL；早于 `core/v1.2.0` 冻结供 M2/M3 复用）；③ `core/domain/inventory` 补 `AuthPassword` 可选 `passwordRef`（`writeAuthMethodNode` 加 `0`/`1` 存在位）、`Host.aliases` 多别名（含 `dag.go`/`PlanImport` 冲突索引）、`Node.privilege`（`method`/`non_interactive`/`su\|doas` 可选 `prompt_pattern`，`sudo`/`none` 禁配）；④ `core/domain/security` 与 `core/domain/playbook` 补 UTF-8 Glob `blocked_patterns`、Playbook 全局/步骤 `privilege`、普通步骤 `retries`/`retry_delay`（`OutcomeUnknown` 禁重试）、YAML `settings`；⑤ `core/ports` 扩 `PrivilegeRequest.PromptPattern` 与多库 `VaultControlPort` 契约，同步更新 `core/ports/tck` 与 `core/internal/sim`。 | `core/domain/{secret,inventory,security,playbook,i18n}/**`, `core/ports/**`, `core/osfs/**`, `core/internal/sim/**` | `core/ports/tck` 全编译通过；`core/osfs` 三平台交叉编译与句柄级权限单测；`core/domain/secret` 跑通 `GOEXPERIMENT=runtimesecret`。 |
| **`M1-T4`** | **核心运行时、用例与引擎接线**：① `core/internal/gate`：`GateRequestSpec` 增仅评估期内存借用的 `CommandTexts []string`（绝不写入 `OperationBinding`/`audit.jsonl`），`blocked_patterns` 复用 `security.{ValidateGlob,MatchGlob}` 纳入 `computePolicyDigest`，全 Profile（含 `direct_operator`）命中返 `DecisionDeny`；② `core/internal/sshnet/{dial,priv,hostkey,forward}`：`AuthPassword(None)` 改惰性 `ssh.PasswordCallback`（`AuthComposite` 无交互/`BatchMode` 跳过）、`priv/command.go` 改 `/usr/bin/env LC_ALL=C ...` 支持 `DialectFish`/`DialectCsh`、`priv/prompt_match.go` 施 4 KiB 认证头有界窗口、27 项选项接线（含 `SSHFPLookupPort` 与受控转发）；③ `core/internal/usecase/{session,automation}`：`privilege.method: auto` 解析、持久化转发/TUN/`remote_command` 门控激活防线（仅显式 CLI `ssh` + 对应 `gate` 能力令牌生效，MCP/`ProbeShell`/SFTP/Playbook 绝不隐式激活）、6 级 `execution` 继承链、Playbook 重试基于可注入 `Clock`/Timer（`0 time.Sleep`）且守 `EnsureFSM` 幂等；④ `core/internal/mcpruntime` 与 `core/engine`：`TokenVerifier` 回调、`/mcp` & `/transfers/*` 强制鉴权、非 loopback 无 Token 启动 fail-closed、鉴权并发槽防 SSE 饥饿、全局 `DefaultExecution` 透传。 | `core/internal/{gate,sshnet,usecase,mcpruntime}/**`, `core/engine/**` | 10,000 种子 DST 覆盖 `blocked_patterns` 重放防护、Playbook `OutcomeUnknown` 禁重试与无 `time.Sleep` 退避；MCP HTTP 鉴权对抗与 SSE 防饥饿测试。 |

**`Gate GM1` 硬验收**（纯 `core/` 模块 `GOWORK=off` 独立过闸）：
```sh
go run ./scripts/ci/verify.go --stage=xopsvet
go run ./scripts/ci/verify.go --stage=core
go run ./scripts/ci/verify.go --stage=dst
(cd core && GOWORK=off GOEXPERIMENT=runtimesecret go test -race -shuffle=on -count=1 ./domain/secret/...)
(cd core && GOWORK=off go test -run='^$' -fuzz=. -fuzztime=5s ./domain/execution ./domain/option ./domain/inventory ./domain/security)
```

---

### Phase M2：宿主适配器、YAML/OpenSSH/CLI 接线与锁定 `core/v1.2.0`

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 必须联动项与验收重点 |
| :--- | :--- | :--- | :--- |
| **`M2-T1`** | **Vault 多后端升级与三平台旧钥匙串只读入口**：① `internal/host/vault/offline` 实现 `key_file` HKDF-SHA-256 解锁（`meta.json` `kdf: "hkdf-sha256"`，调 `osfs.ReadVerifiedPrivateFile`）、`offline.Spec` 注入 `Clock`/`ReadOnly`/`NonInteractive`/`KeyFile` 实现确定性 `unlock_idle_ttl` 自动锁库；② `internal/host/vault/router.go` 落地全后端统一 `read_only: true` 包装装饰器与多库控制面路由；③ `internal/host/vault/{wincred,keychain,secretservice}` 新增受控窄只读旧键读取方法（Linux `xops-store`/`xops-item` 经 `osfs.DialUnixVerified` D-Bus；Windows `xops:<store>/<item>`；macOS `xops:<store>`+`<item>` 只读核验不覆盖），为 M3 铺平零冗余链路。 | `internal/host/vault/**` | 全部真实后端 100% 过 `core/ports/tck`；`offline` HKDF 解锁与空闲自动锁库单测；零 `secrettaint` 违例。 |
| **`M2-T2`** | **OpenSSH 27 项解析、`yamlcodec`、`YAMLInventoryStore` 与 `cmd/xops` 装配**：① `internal/host/openssh` 支持新增 27 项指令解析与单 `t4` 自上而下折叠，全量跑通 `ssh -G` 差分预言机；② `internal/host/store/yamlcodec` 扩展 `ConfigDocument`（`Execution`/`MCP`/`VaultStoreDTO` 新字段/`HostDTO.aliases`/`NodeDTO.privilege`/`GuardrailConfigDTO.blocked_patterns`/27 项 `OptionLayerDTO`），顺带修复 `config_codec.go:333` `"critical"` 不一致；③ **`internal/host/store/inventory_store.go` 修复 `commitLocked` 保留 `st.doc.Execution` 与 `st.doc.MCP`**（补全顶层段 `CommitCAS` 无损往返测试），新增显式 `StatConfig`；④ `cmd/xops` 落实 `key_file`/`token_file`/`global_known_hosts_file` 路径拆解 `ScopedRootFS` 读取、MCP 沙箱互斥校验（禁落 `TransferRoot`/`ArtifactRoot`）、MCP 运行期全体 Vault 强制 `read_only=true` + 有界 `unlock_idle_ttl`、`secret.Verifier` 装配（`ports.Entropy` 32B 密钥）、`CLI > config.yaml mcp` 合并、以及 `config.yaml` 缺失时对 `XOPS_HOME`/`XOPS_CONFIG_DIR` 下 `xops_config.yaml` 的文件名级只读 `Stat` 探测并注入 `InventoryDoctor`。 | `internal/host/{openssh,store}/**`, `cmd/xops/**` | 全量 `ssh -G` 差分测试；`CommitCAS` 顶层段保真回归；MCP 沙箱越界拒载与 Bearer Token E2E 回归；`config.example.yaml` 同步更新。 |
| **`M2-T3`** | **入站驱动（CLI/TUI/MCP）与 `internal/i18n` 词条冻结**：① `internal/entry/cli/**`、`entry/tui`、`entry/mcpcmd` 适配新字段（`Host.aliases`、`Node.privilege`、Playbook 提权/重试/YAML `settings`、`xops mcp` 参数与 YAML 合并、`xops doctor` 与缺失 `config.yaml` 双语迁移提示、多库 `xops vault` 目标指定）；② 补齐 `M1`/`M2` 全部双语词条至 `internal/i18n/locales/{en,zh}/*.yaml`，**冻结 `core/domain/i18n` `CoreKeys`**，校验 `CoreKeys()+RootKeys()` 与双语 YAML 100% 双射。 | `internal/entry/**`, `internal/i18n/**` | `cross_layer_render_test.go` 与 `enLoc.RenderError(err) == err.Error()` 全绿；`i18nguard` 规则 1–5 0 违例。 |

**`Gate GM2` 硬验收**（先全量验收，随后打本地 **`core/v1.2.0`** Tag、根 `go.mod` 锁定 `v1.2.0` 并执行三模块 `GOWORK=off` 验收）：
```sh
go run ./scripts/ci/verify.go --stage=all
go run ./scripts/ci/verify.go --stage=cross
go run ./scripts/ci/verify.go --stage=dst
# 锁定 core/v1.2.0 Tag 并更新根 go.mod 后：
go run ./scripts/ci/verify.go --stage=all --gowork-off
```

---

### Phase M3：独立迁移工具 `cmd/xops-migrate` 与旧基线回归（零改 `core/`、零增 `CoreKeys`）

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 必须联动项与验收重点 |
| :--- | :--- | :--- | :--- |
| **`M3-T1`** | **旧基线只读解码与迁移 i18n 域**：① `internal/migrate/legacyschema` 解析旧 Schema v2 YAML 与旧 Playbook YAML，显式识别旧 Schema v1（`secret.key`/`xops_passwords.json`）并 fail-closed；② `internal/migrate/legacyvault`（`LayerMigrateVault`，0 `//nolint:`）实现旧离线库 `~/.xops/credentials` 无锁验签快照读（`CURRENT`/`XOPSCURR` → `MetaHash` → `vault.meta`/`XOPSMETA` → `XOPSMANF` → `items/<sha256(itemID)>.enc`，**零 `WithSidecarLock`**，默认跳过过期 `ExpiresAt` + `--include-expired`），调用 `M2-T1` 三平台旧键只读方法，支持显式授权下经 `ProcessPort` 读旧 `pass`/`helper v1`；③ 在根模块 `internal/i18n/internal/rootcatalog` 新增 `migrate.*` 域与配套 `en`/`zh` YAML（**零新增 `CoreKeys`**）。 | `internal/migrate/{legacyschema,legacyvault}/**`, `internal/i18n/**` | 校验对旧离线库目录只读执行前后目录条目/mtime 零变化（无 `.lock` 产生）；`xopsvet` 10 大分析器 0 违例。 |
| **`M3-T2`** | **纯转换引擎、两阶段原子执行器与 TTY/CI 决策器**：① `internal/migrate/transform` 实现标识符/`secret.Ref` 确定性重映射与联动更新、`<key>.pub` 优先的 `INV-F1` 指纹补算、6 态 `SudoMode` 与顶层 `password_prompt_pattern` 下推、`auto`/`otp` 展开、旧 Playbook 转换与非 `StepTemplate` `{{` / `copy`/`template` `sudo: true` 静态检测；② `internal/migrate/apply` 实现两阶段原子落盘（先写新库与新键并常量时间回读校验，全过后再写 `config.yaml` 与新随机 32B `~/.xops/vault.key`；macOS 同槽位只读核验、检测 `-25293`/`-25308`；可选只读拷入 `known_hosts`；落盘后跑通**同源引擎级 Dry-Load 校验**）；③ `internal/migrate/wizard` 实现 TTY 交互向导 + 非交互/CI 分层 Fail-Closed（检测并提示切换 `XOPS_CONFIG_DIR` 等旧环境变量，双语文本 + `--json` 报告）。 | `internal/migrate/{transform,apply,wizard}/**` | 覆盖全部 7 类残余不兼容项的 TTY 与 CI 双模态表驱动单测；部分失败中断绝不写 `config.yaml`；幂等防覆盖回归。 |
| **`M3-T3`** | **独立入口 `cmd/xops-migrate` 与旧基线真实样本 E2E**：实现极薄 `cmd/xops-migrate`（`plan`、`apply`、`playbook`、`version` + 六重门控 `//xops:buildvar`）；基于 `git show feat/openssh-compatibility:...` 提取/生成脱敏静态测试样本入 `internal/migrate/testdata/`，执行 `xops-migrate apply` → 真实 `cmd/xops` 加载与 `xops doctor` / `xops playbook validate` 全链路端到端回归。 | `cmd/xops-migrate/**`, `internal/migrate/testdata/**` | `go build ./cmd/xops` 产物零链接 `internal/migrate` 符号核验；全量 E2E 回归通过。 |

**`Gate GM3` 硬验收**：
```sh
go run ./scripts/ci/verify.go --stage=all --gowork-off
go run ./scripts/ci/verify.go --stage=cross
```
> 另须按 §3 矩阵在原生 Linux / Windows / macOS / FreeBSD 靶机/Runner 执行平台特性实测验收。

---

### Phase M4：双二进制发布卫生、规范与双语用户文档收口

| 任务 ID | 工作包内容 | 目标模块 / 包路径 | 必须联动项与验收重点 |
| :--- | :--- | :--- | :--- |
| **`M4-T1`** | **双二进制打包、CI 卫生与校验脚本收口**：更新 `Makefile`（跨平台矩阵同产 `xops` 与 `xops-migrate`，生成 `checksums.txt`）、`.github/workflows/release.yml`（采用隔离 `dist/` 或显式白名单匹配 `bin/xops.exe`、`bin/xops-*`、`bin/xops-migrate.exe`、`bin/xops-migrate-*`、`bin/checksums.txt`，**严格排除 `bin/xopsvet*` 且保留 Windows amd64 产物**）与 `scripts/ci/verify.go`（`--stage=cross` 与 `--stage=all` 纳入 `./cmd/xops-migrate`）。 | `Makefile`, `.github/workflows/release.yml`, `scripts/ci/verify.go`, `scripts/test_ci_changes.py` | 本地试跑交叉构建校验产物清单不含 `xopsvet` 且含 `xops.exe`/`xops-migrate.exe`；`test_ci_changes.py` 全绿。 |
| **`M4-T2`** | **架构 RFC、双语用户文档与 Agent Skill 收口**：在 `docs/development/v2-architecture-rfc.md` 索引表正式登记 **ADR-018**；同步更新中英双语对外用户文档（`docs/{guide,reference,troubleshooting}/**`、`docs/en/**`、`README.md`/`README_en.md`，新增中英双语《从 v1 升级至 v2 迁移指南》，同步 `config.md` 新字段与 `xops-migrate` 用法）及 `skills/xops-agent/**` 对外契约。 | `docs/development/v2-architecture-rfc.md`, `docs/{guide,reference,troubleshooting}/**`, `docs/en/**`, `README*.md`, `skills/xops-agent/**` | `npm run docs:check` 与 `npm run docs:build` 全绿；中英双语页面 100% 对齐。 |

**`Gate GM4` 最终发布验收**：
```sh
go run ./scripts/ci/verify.go --stage=all --gowork-off
go run ./scripts/ci/verify.go --stage=cross
go run ./scripts/ci/verify.go --stage=dst
python3 -m unittest discover -s scripts -p test_ci_changes.py -v
npm run docs:check
npm run docs:build
```

---

## 3. 旧基线测试向量与四平台原生验证矩阵

### 3.1 `internal/migrate/testdata/` 旧基线脱敏样本集（零真实机密）

从 `feat/openssh-compatibility` 结构精确构造（全部使用合成测试口令/密钥）：
1. **旧 Schema v1 拒载组**：无 `schema_version` 纯明文配置 + `secret.key` 加密配置，验证 fail-closed 升级引导；
2. **旧离线库双模式组**：真实 `XOPSCURR`/`XOPSMETA`/`XOPSMANF`/`items/<sha256(itemID)>.enc` 目录，分别覆盖 `unlock: key-file`（配 `credentials.key`）与 `unlock: prompt`（Argon2id），内含正常条目与已过期 `ExpiresAt` 条目；
3. **复杂 Schema 边界组**：含 `Host.alias` 多值、无 `login_password_ref` 的 `password` 身份、缺 `key_fingerprint` 的 `passphrase_ref`（配/不配 `.pub`）、`auth_type: auto`/`otp`、6 态 `sudo_mode` + 顶层/节点 `password_prompt_pattern`、57 项 `ssh_options`（含 `canonicalize_*`）、Glob `blocked_patterns`、`disabled: true`、`type: pass`、`helper v1`、`mcp:` 与非法字符 ID；
4. **旧 Playbook 语义组**：含 `targets.hosts`、`settings.{concurrency, sudo, on_error: stop|abort_all, timeout, execution}`、`step.{ignore_error, retries, retry_delay}`、非 `template` 步骤含 `{{ .Var }}` 与 `copy`/`template` 带 `sudo: true`。

### 3.2 四平台原生验证矩阵（恪守平台诚实原则）

| 目标平台 | 原生必验项（不可由交叉编译替代） | 执行环境 |
| :--- | :--- | :--- |
| **Linux** | `osfs.ReadVerifiedPrivateFile`（`O_NOFOLLOW` + `fstat` 拒绝 `0644`/软链）；D-Bus Secret Service 旧属性（`xops-store`/`xops-item`）经 `osfs.DialUnixVerified` 只读迁至新属性且保留旧条目；`ssh -G` 52 项全量差分；`fish` / `bash` / `zsh` 原生探针与提权回归。 | 本机 Linux / Ubuntu Runner |
| **Windows** | `osfs.ReadVerifiedPrivateFile` 句柄级 `GetSecurityInfo` Owner-Only DACL 校验（拒绝宽权限与 `%USERPROFILE%` 继承路径）；WinCred 旧 `xops:<store>/<item>` 只读迁至 `xops:<store>:<item>` 且保留旧条目；ConPTY 交互式 `xops-migrate` 向导；`bin/xops.exe` 与 `bin/xops-migrate.exe` 实机冒烟。 | 本地 KVM Windows 靶机 / GitHub Actions `windows-latest` |
| **macOS** | Keychain 同槽位（`xops:<store>` + `<item>`）只读核验零覆盖；不合规旧 ID 复制新槽位；模拟 CDHash 变更触发 `-25293`/`-25308` 提示链路；`purego` `CGO_ENABLED=0` 实机运行。 | GitHub Actions `macos-latest` |
| **FreeBSD** | 默认登录壳 `csh`/`tcsh` 下 `stage1ProbeCsh` 探针识别、`/usr/bin/env LC_ALL=C sudo|su|doas` 提权包装、零参数与带 `Argv` 脚本边界契约验证。 | 本地 KVM FreeBSD 靶机（遵循 VM 异常即停红线） |

---

## 4. 风险登记表与编码防踩坑备忘

| 风险项 | 触发后果 | 预防与兜底防线 |
| :--- | :--- | :--- |
| **满载包 / 临界单文件爆表** | `core/osfs`(2,999)、`core/ports`(2,973)、`usecase/session`(2,971) 等新增数行即违反 3,000 / 500 LOC 红线 | `M0-T1` 强制零语义变更预拆解，严守 `sealed*()` 与 `//xops:canonicalhash` 同包双铁律。 |
| **`xopsvet` 隐蔽提权或假阳性卡死** | `AllowNolint` 误放行 `LayerMigrateVault`；`hkdf.Key` `err` 槽染毒卡死 `M2-T1`/`M3-T1`；`PasswordCallback` 阻断 `M1-T4` | `M0-T2` 一次性修补 6 处护栏并补齐正负例 `testdata`，同提交同步 `AGENTS.md` §2/§4。 |
| **`CommitCAS` 静默清空 `execution:`/`mcp:`** | 用户执行任意 `xops hosts/nodes` 写命令后顶层段丢失 | `M2-T2` 强制更新 `inventory_store.go:commitLocked` 并写全段无损往返回归测试。 |
| **`blocked_patterns` Glob 误用正则** | 旧 `"*.sh"` 启动崩溃、`"curl*"` 退化匹配 `"cur"` 漏拦高危命令 | 强制复用 `core/domain/security/glob.go` 的 `ValidateGlob`/`MatchGlob`，纳入 `computePolicyDigest`。 |
| **27 项选项引发连接池串租或绕过门控** | 不同认证/信任策略复用同一连接；`ProbeShell`/MCP 隐式触发转发或 `remote_command` | 10 项入 `plan.TransportPolicySpec`；中间跳剥离 `Forward`/`Session`/`LocalExec`；转发/命令仅显式 CLI `ssh` + `gate` 激活。 |
| **Playbook 重试破坏 DST 或幂等性** | 用 `time.Sleep` 拖垮 10k DST；`OutcomeUnknown` 或已执行 `Ensure.action` 重复触发副作用 | 严守可注入 `Clock`/Timer、`OutcomeUnknown` 永不重试、`EnsureFSM` 已执行 `action` 禁整步重跑。 |
| **锁 `core/v1.2.0` 后 M3 返工重发 `v1.2.1`** | M3 临时需要新 `osfs` 原语或新 `CoreKeys` 迫使重发 `core` Tag | `ReadVerifiedPrivateFile` 在 `M1-T3` 前置落地；`M3` 100% 走根 `internal/i18n` `rootcatalog/migrate`，零新增 `CoreKeys`。 |
| **Release 误传 `bin/xopsvet` 或漏传 `xops.exe`** | 静态分析器二进制被发布给终端用户，或过窄通配漏掉 Windows amd64 | 隔离 `dist/` 或显式白名单（含 `xops.exe`/`xops-migrate.exe`/`checksums.txt`，严格排除 `xopsvet*`）。 |
