# XOps v2 剩余全功能对等与交互体验补齐设计规范（ADR-020）

> **关联架构文档**：[工程宪法（AGENTS.md）](../../AGENTS.md) · [XOps v2 全新架构定稿规范（RFC）](./v2-architecture-rfc.md) · [能力回补与迁移规范（ADR-018）](./v2-migration-design.md) · [SSH 与 OpenSSH 兼容性全量补齐规范（ADR-019）](./v2-openssh-compat-design.md) · [v1 vs v2 全量功能差异分析](./v2-feature-diff.md) · [本规范配套分阶段实施计划](./v2-feature-parity-implementation-plan.md)  
> **核验基线**：起步基线 `refactor/v2-architecture`（`core/v1.3.2` @ `71c4e51d4ceda458b29da8ba319674805bbffea4`） → 已完成实施并锁定 **`core/v1.4.0`**（打标提交 `38574219`，根 `go.mod` 锁版 `c1d75cde`，永久 0 `replace`）  
> **文档状态**：**已实施封板（ADR-020 v1.2，Phase P0–P5 全部落地并锁 `core/v1.4.0`，已在 `v2-architecture-rfc.md` 正式登记）**

> [!IMPORTANT]
> **架构宪法与零退让底线**
> ADR-019（v2.2）已将 SSH / OpenSSH 兼容性 5 簇 15 项能力清零闭环；本规范（ADR-020）面向 [v1 vs v2 全量功能差异分析](./v2-feature-diff.md) 中剩余的 **6 大功能与交互体验分支（Branch A–F）**，在**零妥协恪守既有工程宪法**的前提下实现全功能对等与架构超越：
> 1. **0 新增第三方生产依赖**：`core/go.mod` 与根 `go.mod` 不引入任何新外部库——终端进度条、`sftpshell` 行编辑器（历史/搜索/补全/字素编辑）全部纯 Go 零外部依赖实现，TUI 表单/弹窗/主题严格仅使用既有 `bubbletea/v2` + `lipgloss/v2`（零 `bubbles`/`huh`/`progressbar`/`uniseg`/`x/term`）。
> 2. **10 大 `xopsvet` 护栏零放宽**：不扩张 `AllowOSFSPrimitives`、`AllowNolint`、`AllowSecretPlaintext`（维持既定 6 包）白名单；不放宽 `archbound`、`linearlease`、`secrettaint`、`osboundary`、`noimplicit`、`failclosed`、`i18nguard`；所有非特权包与全仓测试文件严守 **0 `//nolint:`**。
> 3. **既有安全边界零倒退**：全链路严守 `gate.WithAuthorized` 包裹 `pool.WithLease`/`pool.WithMultiLease`、`floor.Join` 单调风险抬升（禁 `OrElse` 降级）、`INV-F1`（已绑定 Vault 加密私钥绝不回退交互口令）、MCP 物理隔离（`OperatorReadFS == nil`、`Interaction == nil`、`DisallowForwardAgent == true`、`disallowLocalFsOp == true`）、`core/` 零运行期 `Locale` 与 O(1) 崩溃审计对账。

---

## 0. 双路架构师对抗评审修订记录（v1.1 / v1.2）与架构红线

### 0.1 v1.1 / v1.2 双路架构师评审修订记录

本版完整吸收两路独立首席架构师两轮源码级对抗评审的全部 `P0`、`P1` 与 `P2` 审计裁决，核心收敛如下：

1. **Offline Vault 维护密码学闭环、跨进程锁与 `cmd/xops` 接线（P0-1）**：
   - 将 `ports.VaultMaintenancePort` 签名修正为 `Rewrap(ctx, req, currentPass, newPass *secret.SecretBox)` 与 `Reencrypt(ctx, req, pass *secret.SecretBox)`（仅对应解锁模式为 `key_file` 时允许传 `nil`），解决 `offline.Vault` 内存不缓存明文 DEK/KEK 的密码学闭环；
   - 明确既有 v2 离线库 **`generation == 0` 向前兼容**（沿用 `items/<sha256>.enc` 与 AAD `itemAADPrefix + ref.String()`、`format.go` 可选 `generation` 字段）；`PutAndVerify`/`Delete` 改持 `vault.meta.lock` **`LockShared`** 与 `Reencrypt`/`Rewrap` **`LockExclusive`** 互斥防跨进程竞态；`passphrase <-> key_file` 切换同步生成/校验 32B `0600` 密钥文件并 CAS 更新 `config.yaml` `vault.stores.<name>.unlock`；支持 `--store <name>` 经 `VaultControlRouter.ControlFor` → 具名 `VaultMaintenancePort` 断言路由；
   - `cmd/xops/main.go:runProcessWithContext` 将 `--kdf-helper` 早期分发置于 **`i18n.LoadCatalog()` 之前**（零词库分配）；`cmd/xops/vault_wire.go:92`（`buildDefaultVaultAdapters`）与 `:276`（`instantiateOfflineVaultStore`）**双构造路径**同步注入 `KDFProcess` + `KDFSpec`（经 `ports.NewProcessSpec`）；在 `go test` 的 `*.test` 测试二进制下自动回退进程内 KDF 避开 Go `testing` 标志解析冲突。
2. **批量 `exec --prompt-password` 严格遵守 `SecretBox` 单协程与 `linearlease`（P0-2）**：
   - 取消“跨并发 `n.Go` 共享借用 `*secret.SecretBox`”方案（违反 `core/domain/secret/box.go:7-22` 单协程不变量并被 `tools/xopsvet/analyzers/linearlease/escape_checks.go:81,359-363` 静态拒绝）；
   - 当批量 `exec` 使用 `--prompt-password`（无 `--password-ref`）时，在 `InteractionPort.PromptSecret` 同步闭包内执行**单协程顺序循环（`0 n.Go`，有效并发 = 1）**；完整 `--concurrency N` 由 `--password-ref`、节点 `PrivilegePasswordRef` 或 `--privilege-non-interactive` 提供（各 `n.Go` 协程独立经 `Vault.WithSecret` 借用）。
3. **`linearlease` 标注修正、交互 `ssh` 零启发式握手与提权 `sftp-server` 帧边界（P0-3）**：
   - `WithPrivilegedStream` 与 `WithPrivilegedRemoteFS` **仅保留方法级 `//xops:syncclosure`（移除方法级 `//xops:borrowed`）**，仅在 `opener`/`password` 参数上标注参数级 `//xops:borrowed`（防 callback `rfs`/`stream` 被误标为 `borrowed` 阻断 `SCPUpload`/`SCPDownload` 与 `sessrt` 并发协程，退出回调后由适配器 `atomic.Bool` 强制失效）；
   - 在 `core/ports/portval` 新增专用 `PrivilegeStreamRequest`（模式 `InteractiveShell | SFTPServer`，零伪造 `CommandPlan`），将 `PrivilegedStreamHandle.Signal` 对齐为 `Signal(ctx context.Context, signal string) error`；
   - 交互式 `ssh --sudo/--su/--doas` 全部以 `/bin/sh -c` 包装先输出 128-bit 加密随机 `readyToken`（`priv/framing.go:335`）再 `exec` 登录 Shell（**零启发式提示符猜测**）；由专用 `sessrt.RelayPreparedStream` 承接预启动流；遇原生 OpenSSH Master（`UsesDirectNativeTTY()==true`）按 `ControlMaster=auto/autoask` 回退直连 `pool.WithLease`，显式 `-S`/`ControlMaster=yes` 返回 `ports.ErrUnsupported`；
   - 非 PTY 提权 `sftp-server` 改为在 **`stdout`** 上紧邻 `exec` 前输出 `XOPS_PRIV_SFTP_READY:<rand>\n`、剥离前置 MOTD/rc 噪音入 `diagBuf` 后将 `io.MultiReader(bytes.NewReader(tail), stdoutPipe)` 交予 `sftp.OpenStream`，并在 `conc.Nursery` 中持续排空 `stderr` 防 SSH 扩展数据窗口死锁；明确将非 PTY 提权 SFTP 限定为 `sudo`（`-S`/`-n`）与 `doas -n`（交互口令 `su`/`doas` 或 `Defaults requiretty` 失败关闭返回 `KeyPrivSFTPRequiresSudoOrNoPass`）；路径探测补充 `/usr/local/libexec/sftp-server` 与 `/opt/homebrew/libexec/sftp-server`。
4. **`core/osfs` `PermissionTightener` 与 Phase P0 预拆解扩容（P0-4）**：
   - 将 `core/osfs`（2,969 LOC → 下沉纯辅助至 `core/osfs/internal/osfsutil` 腾出 `>= 100–250 LOC`）、`core/ports/tck`（2,825 LOC → 下沉至 `tck/internal/...`）与 `core/internal/sim`/`sim/memtree` 纳入 **`P0-T1`** 预拆解；并在 §3 显式锁定 `core/events`、`core/internal/pool`、`core/domain/{fsm,pathalg,execution}` 为 `+0 LOC`；
   - 在 `core/ports/localfs.go` 新增具名可选端口 **`ports.PermissionTightener`**（Unix `O_NOFOLLOW` + `uid == euid` `Fchmod`，Windows Owner-Only DACL），由 `core/osfs.ScopedFS` 与 `sim` 实现；为 `DoctorFix` 显式装配 `ScopedRootFS`、`KeySignerPort`（复用 `InspectPrivateKeyFingerprint` at `core/ports/vault.go:201`）、`AuditReconcileFunc` 与路径。
5. **MCP 四项工具协议精确化（P0-5 / P0-6）**：
   - `terminal_exec` `spill_mode: "remote_cache"`（**v1.2 最终闭环**）：彻底移除 `tool_exec.go` 执行后再二次调用 `r.transfer` 的自相矛盾路径（避免 `strict_agent` 下后置 `CapFileMut` 二次审批死锁与 `/root/.cache/...` 事后升格），改为下沉至 `usecase/session` 在**同一个 `gate.WithAuthorized[security.CapExecute]` → `pool.WithLease` 作用域内**经 `(*pool.Lease).OpenRemoteFS(leaseCtx)` 实现——在执行前 `Canonicalize` 阶段绑定规范 `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log` + `Parameters["spill_mode"]="remote_cache"` + `BaseRisk >= RiskModerate`，执行后同租约 `Lstat` 防软链 + `MkdirAll` + `WriteFileAtomic`（`0600`，`<= 10 MiB`），后置 I/O 失败降级为非致命 `spill_error` 保留 `ExecutionOutcome`；
   - `transfer` 工具：明确在 `protocol/schemas_spec.go` 与 `tool_transfer.go` 新增两个独立一次性沙箱动作 **`action: "upload" | "download"`**（`recursive: false|true`，走 `SCPUpload` `NewScopedUploadSource` / `SCPDownload` + `r.transferRoot` + `SymlinkReject`，`r.transferRoot.IsNone()` 失败关闭），与单文件 WAL 8 动作彻底正交；
   - `file stat`：改由单租约 **`usecase/transfer.StatTree`** 实现（单次 SFTP 会话、单次审计，消除 N+1 放大）；
   - `tunnel`：注入 `Clock` 至 `RegistryConfig`，在 `Server.Close` 与 `ClearTrackedHandles` 确定性回收 TTL `conc.Nursery` 与单句柄取消信号，补充 TTL 到期审计/事件、并发在途 `request_id` 互斥与 `ReusedExisting`（`Handle()==None`）语义，`specDigest` 绑定 `target+PlanDigest+ForwardSpec+BindOptions+ttl_seconds`，`ttl_seconds` 保持 `uint64`（满足 `noimplicit/duration_dto.go:72`）。
6. **`rootcatalog` 零 `xopsvet` 变更分包与 `Gate GP3` 词库双射（P0-7）**：
   - 遵循 `tools/xopsvet/analyzers/archbound/rules.go:94-105`：`internal/i18n/internal/rootcatalog` 不可路由子包，改为由 **`internal/i18n` 直接导入**兄弟叶包 `internal/i18n/internal/rootcatalog/{cli,tui,sftp,vault}`（各叶包生产仅导 `"slices"`，0 `xopsvet` 变更）；
   - `locales/{en,zh}/*.yaml` 对 P1–P3 词条在 **`Gate GP3` 前**即同步补齐双射，`P4-T3` 增量收口 P4（`sftpshell` + `tui`）词条与 `rootcatalog` 分包。
7. **P1/P2 精细收口**：
   - `EnrollTOTP`：在 `core/domain/secret` 新增 `WithCanonicalOTPAuthURI`（在 `secret.Do` 内直接读 `box.raw` 避开 `box.Use`，纯 Go RFC 4648 Base32 校验不导入不在白名单的 `"encoding/base32"`）；
   - `sftpshell`：`WithoutOperatorReadFS()` 同步置 `disallowLocalFsOp = true` 且 `LocalFsOp` 要求 `ExplicitCLI: true`；明确 `ScopedLocalOnly == false` 时锚定 `s.localDir` 父目录（`ScopedRootFS` + `SymlinkReject` + `ProtectedMatcher`）与后序遍历 `lrm -r`；`RawTerminal.WithRaw` 严格限定于单行 `ReadLine` 并在派发任意命令前退出 raw 模式，禁将 `borrowed` `term` 存入结构体或 `n.Go`；
   - `scp` 中继：复用 `pool.WithMultiLease` 内置排序去重，增加同 `(dev,ino)` 自拷贝与子树重叠（`scp -r h:/a h:/a/sub`）拒绝、双端 Round-2 规范化与双计划 `OperationBinding`、以及中继提权归属与 `MaxConnsPerHop` 说明；
   - `tui` 与入口 Mock：新增单次 CAS 三实体（`Host`+`Identity`+`Node`）原子 Upsert；`MaskedInputModal` 全程纯 `[]byte` 零 `string` 转换；`sftpshell.TransferClient` 与 `tui.EngineClient` 新增能力采用具名可选接口保持既有测试桩兼容；`exec --shell` 登记入 `clikit/lang_scan.go`（`scanSSHOrExecPre`）前置标志。
8. **v1.2 最终复核精细校准**：将 `terminal_exec` `remote_cache` 完整收归 `usecase/session` 单作用域 `(*pool.Lease).OpenRemoteFS` 彻底消除 `strict_agent` 二次审批死锁；并精确校准 `ports.ProcessSpecInput.Command`、`ports.RemoteFSPort.{WithReadFile,ReadChunk,WriteChunk,WriteFileAtomic}`、非 PTY SFTP 双流分工（`stderr` 扫 `promptToken` / `stdout` 扫 `READY` 帧即刻移交）及 `P2` 词库文件名。

### 0.2 核心架构约束

1. **三模块边界与渐进兼容**：
   - `core/` 保持无宿主假设六边形核心，新增出站扩展能力统一使用**具名可选接口**（严守 `noimplicit` 禁匿名接口断言）与 `core/ports/portval` 精确类型别名零破坏重导出，保障 `go.work` 联合开发期根模块零编译破坏；
   - `core/events`（2,960 LOC）、`core/internal/pool`（2,915 LOC）及 `core/domain/{fsm,pathalg,execution}` 承诺保持 **`+0 LOC`**；`core/osfs`（2,969 LOC）通过 P0 下沉零特权纯辅助至 `core/osfs/internal/osfsutil` 腾出安全余量以承载最小权限修复原语 `PermissionTightener`，0 特权白名单扩张。
2. **作用域闭包与污点封闭**：
   - 提权口令 `*secret.SecretBox`（`//xops:borrowed`）永不跨越 goroutine 边界、永不存入结构体字段；交互式提权 PTY 与提权 `sftp-server` 均在 `core/internal/sshnet/priv` 同步调用栈内直接操作 `(ports.RemoteSession).StdinPipe` 完成口令注入并退出明文作用域，再通过 `//xops:syncclosure` 回调向调用方移交已提权流；
   - 离线 Vault 维护操作（`rewrap`/`reencrypt`）将 AEAD 构造与密文重加密封锁于 `internal/host/vault/offline` 内部紧凑函数，使 `cipher.AEAD` 100% 满足 `secrettaint` `tracesOnlyToSafeAEAD`；
   - TUI 绝不加入明文白名单，解锁统一走既有 `Engine.VaultUnlockFromBytes` 并在提交/取消/ESC 时 `defer clear(buf)` 清零纯 `[]byte` 缓冲。
3. **双轨 i18n 与门控强制**：
   - `core/` 保持零文案库、零运行期 `Locale`；所有新增错误/提示均登记 `CoreKeys`/`RootKeys` 并保持 `enLoc.RenderError(err) == err.Error()`；
   - `sftpshell` 本地写操作与命令执行（`lmkdir`/`lrm`/`lcp`/`lmv`/`!`/`lexec`/`shell`/`exec`）、`doctor --fix`、Offline Vault 维护写操作、远端到远端中继传输、批量提权均 100% 经 `gate.WithAuthorized` 与 `blocked_patterns` 管控，无任何绕过引擎直调宿主 OS 的后门。

### 0.3 永久明确排除项（Non-Goals）

以下旧版特性因与 v2 安全宪法或架构模型冲突，经用户明确确认**永久不恢复**：

| 排除项 | 旧版行为 | v2 永久排除理由与合规替代方案 |
| :--- | :--- | :--- |
| **`-I` / `--ifile` 主机列表文件** | `exec`/`scp` 接受任意裸文本文件作为临时目标清单 | 破坏强类型资产图与 `OriginManaged`/`OriginAdHoc` 隔离；统一由 v2 选择器（`--all`/`--nodes`/`--tags`/`--exclude-nodes`/`--exclude-tags`）与 `xops config import --format csv\|openssh` 替代。 |
| **远端 `/var/log/*.log` 自动扫描** | TUI 日志选择页自动在远端执行扫描枚举 `/var/log/*.log` | 引发隐式权限探测、未知远端副作用与高噪音误报；TUI 日志视图改为显式手动输入路径 + 受控 `CapInspect` Docker 容器选择器（`docker ps` / `docker logs`）。 |
| **内置 `pass` 直连后端** | 主程序内嵌解析 `pass` 密码库与 GPG 调用 | 违反 `CGO_ENABLED=0` 最小攻击面与单一凭据边界；统一经既有 `external_helper` 协议接入（`xops-migrate` 仅在迁移期只读导入旧 `pass`）。 |
| **`guardrail.disabled` 与降级回退** | 允许配置完全关闭安全护栏或失败降级放行 | 违反零妥协安全宪法；v2 始终开启 `gate.WithAuthorized` + 全 Profile `blocked_patterns`，且按半格 `floor.Join` 单调计算风险等级。 |
| **MCP `OperatorReadFS` 开放** | 旧版未物理隔离 Agent 宿主任意路径读取 | 违反 MCP 纵深防御红线；MCP 组合根永久强制 `OperatorReadFS == nil`、`Interaction == nil`、`DisallowForwardAgent == true`、`disallowLocalFsOp == true`，文件传输与制品落盘严格锁定 `--transfer-root` / `--artifact-root`（`ScopedRootFS`）。 |
| **Playbook 非 `template` 步骤 `{{ .Var }}` 插值** | 加载期对 `shell`/`script`/`copy`/`ensure` 全部字符串字段执行模板替换 | 破坏静态 AST 摘要绑定与 `blocked_patterns` 确定性审计；`Vars`/`ExtraVars` 永久仅在 `StepTemplate` 源内容渲染时生效。 |

---

## 1. 能力全景矩阵（6 大分支 A–F）

| 分支 | 能力域 | 旧版缺口 / 现状痛点 | ADR-020 v1.2 架构对齐设计 | 涉及模块与核心包 | 核心安全/并发不变量与 `xopsvet` 零放宽方案 |
| :---: | :--- | :--- | :--- | :--- | :--- |
| **A** | **统一提权体系**（`ssh` / `scp` / `sftp` / 批量 `exec`） | `ssh` 无 `--sudo`；`scp`/`sftp` 无法以 root 读写受限路径；`exec` 批量硬拒提权（`exec_parse.go:385-387`） | 复用统一提权选项族；新增 `ports.PrivilegedStreamPort`（`//xops:syncclosure` + 128-bit `readyToken` 包装 + `sessrt.RelayPreparedStream`）与 `ports.PrivilegedRemoteFSPort`（`stdout` `READY` 帧剥离噪音 → `exec sftp-server` → `sftp.OpenStream` + `stderr` 排空）；开放批量 `exec` 提权（并发走 `PasswordRef`/免密；`--prompt-password` 单协程顺序循环） | `core/ports`, `core/internal/sshnet/{priv,sftp}`, `core/internal/usecase/{session,transfer,automation}`, `core/engine`, `internal/entry/cli/{clikit,cmdssh,cmdtransfer}` | 全部提权 `floor.Join` 抬升 `RiskDangerous`；仅方法级 `//xops:syncclosure` + 参数级 `//xops:borrowed`（适配器 `atomic.Bool` 失效）；`stdinPipe` 留于 `priv` 满足 `secrettaint`（0 放宽）；非 PTY SFTP 限定 `sudo`/`doas -n`；批量 `--prompt-password` 0 `n.Go` 守单协程 `SecretBox` |
| **B** | **批处理分发、脚本执行与纯 Go 进度条** | `scp` 仅单机且无远端中继、无进度条；`exec` 无 `--shell` 与管道 stdin 脚本模式 | `scp` 批量上传（统一选择器 + 逐节点 `OperationStream`）；`scp` 远端→远端纯内存流式直转（复用 `pool.WithMultiLease` 内置排序去重 + 同 `(dev,ino)`/子树重叠拒载 + 双端 Round-2 规范化）；纯 Go ANSI 进度条订阅 `events.TransferProgressEvent`（仅 `stderr`）；`exec --shell <file\|->`（前置标志登记 `lang_scan`）+ 无位置命令非 TTY 自动 `PlanKindScript` | `core/internal/usecase/{transfer,automation}`, `core/engine`, `internal/entry/cli/{progressui,clikit,cmdssh,cmdtransfer}`, `internal/entry/sftpshell` | **`core/events` +0 LOC**、**`core/internal/pool` +0 LOC**；中继 `CapTransfer` 双计划绑定；`exec` 有位置命令时保持 stdin 透传；脚本全量预过 `blocked_patterns` 与字节上限 |
| **C** | **Offline Vault 全生命周期运维与 `kdfhelper` 隔离** | 无在线 `inspect`/`rewrap`/`reencrypt`/`clone`/`restore`/`prune`；主 CLI 未接线既有 `XOPSKDF2` 子进程 | 新增具名可选 `ports.VaultMaintenancePort`（`Rewrap` 传 `currentPass+newPass`，`Reencrypt` 传 `pass`）；`offline.Vault` 兼容 `generation == 0`、`LockShared`/`LockExclusive` 互斥、CAS 同步 `config.yaml`、`VaultControlRouter` 路由；`cmd/xops` 在 `i18n.LoadCatalog()` 前分发 `--kdf-helper` 并双路径注入 `KDFProcess` + `KDFSpec` | `core/ports`, `core/internal/usecase/credential`, `core/engine`, `internal/host/vault/offline`, `internal/host/sys`, `internal/entry/cli/cmdasset`, `cmd/xops` | 全部写运维过 `CapMutate` `RiskDangerous`；`reencrypt` 紧凑函数守 `tracesOnlyToSafeAEAD` 0 违例；`prune` 严禁删活跃 `.lock`；`cmd/xops` 零 `os/exec`（经 `sys.ResolveSelfExecutable`），四平台原生可用零 cgroup 依赖（`*.test` 回退进程内） |
| **D** | **交互式 SFTP Shell**（`sftpshell`） | 退化为 `bufio` 逐行读取 + 固定 `sftp> `；缺历史/搜索/补全/glob/`cp`/`ll`/本地写/命令执行/进度条 | 纯 Go 零依赖行编辑器（`sftpshell/internal/{lineedit,complete,history}`），单行 `RawTerminal.WithRaw` 退场后派发命令，注入 `HistoryStore`（`0600` 500 行）；补全 glob、远端 `cp`、`ll`/多列 `ls`、覆写确认、进度条、`lmkdir`/`lrm`(后序递归)/`lcp`/`lmv`、`!`/`lexec`、`shell`/`exec` 与 batch 遇错即停 | `core/internal/usecase/transfer`, `core/engine`, `internal/entry/sftpshell/**`, `cmd/xops` | `sftpshell` 严格 0 `os`/0 `osfs`/0 `ports`/0 `host/**`；禁将 `borrowed` `term` 存结构体或 `n.Go`；**所有本地写与 `!`/`lexec`/`shell`/`exec` 100% 走受门控 `core/engine` 方法**（`ExplicitCLI: true`，`WithoutOperatorReadFS` 物理设 `disallowLocalFsOp=true`） |
| **E** | **TUI 全功能管理与观测工作台** | 仅只读观测 + 固定 `/var/log/syslog` + 固定暗色主题；缺 CRUD/多选标签/Vault 加解锁/Docker 日志/进度条 | 仅用 `bubbletea/v2` + `lipgloss/v2` 拆出 `tui/internal/{tuiform,tuiview,tuitheme}`；补齐单次 CAS 3 实体节点 CRUD（含可选 `ProbeShell`）、多选+批量标签、Vault 加解锁（纯 `[]byte` 零 `string`）、监控彩色进度条/暂停/升降序、明暗自适应、手动日志路径 + `CapInspect` Docker 容器选择器 + 搜索/过滤/高亮 | `core/internal/usecase/{inventory,observability}`, `core/engine`, `internal/entry/tui/**`, `internal/i18n` | 零 `bubbles`/`huh`；`tui` 零明文白名单扩张（经 `Engine.VaultUnlockFromBytes` + `defer clear(buf)`）；**严禁 `/var/log/*.log` 自动扫描**；具名可选接口兼容既有测试桩；全部副作用经 `conc.Nursery` 监管并保持大写 `L` 双语热切 |
| **F** | **资产探测/入库 CLI、`doctor --fix` 与 MCP 细粒度能力** | `ProbeShell`/`WithPendingEnrollment` 未接 CLI；无 `enroll-totp`/`--remember`/`doctor --fix`；MCP 缺输出折叠/行号/树/模糊补丁/目录递归/`tunnel list`+幂等+TTL | CLI 增 `hosts probe`、`hosts add-node --verify`、`ssh/scp/sftp --remember`、`creds enroll-totp`（`secret.WithCanonicalOTPAuthURI`）/`enroll-challenge`、`doctor --fix`（`ports.PermissionTightener` + `KeySignerPort` + `AuditReconcile`）；MCP 增强 `terminal_exec`、`file`（含单租约 `StatTree`）、`transfer` 新增 `upload`/`download`、`tunnel`（`list`/`request_id`/`ttl_seconds`） | `core/osfs`, `core/ports`, `core/domain/secret`, `core/internal/usecase/{inventory,credential,transfer,session}`, `core/internal/mcpruntime/**`, `core/engine`, `internal/entry/cli/{cmdasset,cmdops,cmdssh,cmdtransfer}` | `--remember` 仅 CLI 物理禁入 MCP；`doctor` 默认只读、`--fix` 走 `CapMutate` 4 类确定性白名单；MCP 保持 `OperatorReadFS == nil`，`remote_cache` 非致命 `spill_error` 不丢执行结果，`transfer` 限 `--transfer-root` + `SymlinkReject`，`tunnel` 注入 `Clock` + 托管 `Nursery` 零 `goleak` |

---

## 2. 分支详细架构设计

### 2.1 分支 A：统一提权体系（`ssh` / `scp` / `sftp` / 批量 `exec`）

#### 2.1.1 统一提权选项族与单调风险提升

在 `internal/entry/cli/clikit` 抽离可复用的提权选项绑定与解析辅助（同步登记至 `clikit/lang_scan.go` 预扫描表），使 `ssh`、`exec`（含单机与批量）、`scp`、`sftp`（交互与 15 个单步子命令）共享完全一致的提权选项族：

- 方法选择：`--privilege <auto|sudo|su|doas|none>` 及简写互斥标志 `--sudo` / `--su` / `--doas`；
- 目标用户与模式：`--privilege-user <user>`（默认 `root`）、`--privilege-non-interactive`（不提示口令，适用于免密 `NOPASSWD` 或已绑定 `PasswordRef`）、`--privilege-prompt-pattern <regex>`；
- 口令来源：`--password-ref <secret_ref>`（指向 `SecretVault` 引用）与 `--prompt-password`（显式交互式读取口令入临时 `*secret.SecretBox`）；
- SFTP 专用覆写：`scp` / `sftp` 额外支持可选 `--sftp-server <remote_abs_path>`（须通过 `pathalg.ParseRemotePath` 且校验不含空白或 Shell 元字符）。

**风险半格约束**：任何启用提权（`Method != PrivilegeNone`）的操作，在 `usecase/session`、`usecase/transfer` 与 `usecase/automation` 中均通过风险半格 **`floor.Join(security.RiskDangerous)`** 单调抬升至 **`RiskDangerous`**，禁止调用方通过 `req.Risk` 降级。

#### 2.1.2 `ports.PrivilegedStreamPort`、`PrivilegeStreamRequest` 与 `ssh` 交互式提权 PTY 交接

现有 `core/ports/session.go:181-188`（`NewPrivilegeRequest`）强制要求 `Command.IsValid()`（仅面向一次性命令），且 `core/internal/sshnet/priv/escalator.go:17`（`Escalator.RunPrivileged`）在命令结束后即关闭会话。为同时满足以下全部静态与运行期约束：
- `tools/xopsvet/analyzers/secrettaint/sinks_narrow.go:91-187`（`isAllowedPrivEscalationWrite` 仅放行精确溯源至局部 `(ports.RemoteSession).StdinPipe` 的写入）；
- `tools/xopsvet/analyzers/linearlease/facts.go:92,142,179-206`（**绝不能在方法级添加 `//xops:borrowed`**，否则会将回调入参 `stream`/`rfs` 标记为 `borrowed`，导致 `sessrt` 与 `SCPUpload`/`SCPDownload` 并发 `n.Go` 协程捕获触发 `escape_checks.go:360` 报错；改为**仅方法级 `//xops:syncclosure` + 参数级 `//xops:borrowed`**，并在回调退出时由适配器 `atomic.Bool` 强制失效流/句柄）；

在 `core/ports/portval` 新增不可变值对象 **`PrivilegeStreamRequest`**（经 `core/ports` 精确类型别名零破坏重导出，含 `Mode: PrivilegeStreamModeInteractiveShell | PrivilegeStreamModeSFTPServer`、提权策略与可选 `SFTPServerPath`，无需伪造 `CommandPlan`），并在 `core/ports/session.go` 新增具名可选接口 **`ports.PrivilegedStreamPort`** 与 **`ports.PrivilegedStreamHandle`**：

```go
// core/ports/session.go（渐进兼容具名可选接口，严禁匿名接口断言）

// PrivilegedStreamHandle 表示已完成提权认证握手、可直接交接数据面的远端提权会话流；
// 退出 WithPrivilegedStream 回调后底层适配器通过 atomic.Bool 强制吊销后续读写与控制调用。
type PrivilegedStreamHandle interface {
    // Stdin 返回已提权会话的标准输入写端（提权握手口令阶段已彻底结束）。
    Stdin() io.WriteCloser
    // Stdout 返回已剥离握手前导并拼接尾部残余字节的干净标准输出读端。
    Stdout() io.Reader
    // Stderr 返回标准错误读端（PTY 模式下可为 nil）。
    Stderr() io.Reader
    // ResizePTY 转发终端尺寸变更至底层提权 PTY 会话。
    ResizePTY(ctx context.Context, size TerminalSize) error
    // Signal 向底层提权会话发送远端信号（与 ports.RemoteSession.Signal 签名 100% 对齐）。
    Signal(ctx context.Context, signal string) error
    // Wait 等待底层已提权会话退出并返回确定性三态结果。
    Wait(ctx context.Context) (execution.ExecutionOutcome, error)
}

// PrivilegedStreamPort 为支持“同步提权握手 -> 作用域流交接”的提权器可选扩展契约。
// 注意：仅标注方法级 //xops:syncclosure，不标注方法级 //xops:borrowed，
// 仅在 opener 与 password 形参标注 //xops:borrowed（对齐 transfer.withLeasedRemoteFS 模式）。
type PrivilegedStreamPort interface {
    //xops:syncclosure
    WithPrivilegedStream(
        ctx context.Context,
        //xops:borrowed
        opener SessionOpener,
        req PrivilegeStreamRequest,
        //xops:borrowed
        password *secret.SecretBox,
        streams ExecStreams,
        fn func(ctx context.Context, stream PrivilegedStreamHandle) error,
    ) (execution.ExecutionOutcome, error)
}
```

**交互式 `ssh --sudo/--su/--doas` 零启发式加密 `READY` 握手与无缝交接时序**：

```mermaid
sequenceDiagram
    participant CLI as "cmdssh (CLI)"
    participant UC as "usecase/session"
    participant Gate as "gate.WithAuthorized"
    participant Pool as "pool.WithLease"
    participant Priv as "sshnet/priv.Escalator"
    participant SSH as "Remote SSHD"
    participant Term as "TerminalHandle"

    CLI->>UC: InteractiveSSH(req + PrivilegePolicy)
    UC->>Gate: WithAuthorized[CapExecute] (RiskDangerous)
    Note over UC: 若目标命中 DirectTTYRemoteSession:<br/>auto/autoask 回退直连; -S/yes 返 ErrUnsupported
    Gate->>Pool: WithLease(SealedConnectionPlan)
    Note over UC: 预查 termPort.Size() 构造初始 PTYRequest
    Pool->>Priv: WithPrivilegedStream(lease, InteractiveShell, pwdBox, PTY=Some)
    Note over Priv: 同步协程内获取 stdinPipe := sess.StdinPipe()
    Priv->>SSH: Start(包装 /bin/sh -c 'printf %s <readyToken> >&2; exec "${SHELL:-/bin/sh}" -l')
    SSH-->>Priv: 随机提示帧 <promptToken>
    Note over Priv: pwdBox.Use -> stdinPipe.Write (secrettaint 精确白名单)
    Priv->>SSH: 写入口令 + 换行 (随即脱离 pwdBox 作用域)
    SSH-->>Priv: 精确 128-bit <readyToken> (零启发式提示符猜测)
    Note over Priv: 剔除提示回显，封装 io.MultiReader(tail, stdoutPipe)
    Priv->>UC: 同步回调 fn(ctx, streamHandle)
    UC->>Term: WithRawTerminal -> stream.ResizePTY -> sessrt.RelayPreparedStream
    Term<<->>SSH: 双向透明 PTY 交互 + EscapeFilter + relayOutputMux + ResizePTY
    SSH-->>Priv: 进程退出 (ExitStatus)
    Priv-->>Pool: atomic.Bool 失效 stream + 释放 sess + 返回 ExecutionOutcome
    Pool-->>Gate: 归还租约 + auth.ReportOutcome
```

1. **零启发式提示符猜测（安全硬约束）**：
   - 严禁直接裸跑 `sudo -i` / `su -` / `doas -s` 靠猜测远端 Shell 提示符判断提权成功（否则自定义 `PS1` 挂起，或远端 MOTD/Banner 伪造 `Password:` 及 `NOPASSWD` 跳过认证时导致明文口令被回显打入已提权交互 Shell）；
   - 所有交互方法（`sudo`、`su` 经既有 `suBootstrapScript` `priv/command.go:22`、`doas`）统一包装短引导器 `/bin/sh -c 'printf %s <readyToken> >&2; exec "${SHELL:-/bin/sh}" -l'`（128-bit 加密随机 `readyToken` 复用 `priv/framing.go:335`），仅在收到精确 `readyToken` 后才结束认证阶段并进入 `fn` 交接；口令失败/超时立即 fail-closed 返回结构化提权错误（`ErrPrivilegeAuthFailed` / `ErrPrivilegeTimeout`）。
2. **`sessrt.RelayPreparedStream` 与原生 `ControlMaster` 互斥规避**：
   - 既有 `sessrt.RunRawTerminalSession`（`core/internal/usecase/session/internal/sessrt/relay.go:57-95`）会在 `WithRawTerminal` 内部重新调用 `ClaimSessionPipes` 与 `starter()`；交互提权改用新建专用 **`sessrt.RelayPreparedStream`**，在 `WithPrivilegedStream` 前先由 `termPort.Size()` 初始化 `PTYRequest`，进入 `fn` 后打开 `WithRawTerminal`、立即发送一次 `stream.ResizePTY` 同步真实窗口尺寸，再驱动 `EscapeFilter` + `relayOutputMux` + `TerminalHandle.Relay`；
   - **原生 OpenSSH `ControlMaster` 兼容策略**：在 `core/internal/usecase/session/mux_dial.go:84`（`prepareSessionTransport`）中，若 `hasPrivilege && wantPTY` 遇出站原生 OpenSSH Master（`UsesDirectNativeTTY() == true`，其 `nativemux/client_session_unix.go:233-246` 严禁在 `PTY.IsSome()` 下声明管道并返 `KeyMuxNativePTYRequiresTTY`），与不兼容 `ForwardAgent` 同构处置——`ControlMaster=auto/autoask` 自动经 `plan.WithoutLeafControlPolicy()` 回退直连 `pool.WithLease`，显式 `ControlMaster=yes` 或 `-S` 明确 fail-closed 返回 `ports.ErrUnsupported`（XOps 自研 `xops-stream-mux@xops.dev` 完整支持管道提权握手，可透明复用）。

#### 2.1.3 `ports.PrivilegedRemoteFSPort` 与提权 SFTP（`scp` / `sftp` / `sftpshell`）

为了使 `scp --sudo`、`sftp --sudo` 及 `sftpshell --sudo` 同时支持 **root 权限读与写**，并 100% 继承 v2 自研 SFTP v3 客户端的 `SSH_FXP_FSTAT (dev,ino)` 锚定、`posix-rename@openssh.com`、`hardlink@openssh.com`、`fsync@openssh.com` 与 10 GiB `TransferFSM` WAL 崩溃恢复，采用**非 PTY 提权启动远端 `sftp-server` + `stdout` 同步定界帧 + `sftp.OpenStream`** 架构：

1. **纯净二进制帧定界协议（防 MOTD / rc 噪音破坏 SFTP v3 帧）**：
   - `sshd` 执行 `<login_shell> -c "<cmd>"` 时，`~/.zshenv`、`~/.cshrc`、`config.fish`、`BASH_ENV` 或 `pam_motd` 可能在 `exec sftp-server` 之前向 `stdout` 写入任意文本；若仅在 `stderr` 输出就绪标记，既无法与 `stdout` 保持跨流有序，也会被前置 `stdout` 噪音立即破坏 `sftp.OpenStream`（`core/internal/sshnet/sftp/transport.go:129,234`）的 4B 大端帧头；
   - **v1.2 定界协议**：以 `PTY: None` 模式启动非交互提权命令，在认证通过后**紧邻 `exec` 之前向 `stdout` 输出单行 128-bit 随机定界帧 `XOPS_PRIV_SFTP_READY:<randToken>\n`**，随即直接 `exec <sftp-server>`：
     1. `priv/stream.go` 握手期严格分流双通道——在 **`stderr`** 扫描 `promptToken` 注入提权口令，同时在 **`stdout`** 以有界缓冲扫描直至精确匹配 `XOPS_PRIV_SFTP_READY:<randToken>\n` 的换行字节（将该行之前所有 MOTD/rc 噪音归档入 `diagBuf`），命中 `\n` 后**立即退出 `stdout` 握手读协程**，绝不与后续 SFTP 解码器争读 `stdoutPipe`；
     2. 将该换行符之后的已缓冲字节 `tail` 与底层 `stdoutPipe` 拼接为 **`io.MultiReader(bytes.NewReader(tail), stdoutPipe)`** 独占移交给 `sftp.OpenStream(ctx, rwc, cfg)`（`core/internal/sshnet/sftp/doc.go:85`），确保 SFTP v3 客户端读到的第 0 字节 100% 是 `sftp-server` 的 `SSH_FXP_VERSION`；
     3. **持续排空 `stderr` 防死锁**：握手成功后在 `conc.Nursery` 监管协程内持续排空 `stream.Stderr()`（存入有界诊断环形缓冲，如 16 KiB），防止远端 `sftp-server` 输出日志填满 SSH extended-data 窗口导致双向死锁。
2. **`PTY: None` 提权工具安全边界与标准 `sftp-server` 探测表**：
   - **显式限定支持工具**：在 `PTY: None` 下，Linux/BSD `su`（`must be run from a terminal`）与需要交互口令的 OpenBSD `doas`（`RPP_REQUIRE_TTY`）均直接从 `/dev/tty` 读密码，而挂载 PTY 又会因 `ONLCR`/`ECHO`/`ISIG` 破坏二进制 SFTP 帧；因此明确限定非 PTY 提权 SFTP 支持 **`sudo`（`-S` / `-n`）与免密 `doas -n`**，遇需口令的 `su`/`doas` 或远端 `Defaults requiretty` 立即 fail-closed 返回结构化错误 **`KeyPrivSFTPRequiresSudoOrNoPass`**（附明确提示建议配置 `sudo` 或免密 `doas`）；
   - **跨发行版 `sftp-server` 路径探测表**（若指定 `--sftp-server <path>` 则优先直接 `exec` 该校验路径）：
     1. `/usr/lib/openssh/sftp-server`（Debian/Ubuntu）
     2. `/usr/libexec/openssh/sftp-server`（RHEL/CentOS/Rocky/Fedora/macOS）
     3. `/usr/libexec/sftp-server`（FreeBSD/OpenBSD/Alpine）
     4. `/usr/local/libexec/sftp-server`（FreeBSD Ports / OpenSSH 源码安装）
     5. `/opt/homebrew/libexec/sftp-server`（Apple Silicon macOS Homebrew）
     6. `/usr/lib/ssh/sftp-server`（Arch/SUSE）
     7. 回退 `command -v sftp-server`（校验绝对路径，全未命中返回 `KeyTransferSFTPServerNotFound`）。
3. **包边界与端口契约（0 `archbound` 放宽、0 `linearlease` 冲突）**：
   - `core/internal/sshnet/sftp`（`LayerCoreSSHNetOther`）按 `tools/xopsvet/analyzers/archbound/rules.go:142-144` 已合法导入 `core/internal/sshnet/priv`（`LayerCoreSSHNetPriv`）；
   - 在 `core/ports/remotefs.go` 定义具名可选端口（**仅方法级 `//xops:syncclosure`，无方法级 `//xops:borrowed`**，确保回调内 `SCPUpload`/`SCPDownload` 的并发分块 `n.Go` 合法捕获 `rfs`，回调退场后适配器通过 `atomic.Bool` 失效 `rfs`）：
     ```go
     // PrivilegedRemoteFSPort 封装“在已借用连接租约上通过提权会话打开标准 RemoteFSPort”的受控工厂。
     type PrivilegedRemoteFSPort interface {
         //xops:syncclosure
         WithPrivilegedRemoteFS(
             ctx context.Context,
             //xops:borrowed
             opener SessionOpener,
             req PrivilegeStreamRequest,
             //xops:borrowed
             password *secret.SecretBox,
             fn func(ctx context.Context, rfs RemoteFSPort) error,
         ) error
     }
     ```

#### 2.1.4 批量 `exec` 提权与 `SecretBox` 单协程并发契约

解除 `internal/entry/cli/cmdssh/exec_parse.go:385-387` 对批量目标的提权硬禁令，扩展 `usecase/automation/batch_exec.go` 支持逐节点提权，严格遵守 `SecretBox` 单协程不变量（`core/domain/secret/box.go:7-22`）与 `linearlease`（`tools/xopsvet/analyzers/linearlease/escape_checks.go:81,359-363`）：

1. **全并发模式（`--concurrency N` 完整生效）**：
   - **节点级继承**：节点配置了 `PrivilegePolicy` 与 `PrivilegePasswordRef` 时，各 `n.Go` 工作协程独立通过 `SecretVault.WithSecret` 借用各自 `*secret.SecretBox` 并发执行（零跨协程借用、零 TTY 交互）；
   - **共享引用 / 免密**：CLI 指定 `--password-ref <ref>` 或 `--privilege-non-interactive` 时，各 `n.Go` 协程独立通过 `Vault.WithSecret` 借用或免密执行，支持完整并发度。
2. **交互式 `--prompt-password` 模式（零 `linearlease` 违例、零 TTY 抢占）**：
   - 因 `InteractionPort.PromptSecret` 产出的 `box *secret.SecretBox` 为 `//xops:borrowed` 且无内部锁，**物理严禁将其捕获入 `conc.Nursery.Go` 或存入任务结构体**；
   - 当批量节点数 `> 1` 且指定 `--prompt-password`（未指定 `--password-ref`）时，在主协程的 `PromptSecret` `//xops:syncclosure` 回调内**一次提示读取口令，并在同一主协程内执行直接顺序循环（`0 n.Go`，有效并发 = 1）**逐节点完成提权执行（若用户同时传入 `--concurrency > 1`，向 `stderr` 输出清晰双语提示说明交互口令模式自动按顺序执行，建议使用 `--password-ref` 开启并发）；
   - （可选后续演进备注：若未来需要 `--prompt-password` 并发执行（含 Playbook），可在 `core/internal/sshnet/priv`（属 `AllowSecretPlaintext`）新增基于 `aes.NewCipher` + `cipher.NewGCM` 的作用域内存瞬态密文令牌（带 `atomic.Bool` 吊销与 `defer clear`，满足 `secrettaint` `tracesOnlyToAESBlock`），但 ADR-020 v1.1 不引入该复杂度，直接以单协程顺序循环实现零风险闭环。）
   - 任一节点进入 `OutcomeUnknown` 状态时严禁自动重试。

---

### 2.2 分支 B：批处理分发、脚本执行与纯 Go 进度条（`scp` / `exec` / `sftpshell`）

#### 2.2.1 `scp` 批量多目标上传

- **CLI 契约（`internal/entry/cli/cmdtransfer/scp_parse.go`）**：
  - 复用 v2 统一目标选择器：`--all`、`--nodes <a,b>`、`--tags <t1,t2>`、`--exclude-nodes <x>`、`--exclude-tags <y>`、`--concurrency <N>`（默认 5，上限有界）、`--fail-fast`（严格禁止 `--ifile`）；
  - 当提供选择器标志时，位置参数简化为 `<local_src> <remote_dest>`（目标不含 `<host>:` 前缀；若混用 `<host>:` 与选择器立即报 `ErrUsage`）；
  - 完整继承既有 `-r`/`-p`/`--resume`/`--no-clobber`/`--symlink-policy`/`--local-root`/`--max-files`/`--max-bytes`/`--expected-digest` 及分支 A 全部提权选项（若在批量 `scp` 中搭配 `--prompt-password`，遵循 §2.1.4 同构单协程顺序循环守 `SecretBox` 不变量）。
- **核心用例编排（`core/internal/usecase/transfer`）**：
  - 新增 `BatchSCPUpload(ctx, BatchSCPUploadRequest) (BatchSCPUploadReport, error)`：前置一次性解析目标集合与校验本地源 → `strict_*` 下生成单份聚合批次 `ApprovalEnvelope`（绑定全目标 `PlanDigest` 与源/目的路径）→ 经 `conc.Nursery` 受限并发执行各节点 `SCPUpload`（每节点独立 `OperationStream` 与审计记录，`--fail-fast` 触发时取消未开始与在途任务并输出结构化汇总报告，支持 `--json`）。

#### 2.2.2 `scp` 远端到远端纯内存流式直转（`pool.WithMultiLease`）

当 `xops scp` 的两个位置参数均带远端目标前缀（`<src_host>:<src_path> <dst_host>:<dst_path>`，且未启用批量选择器）时，触发远端到远端流式直转：

```mermaid
flowchart LR
    CLI["cmdtransfer: RunSCP (src:p1 -> dst:p2)"] --> Canon["双端 Round-2 规范化 + 自拷贝/子树重叠预检"]
    Canon --> Gate["gate.WithAuthorized[CapTransfer] (双计划 OperationBinding)"]
    Gate --> Multi["pool.WithMultiLease (内置排序去重, pool +0 LOC)"]
    Multi --> SrcRFS["源端 RemoteFSPort (支持嵌套提权)"]
    Multi --> DstRFS["目的端 RemoteFSPort (支持嵌套提权)"]
    SrcRFS -->|"有界内存滑窗 (64KiB-256KiB) + SHA-256"| Pipe["纯内存流式泵 (零本地临时文件)"]
    Pipe -->|"非截断暂存写 + FSTAT(dev,ino) + posix-rename"| DstRFS
    Pipe -->|"events.TransferProgressEvent"| UI["stderr 纯 Go 进度条"]
```

- **核心不变量与边界守卫**：
  1. **零本地临时文件**：数据经由受 `ctx` 取消监管的有界内存缓冲（默认 `ChunkSize`，64 KiB–256 KiB）直接从源端 `rfs.WithReadFile` / `rfs.ReadChunk` 泵送至目的端 `rfs.WriteChunk` / `rfs.WriteFileAtomic`（`core/ports/remotefs.go:209-235`），零本机临时落盘；
  2. **双租约零死锁与连接配额说明**：直接传入 `[srcPlan, dstPlan]` 调用既有 `pool.Pool.WithMultiLease`（`core/internal/pool/acquire.go:88-111` **已内置按 `(hopCount, PlanDigest)` 确定性排序及同 `PlanDigest` 自动去重**），**`core/internal/pool` +0 LOC**；当 `srcPlan` 与 `dstPlan` 属于不同 `PlanDigest` 但共享同一中间跳 `HopDigest` 且连接池 `MaxConnsPerHop == 1` 时，用例层检测并给出清晰连接配额提示；
  3. **自拷贝与递归子树重叠防护**：执行两阶段“先规划遍历快照、后逐项拷贝”——若 `srcHost` 与 `dstHost` 为同一远端主机（或 `src` 与 `dst` 解析到同一 `(dev, ino)` 锚点），立即拒绝原地自覆写；若开启 `-r` 且规范化后 `dst` 位于 `src` 目录子树内（如 `scp -r h:/a h:/a/sub`），立即 fail-closed 返回 `ErrInvalidArgument` 防无限递归；
  4. **双端 Round-2 规范化与双计划门控**：`gate.WithAuthorized[CapTransfer]` 在 `OperationBindingSpec` 中同时编码并绑定双端 `PlanDigest`、端点与 Round-2 规范化后的真实远端路径；目的端沿用非截断暂存写 + `FSTAT (dev,ino)` 锚定 + 原子 `posix-rename`（`--no-clobber` 走 `hardlink`）+ SHA-256 校验；
  5. **中继提权归属规则**：默认各自继承源/目的节点自身 `inventory.PrivilegePolicy` 与 `PrivilegePasswordRef`；CLI 传入 `--sudo`/`--privilege` 时应用于两端（并支持可选 `--src-privilege` / `--dst-privilege` 精细覆盖），运行期在单协程内按确定性嵌套序 `WithPrivilegedRemoteFS(src) { WithPrivilegedRemoteFS(dst) { ... } }` 借用双端 `RemoteFSPort`。

#### 2.2.3 纯 Go ANSI 终端进度条（0 新增三方依赖、`core/events` +0 LOC）

- **落位与依赖**：独立轻量包 `internal/entry/cli/progressui`（归属 `LayerEntry`，零外部依赖，同时服务 `cmdtransfer` 与 `sftpshell`，不占用 `clikit` 预算）；
- **零侵入事件订阅**：直接订阅已存在的 `events.TransferProgressEvent`（`core/events/event_variants.go:392`），**`core/events` +0 LOC**；
- **输出与退化契约**：仅写 `stderr`（严禁触碰 `stdout`）；遇 `--json`、`-q`/`--quiet`、`--no-progress` 或 `stderr` 非 TTY 自动静默 no-op；渲染最小间隔 `80ms`（完成/失败强制末帧刷新），支持宽字符安全截断、吞吐速率/ETA、批处理单行聚合与退场 `\r\x1b[K` 清行。

#### 2.2.4 `exec` `--shell <file|->` 与管道 stdin 自动脚本模式

扩展 `internal/entry/cli/cmdssh/exec_parse.go` 与 `exec.go`，复用底层已就绪的 `execution.PlanKindScript`（`core/domain/execution/plan.go:46`）：

- **前置标志与预扫描登记**：`--shell <file|->` 为 **目标主机之前的带值前置标志**（与 `exec_parse.go:78-81` 遇首个位置参数停止解析的 OpenSSH 规则一致），同步在 `internal/entry/cli/clikit/lang_scan.go`（`scanSSHOrExecPre`）登记为带值选项，杜绝误拦远端命令中的 `--shell`；
- **五态输入来源消歧矩阵（零破坏既有管道透传）**：

| `--shell` 标志 | 位置命令参数 | `stdin` 是否 TTY | 生效语义 |
| :--- | :--- | :--- | :--- |
| `--shell <path>` | 必须为空（否则 `ErrUsage`） | 任意 | 经 `OperatorReadFS` 读本地脚本（上限 `maxScriptBytes`，默认 1 MiB）按 `PlanKindScript` 执行；允许搭配批量选择器与批量提权。 |
| `--shell -` | 必须为空 | 任意 | 从 `stdin` 读脚本至 EOF（受 `maxScriptBytes` 硬上限截断报错）按 `PlanKindScript` 执行。 |
| 未指定 | **非空**（如 `xops exec host grep foo`） | **非 TTY（管道）** | **100% 保持既有行为**：按 `PlanKindCommand` 执行位置命令，并将 `stdin` 透传给远端命令标准输入（批量模式下如旧约定拒透传 stdin）。 |
| 未指定 | **为空** | **非 TTY（管道）** | **自动进入 stdin 脚本模式**：读入 `stdin`（受 `maxScriptBytes` 约束，空输入报 `ErrUsage`），按 `PlanKindScript` 解析首行可选 `#!` shebang 并在单机或批量目标执行。 |
| 未指定 | 为空 | TTY | 报 `ErrUsage`。 |

- **安全门控**：脚本一次性冻结入内存并计算 SHA-256 摘要，在进入 `pool.WithLease` 前通过 `gate.WithAuthorized[CapExecute]` 执行全量 `blocked_patterns` 校验与摘要绑定防 TOCTOU。

---

### 2.3 分支 C：Offline Vault 全生命周期运维与 `kdfhelper` 跨平台子进程隔离

#### 2.3.1 渐进兼容可选端口 `ports.VaultMaintenancePort`（v1.1 密码学闭环）

实测 `internal/host/vault/offline/vault.go:46-70,135,229` 中 `Vault` 仅持有不透明 `aead cipher.AEAD`（解锁后立即 `defer clear(dek)`，内存既不缓存 32B 明文 DEK 也不缓存主口令或 `kekAEAD`）。因此 `Rewrap`（需解包 `meta.wrappedDEK` 再用新口令/密钥重包）与 `Reencrypt`（需派生 `kekAEAD` 包装新生成的 32B `newDEK`）在 `passphrase` 模式下必须显式借入对应口令 `*secret.SecretBox`（仅当对应模式为 `key_file` 时允许传 `nil`）。

在 `core/ports/vault.go` 定义具名可选端口 **`ports.VaultMaintenancePort`**（全部 12 个不可变请求/报告值对象定义于 `core/ports/portval` 并在 `core/ports` 精确类型别名零破坏重导出）：

```go
// core/ports/vault.go（具名可选接口，0 匿名断言）

type VaultMaintenancePort interface {
    // Inspect 只读检测离线库元数据、解锁模式、KDF 参数、代际、条目计数、密文完整性与残余暂存文件（零明文解密）。
    Inspect(ctx context.Context) (VaultInspectReport, error)

    // Rewrap 在不重加密条目的前提下重写 vault.meta.json 中的包装密钥：
    // 支持 passphrase 改密、passphrase <-> key_file 互切以及 Argon2id 参数升级。
    // currentPass 仅当当前模式为 key_file 时可为 nil；newPass 仅当目标模式为 key_file 时可为 nil。
    Rewrap(
        ctx context.Context,
        req VaultRewrapRequest,
        //xops:borrowed
        currentPass *secret.SecretBox,
        //xops:borrowed
        newPass *secret.SecretBox,
    ) (VaultRewrapReport, error)

    // Reencrypt 全量轮换随机 32B 数据加密密钥（DEK）：在独立暂存目录逐条重加密并验签，
    // 用 pass（或 key_file）派生 kekAEAD 包装新 DEK，全部校验通过后原子提交。
    // pass 仅当当前模式为 key_file 时可为 nil。
    Reencrypt(
        ctx context.Context,
        req VaultReencryptRequest,
        //xops:borrowed
        pass *secret.SecretBox,
    ) (VaultReencryptReport, error)

    // Clone 将当前离线库以一致性快照拷贝至受 ScopedRootFS 约束的目标目录（逐文件验签）。
    Clone(ctx context.Context, req VaultCloneRequest) (VaultCloneReport, error)

    // Restore 从经校验的备份源目录恢复至目标离线库（先验 vault.meta.json 与全部条目完整，防越界与误覆盖）。
    Restore(ctx context.Context, req VaultRestoreRequest) (VaultRestoreReport, error)

    // Prune 清理已确认孤立的暂存文件与中断的 reencrypt 残余目录；
    // 安全红线：物理禁止删除活跃 .lock 旁路锁文件或有效数据条目。
    Prune(ctx context.Context, req VaultPruneRequest) (VaultPruneReport, error)
}
```

#### 2.3.2 `generation == 0` 兼容、跨进程读写锁、`config.yaml` 同步与崩溃安全 `Reencrypt`

在 `internal/host/vault/offline` 新增 `maintenance.go` 与 `maintenance_reencrypt.go`（100% 经 `ports.ScopedRootFS` + `osfs.WithSidecarLock`，0 裸 `os`、0 `//nolint:`）：

```mermaid
stateDiagram-v2
    [*] --> AcquireExclLock: 持库级旁路排他锁 vault.meta.lock (LockExclusive)
    AcquireExclLock --> VerifyCreds: 校验非 ReadOnly + 校验 pass/key_file 合法性
    VerifyCreds --> StageNewDEK: 生成 32B 新 DEK + 递增 generation + 建暂存目录 .reencrypt-<txid>/
    StageNewDEK --> ReencryptEntries: 紧凑函数 oldAEAD.Open -> newAEAD.Seal -> clear(plain)
    ReencryptEntries --> VerifyStaged: 用 newAEAD 回读验签全部暂存条目 + 用 kekAEAD 构造新 vault.meta.json
    VerifyStaged --> AtomicCommit: 落位新代条目 -> 原子替换 vault.meta.json -> 清理旧代与暂存
    VerifyStaged --> RollbackStage: 任一条目失败 -> 删除暂存目录 (原库零损)
    AtomicCommit --> SwapInMemoryAEAD: 更新内存 v.aead 与 v.generation
    SwapInMemoryAEAD --> [*]: 释放锁并返回 VaultReencryptReport
    RollbackStage --> [*]: 释放锁并返回结构化错误
```

1. **既有 v2 离线库 `generation == 0` 向前兼容**：
   - 既有 `offline/format.go:18-28,80` 启用 `RejectUnknownMembers(true)` 且无 `generation` 字段，`offline/storage.go:85` 使用平铺路径 `items/<sha256>.enc` 与 AAD `itemAADPrefix + ref.String()`；
   - `vault.meta.json` 新增可选字段 `generation uint64`（`omitzero`）与 `dek_key_id string`（`omitzero`）：`generation == 0` 100% 沿用现有路径与 AAD，既有 v2 库零迁移即可直接打开与升级；`Reencrypt` 推进至 `generation >= 1` 时采用独立代际路径与绑定 `generation` 的 AAD，确保提交前旧代与新代条目互不覆盖。
2. **跨进程并发读写锁不变量**：
   - 将既有 `PutAndVerify` / `Delete`（`offline/vault.go:344,370`）升级为先获取 `vault.meta.lock` 的 **`LockShared`**（保持各条目级旁路锁高并发），而 `Reencrypt` / `Rewrap` / `Restore` 获取 `vault.meta.lock` 的 **`LockExclusive`**，彻底阻断 DEK 轮换窗口内的跨进程写竞态；
   - 内存维护 `v.generation`，当 `WithSecret` / `PutAndVerify` / `Delete` 检测到磁盘 `vault.meta.json` 代际已由其他进程推进时，拒绝使用过期 `v.aead` 并返回需重新解锁提示（防跨进程陈旧密钥写入）。
3. **`secrettaint` `tracesOnlyToSafeAEAD` 严格遵守**：
   - 在 `reencryptEntryLocked` 内部紧凑函数中，直接由新随机 32B DEK 调用 `newAEAD, err := chacha20poly1305.NewX(newDEK)`（与 `offline/vault.go` 同源标准库构造器，零 `reflect`/零接口擦除），单条执行 `plain, err := oldAEAD.Open(...)` → `defer clear(plain)` → `newAEAD.Seal(...)`，全部验签通过后方写入 `v.aead`（精确命中 `collectSafeVaultAEADFields`）。
4. **`Rewrap` 模式互切与多库路由**：
   - 切换到 `key_file` 模式时，在目标 `ScopedRootFS` 内通过 `AtomicReplace` 原子写出并回读校验新建的 32B `0600` 密钥文件，再重写 `vault.meta.json`；用例/CLI 侧随即通过 CAS 原子更新 `config.yaml` 中 `vault.stores.<name>.unlock` 配置（匹配 `cmd/xops/vault_wire.go:301-316`），杜绝下次启动触发 `errKDFModeMismatch`（`offline/vault.go:217`）；切换到 `passphrase` 模式时确保 `KDFProcess`/`KDFSpec` 可用（见 §2.3.3）；
   - CLI `xops creds {inspect, rewrap, reencrypt, clone, restore, prune} [--store <name>]` 经既有 `ports.VaultControlRouter.ControlFor`（`internal/host/vault/control_router.go:58`、`cmd/xops/vault_wire.go:130-140`）定位目标库后执行具名 `ports.VaultMaintenancePort` 断言（不支持的后端如系统钥匙串清晰返回 `ports.ErrUnsupported`）。

#### 2.3.3 `cmd/xops` 接线 `XOPSKDF2` 跨平台子进程隔离

现状核验（`internal/host/vault/helper/kdf_helper.go:64,117` 与 `internal/host/vault/offline/keyfile.go:191-192`）确认 `XOPSKDF2` 协议与 `offline.Vault` 子进程路径已实现就绪：

1. **最前置无副作用分发（`cmd/xops/main.go:runProcessWithContext`）**：
   - 在 `runProcessWithContext` **最顶部**、**早于 `i18n.LoadCatalog()` 与 `sys.DetectLocale`** 检查参数是否为精确 `[]string{"--kdf-helper"}`；命中则立即调用既有 `helper.ServeArgon2idWorker(stdin, stdout)` 并返回退出码（零词库加载、零触盘、零 `os/exec` 导入，完全符合 `LayerCmdXops` `archbound`/`osboundary`）。
2. **跨平台自身可执行文件解析与 `*.test` 回退（`internal/host/sys`）**：
   - 在 `internal/host/sys` 导出 `ResolveSelfExecutable() (string, error)`（复用 `internal/host/sys/internal/detachrt/spawner.go:177` `os.Executable()` + `verifyAbsExecutable`，Linux / macOS / Windows / FreeBSD 全四平台原生可用，零 cgroup 硬依赖）；
   - 当检测当前进程路径为 Go 测试二进制（如后缀 `.test` 或 `.test.exe`）且未设置显式测试覆写时，自动回退进程内 Argon2id 避免 Go `testing` 标志解析器拒绝 `--kdf-helper` 退出码 2（专用子进程 E2E 测试通过编译真实 `xops` 二进制或显式 KDF 桩覆盖）。
3. **双构造路径组合根注入（`cmd/xops/vault_wire.go:92,276`）**：
   - 在 **`buildDefaultVaultAdapters`（`vault_wire.go:92`，覆盖 `UnlockModeUnset || UnlockModePassphrase`）** 与 **`instantiateOfflineVaultStore`（`vault_wire.go:276`）** 两处构造 `offline.Spec` 时，统一注入 `deps.proc` 与经 **`ports.NewProcessSpec(ports.ProcessSpecInput{Command: selfExe, Args: []string{"--kdf-helper"}})`**（`core/ports/portval/system.go:60-61`）构造的 `KDFSpec`（同步为 `key_file` 实例保留可选 `KDFProcess`/`KDFSpec` 供 `Rewrap` 切换 `key_file -> passphrase` 时使用）；`creds inspect` 展示 `kdf_isolation: subprocess|in_process`。

---

### 2.4 分支 D：交互式 SFTP Shell（`sftpshell`）

#### 2.4.1 纯 Go 零外部依赖行编辑器与单行 `RawTerminal` 作用域契约

`internal/entry/sftpshell` 归属 `LayerEntry`（`archbound` 禁止导入 `os`/`os/*`/`path/filepath`/`core/osfs`/`core/ports`/`internal/host/**`）：

- **内部纯逻辑子包拆解（单包 `<= 3,000 LOC`、单文件 `<= 500 LOC`）**：
  - `internal/entry/sftpshell`：主循环、命令调度、工作目录与窄配置契约；
  - `internal/entry/sftpshell/internal/lineedit`：纯 Go VT100/ANSI 行编辑器（UTF-8 字素与东亚双宽字符列宽计算、光标移动/词跳/删词/清行、Bracketed Paste `\x1b[200~`..`\x1b[201~`、动态 `sftp:<cwd>> ` 提示符与窗口重排、`Ctrl+R` 增量反向搜索、Tab 补全渲染）；
  - `internal/entry/sftpshell/internal/complete`：命令名、选项、远端路径（短 TTL 有界缓存）与本地路径（经只读 `LocalFS`）补全；
  - `internal/entry/sftpshell/internal/history`：500 行环形历史（去重、跳过空格开头敏感行与空行、换行安全转义）。
- **窄入口接口与严格 `linearlease` 约束（`internal/entry/sftpshell/config.go`）**：
  ```go
  // RawTermHandle 为单次 ReadLine 提供作用域内裸终端读写与窗口尺寸查询。
  type RawTermHandle interface {
      io.Reader
      io.Writer
      Size() (cols, rows int, ok bool)
      ResizeEvents() <-chan struct{}
  }

  // RawTerminal 由 cmd/xops 包装 ports.TerminalPort.WithRawTerminal 注入。
  // 严格限定：每次仅包裹单行 lineedit.ReadLine，在派发任意命令前必须退出 raw 模式！
  type RawTerminal interface {
      IsTTY() bool
      //xops:syncclosure
      //xops:borrowed
      WithRaw(ctx context.Context, fn func(term RawTermHandle) error) error
  }

  // HistoryStore 由 cmd/xops 基于 osfs.ScopedRootFS(homeDir) + WithSidecarLock + AtomicReplace(0600) 注入。
  type HistoryStore interface {
      Load(ctx context.Context) ([]string, error)
      Save(ctx context.Context, lines []string) error
  }
  ```
  - **两项硬规则**：
    1. **单行 `WithRaw` 退场**：`RawTerminal.WithRaw` 严格仅包裹单行 `lineedit.ReadLine`；读取完一行后立即退出 `WithRaw` 恢复 cooked 模式再派发命令——确保覆写 `Confirm`、`gate` `PromptApproval`、`--sudo --prompt-password`、`!`/`lexec`、`shell` 与 `progressui` 绝不发生嵌套 raw 模式死锁；
    2. **`linearlease` 零逃逸**：因 `WithRaw` 标有 `//xops:borrowed`，`lineedit` 严禁将 `term` 存入 `Editor` 结构体字段或捕获进 `n.Go`；窗口变更通道须在启动读取协程前先提取 `resizeCh := term.ResizeEvents()`（与 `sessrt/relay.go:163` 同构）；
  - **测试桩向后兼容**：保持 `sftpshell.TransferClient`（`sftpshell/config.go:35`）原有方法集不变，新增远端 `CopyRemoteFile`、受门控本地写与命令执行方法通过**具名可选接口**（如 `sftpshell.ExtendedShellClient`，0 匿名断言）暴露，由 `*engine.Engine` 原生实现。
- **非 TTY Batch 模式契约**：`RawTerminal == nil || !RawTerminal.IsTTY()` 时进入确定性逐行执行，保留 `#` 注释与引号转义，**遇任意命令错误立即停止并返回非零退出码**（支持 `--no-history`）。

#### 2.4.2 全量命令补齐与严格门控安全红线

1. **传输与浏览命令**：远端/本地 `glob` 展开（`path.Match` 语义 + 单命令上限 1,000 条防放大）、远端 `cp`（`usecase/transfer.CopyRemoteFile`，流式 + `FSTAT` 原子替换）、`ll`（`ls -la`）/自适应多列 `ls`（`-1` 强制单列）、覆写交互确认（`-f` 强制覆盖，`--no-clobber` 强制拒绝）与 `progressui` 进度条。
2. **高风险本地写与命令执行——100% 经 `core/engine` 门控 + MCP 纵深隔离**：

| 命令 | 语义 | 受门控引擎入口 | 强制安全不变量与边界 |
| :--- | :--- | :--- | :--- |
| **`lmkdir` / `lrm` / `lcp` / `lmv`** | 本机目录/文件写操作 | 新增 **`Engine.LocalFsOp(ctx, LocalFsOpRequest)`**（`usecase/transfer` 实现） | **纵深隔离 MCP**：`transfer.Service.WithoutOperatorReadFS()` 同步设置 **`disallowLocalFsOp = true`**，且 `LocalFsOpRequest` 强制要求 **`ExplicitCLI: true`**，确保 MCP 纵使持有 `scopedFS` 亦物理不可达；**沙箱锚定**：当 `--local-root` 已设（`ScopedLocalOnly == true`）时严格锁定于 `sandboxRoot`；未设（`ScopedLocalOnly == false`，允许 `lcd`）时锚定于解析后的 `s.localDir` 父目录经 `ScopedRootFS` + `SymlinkReject` + `ProtectedMatcher` 校验（防软链逃逸与系统关键目录误删）；**递归 `lrm -r`**：因 `ports.RootHandle.Remove`（`core/ports/localfs.go:162`）仅删文件与空目录，在用例层以受限后序 `ReadDir` + `Lstat`（拒跟软链）+ `Remove` 实现；全部操作过 `gate.WithAuthorized[CapTransfer]`（`lrm` 抬升 `RiskDangerous`）并落审计。 |
| **`! <cmd>` / `lexec <cmd>`** | 本机受控命令执行 | 新增 **`Engine.ExecLocalCommandInShell(ctx, LocalCommandRequest)`**（复用 `usecase/session` `ExecuteLocalCommand`） | 要求 `ExplicitCLI: true && Process != nil`（`MCPSession` 已将 `Process` 置 `nil` 物理封死）；复用 ADR-019 `E3`/`C2` 先分词拦未加引号元字符再展开 + **`gate.WithAuthorized[CapExecute]`** + 全 Profile `blocked_patterns` + `strict_*` 抬升 `RiskDangerous` + 工作目录绑定当前 `lpwd`。 |
| **`shell` / `exec <cmd>`** | 远端交互 Shell / 单命令 | 复用既有 **`Engine.InteractiveSSH`** / **`Engine.Exec`** | 100% 经 `gate.WithAuthorized[CapExecute]` + `blocked_patterns` + 提权政策透传；由于命令派发前已退出 `RawTerminal.WithRaw`，交互 `shell` 零终端模式冲突。 |

---

### 2.5 分支 E：TUI 全功能管理与可观测工作台（`internal/entry/tui`）

#### 2.5.1 零新增依赖组件拆分与 Elm 状态机边界

`internal/entry/tui`（2,794 LOC）与 `internal/entry/tui/internal/**` 按 `tools/xopsvet/analyzers/archbound/rules_external.go:106-109` 仅允许导入 `charm.land/bubbletea/v2` 与 `charm.land/lipgloss/v2`（0 `bubbles`/`huh`、0 `os`、0 `core/ports`）。拆解为三个无环内部子包：

- **`internal/entry/tui/internal/tuitheme`**：Dark Tokyo Night + Light 高对比度双套调色板，响应 `tea.BackgroundColorMsg`（`msg.IsDark()`）自适应重建样式；内置 `lipgloss/v2` 彩色进度条渲染器（绿 `<60%` / 黄 `60-85%` / 红 `>85%`）；
- **`internal/entry/tui/internal/tuiform`**：纯 Go 文本输入、纯 `[]byte` 掩码输入（按 rune 数渲染 `*`，**绝不将口令字节转为不可变 Go `string`**，在 submit / cancel / ESC 全路径 `clear(buf)`）、单选/多选列表、确认弹窗与节点 CRUD 表单状态机（纯函数 `Update`/`View`，零副作用）；
- **`internal/entry/tui/internal/tuiview`**：5 大视图（Hosts、Metrics、Logs、Operations、Help）与模态覆盖层纯渲染器。

**测试桩向后兼容**：保持 `tui.EngineClient`（`tui/config.go:44`）基础接口不变，新增 CRUD / BatchTag / Probe / Vault / Docker 容器方法按既有 `InventorySnapshotClient`（`tui/config.go:67`）惯例拆为**具名可选接口**（0 匿名断言）。

#### 2.5.2 管理与观测功能闭环

1. **单次 CAS 3 实体节点 CRUD 表单（`n` / `e` / `d`）**：
   - 因 v2 中 `Host`、`Identity`、`Node` 为三张独立实体（`core/engine/inventory_credential.go:90-122`），在 `usecase/inventory` 与 `core/engine` 新增**原子单次 CAS 三实体 Upsert 方法**（`UpsertManagedNodeBundle`，携带 `expectedRev` 一次校验并提交关联 `Host`+`Identity`+`Node`，冲突返 `ErrConflict` 保留表单输入重试，绝不分三次写盘产生半态）；
   - `n` 新建、`e` 编辑选中托管节点（只读 `OpenSSHVirtual` 提示不可编辑），表单内 `Ctrl+T` 异步触发 `Engine.ProbeShell` 连测连通性与远端 Shell；`d` 弹出二次确认删除节点。
2. **多选与批量标签（`Space` / `a` / `v` / `g`）**：`Space` 单选、`a` 全选过滤视图内托管节点、`v` 反选、`g` 弹窗批量增/删标签（经 `conc.Nursery` 原子 CAS 更新并汇总成败）。
3. **Vault 加解锁（`Ctrl+L` / `Ctrl+U`）——零明文白名单扩张**：
   - `Ctrl+L` 派发 `Engine.VaultLock`；
   - `Ctrl+U` 打开 `tuiform.MaskedInputModal`（纯 `[]byte` 缓冲），提交时调用既有 **`Engine.VaultUnlockFromBytes(ctx, req, rawPassphrase)`**（`core/engine/inventory_credential.go:216`）并在函数返回前与模态关闭/ESC 时无条件 `clear(buf)`（`key_file` 模式调 `Engine.VaultUnlockWithKeyFile`）；`tui` 全程不触碰 `SecretBox`，0 白名单扩张。
4. **监控视图增强（`2:Metrics`）**：CPU/Mem/Disk 分级彩色进度条、`p`/`Space` 暂停/恢复画面刷新（后台继续排空防阻塞）、`s` 切排序列（CPU/Mem/PID）、`o` 切升/降序。
5. **日志视图（`3:Logs`）——零 `/var/log/*.log` 扫描 + Docker 选择器 + 搜索/过滤/高亮**：
   - **明确严禁 `/var/log/*.log` 自动扫描**；
   - 按 `l` 打开日志源弹窗，仅提供：① 手动日志路径输入（默认 `/var/log/syslog`，复用 `NewFileLogTarget` + `StreamLogs`）；② Docker 容器选择（调用新增 **`Engine.ListDockerContainers`** —— 位于 `usecase/observability`，经 `gate.WithAuthorized[CapInspect]` 执行只读 `docker ps --no-trunc --format '{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.Status}}'` 并按容器名正则严校验，选中后复用既有 `NewDockerLogTarget` + `StreamLogs`）；
   - 视口支持滚屏、`j`/`k`/`PgUp`/`PgDn`/`G`/`g`、`/` 搜索（`n`/`N` 跳转）、`f` 过滤行、`h` 高亮词，全视图兼容大写 `L` 双语热切。

---

### 2.6 分支 F：资产探测/首连入库 CLI、`doctor --fix` 与 MCP 细粒度能力

#### 2.6.1 CLI 资产探测、首连入库、MFA 登记与确定性修复

1. **`xops hosts probe [target] [--all|--tags|--nodes] [--exclude-*] [--privilege] [--save] [--concurrency N] [--json]`**：复用既有 `Engine.ProbeShell` 与 `Engine.ProbePrivilegeMethod`（`core/engine/session_transfer.go:105,115`），默认只读，`--save` 仅对托管节点 CAS 写回探测元数据。
2. **`xops hosts add-node ... --verify`**：复用既有 `Engine.WithPendingEnrollment` + `Engine.ProbePendingEnrollmentTarget`（`core/engine/pending_enroll.go:19,42`）与 `HostTrustObserver`（`core/engine/internal/assembly/hosttrust_observer.go:23`），实连验证主机密钥信任与连通性后再落盘。
3. **`xops ssh / scp / sftp --remember [--alias <name>]`（仅显式 CLI，物理禁入 MCP/Playbook）**：当目标为 `OriginAdHoc` / `OriginOpenSSHVirtual` 且认证成功、主机密钥受信任时，通过单次 CAS 建档写入新托管实体（**绝不记录任何明文密码**，不覆写同名已有节点）。
4. **`xops creds enroll-totp` 与 `xops creds enroll-challenge`**：
   - `inventory.RuleTOTP`（`core/domain/inventory/auth_challenge.go:86,125`）仅保存 `totpSecretRef`，而 `core/internal/sshnet/dial/auth_totp.go:70-118` 从 Vault 解析 `otpauth://` URI 中的 `digits`/`period`/`algorithm`；
   - 因 `usecase/inventory` 不在 `AllowSecretPlaintext` 白名单且 `core/domain/secret` 按 `tools/xopsvet/analyzers/archbound/rules_stdlib.go:314-319` 不允许导入 `"encoding/base32"`，在 **`core/domain/secret`** 新增 **`WithCanonicalOTPAuthURI`**（在 `secret.Do` 作用域内直接读取 `box.raw` 避开 `box.Use` 满足 `secrettaint/flow_checks.go:78`，以纯 Go RFC 4648 Base32 校验器核验种子并规范拼装 `otpauth://totp/...` 包装入新作用域 `*secret.SecretBox` 后经 `SecretVault.PutAndVerify` 存入 Vault，配置仅存 `SecretRef` 零明文）；
   - `enroll-challenge` 向指定 Identity 写入强类型 `inventory.ChallengeRule`（`RuleSecretRef`/`RuleCommand`/`RuleLoginPassword`），经既有 `yamlcodec/auth_codec.go:222` 持久化。
5. **`xops doctor --fix [--dry-run] [--yes] [--json]`**：
   - **默认严格只读零副作用**；仅传 `--fix` 时过 **`gate.WithAuthorized[CapMutate]`**（`--dry-run` 仅输出待修复计划零写盘）；
   - **端口与依赖装配**：在 `core/ports/localfs.go` 定义具名可选端口 **`ports.PermissionTightener`**（Unix 经 `O_NOFOLLOW` + `uid == euid` + `Fchmod` 收敛至 `0700`/`0600`；Windows 收敛至 Owner-Only DACL），由 `core/osfs.ScopedFS`（经 P0 预拆解腾出余量，0 特权白名单扩张）与 `core/internal/sim` 实现；为 `usecase/credential.Service` 显式注入 `ScopedRootFS`、`KeySignerPort`（复用既有 `InspectPrivateKeyFingerprint` at `core/ports/vault.go:201`，零私钥解析泄漏）、`AuditReconcileFunc` 与状态/配置/离线库路径；
   - **严格 4 类确定性安全修复白名单**：① 经 `PermissionTightener` 收敛 `~/.xops`、`config.yaml` 与离线库权限；② 清理已确认死亡进程的 `~/.xops/run/<pid>.lock` 并调 `AuditReconcileFunc` 补写 `AbortedByCrash`；③ 调用 `VaultMaintenancePort.Prune` 清理孤儿暂存（严禁触碰活跃 `.lock`）；④ 对已解锁 Vault 中缺失 `INV-F1` 公钥指纹的加密私钥绑定经 `KeySignerPort.InspectPrivateKeyFingerprint` 补算并 CAS 写回。

#### 2.6.2 MCP 细粒度能力（铁律保持 `OperatorReadFS == nil`、`Interaction == nil`、`DisallowForwardAgent == true`）

全部扩展位于 `core/internal/mcpruntime/tools`（`LayerCoreMCPRuntime`：物理禁导 `ports.OperatorReadFS`、`core/osfs`、`core/internal/pool`、`core/internal/sshnet/**`）：

1. **`terminal_exec` 输出自动折叠与双轨落盘（`tool_exec.go`）**：
   - 新增可选入参：`max_inline_bytes`（默认 `16384`，范围 `1024..262144`）、`spill_mode`（`"local_artifact"`（默认） | `"remote_cache"` | `"truncate_only"`）；
   - 超阈值返回头尾预览（首 4 KiB + 尾 4 KiB）、`folded: true`、`total_bytes`、`total_lines`、`artifact_id`、`artifact_path`：
     - **`"local_artifact"`（默认，零污染远端）**：通过 `r.scopedFS.WithRoot(r.artifactRoot, ...)` 写 `exec-<artifact_id>.log`（0600，上限 16 MiB；未配 `--artifact-root` 退化 `"truncate_only"`）；
     - **`"remote_cache"`（显式 opt-in，收归 `usecase/session` 单作用域闭环）**：
       - **彻底消除 `strict_agent` 后置审批死锁**：严禁在 `tool_exec.go` 中于命令执行后再二次调用 `r.transfer.MkdirAll`/`WriteFile`（会触发 `CapFileMut` 二次 `ApprovalChallengeError` 并导致 `/root/.cache/...` 事后升格死锁与 `pendingChallenges` 泄漏）；改为通过可选 `RemoteSpillSpec` 下沉至 `usecase/session`（`Exec`/`ExecPrivileged`/`BatchExec`），在**同一个 `gate.WithAuthorized[security.CapExecute]` → `pool.WithLease` 作用域内**复用 `(*pool.Lease).OpenRemoteFS(leaseCtx)`（`core/internal/pool/lease.go:135-137`，`usecase/session` 与 `mcpruntime/tools` 均零新增导入）：
         1. **执行前 `GateRequest.Canonicalize` 联合绑定**：当启用 `RemoteSpillSpec` 时，先经 `lease.OpenRemoteFS` 调 `rfs.RealPath(ctx, ".")` 解析真实 `$HOME`，将规范路径 `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log`、`Parameters["spill_mode"]="remote_cache"` 与 `BaseRisk >= RiskModerate` 在**签发审批挑战之前**一并冻结进 `terminal_exec` 唯一 `OperationBinding`（当远端为 `/root/.cache/...` 受保护路径时，风险前置即升格为 `RiskDangerous`，零事后审批冲突）；
         2. **执行后同租约原子落盘与非致命降级**：命令退出且输出超 `max_inline_bytes` 时，在同一 `pool.WithLease` 回调内经 `lease.OpenRemoteFS(leaseCtx)` 先通过 `rfs.Lstat` 核验 `.cache` 与 `.cache/xops-mcp` 非软链，再执行 `rfs.MkdirAll` + `rfs.WriteFileAtomic`（`0600`，硬上限 10 MiB）并返回 `(SpillPath, SpillError)`；任何后置落盘 I/O 失败（配额、权限、软链拒载、断连）一律降级为响应中的非致命 `spill_error` 字段，完整保留已执行命令的 `ExecutionOutcome` 与折叠头尾预览——绝不丢弃结果或诱发重跑。
2. **`file` 工具精细读写、单租约有界树与安全补丁（`tool_file.go`）**：
   - **`read` 行号范围**：新增 `start_line`（`>= 1`）、`end_line`（`>= start_line`）、`line_numbers: bool`；响应附加 `total_lines`、`returned_start_line`、`returned_end_line`、`truncated`，与原字段 100% 向前兼容；
   - **`stat` 单租约有界过滤目录树**：新增 `tree_depth`（硬限 `0..2`，0 保持原单条目行为）、`max_entries`（默认 100、硬上限 500）、`ignore_patterns`（默认忽略 `.git`/`node_modules`/`__pycache__`/`.venv`/`dist`/`target`）；**由新建单租约 `usecase/transfer.StatTree` 在单次 `pool.WithLease` / 单条 SFTP 会话 / 单条 `CapFileRead` 审计内完成广度优先遍历**（杜绝 N+1 SFTP 会话与 N+1 审计放大）；
   - **`patch` 模糊缩进对齐与 `.json` 语法预警**：`fileEditArg` 增 `fuzzy_indent: bool`；开启时忽略行首空白定位并按命中首行基准缩进重排；**当 `!replace_all` 且全文出现 `>= 2` 处模糊命中时严格 fail-closed 返回 `ErrConflict` 及全部冲突起始行号**，100% 保留 `FSTAT (dev,ino)` 原子替换；对 `.json` 后缀以标准库 `encoding/json/v2`（`jsontext.NewDecoder`）纯内存校验并附加非阻断 `lint_warning`。
3. **`transfer` 工具新增一次性沙箱目录收发动作（`protocol/schemas_spec.go` + `tool_transfer.go`）**：
   - 鉴于现有 `tool_transfer.go:63-82` 的 8 个动作（`start`/`chunk`/`pull`/`commit`/`abort`/`resume`/`recover`/`inspect`）专职单文件 `TransferFSM` 分片 WAL 流，在 `protocol/schemas_spec.go` 与 `tool_transfer.go` 显式新增两个正交的一次性沙箱动作 **`action: "upload"`** 与 **`action: "download"`**（支持 `recursive: false|true`）；
   - 委托给 `r.transfer.SCPUpload`（经 `NewScopedUploadSource`）与 `r.transfer.SCPDownload`：若 `r.transferRoot.IsNone()` 立即 fail-closed 拒载；严格锁定 `r.transferRoot`（`ScopedRootFS`）+ 强制 `SymlinkPolicy: pathalg.SymlinkReject` + 有界 `max_files`（默认 1,000 / 硬上限 10,000）与 `max_bytes`（默认 256 MiB / 硬上限 2 GiB）。
4. **`tunnel` 工具 `list`、有界 `request_id` 幂等与 `ttl_seconds` 自动回收（`tool_tunnel.go`）**：
   - **新增 `action: "list"`**：返回当前 MCP 会话活跃 `forward` 与 `mux` 句柄快照（`handle_token`/`target`/`spec`/`bound_addr`/`created_at`/`expires_at`/`request_id`）；
   - **有界 `request_id` 幂等表**：`start_forward` 与 `start_mux` 增可选 `request_id`（`<= 128` 字符）；`Registry` 维护互斥保护的 256 条有界表，同时以 `inFlight` 占位锁防止同一 `request_id` 并发在途重复创建；`specDigest` 确定性绑定 **`target + PlanDigest + ForwardSpec + BindOptions + ttl_seconds`**：
     - 命中同 `request_id` 且 `specDigest` 一致、句柄仍活跃 → 直接幂等返回原句柄（若 `start_mux` 属 `ReusedExisting == true` 且 `info.Handle().IsNone()`，如实标记 `reused_existing: true` 并登记 `socket_path` + `specDigest`）；
     - 命中同 `request_id` 但句柄已关闭/TTL 到期 → 返回明确终态错误要求换用新 `request_id`（防误用失效句柄）；
     - 命中同 `request_id` 但 `specDigest` 漂移 → **立即 fail-closed 返回 `protocol.ErrInvalidParams`**；
   - **`ttl_seconds`（`uint64`）与受管回收生命周期**：在 `tunnelArgs` 中保持 `ttl_seconds uint64`（避开 `noimplicit/duration_dto.go:72` 裸 `time.Duration` 禁令，范围 `1..86400`）；向 `mcpruntime/tools.RegistryConfig` 注入 **`Clock ports.Clock`** 并由 `Registry` 托管专属 `conc.Nursery`（在 **`Server.Close` 与 `ClearTrackedHandles`** 均确定性取消单句柄信号并关闭 `Nursery`，零 `goleak`）；到期经 `Clock.NewTimer` 触发安全停止并同步向 `SystemBus` / `AuditSink`（`CapTunnel` `RiskSafe` 到期回收事件）发出可观测记录，100% 适配 DST 虚拟时钟。

---

## 3. 模块边界、LOC 预算与 `Phase P0` 零语义预拆解方案

基于基线 `71c4e51d` 的源码级实测（硬红线：单包 prod `<= 3,000 LOC`，逻辑单文件 `<= 500 LOC`，声明式 `*_spec.go`/`*_variants.go`/`*_codec.go` `<= 800 LOC`，`gocognit <= 15`），必须先执行 **Phase P0 纯零语义预拆解** 消除全部临界红线（含 v1.1 补齐纳入的 `core/osfs`、`core/ports/tck` 与 `core/internal/sim`）：

| 目标包 | 实测 Prod LOC | 当前余量 | 关联分支 | Phase P0 零语义预拆解方案与容量承诺 |
| :--- | :---: | :---: | :---: | :--- |
| **`core/internal/usecase/session`** | **2,984** | **16** | A / D / F | **P0 必拆**：拆 `service.go`（484）、`mux_control.go`（389），将提权/探测构造下沉至既有 `internal/sessrt`（现 **1,593 LOC**，余量 1,407）或新建兄弟叶包 `internal/sesspriv`，压降至 **`<= 2,250 LOC`**。 |
| **`internal/entry/cli/cmdssh`** | **2,982** | **18** | A / B / F | **P0 必拆**：下沉格式化与验证辅助至 `cmdssh/internal/sshfmt`，预拆 `ssh_run.go`（493）、`ssh_parse.go`（401）、`exec_parse.go`（392），压降至 **`<= 2,200 LOC`**。 |
| **`core/osfs`** | **2,969** | **31** | F | **P0 必拆（v1.1 纳入）**：下沉纯校验/路径/权限计算辅助至既有 `core/osfs/internal/osfsutil`（现 1,943 LOC），为 `core/osfs` 腾出 **`>= 100–250 LOC`** 余量承接 `ports.PermissionTightener`（0 特权白名单扩张、0 `xopsvet` 变更）。 |
| **`core/events`** | **2,960** | **40** | B | **零增长承诺**：进度条复用 `events.TransferProgressEvent` → **`+0 LOC`**。 |
| **`core/domain/fsm`** | **2,951** | **49** | — | **零增长承诺**：复用既有 `TransferFSM`/`PendingEnrollFSM` → **`+0 LOC`**。 |
| **`core/internal/pool`** | **2,915** | **85** | B | **零增长承诺**：远端中继复用 `Pool.WithMultiLease` → **`+0 LOC`**。 |
| **`core/internal/usecase/session/internal/sessplan`** | **2,908** | **92** | A / D | **P0 必拆**：梳理/拆解纯校验逻辑或移出运行期耦合部分至 `sessrt`，压降至 **`<= 2,400 LOC`**。 |
| **`core/domain/pathalg`** | **2,889** | **111** | — | **零增长承诺**：复用既有 `RemotePath`/`LocalDir`/`SymlinkPolicy` → **`+0 LOC`**。 |
| **`core/internal/sshnet/dial`** | **2,880** | **120** | A | **零增长承诺**：提权流落位 `sshnet/priv` 与 `sshnet/sftp` → **`+0 LOC`**。 |
| **`core/internal/usecase/observability`** | **2,864** | **136** | E | **P0 必拆**：新建 `observability/internal/obsprobe` 承接指标与 Docker 解析，预拆 `gui.go`（435）、`streams.go`（428），压降至 **`<= 2,250 LOC`**。 |
| **`cmd/xops`** | **2,855** | **145** | C / D / E | **P0 必拆**：下沉接线包装（`vault_wire.go` 401、`localfs_adapter.go`、历史/裸终端适配器）至 `cmd/xops/internal/*`，压降至 **`<= 2,200 LOC`**。 |
| **`core/internal/usecase/transfer`** | **2,845** | **155** | A / B / D / F | **P0 必拆**：新建 `transfer/internal/xfrcore` 承接批量汇总、`fuzzy_indent` 算法与树遍历辅助，预拆 `scp_upload.go`（446）、`stream_transfer.go`（443）、`scp_download.go`（414），压降至 **`<= 2,150 LOC`**。 |
| **`internal/entry/cli/clikit`** | **2,838** | **162** | A / B / F | **P0 必拆**：新建 `internal/entry/cli/progressui`，下沉通用选项辅助至 `clikit/internal/optkit`，预拆 `flags.go`（388）、`hooks.go`（372），压降至 **`<= 2,250 LOC`**。 |
| **`core/ports/tck`** | **2,825** | **175** | A / C / F | **P0 必拆（v1.1 纳入）**：按 `archbound/rules.go:122` 下沉公共断言与夹具辅助至 `core/ports/tck/internal/...`（保持外置测试继续导入精确 `core/ports/tck`），压降至 **`<= 2,200 LOC`** 承接 3 套新 TCK 夹具。 |
| **`core/domain/execution`** | **2,808** | **192** | B | **零增长承诺**：复用既有 `PlanKindScript` → **`+0 LOC`**。 |
| **`internal/entry/tui`** | **2,794** | **206** | E | **P0 必拆**：新建 `tui/internal/{tuitheme,tuiform,tuiview}`，预拆 `model.go`（448）、`controller.go`（434）、`view.go`（400），压降至 **`<= 1,800 LOC`**。 |
| **`core/engine`** | **2,787** | **213** | A–F | **P0 必拆**：下沉胶水至既有 `engine/internal/{assembly,engineutil}`（1,113 / 658 LOC），预拆 `facade_spec.go`（471）、`session_transfer.go`（369），压降至 **`<= 2,200 LOC`**。 |
| **`core/internal/sim`** & **`sim/memtree`** | **2,630 / 2,698** | **370 / 302** | A / C / F | **P0 纳入（v1.1）**：下沉桩逻辑至既有 `sim/simports`（保持单包 `<= 2,250 LOC`），承接 `VaultMaintenance`/`PrivilegedStream`/`PermissionTightener` 仿真桩。 |
| **`core/internal/usecase/credential`** | **2,691** | **309** | C / F | **P0 下沉**：利用既有 `credential/internal/credutil`（462 LOC），预拆 `vault_control.go`（453）、`doctor.go`（368），压降至 **`<= 2,250 LOC`**。 |
| **`core/internal/usecase/automation`** / **`inventory`** / **`ports`** / **`mcpruntime/tools`** | 2,451–2,617 | 383–549 | A–F | 利用既有 `autoplan`/`invresolve`/`portval`/`toolutil` 承接新增值对象与算法；P0 同步预拆超 390 行逻辑单文件。 |
| **`internal/i18n/internal/rootcatalog`** | **2,093** | **907** | A–F | **v1.1 合规分包**：严守 `tools/xopsvet/analyzers/archbound/rules.go:94-105`——**`rootcatalog` 不可路由子包**；扩容时由 **`internal/i18n` 直接导入**兄弟叶包 `internal/i18n/internal/rootcatalog/{cli,tui,sftp,vault}`（每包生产仅导 `"slices"`，0 `xopsvet` 变更）并在 `keys_root_spec.go` 汇总。 |
| **`internal/entry/sftpshell`** | **1,948** | **1,052** | D | P0 预拆 `commands_ops.go`（478）与 `parser.go`（475），P4 新增 `sftpshell/internal/{lineedit,complete,history}`。 |

---

## 4. 测试、DST、安全对抗与四平台验证矩阵

### 4.1 单元测试、属性测试、Fuzz 与安全对抗覆盖

1. **分支 A（提权流与提权 SFTP）**：
   - `core/internal/sshnet/priv`：`WithPrivilegedStream` 状态机测试（`sudo`/`su`/`doas` 包装 `/bin/sh -c` 128-bit `readyToken` 零启发式握手、MOTD 伪造 `Password:` 与 `NOPASSWD` 防口令泄漏、错误口令/超时 fail-closed、退出回调 `atomic.Bool` 失效、`secrettaint`/`linearlease` 0 违例）；
   - `core/internal/sshnet/sftp`：`PrivilegedRemoteFSOpener` 验证 `stdout` 定界帧剥离前置 MOTD/rc 噪音、持续排空 `stderr` 防窗口死锁、非 PTY 下 `su`/交互 `doas` 返回 `KeyPrivSFTPRequiresSudoOrNoPass`、7 路径 `sftp-server` 探测与 `FSTAT (dev,ino)`/`posix-rename`/`hardlink`/`fsync`；
   - `usecase/session` & `usecase/automation`：交互提权遇 `DirectTTYRemoteSession`（`auto` 回退直连 / `-S` 返 `ErrUnsupported`）；批量 `exec --prompt-password` 单协程顺序循环（验证 0 `n.Go` 捕获、零 TTY 抢占）与 `--password-ref` 并发执行。
2. **分支 B（批处理、中继、脚本、进度条）**：
   - `usecase/transfer`：`BatchSCPUpload`（聚合审批、`--fail-fast`、逐节点审计）；`RelayRemoteTransfer`（`WithMultiLease` 同节点/跨节点、同 `(dev,ino)` 自拷贝拒载、`scp -r h:/a h:/a/sub` 子树重叠拒载、双端 Round-2 规范化与双计划审批、嵌套提权、零本地临时文件断言）；
   - `internal/entry/cli/progressui`：伪 TTY 渲染节流、宽字符截断、`--json`/`-q`/非 TTY 零输出；
   - `cmdssh`：`exec --shell <file|->` 与管道 stdin 自动脚本五态消歧（有位置命令严保 stdin 透传、`--shell` 登记 `lang_scan` 一致性测试、脚本命中 `blocked_patterns` 拦截）。
3. **分支 C（Offline Vault 运维与 `kdfhelper`）**：
   - `internal/host/vault/offline`：`tck.VaultMaintenanceFixture`、`generation == 0` 老库无缝升级、`PutAndVerify` (`LockShared`) vs `Reencrypt` (`LockExclusive`) 并发 50 轮 `-race`、`Reencrypt` 暂存/提交前/提交后崩溃恢复、`Rewrap` `passphrase <-> key_file` 联动 CAS 更新 `config.yaml`、`Prune` 保留活跃 `.lock`、`secrettaint`/`osboundary` 0 违例；
   - `cmd/xops`：`--kdf-helper` 零词库分配早期分发、双构造路径接线验证、`*.test` 自动回退进程内与真实编译二进制子进程 `XOPSKDF2` E2E。
4. **分支 D（`sftpshell`）**：
   - `sftpshell/internal/{lineedit,complete,history}`：`FuzzLineEditVTParser` 精确 Fuzz、UTF-8 宽字符编辑、Bracketed Paste、`Ctrl+R` 搜索、500 行 `0600` 持久化、单行 `WithRaw` 退出验证；
   - `sftpshell` + `usecase/transfer`：glob 上限、远端 `cp`、多列 `ls`、batch 遇错即停；**安全对抗测试**：`LocalFsOp` 越出 `--local-root` / 软链逃逸 / `WithoutOperatorReadFS` 阻断 MCP、`lrm -r` 后序安全删除、`!` 命中 `blocked_patterns` 拦截、`strict_*` 强制审批。
5. **分支 E（TUI 工作台）**：
   - 无头 `Model` Elm 单元测试：单次 CAS 3 实体 CRUD（含冲突重试）与 `ProbeShell` 异步回显、多选与批量标签、`Ctrl+L`/`Ctrl+U` 纯 `[]byte` 掩码输入清零与 `VaultUnlockFromBytes`、监控进度条/暂停/升降序、`tea.BackgroundColorMsg` 明暗切换、Docker 容器选择器与日志 `/`/`f`/`h` 及大写 `L` 双语热切；静态断言零 `/var/log/*.log` 枚举。
6. **分支 F（CLI 探测/入库/`doctor --fix` & MCP 增强）**：
   - CLI：`hosts probe [--save]`、`hosts add-node --verify`、`ssh/scp/sftp --remember`（MCP 物理无入口、不覆写同名节点、零明文密码）、`creds enroll-totp`（`secret.WithCanonicalOTPAuthURI` RFC 4648/6238 往返）/`enroll-challenge`、`doctor` 默认只读断言与 `doctor --fix [--dry-run]` 4 类白名单（含 `PermissionTightener` 符号链接拒跟与 `KeySignerPort.InspectPrivateKeyFingerprint` 补算）；
   - MCP：`terminal_exec` 折叠 + 本地 `--artifact-root` / `remote_cache`（验证 `strict_agent` 联合绑定、后置落盘失败返非致命 `spill_error` 保留 `ExecutionOutcome`、`.cache` 软链拒载）；`file` `read` 行号切片、`stat` 单租约 `StatTree`（验证仅 1 次 lease/audit）、`patch` `fuzzy_indent` 单命中与多命中 fail-closed + `.json` `lint_warning`；`transfer` `upload`/`download` 递归限 `--transfer-root` + `SymlinkReject`；`tunnel` `list`、并发 `request_id` 幂等与 `specDigest` 漂移拒载、`ReusedExisting` 处理、`ttl_seconds` `SimClock` 自动回收审计与 `goleak` 零泄漏。

### 4.2 确定性仿真（DST）、竞态与静态门禁

- **10,000 种子 DST（`go run ./scripts/ci/verify.go --stage=dst`）**：新增覆盖提权 SFTP 故障注入、双租约中继中断、Offline Vault `reencrypt` 崩溃恢复、`tunnel` `ttl_seconds` 虚拟时钟到期与 `Halted` 联动；
- **并发竞态压测**：`go test -race -shuffle=on -count=50` 覆盖 `conc`、`sftpshell/lineedit`、`tui` 控制器、`mcpruntime/tools` 幂等表/TTL 与 `offline.Vault` 并发读写维护锁；
- **全仓 10 大 `xopsvet` 分析器 + `golangci-lint`**：0 违例、0 护栏放宽、非特权包与测试 0 `//nolint:`、`i18nguard` 规则 1–5 0 违例与 `internal/i18n` 中英 YAML 100% 双射。

### 4.3 四平台原生与真实环境验收矩阵

| 平台 | 交叉编译/静态门禁 | 原生 / 本地 KVM 实测验收重点 |
| :--- | :--- | :--- |
| **Linux (`amd64`/`arm64`)** | `verify.go --stage=all` + `--stage=dst` | 真实本地 `sshd` 端到端：`ssh --sudo` 交互 PTY、`scp --sudo`/`sftp --sudo` 提权 `sftp-server` 读写、`scp` 批量与纯内存直转、批量 `exec --sudo` & `--shell`、真实 Docker 容器 `ListDockerContainers` + 日志流、`--kdf-helper` 子进程隔离、`sftpshell` 真 PTY 行编辑、TUI 无头+TTY 冒烟 |
| **macOS (`amd64`/`arm64`)** | `verify.go --stage=cross` | Darwin 原生 TTY 行编辑、`/opt/homebrew/libexec/sftp-server` 与 `/usr/libexec/sftp-server` 探测、`--kdf-helper` 子进程隔离、`offline.Vault` 维护套、真实 `sshd` 提权与 SFTP |
| **Windows (`amd64`/`arm64`)** | `verify.go --stage=cross` | ConPTY 下 `sftpshell` 行编辑器与 ANSI 进度条、Windows `--kdf-helper` 自身可执行解析与子进程派生、`PermissionTightener` Owner-Only DACL、`offline.Vault` 旁路锁与 `reencrypt`/`prune` |
| **FreeBSD (`amd64`/`arm64`)** | `GOOS=freebsd GOARCH=amd64 CGO_ENABLED=0 go build ./...`（`core` + 根模块） | 原生 FreeBSD 下 `--kdf-helper` 跨平台子进程隔离（验证零 cgroup 硬依赖）、`/usr/libexec/sftp-server` & `/usr/local/libexec/sftp-server` 探测与全套单测 |
