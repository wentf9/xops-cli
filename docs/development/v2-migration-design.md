# XOps v2 能力回补与旧版配置迁移设计规范（ADR-018）

> **关联架构文档**：[工程宪法（AGENTS.md）](../../AGENTS.md) · [XOps v2 全新架构定稿规范（RFC）](./v2-architecture-rfc.md) · [XOps v2 架构实施计划](./v2-implementation-plan.md) · [本规范配套分阶段实施计划](./v2-migration-implementation-plan.md)  
> **对比基线**：旧版分支 `feat/openssh-compatibility`（旧 Schema v2 `schema_version: 2`）→ 当前分支 `refactor/v2-architecture`（XOps v2 `version: 2`）  
> **文档状态**：**Phase M0–M3 已完成实施并锁定 `core/v1.2.0`（含独立迁移二进制 `cmd/xops-migrate` 与旧基线 E2E 回归），当前进入 Phase M4 发布卫生与双语用户文档/Skill 收口阶段**

> [!IMPORTANT]
> **规范生效状态与现行宪法边界声明**
> 本文记录的 **ADR-018** 三层迁移隔离护栏（`LayerMigrateVault` / `LayerMigrate` / `LayerCmdMigrate`）、六大块 v2 能力回补（`core/v1.2.0`）以及独立迁移工具 `internal/migrate/**` + `cmd/xops-migrate` 均已于 Phase M0–M3 落地并同步登记至 [AGENTS.md](../../AGENTS.md) 第 2/4 节与 [Architecture RFC](./v2-architecture-rfc.md) ADR-018 索引。全仓依赖矩阵、特权白名单与 `tools/xopsvet` 规则以 [AGENTS.md](../../AGENTS.md) 为最高事实源。

---

## 1. 背景、目标与基线断层全量审计

XOps v2 在 `refactor/v2-architecture` 中确立了无宿主六边形内核、强判别式 YAML vNext（`version: 2`）、Argon2id + XChaCha20-Poly1305 离线凭据库与 10 大正交静态护栏，并依 **ADR-006** 保持主程序 100% 零 v1 历史兼容代码。为使 `feat/openssh-compatibility` 基线上的既有用户能够低损、可回滚、自动化地升级至 v2，同时补齐 v2 在无头解锁、护栏黑名单、多 Shell 兼容、OpenSSH 选项、Playbook 编排及持久化 HTTP MCP 部署上的高频运维短板，确立双轨演进策略：

1. **先行回补 v2 6 大块高频原生能力**（全部遵循不可变代数、封闭和类型、Fail-Closed 与零常驻明文原则）；
2. **落地独立第二二进制 `cmd/xops-migrate`**（`internal/migrate/**`），提供旧配置、离线库、三平台 OS 钥匙串与 Playbook 的一站式迁移。

### 1.1 基线断层全量审计表（核验自源码）

| 断层维度 | 旧版基线（`feat/openssh-compatibility`） | 当前 v2 现状（`refactor/v2-architecture`） | 演进与迁移处置决策 |
| :--- | :--- | :--- | :--- |
| **路径、环境变量与外围状态** | 默认 `~/.xops/xops_config.yaml`；环境变量 `XOPS_CONFIG_DIR`（`cmd/utils/utils.go:90`）、`XOPS_CONFIG_PATH`、`XOPS_KEY_PATH`、`XOPS_JOURNAL_DIR`（`cmd/utils/credential.go:83`）；旧默认传输目录 `~/.xops/mcp-transfers`（`cmd/mcp_options.go:53`）；`~/.xops/known_hosts`；旧多路复用套接字；旧审计日志。 | 默认 `~/.xops/config.yaml`；统一环境变量 `XOPS_HOME`（`cmd/xops/env_openssh.go:15`）；`~/.xops/vault`、`~/.xops/audit.jsonl`、`~/.xops/run/<ProcessInstanceID>.lock`。 | `xops` 主程序对 `XOPS_HOME` 与 `XOPS_CONFIG_DIR` 下的 `xops_config.yaml` 无条件执行文件名级只读 `Lstat` 双通道探测（拒目录与软链、零读盘）：无论 `config.yaml` 是否存在均注入 `Doctor` 共存诊断，仅 `config.yaml` 缺失时输出 CLI 迁移引导（§4）；`xops-migrate` 检测旧环境变量并提示切换至 `XOPS_HOME`；`known_hosts` 格式兼容可选只读拷入；mux 套接字运行态忽略；旧审计日志原位保留、绝不混入 v2 哈希链 `audit.jsonl`。 |
| **配置 Schema 与旧 v1 识别** | 存在两代：① 旧 Schema v1（省略 `schema_version` 或 `1`，内联明文或经 `secret.key` 加密，密码本 `xops_passwords.json`，见 `cmd/utils/constant.go:5-6`），运行时已在旧版 v0.13.0 后下线；② 旧 Schema v2（`schema_version: 2`，凭据引用 `{store_id, item_id}`）。 | 唯一 `version: 2`（`KnownFields(true)`，凭据引用 `{store, item}`），仅 `hosts`/`identities`/`nodes` 挂于 `inventory:` 下。 | **仅支持旧 Schema v2（`schema_version: 2`）作为迁移输入**；识别旧 Schema v1 或 `secret.key`/`xops_passwords.json` 时显式 fail-closed 报错并提示先用旧版完成向旧 Schema v2 迁移。 |
| **离线加密凭据库** | `~/.xops/credentials` 多文件版本化容器（`internal/credentialfile/format/{codec,meta,manifest,item,crypto}.go`）：80B `CURRENT`（`XOPSCURR` + `VaultID[16]` + `Revision` + `Generation` + `MetaHash[32]`）→ `revisions/<rev>/vault.meta`（`XOPSMETA`：`WrapPassword=1` Argon2id 64MiB/t=3/p=1；`WrapKeyFile=2` HKDF-SHA256 32B salt，`info = lp("XOps/encrypted-file/v1/key-file-wrap") \|\| VaultID \|\| lp(StoreID)` 并校验 `StoreID`）→ 分块 `XOPSMANF` 清单 → `revisions/<rev>/items/<sha256(itemID)>.enc`（**仅哈希 `itemID`**）及逐条目 `ExpiresAt`；相对 `path`/`key_file` 相对 `filepath.Dir(configPath)` 解析；`unlock` 值为 `"prompt"` / `"key-file"`。 | `~/.xops/vault`：`meta.json`（目前仅 `argon2id` 主口令）+ `items/<sha256(store+"\x00"+item)>.enc`（XChaCha20-Poly1305 AEAD）。 | ① v2 `offline_aead` 补回原生 `key_file` 解锁模式（`kdf: "hkdf-sha256"`，§3.1）；② `xops-migrate` 无写副作用验签读取旧库（**严禁调 `WithSidecarLock`**），保名迁入 v2 `offline_aead` 并新建独立 32B 随机 `~/.xops/vault.key`（旧 `credentials.key` 原样隔离保留）；过期 `ExpiresAt` 条目默认跳过并入报告（支持 `--include-expired`）。 |
| **OS 钥匙串与外部存储** | Linux `secret-tool` 属性 `xops-store`/`xops-item`；Windows `TargetName` `xops:<store>/<item>`；macOS `service="xops:"+store, account=item`；支持内置 `type: pass`（含 `prefix`）与 `type: helper` 协议 v1（`protocolVersion: 1`, `storeID`/`itemID`/`secret`）；`StoreConfig` 含 `read_only`/`non_interactive`/`unlock_idle_ttl`/`prompt_timeout`/`unlock_timeout`/`cache_ttl`。 | Linux D-Bus `application=xops`, `xops_store`, `xops_item`；Windows `xops:<store>:<item>`；macOS `xops:<store>` + `<item>`（同槽位，且 `SecKeychainSetUserInteractionAllowed(0)`）；移除 `pass`；`external_helper` 升级为协议 v2（`protocol_version: 2`, `secret_b64`）；`VaultStoreDTO` 缺少 `read_only`/`non_interactive`/TTL。 | ① v2 `VaultStoreDTO` 补回 `read_only`/`non_interactive`/`unlock_idle_ttl`/`prompt_timeout`/`unlock_timeout`（**不回补 `cache_ttl`**，§3.3）；② `system` 保名迁入 `os_keychain`（Linux/Windows 读旧键写新键并保留旧键；macOS 同槽位**只读核验、不原地覆盖**，识别签名/CDHash 变更 `-25293`/`-25308`）；③ `pass`/`helper v1` 由迁移工具经 TTY 向导或显式参数 `--rehome-legacy-stores <store>` / `--keep-helpers-as-v2` 处理。 |
| **资产、标识符与提权** | `Host.alias: []string`；`Identity` 支持无 `login_password_ref` 的 `auth_type: password`、`auto`、独立 `otp`、`passphrase_ref` 可缺 `key_fingerprint`；`Node` 含 6 态 `sudo_mode`（`none\|sudo\|sudoer\|su\|root\|auto`，`pkg/models/types.go:200-209,224`）及顶层/节点级 `password_prompt_pattern`（`pkg/config/schema_v2.go:174,189`）；标识符与 `credential.Ref` 字符集较宽松。 | `Host.alias: string`（单值）；`AuthPassword` 强制 `password_ref`；`passphrase_ref` 与 `key_fingerprint` 强制成对（`INV-F1`）；无节点默认提权与 `prompt_pattern`；`secret.Ref` 与资产 ID 严限 1..128 位安全 ASCII（`[A-Za-z0-9_][A-Za-z0-9._-]*`，禁尾 `.`/DOS 保留名/空格/`@:/\,;\|&$`/前导 `-`/`.`/`..`/`"none"`）。 | ① v2 补 `AuthPassword` 可选 `password_ref`（惰性 `PasswordCallback`，守 `INV-F1`）、`Host.aliases` 多别名、`Node.privilege`（`method`/`non_interactive`/`su\|doas` 4 KiB 窗 `prompt_pattern`）；② 迁移工具优先读 `<key>.pub` 补算指纹、对不合规旧 ID/`secret.Ref` 做确定性重映射并联动更新引用、`auto`/`otp` 展开为 `composite`/`keyboard_interactive`、6 态 `SudoMode` 无损映射、顶层 `password_prompt_pattern` 下推至 `su`/`doas` 节点。 |
| **执行环境与 OpenSSH 选项** | `execution` 支持顶层全局默认层，解释器含 `fish`/`csh`/`tcsh`，方言含 `fish`/`csh`；`ssh_options` 支持 57 项（含 target 4 键）。 | 仅节点级 `execution`，支持 `server\|sh\|bash\|zsh\|powershell\|pwsh\|cmd` 与 `posix\|powershell\|cmd\|raw`；`OptionLayer` 仅支持 25 项（差 32 项）；`match.go:241` 声明不执行 `CanonicalizeHostname`。 | ① v2 补 `fish`/`csh`/`tcsh` 与 `DialectFish`/`DialectCsh`（联动 `probe` 探针与 `/usr/bin/env LC_ALL=C` 提权，守 `INV-E4`）及顶层 `execution:`；② 补齐 4 簇 27 项 OpenSSH 选项至 52/57（10 项入 `plan.TransportPolicySpec`），继续跳过 `canonicalize_*` 5 项。 |
| **安全护栏与 MCP 配置** | `guardrail` 含 UTF-8 Glob `blocked_patterns`（`core/mcp/guardrail/policy.go:43-94`）、`disabled`、`no_elicit_fallback: allow\|downgrade\|deny`；顶层 `mcp:` 含监听/反代 `public_url`/Bearer `token_file` & `token_env`/各类超时与并发限流。 | `policy.guardrail` 仅有 `protected_paths` 与 `node_overrides`（无 `blocked_patterns`，刻意移除 `disabled` 与 `allow\|downgrade`）；`config.yaml` 无 `mcp:` 段，HTTP MCP 缺 Bearer Token 鉴权。 | ① v2 补 UTF-8 Glob `blocked_patterns`（复用 `security.ValidateGlob`/`MatchGlob`，绝非 RE2）+ `GateRequestSpec.CommandTexts` + `computePolicyDigest` 绑定；② `config.yaml` 补 `mcp:` 段 + 零白名单 HTTP Bearer Token 鉴权（`token_ref`/`token_file`/`token_env` + `secret.Verifier`）与 `public_url`；③ 绝不回补 `disabled` 与 `allow\|downgrade`。 |
| **Playbook 编排** | `pkg/playbook/types.go` + `loader.go:187-263`：无 `version`/`id`/`step.id`；`targets.hosts`；`settings.{concurrency, sudo, on_error(stop\|continue\|abort_all), timeout, execution}`；`step.{sudo, retries, retry_delay, ignore_error}`；**对所有步骤的字符串字段做全局 `text/template` 展开**；支持 `copy`/`template` + `sudo: true`。 | 判别式 `version: 2` + `id` + `step.id`；`target` 无 `hosts`；无提权字段与普通步骤重试；无 YAML `settings`；仅对 `StepTemplate` 源文件内容渲染模板；`StepCopy`/`StepTemplate` 走纯 SFTP 无 `sudo`。 | ① v2 Playbook 补全局/步骤级 `privilege`、普通步骤 `retries`/`retry_delay`（`0 time.Sleep` 且 **`OutcomeUnknown` 禁重试**）与 YAML `settings.{concurrency, timeout, execution}`；② `xops-migrate playbook` 自动补 `version: 2`/确定性 `id` & `step.id`、映射 `on_error`/`ignore_error`、结合 `--config` 展开 `targets.hosts`，并对非 `StepTemplate` 字段中的 `{{` 与 `copy`/`template` 的 `sudo: true` 静态检测阻断/引导。 |

### 1.2 非目标红线（永久不回补 / 不兼容）

1. **不支持旧 Schema v1（明文或 `secret.key` 整文件加密）直迁**：遇旧 Schema v1 一律 fail-closed 报错并指引使用旧版迁移链路。
2. **绝不弱化 v2 安全红线**：不回补 `guardrail.disabled: true`、不回补 `no_elicit_fallback: allow | downgrade`、不回补 `cache_ttl` 内存凭据缓存（维持 `SecretBox` 零常驻明文边界）、不放宽 `INV-F1`（`passphrase_ref` + `key_fingerprint` 成对校验）。
3. **暂不回补 `canonicalize_*` 5 项 OpenSSH 选项**：维持 `internal/host/openssh/match.go:241` 对 `Match canonical` 失败关闭契约。
4. **严禁向 `cmd/xops` 或 `core/` 引入任何旧格式解析/迁移代码**（除 §4 限定无条件文件名级只读 `Lstat` 双通道存在性探测外）。

---

## 2. ADR-018 隔离架构与 `tools/xopsvet` 精准护栏设计

### 2.1 ADR-018：独立迁移二进制与单向隔离层

**ADR-018（对 ADR-006 的定向补充，接续 ADR-017）**：在根 CLI 模块下设立独立第二入口 `cmd/xops-migrate` 与只出不进的隔离包树 `internal/migrate/**`（含极窄解密叶包 `internal/migrate/legacyvault`）。

- **选择根模块第二二进制而非第 4 独立 Go Module 的理由**：在全仓永久 0 `replace` 约束下，独立模块无法直接引用根模块 `internal/host/store/yamlcodec` 与 `internal/host/vault/{offline,keychain,wincred,secretservice}`；若重复维护一套三平台 FFI/D-Bus/离线 AEAD 与 52 项 YAML 编解码器将带来高昂漂移风险。采用根模块第二二进制既能 **100% 复用** v2 既有安全写入链路、**0 新增三方 Go 依赖**，又能通过编译期架构护栏确保主二进制 `cmd/xops` 与 `core/` **0 字节链接迁移代码**，且未来旧版退役后可整目录删除实现零残留退场。

```mermaid
flowchart LR
    CORE["core/ (domain, ports, osfs, conc)"]
    I18N["internal/i18n (含 rootcatalog/migrate)"]
    HOST["internal/host/{store,vault,openssh,sys}"]
    ENTRY["internal/entry/**"]
    XOPS["cmd/xops (主二进制: 零迁移代码)"]
    MIG["internal/migrate/** (LayerMigrate 只出不进)"]
    MIGV["internal/migrate/legacyvault (LayerMigrateVault 仅离线库解密)"]
    CMDMIG["cmd/xops-migrate (LayerCmdMigrate 独立二进制)"]

    XOPS --> ENTRY
    XOPS --> HOST
    XOPS --> CORE
    XOPS --> I18N
    HOST --> CORE
    HOST --> I18N
    ENTRY --> CORE
    ENTRY --> I18N

    CMDMIG --> MIG
    CMDMIG --> HOST
    CMDMIG --> CORE
    CMDMIG --> I18N
    MIG --> MIGV
    MIG --> HOST
    MIG --> CORE
    MIG --> I18N
    MIGV --> HOST
    MIGV --> CORE
    MIGV --> I18N
```

### 2.2 `tools/xopsvet`、Linter 与 CI 精确护栏演进（归入 `M0-T2`）

经逐文件核验 `tools/xopsvet` 源码，在 Phase M0 完成以下 6 处精准护栏演进（并在同一提交内同步 `AGENTS.md` §2/§4）：

1. **OSFS 三层最小特权 TCB 解耦与迁移层级隔离（`tools/xopsvet/internal/vetutil/pkgclass.go`）**：
   - **OSFS 三层最小特权模型**（彻底解耦「包路径归属」与「内核原语 / `//nolint:` 特权」，长前缀优先，保持 `IsCoreLayer` 区间连续）：
     - `"core/osfs/internal/winpipe"` → `LayerCoreOSFSWinPipe`：`AllowOSFSPrimitives=false`（实查 0 调用 `isOSFSBannedSymbol`，仅引用 `os.ErrDeadlineExceeded`）、`AllowNolint=false`（0 `//nolint:`）；外部库仅允许 `golang.org/x/sys/windows`；`"net"` 同受 `checkOSFSNetSymbols` 四道防线约束；仓内仅允许依赖自身（0 外部仓内依赖）。
     - `"core/osfs/internal"` → `LayerCoreOSFSInternal`（覆盖 `osfsutil` 及未来任意 `core/osfs/internal/**` 纯辅助包）：默认零特权（`AllowOSFSPrimitives=false`、`AllowNolint=false`）、0 外部库，严禁导入 `"net"`/`"net/*"`/`"os"`/`"os/*"`/`"syscall"`/`"unsafe"`/`"reflect"`/`"crypto/tls"`/`"log/syslog"`/`"plugin"`/`"embed"`/`"path/filepath"`，仓内仅允许导入 `Domain`/`Ports`/`OSFSInternal`（严禁反向导入 `OSFS`/`OSFSWinPipe`）。
     - `"core/osfs"` → `LayerCoreOSFS`：唯一享有 `AllowOSFSPrimitives`；且 `AllowNolint` 严格锁定精确主包路径 `info.BasePath == ModulePrefix+"/core/osfs"`（确保 `winpipe` 与 `osfsutil` 100% 禁 `//nolint:`，同时兼容 `archbound/testdata` 中 `core/osfs/{badosfs,badnet}` 夹具）。
   - **ADR-018 迁移隔离三层**（长前缀优先）：
     - `"internal/migrate/legacyvault"` → `LayerMigrateVault`
     - `"internal/migrate"` → `LayerMigrate`
     - `"cmd/xops-migrate"` → `LayerCmdMigrate`
   - `AllowSecretPlaintext` 仅追加 `info.Layer == LayerMigrateVault`（不含外置 `_test`），专供旧离线 AES-256-GCM 容器解密与 `INV-F1` 加密私钥内存解密补算指纹。
   - **`AllowNolint` 显式排除 `LayerCoreSim`、全部 `LayerMigrate*` 及全部 `core/osfs/internal/**`**，彻底堵死因接入明文白名单或内部拆包而隐蔽提权的漏洞。
2. **`archbound` 全量 Fail-Closed 外部库 / 高危 stdlib 矩阵与单向依赖边界（`tools/xopsvet/analyzers/archbound/{rules*.go,symbols.go}`）**：
   - **仓内单向依赖**：`LayerMigrate`、`LayerMigrateVault`、`LayerCmdMigrate` 仅放行单向导入 `core/{domain,ports,osfs,conc}`、`internal/{i18n,host/**}` 及受控同族层（`LayerCmdMigrate` → `LayerMigrate`/`LayerMigrateVault`；`LayerMigrate` → `LayerMigrateVault`），**绝对禁止 `core/**`、`internal/{i18n,host/**,entry/**}`、`cmd/xops`、`tools/**` 反向导入任何 `LayerMigrate*`**；`core/osfs` 外部层（含 `core/engine`、`sshnet`、`host`、`cmd`、`migrate`）仅允许导入 `LayerCoreOSFS`，绝不可导入 `LayerCoreOSFSWinPipe`/`LayerCoreOSFSInternal`；`isDomainAllowedStdlib` 为 `core/domain/secret` 独占放行纯函数标准库 `"crypto/hmac"`（与 `"runtime/secret"` 同级），支撑 `secret.Verifier` 直接命中 `secrettaint` 精确净化器。
   - **`checkExternalImport(src, isTest, impPath)` 全量 Fail-Closed（彻底废除 `default: return "", true`，全仓全部架构层显式白名单 + `default: false`）**：
     - **`LayerMigrateVault`**：仅允许 **`golang.org/x/crypto/argon2`**（旧离线库 `WrapPassword=1` 解密）与 **`golang.org/x/crypto/ssh`**（`INV-F1` 加密私钥内存解密补算公钥指纹）；**0 `scrypt` / `purego` / `godbus/dbus/v5` / `golang.org/x/sys/*` / `go.yaml.in/yaml/v3` / `bubbletea`**；
     - **`LayerMigrate`**：仅允许 **`go.yaml.in/yaml/v3`**（旧配置/Playbook 解码）与 **`golang.org/x/crypto/ssh`**（免口令 `.pub` 公钥解析算 `SHA256:` 指纹）；
     - **`LayerCmdMigrate`**：生产 **0 外部库**（与 `LayerCmdXops` 对称）；测试仅放行 `go.yaml.in/yaml/v3` 与 `golang.org/x/crypto/ssh`；
     - **其余各层按子包最小权限锁死**：`LayerHostVault` 按子包锁死（`offline`: `argon2`/`chacha20poly1305`、`helper`: `argon2`、`keychain`: `purego`、`secretservice`: `dbus/v5`、`wincred`: `x/sys/windows`、根 `vault`: 0）；`LayerCoreSSHNetOther` 仅 `sshnet/mux` 额外放行 `x/sys/windows`；`LayerHostOther` 仅 `store/yamlcodec` 放行 `yaml/v3`；`LayerEntry` 仅 `tui` 放行 `bubbletea/v2`/`lipgloss/v2`、`cli/cmdops` 放行 `yaml/v3`；`LayerCoreOSFSWinPipe` 仅 `x/sys/windows`；`LayerCoreOSFSInternal` / `LayerCoreEngine`（生产）/ `LayerCmdXops`（生产）及纯内核运行层均 **0 外部库**。
   - **`checkStdlibImport(src, isTest, impPath)` 全量 Fail-Closed（全域黑名单 + 最小授权表 + 全层显式分支 + `default: false`）**：
     - **全域零例外黑名单**：禁导 `"plugin"`、`"runtime/cgo"`、`"io/ioutil"`、`"log/syslog"`、`"net/rpc"`、`"net/http/cgi"`、`"net/http/fcgi"`；除 `LayerToolsXopsvet` 外全仓（含测试）禁导 `"reflect"`；
     - **高危 stdlib 最小授权**：`"unsafe"` 仅允许 `LayerCoreOSFS`、`LayerHostSys` 与 `internal/host/vault/{keychain,wincred}`；`"os/exec"` 生产仅允许 `LayerHostSys`（测试仅授权层，且 `LayerMigrateVault`/`LayerMigrate` 含测试全禁）；`"syscall"` 仅允许 `LayerCoreOSFS`、`core/internal/sshnet/mux`、`LayerHostSys`、`LayerCmdXops`、`LayerCmdMigrate`；
     - **迁移层与 OSFS 内部层专属封锁**：`LayerMigrateVault` 生产禁 `os`/`os/*`/`net`/`net/*`/`crypto/tls`/`log`/`log/*`/`embed`/`path/filepath`（测试同禁 `net`/`net/*`/`crypto/tls`/`os/exec`）；`LayerMigrate` 生产禁 `os/exec`/`net`/`net/*`/`crypto/tls`/`embed`；`LayerCmdMigrate` 与 `LayerCmdXops` 对称，生产禁 `os/exec`/`net`/`net/*`/`crypto/tls`/`embed`；`archbound/symbols.go` 对 `LayerCoreOSFS` 与 `LayerCoreOSFSWinPipe` 同步执行 `checkOSFSNetSymbols` 四道防线。
3. **`secrettaint` 高阶 KDF 回调闭合校验与 `hkdf`/`pbkdf2` 槽 1 `error` 安全放行（`tools/xopsvet/analyzers/secrettaint/{sinks.go,flow.go,flow_checks.go}`）**：
   - 将 `tracesOnlyToStdlibHashFuncVal(v ssa.Value, allowSHA1 bool)` 参数化：`crypto/hmac.New` 传 `allowSHA1=true`（保 RFC 6238 TOTP）；高阶 KDF 传 `allowSHA1=false`（严格限定标准库 SHA-256 / SHA-512 构造器，**禁止 SHA-1** 及任何自定义/闭包/形参/混合 `Phi` 哈希构造器）。
   - 新增 `isHashCallbackKDFSymbol` 与闭合谓词 `isSafeHashCallbackKDF(rc vetssa.ResolvedCall)`：强制要求 `rc.Kind == vetssa.CallStaticPkg`、`len(rc.UserArgs) >= 1` 且 `tracesOnlyToStdlibHashFuncVal(rc.UserArgs[0], false)`。
   - 将 `isTaintPreservingTransform(rc)`、`taintsOnlyFirstResult(rc)` 与 `markTransformReturn(call, rc, sc)` 统一升级为接收 `vetssa.ResolvedCall`：仅当 `isSafeHashCallbackKDF(rc)` 为真时放行调用并豁免 `crypto/hkdf.{Extract,Expand,Key}` / `crypto/pbkdf2.Key` 槽 1 `error`（`golang.org/x/crypto/scrypt.Key` 无函数参数维持原校验），打通 `M2-T1` 与 `M3-T1`；不安全 KDF 调用实施纵深双防线——既在调用点按 Fail-Closed 报错，又在 `propagateCall` 中继续调用 `markTransformReturn` 保持全部返回值槽位染毒。
4. **保持 `secrettaint/sinks_narrow_vault.go` 零向迁移层扩张**：
   - `sinks_narrow_vault.go:35-43`（`isProdVaultSubpkg`）专供 OS 钥匙串/Helper **写入**明文的窄钩子。迁移工具写入 v2 统一经 `secret.WithBytes` + `SecretVault.PutAndVerify`（无需写入窄钩子）；三平台旧钥匙串的只读读取直接作为窄只读方法内建于 `internal/host/vault/{wincred,keychain,secretservice}`（仍归 `LayerHostVault`，复用既有的 Windows FFI、`purego` 及 Linux `osfs.DialUnixVerified` D-Bus 安全通道）；`LayerMigrateVault` 仅使用已在全局 `sinks.go` 放行的 `argon2.IDKey`/`hkdf`/`aes.NewCipher`/`cipher.NewGCM` 及 `ssh.ParsePrivateKeyWithPassphrase`。
5. **增补 `ssh.PasswordCallback` 窄消费钩子与 `IsDialProd` 正向 Fail-Closed 校验（`tools/xopsvet/analyzers/secrettaint/sinks_narrow.go`、`tools/xopsvet/internal/vetssa/dial_pw.go`）**：
   - 在 `LayerCoreSSHNetDial`（非外置测试生产文件）增补 `ssh.PasswordCallback` 窄消费审计（与现有 `ssh.KeyboardInteractive` 对称：校验闭包唯一流向 `golang.org/x/crypto/ssh.PasswordCallback`，允许槽 0 `string` 返回染毒口令、严格禁止槽 1 `error` 染毒，并对闭包体做全量汇点复审）。
   - `vetssa/dial_pw.go:IsDialProd` 采用正向 Fail-Closed 判定：显式要求 `pass != nil && pass.Fset != nil && pos.IsValid()` 且 `tf := pass.Fset.File(pos); tf != nil && !strings.HasSuffix(tf.Name(), "_test.go")`，彻底堵死空 `pass`/空 `FileSet`/无位置合成指令穿透路径。
6. **`//xops:buildvar`、`osboundary`、`depguard` 对称规则与跨平台 CI 前置联动**：
   - `tools/xopsvet/analyzers/noimplicit/pkgvars.go`：`collectBuildVars` 除 `cmd/xops` 外，以同等六重硬约束放行 `cmd/xops-migrate`（`package main` 非测试未导出单内置 `string`），兼容 `Makefile` 统一 `-X 'main.build*'` 注入。
   - `osboundary`：**零新增豁免**（`AllowOSFSPrimitives` 严格收窄至精确 `LayerCoreOSFS`；迁移工具全部文件 IO 走 `core/osfs`，可选调用旧 `pass`/`helper v1` 走 `internal/host/sys` `ports.ProcessPort`）。
   - `.golangci.yml` `depguard` 对称规则：修正 `migrate-isolation` 顶层文件排除 glob（同时覆盖 `*.go` 与 `**/*.go`），并补齐对称出站与子层隔离规则组 `migrate-decoupling`、`migrate-sublayer-decoupling`（含 `migrate-legacyvault-decoupling`）与 `osfs-internal-decoupling`（含 `osfs-winpipe-decoupling`）。
   - `scripts/ci_changes.py`：`CROSS_PLATFORM_PREFIXES` 提前纳入 `"internal/migrate/"` 与 `"cmd/xops-migrate/"`（同步补 `scripts/test_ci_changes.py` 用例），确保整个 Phase M3 的 PR 自动触发 Windows/macOS 跨平台 CI。

---

## 3. v2 六大能力回补详细设计

### 3.1 离线 Vault `key_file` 解锁与跨平台句柄级私密文件原语

1. **`core/osfs` 新增跨平台原子私密文件读取与抗悬空符号链接物理路径原语（M1 前置落地，随 `core/v1.2.0` 冻结，供 M2/M3 复用）**：
   - **背景**：当前 `core/ports/localfs.go:148-183` 的 `RootHandle` 无句柄级权限/DACL 校验能力；`core/osfs/fs_windows.go:104-126` 读路径不校 DACL，`VerifyOwnerOnlyFileByHandle` 仅编译于 Windows。用 `Lstat` + `ReadAllBounded` 存在 Unix TOCTOU 且无法在 Windows 校 Owner-Only DACL。
   - **契约（`ReadVerifiedPrivateFile`）**：在 `ScopedRootFS` 作用域根句柄内打开常规目标文件（严格拒绝软链/重解析点、非常规文件、超过字节上限）：
     - **Unix**：`O_RDONLY | O_NOFOLLOW | O_CLOEXEC` 打开后对同一 fd 执行 `fstat`，强校验 `st_uid == os.Geteuid()` 且 `st_mode & 0o077 == 0`（仅属主可读，组与其他位全零）；
     - **Windows**：以无重解析点跟进方式打开文件句柄后，对同一句柄调用 `GetSecurityInfo(SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION)` 校验 Owner-Only DACL；
     - 读取密文字节后立即经 `secret.WithBytes` 借出并在返回前无条件 `clear()` 局部缓冲。
   - **抗悬空符号链接物理路径原语（`osfs.ResolvePhysicalPath` / `osfs.IsPathWithinRoot`）**：
     - 纯算法下沉零特权叶包 `core/osfs/internal/osfsutil/physpath.go`（0 `os`、0 `path/filepath`、0 `//nolint:`）：自根向叶逐分量推进并维护 `missingDepth`，遇符号链接则递增跳数（上限 `MaxSymlinkHops = 40`，超限严格 fail-closed 返回 `ports.ErrSymlinkRejected`）并将展开目标前插回待处理队列，彻底展开悬空祖先软链、多级嵌套软链与软链内 `..`；剥离 `\\?\` / `\??\` / `\\?\UNC\` 并拒绝 `\x00` 与 Windows 盘符相对路径；
     - 极薄 OS 适配留归精确 `core/osfs` 主包：Unix 使用 `os.Lstat` + `os.Readlink`（`darwin` 对存在非软链节点补 `filepath.EvalSymlinks` 归一 `/var -> /private/var`）；Windows 复用 `OpenObjectHandleNoFollow` + `GetFileInformationByHandle` 检测 `FILE_ATTRIBUTE_REPARSE_POINT`（命中则经 `os.Readlink` 剥离 `\\?\`/`\??\`，不透明或失败一律 fail-closed 返回 `ports.ErrSymlinkRejected`），常规存在节点调用 `GetFinalPathNameByHandle` 一次性归一 8.3 短名、盘符大小写与 SUBST 映射；
     - `osfs.IsPathWithinRoot(targetPath, rootPath)` 双方规范化后在段边界判定（正确处理 `/` 与 `c:/`，在 `windows || darwin` 折叠大小写），彻底消除组合根回退 `filepath.EvalSymlinks` 被悬空软链绕过的隐患。
2. **MCP 物理零 `OperatorReadFS` 下的路径拆解与沙箱互斥防线**：
   - 组合根 `cmd/xops` 将配置中的 `key_file`、`mcp.auth.token_file` 与 `global_known_hosts_file` 规范化并拆解为 `(parentDir pathalg.LocalDir, fileName pathalg.LocalRootedDest)`，经 `ScopedRootFS.WithRoot(parentDir, ...)` 调 `ReadVerifiedPrivateFile` 读取（绝不向 `engine`/`mcpruntime` 传 `OperatorReadFS`）。
   - **沙箱互斥硬校验**：MCP 启动装配期（`cmd/xops`）调用 `osfs.IsPathWithinRoot` 对 `key_file` 与 `token_file` 相对 `TransferRoot`、`ArtifactRoot` 执行抗悬空软链物理包含性校验，**严禁落于 `TransferRoot`、`ArtifactRoot` 或其任意子目录内**（命中或解析遇软链环/不透明重解析点直接启动 fail-closed）。
   - `vault.key` 默认置于 `~/.xops/vault.key`（位于 `EnsureOwnerOnlyDirectory` 管理的私密状态目录内，避免落在 Windows `%USERPROFILE%` 根目录触发默认继承 ACL 冲突）。
3. **离线库 `key_file` 加密格式、控制面契约投影、多库路由防错绑与 MCP 只读收口**：
   - `VaultStoreDTO` 新增 `unlock: passphrase | key_file`（省略默认 `passphrase`，向后兼容已有 v2 配置）与 `key_file: <path>`（仅 `unlock: key_file` 必填，与 `passphrase` 混配 fail-closed）。
   - `internal/host/vault/offline/format.go`：`meta.json` 新增 `kdf: "hkdf-sha256"` 分支（`salt_b64` 32B 随机盐，`info = "xops.vault.offline.v2.key_file.kek"`，用 32B 原始密钥文件经 `crypto/hkdf.Key(sha256.New, ...)` 派生 32B KEK，以 XChaCha20-Poly1305 解包 DEK；数据条目格式不变）；`offline.Vault.Init(ctx, pass)` 与 `Unlock(ctx, pass)` 在 `key_file` 模式下对称支持 `pass == nil` 委派至 `InitWithKeyFile`/`UnlockWithKeyFile`（传非 `nil` 口令 fail-closed 拒混配），并修正锁外读 `storeNames` 与 `currentAEAD` 重锁窗口。
   - **端口状态投影与交互策略真实兑现**：
     - `core/ports` 新增不透明失败关闭枚举 `VaultUnlockMode`（`Invalid` / `Passphrase` / `KeyFile`，底层由 `portscheck` 单源派生，配套 `ParseVaultUnlockMode` 与 `Text` 编解码），并在 `VaultStatusSpec` 新增 3 个向后兼容可选字段：`UnlockMode algebraic.Option[VaultUnlockMode]`、`NonInteractive bool` 与 `PromptTimeout algebraic.Option[algebraic.Duration]`（`VaultStatus` 提供 `UnlockMode()`、`EffectiveUnlockMode()`、`NonInteractive()` 零值最严与 `PromptTimeout()` 并纳入 `Equal`）；
     - `core/engine` 暴露显式无头控制 API `VaultInitWithKeyFile` / `VaultUnlockWithKeyFile`（经 `CapMutate` 门控并校验目标库 `EffectiveUnlockMode() == VaultUnlockModeKeyFile`）；
     - `core/internal/usecase/credential` 的 `InitInteractive` / `UnlockInteractive` 在进入 `gate.WithAuthorized[security.CapMutate]` 回调后先查 `ctrl.Status(authCtx)`：若为 `VaultUnlockModeKeyFile`，跳过交互提示且不受 `st.NonInteractive()` 阻断，直接执行无头 `ctrl.Init/Unlock(authCtx, nil)`；若为 `VaultUnlockModePassphrase`，先做快速生命周期态检与 `st.NonInteractive()` 阻断（返 `ErrInteractionUnavailable`），再校验 `InteractionPort.CanInteract()` 并使用 `promptSecretBounded(authCtx, st.PromptTimeout(), ...)`（基于可注入 `ports.Clock.NewTimer` + `conc.RunScoped`，0 `time.Sleep`、0 裸 `go`）仅约束人类输入阶段、外层 `authCtx` 绝不截断后续 KDF/UnlockTimeout；`ExecuteVaultSagaInteractive`（含 `RotateSecretInteractive`）对目标 store 存在控制器时同步兑现 `NonInteractive` 拦截与 `PromptTimeout` 有界提示。
   - `offline.Spec` 显式注入 `Clock ports.Clock`（严禁裸 `time.Now`，保证 `unlock_idle_ttl` 确定性可测）、`ReadOnly bool`、`NonInteractive bool`、`KeyFile` 配置；`cmd/xops/vault_wire.go` 将单一 `wiredVault.control` 升级为按 `store` 名路由的多库 `VaultControlPort`，彻底移除 `firstControl` 跨库错绑，并经 `engine.Config.RequireExplicitVaultStore` -> `credential.ServiceConfig.RequireExplicitVaultStore` 在配置显式指定非可控 `default_store` 且未传 `--store` 时直接 fail-closed 要求显式 `--store`，杜绝隐式命中无关离线库。
   - **多凭据仓 `VaultControlRouter` 聚合与 Doctor 状态暴露**：`core/internal/usecase/inventory`（`ServiceConfig`/`Service` 及 `core/engine/internal/assembly/services.go` 装配）接入 `ports.VaultControlRouter`（同步透传至回退创建的 `credential.Service`）：写路径 `resolveAuthoritativeKnownStores` 聚合 `knownStores`、`vaultControl` 与 `vaultControlRouter`（遍历 `ControlledStores()` 逐仓校验 `ControlFor` 与 `Status(ctx)`，任一失败立即 fail-closed 返回错误，绝不降级回退快照）；`inventory.Doctor` 透传 `VaultControlRouter` 至 `credential.InspectVaultAndSecrets`，并在 `DoctorReport` 新增 `StoreStatuses map[string]ports.VaultStatus`（`json:"store_statuses,omitzero"`）。
   - **MCP 运行期加固**：MCP 模式下强制将全部已装配 Vault Store 包装为运行期 `read_only=true`，并对 `key_file` 离线库默认开启有界 `unlock_idle_ttl`（超时自动 `Lock()` 清零内存 AEAD）；`strict_agent` 下提权操作继续强制 `effRisk >= RiskDangerous` 经 `gate` 审批拦截。

### 3.2 安全护栏黑名单、`Node.privilege` 与 Playbook 提权/安全重试

1. **`policy.guardrail.blocked_patterns`（UTF-8 Glob + Gate 评估通道）**：
   - **语法与旧版 100% 兼容**：经核验旧版 `feat/openssh-compatibility:core/mcp/guardrail/policy.go:43-94` 与 `glob.go:55-63` 使用 OS 无关 UTF-8 通配符 Glob（如 `"*.sh"`、`"curl*"`）。v2 严格复用既有 `core/domain/security/glob.go:44-57` 的 `ValidateGlob` / `MatchGlob`（**绝不使用 Go RE2**，避免 `"*.sh"` 编译报错及 `"curl*"` 退化匹配 `"cur"` 造成高危漏拦）。
   - **顺带修复配置校验不一致**：将 `internal/host/store/yamlcodec/config_codec.go:333` 中误放行的 `"critical"` 对齐为 `core/domain/security/risk.go:26` 的精确三态 `safe | moderate | dangerous`。
   - **评估期明文通道（零审计泄漏）与单源 `CommandTexts` 提取代数**：在 `core/internal/gate/request.go:95-108` 的 `GateRequestSpec` 新增可选 `CommandTexts []string`（仅在 `gate` 内存评估期匹配，**严禁写入 `security.OperationBinding`、`audit.jsonl`、事件流或摘要**）。新增无状态纯函数内部叶包 `core/internal/usecase/internal/cmdtexts`（仅依赖 `"strings"`、`core/domain/execution`、`core/domain/playbook`，零反向依赖），作为 `session`、`automation` 与 `observability` 的唯一单源命令文本提取实现：
     - `AppendRawCommandText`：先保留原文，含 `\r`/`\n` 时将 `\r\n`/`\r` 归一为 `\n` 拆行并 `TrimSpace` 非空行去重保序；
     - `AppendArgvTexts`：对非空 `Argv` 同时提取 `strings.Join(argv, " ")` 与每个独立参数（含单参内嵌多行展开），彻底封死多参/多行拆分绕过；
     - `FromCommandPlan` / `FromRawScript` / `FromPlaybook`（穷尽 `playbook.StepAction` 含 fail-closed `default`，`*playbook.StepScript` 完整提取 `Source().String()`、`Source().Base()`、已冻结脚本正文与 `Args()`，`*playbook.StepEnsure` 递归提取 `Check()` 与 `Action()`），统一覆盖 `session.Exec` / `ExecPrivileged`、`automation.BatchExec` / `RunPlaybook`、`observability` 及 MCP 受控执行入口。
   - **策略摘要绑定、双轨本地化与 Profile 语义**：规范排序去重后的 `blocked_patterns` 必须写入 `core/internal/gate/policy.go:159` 的 `computePolicyDigest`（防止策略收紧后旧 `ApprovalEnvelope` 跨策略重放）；命中黑名单在**全部 `PolicyProfile`（含 `direct_operator`）**均返回不可审批的 `DecisionDeny`（规范英文原因 `BlockedCommandDenyReason = "command matched blocked pattern"` 经 `core/internal/gate/internal/reasonmsg` 精确投影至 `domi18n.KeyGateReasonBlockedCommand`）；诚实声明边界：交互式直连 PTY 原始按键流不经 Glob 文本拦截。
2. **`Node.privilege` 持久化提权策略、4 KiB 流式安全窗口、`readyToken` 因果支配与 `auto` 方言传播**：
   - 在 `core/domain/inventory` 新增不可变值对象 `PrivilegePolicy`（`method: none | sudo | su | doas | auto`、`non_interactive: bool`、可选 `prompt_pattern: string`）：
     - 构造期强约束：仅 `su` / `doas` 允许配置非空 RE2 `prompt_pattern`；当 `method` 为 `sudo`（v2 已用随机 `-p <token>` 封套）或 `none` 时配置非空 `prompt_pattern` 直接 fail-closed 报错。
     - 保持 `core/ports/session.go:84-91` 的 `ports.PrivilegeMethod` 三态封闭集（`sudo | su | doas`）不变；`method: auto` 在 `core/internal/usecase/session` 与 `automation` 经跨 POSIX/`fish`/`csh` 统一探针（带 `XOPS_PRIV=` 帧前缀防 MOTD 污染）探测求解为具体三态后再构造 `ports.PrivilegeRequest` 调用 `Escalator`。
   - **外层方言探测与 `CommandPlan.WithOuterDialect` 重投影**：`session` 与 `automation`（新增可选 `ShellProbe ports.ShellProbePort`，由 `core/engine/internal/assembly/services.go` 同步注入常规与 MCP 自动化服务）在目标 `CommandPlan` 外层方言为 `DialectUnknown` 时探测并按节点缓存源跳登录壳方言（Windows 方言 fail-closed 返回 `ports.ErrUnsupported`），通过 `CommandPlan.WithOuterDialect` 重投影后再构造 `ports.PrivilegeRequest`。
   - **`framing.go` `readyToken` 无条件因果支配与 4 KiB 安全窗口**：`ports.PrivilegeRequest` 增补可选 `PromptPattern` 字段（同步更新 `core/ports/tck` 与 `core/internal/sim`）；`core/internal/sshnet/priv/prompt_match.go` 对自定义 RE2 `prompt_pattern` 施加认证头**有界匹配窗口（4 KiB）**，防止超长远端输出触发伪造匹配或内存膨胀；`core/internal/sshnet/priv/framing.go` 的 `scanControlPending` 确立 **`readyToken` 无条件因果支配律**——128-bit 随机 `readyToken` 仅在认证通过且内层 `/bin/sh` 启动后产出，只要缓冲区命中 `readyToken` 即优先于 `PromptPattern` 无条件切入直通态并刷出后续载荷，彻底阻断前置 MOTD/PAM 横幅诱发口令误注入或握手死锁。
   - **`ExecPrivileged` 全维度提权审批参数绑定**：`sessplan.BuildPrivilegeGateRequest` 与 `autoplan.AppendPlaybookPrivilegeBindingParams` 对齐，将脱敏 `privilege_password_ref`（`"none"` / `"ref:<store>/<item>"`，零明文）、`prompt_password`、`prompt_pattern`（`"default"` / `"sha256:<hex>"`）及可选外层 `privilege_timeout` 完整纳入 `OperationBinding.Parameters`，防止两步审批 Round-2 期间跨机密替换、提示正则劫持或超时篡改（守 `INV-E4` / `INV-E5`）。
3. **Playbook 提权、全维度审批绑定、确定性安全重试与 YAML `settings`**：
   - `core/domain/playbook` 在 `Playbook` 顶层新增可选 `settings: { concurrency, timeout, execution, privilege }`，在 `StepShell`/`StepScript` 新增步骤级可选 `privilege`（继承并可覆盖 `settings.privilege` 与 `Node.privilege`；`StepCopy`/`StepTemplate` 走纯 SFTP，明确拒绝 `privilege`）。
   - **`buildPlaybookBinding` 全维度提权审批绑定**：`core/internal/usecase/automation` 将 `privilege_target_user`、`privilege_password_ref`（仅脱敏引用标识，零明文）、`prompt_privilege_password` 与按 `NodeID` 字典序规范哈希的 `node_privilege_digest`（覆盖各目标节点生效提权策略及口令引用）完整绑定至 `OperationBinding.Parameters`（Round-1/Round-2 100% 同源），杜绝两步审批期间篡改提权目标用户、口令引用或节点提权配置。
   - 普通步骤（`StepShell`/`StepScript`/`StepCopy`/`StepTemplate`）新增可选 `retries: uint8` 与 `retry_delay: algebraic.Duration`：
     - **数学强制不变量**：仅对明确失败结果（`!OutcomeUnknown`）触发退避重试；**`OutcomeUnknown` 永不自动重试**；
     - **`StepEnsure` 幂等边界**：`EnsureFSM` 中一旦收敛 `action` 已触发执行，严禁整步盲目重跑；
     - **零 `time.Sleep` 纪律**：退避等待严格基于绑定 `ctx` 的可注入 `ports.Clock` / Timer，确保 10,000 种子 DST 零真实休眠压测。

### 3.3 资产与 Vault 配置易用性

1. **`AuthPassword` 可选引用（惰性 `PasswordCallback`）与规范哈希防碰撞**：
   - `core/domain/inventory/auth.go`：`AuthPassword.passwordRef` 升级为 `algebraic.Option[secret.Ref]`（零值 `AuthPassword{}` 仍 `valid=false` 失败关闭）；新增 `NewAuthPasswordPrompt()` 构造无引用交互密码变体。
   - **规范摘要防碰撞**：`writeAuthMethodNode`（`core/domain/inventory/auth.go:264-265`）为 `*AuthPassword` 写入 1 字节存在标志位（`0`/`1`），再按需写 `passwordRef.String()`，彻底消除 `None` 与空/其他变体碰撞风险。
   - **惰性交互拨号与默认 4 项组合认证编译**：更新 `core/internal/sshnet/dial/auth.go`（`findLoginPasswordRef` 与 `buildPasswordAuth`）：当 `passwordRef` 为 `None` 时构造惰性 `ssh.PasswordCallback`（经 `M0-T2` 窄消费钩子过 `secrettaint`），在 `AuthComposite` 中仅当高优先级公钥/Agent 认证均失败且存在交互终端时才弹出输入（并遵从 `vault.remember_prompted`）；在 MCP / `BatchMode` / 无 `InteractionPort` 环境下，复合认证中按 `ErrSignerUnavailable` 跳过，单独使用时直接 fail-closed 返回认证失败。`core/internal/usecase/inventory/auth_compile.go`（`compileHopAuth`）在 `!BatchMode && PasswordAuthentication` 下恒将惰性 `AuthPassword(None)` 编入 `assembleOrderedAuth` 尾部（位于公钥/Agent 与 `KeyboardInteractive` 之后，形成默认 4 项 `AuthComposite`），确保公钥/Agent 先行成功时零弹窗、失败时可无缝回退交互口令。
   - **坚守 `INV-F1`**：继续强制 `AuthPrivateKey` 的 `passphrase_ref` 与 `key_fingerprint` 成对校验，绝不放宽。
2. **`Host.aliases` 多别名与预发版 `HostDTO` 变更**：
   - `core/domain/inventory/entities.go` 将 `Host.alias algebraic.Option[Alias]` 升级为规范有序去重切片 `Host.aliases []Alias`（校验规则与 `Node.aliases` 完全对齐）。
   - `internal/host/store/yamlcodec/config_codec.go` 将 `HostDTO` 规范字段由 `alias: string` 改为 `aliases: []string`（**显式记录为 v2 正式发版前的 YAML Schema 破坏性变更**，同步更新 `config.example.yaml` 与文档）。
   - 明确语义：`Host.aliases` 纳入 `core/domain/inventory/dag.go` 与 `import_bundle.go`（`PlanImport`）的全局唯一性与冲突检测，并建立主机别名索引。
3. **`VaultStoreDTO` 运行期属性、按 `kind` 严格字段白名单与全后端只读包装**：
   - `VaultStoreDTO` 增补 `read_only: bool`、`non_interactive: bool`、`unlock_idle_ttl`、`prompt_timeout`、`unlock_timeout`（全走 `*algebraic.Duration`，严格拒零值与负值；**绝不引入 `cache_ttl`**）。
   - `validateVaultStoreDTO` 严格按 `kind` 实施字段属主白名单（跨后端混填无关字段一律返回 `ErrInvalidConfig`）：
     - `offline_aead`：仅允许 `{kind, path, unlock, key_file(仅 unlock=="key_file"), read_only, non_interactive, unlock_idle_ttl, prompt_timeout, unlock_timeout}`，严格拒绝 `command`/`args`/`timeout`；
     - `os_keychain`：仅允许 `{kind, read_only}`，拒绝全部离线与 Helper 字段；
     - `external_helper`：仅允许 `{kind, command(必填), args, timeout, read_only}`，拒绝全部离线字段；
     - `none`：仅允许 `{kind}`，拒绝其余全部运行属性（含 `read_only`）。
   - `read_only: true` 在 `internal/host/vault/router.go` 层通过统一只读包装器覆盖 `offline_aead`、`os_keychain`、`external_helper` 全部后端，阻断一切 `PutAndVerify` 与 `Delete`（返回 `ports.ErrPermissionDenied`）；`RouterSpec` 新增 `DefaultStoreName`（与 `DefaultStore` 互斥，按名复用已完成 `ReadOnlyStores` 包装的后端实例）与 `ReadOnlyDefault`（且对历史 `DefaultStore` 同实例指针自动纵深补包），确保默认库路由绝不绕过只读边界。

### 3.4 远端 Shell 兼容性（`execution` + `probe` + `priv` 闭环）

1. **`core/domain/execution` 方言与解释器补齐**：
   - `LaunchDialect` 增补 `DialectFish`（`"fish"`）、`DialectCsh`（`"csh"`）；`Interpreter` 增补 `InterpreterFish`（`"fish"`）、`InterpreterCsh`（`"csh"`）、`InterpreterTcsh`（`"tcsh"`）。
   - **严守 `INV-E4`**：`LaunchProfile.IsPOSIXBourne()` 严格维持仅 `DialectPOSIX`（`server` 或 `sh|bash|zsh`）返回 `true`，`fish`/`csh`/`tcsh` 恒返回 `false`。
   - **锁定 `csh`/`tcsh` 脚本参数边界与经典 BSD `csh` `cd` 兼容**：鉴于 `csh -s` 不支持 POSIX `--` 位置参数注入，在 `core/domain/execution/plan.go:142` 锁定确定性契约——`InterpreterCsh`/`InterpreterTcsh` 在 `PlanKindScript` 携带非空 `Argv` 时 fail-closed 返回 `ErrUnsupportedExecutionCombination`（零参数脚本正常支持），并配属性测试与 Fuzz 覆盖；经典 4.4BSD `csh` 内置 `cd` 不支持 `--`，`core/domain/execution/render_shells.go`（`buildCshPrefix`/`buildCshPrefixTrusted`）移除 `cd --`，对前导 `-` 的相对路径补齐 `./` 前缀后输出 `cd <quoted> || exit $status\n`（保留 `fish` 的 `cd --` 不变）。
   - **无损外层方言重投影 `CommandPlan.WithOuterDialect`**：在 `core/domain/execution/plan.go` 新增 `(p CommandPlan) WithOuterDialect(d LaunchDialect) (CommandPlan, error)`，校验 `p.IsValid()` 与 `d.IsValid()`，仅替换 `LaunchProfile.Dialect` 并完整复跑 `NewLaunchProfile` + `NewCommandPlan` 不变量校验（确保 `csh`/`tcsh` 脚本禁 `Argv` 与不兼容组合持续 fail-closed），100% 保留其余执行字段。
2. **`sshnet/probe` 与 `sshnet/priv` 语法闭环（含 `su -c` 跨未知目标登录壳无注入协议）**：
   - `core/internal/sshnet/probe/dialect.go` 增补 `stage1ProbeFish` 与 `stage1ProbeCsh`（避免 POSIX `if :; then ... $() ... 2>/dev/null; fi` 在 `fish`/`csh` 默认登录壳上 100% 语法崩溃），并补齐 Stage-2 解释器枚举与推荐策略。
   - `core/internal/sshnet/priv/command.go:37-135` 解除仅允许 `DialectPOSIX` 的硬限制：外层环境变量前缀统一改为 `/usr/bin/env LC_ALL=C ...` 并按外层 `LaunchDialect` 转义（解决 `csh`/`tcsh` 下 `LC_ALL=C: Command not found` 与单引号换行非法问题），内层 `/bin/sh -c` 继续维持 `QuotePOSIX`。
   - **`su <user> -c <inner>` 跨未知目标登录壳无注入协议**：鉴于 macOS/FreeBSD `su` 无 `-s` 且 `<user>` 前 `-c` 具 login class 歧义、且不可抢占 `stdin`，`formatSuWrapper` 统一以 `/usr/bin/env LC_ALL=C su <outerQuote(user)> -c <outerQuote(inner)>` 发射；`inner` 对目标脚本正文采用**纯十六进制 `[0-9a-f]`（单块 `<= 512` 字符避开 4.4BSD `csh` 1024 字节词长上限）+ 零反斜杠/零单引号/零 `!`/零换行 `LC_ALL=C awk` 引导器**（内层重设 `LC_ALL=C` 免疫 `pam_env` 恢复 UTF-8，尾哨兵 `.` 配 `${x%.}` 无损保活尾换行与退出码，零外部非 POSIX 扩展且不触碰 `stdin`），对 `sh`/`bash`/`zsh`/`fish`/`csh` 及启用 `set backslash_quote` 的 `tcsh` 100% 免疫引号/反斜杠/历史展开/换行注入。
3. **顶层全局 `execution:`、6 级继承链与 `ResolvedTarget.NodeExecution()` 严格分离**：
   - `ConfigDocument` 顶层新增可选 `Execution *LaunchProfileDTO`，形成严格确定性合并律：`CLI > Playbook step > Playbook settings > Node > Global > server`。
   - `core/internal/usecase/inventory` 的 `ResolvedTarget` 严格分离纯节点级 `NodeExecution()`（AdHoc/OpenSSHVirtual 为 `None`）与已折叠全局默认的 `EffectiveDefaultProfile()`（保留 `DefaultProfile()` 兼容）；`core/engine`（`ssh.go`/`session_transfer.go`/`engineutil`）与 `mcpruntime/tools/tool_exec.go` 注入 6 级继承链 `Node` 槽位时一律读取 `resolved.NodeExecution()`，彻底杜绝未显式配置节点的 `Global` 层反向覆盖 `Playbook settings`。

### 3.5 OpenSSH 选项补齐（27 项，总计 52/57）与摘要/门控防线

在既有 25 项基础上补齐以下 4 簇共 **27 项**（继续跳过 `canonicalize_*` 5 项），并明确每一簇的连接池摘要归属、中间跳 `INV-D2` 裁剪分类及运行期激活防线：

| 选项簇 | 新增规范 snake_case 键（27 项） | `OptionClass` | 是否进入 `plan.TransportPolicySpec` | 中间跳 `INV-D2` | 运行期与纯 Go 语义边界 |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **传输与网络（2）** | `address_family`, `tcp_keep_alive` | `Transport` | **是（必入）** | 保留 | 传入拨号器（`tcp4`/`tcp6`/`tcp` + keepalive） |
| **主机信任与 DNS（3）** | `global_known_hosts_file`, `hash_known_hosts`, `verify_host_key_dns` | `Trust` | **是（必入）** | 保留 | `global_known_hosts_file` 经 `ScopedRootFS` 只读；`verify_host_key_dns` 复用 `SSHFPLookupPort` |
| **认证控制（5）** | `identity_agent`, `pubkey_authentication`, `password_authentication`, `kbd_interactive_authentication`, `preferred_authentications` | `Auth` | **是（必入）** | 保留 | 控制 `sshnet/dial` 认证方法过滤与排序，杜绝不同认证策略串租池连接 |
| **转发与隧道（10）** | `local_forward`, `remote_forward`, `dynamic_forward`, `gateway_ports`, `exit_on_forward_failure`, `clear_all_forwardings`, `stream_local_bind_unlink`, `stream_local_bind_mask`, `tunnel`, `tunnel_device` | `Forward` | 否（会话级） | **强制剥离** | **仅显式 CLI `ssh`/`tunnel`/`muxdaemon` 入口且取得 `gate.Authorized[CapForward]` 后激活**（MCP/`ProbeShell`/SFTP/Playbook 绝不隐式触发）；拨号与建监听前，`xops ssh` 先完成 `ResolveTarget` + `PlanSSHPolicyActivation`（拦截 `ForkAfterAuthentication`），`xops tunnel` 与 `muxdaemon` 先完成 `ResolveTarget` + `ClearAllForwardings` 过滤 + `engine.ForwardBindOptionsFromPolicy` 四层绑定策略求解（`clear_all_forwardings=yes` 统一清空全部端口/Unix 转发并保留 `-w` TUN）；`stream_local_bind_mask` 严禁调进程全局 `syscall.Umask`，改由 `osfs` 受控目录/文件权限与 `SocketSlot` 实现 |
| **会话与终端（7）** | `request_tty`, `set_env`, `remote_command`, `escape_char`, `session_type`, `stdin_null`, `fork_after_authentication` | `Session` | 否（会话级） | **强制剥离** | `remote_command` 仅显式 CLI `ssh` 且持 `CapExecute` 激活；`escape_char` 已完成四层策略折叠与 `SSHPolicyPlan.EscapeChar()` 投影，当前 `TerminalPort.Relay` 为透明原始字节流转发、不拦截本地 `~` 转义序列；`fork_after_authentication` 诚实界定：Go 多协程运行时物理禁 `fork()`，在 `ssh` 启动边界先于任何拨号或转发按不支持 fail-closed 报错或走显式受控后台模式（不隐式调用 `fork`） |

> **连接池与审批摘要铁律**：上述 10 项传输/信任/认证选项必须全部纳入 `core/domain/plan/hop.go:TransportPolicySpec` 及 `WriteCanonical`（同步过 `digestcover`），确保任意一项变化即产出不同 `PlanDigest`，杜绝连接池串租与 `ApprovalEnvelope.Digest()` 碰撞。

#### 3.5.1 StreamLocal、`osfs.SocketPeerPolicy` 零值最严裁决与 `ports.ForwardBindOptions` 端到端契约

1. **`osfs.SocketPeerPolicy` 零值最严裁决与跨平台零暴露建槽**：
   - 在 `core/osfs` 引入不透明枚举 `SocketPeerPolicy`（`//xops:opaque` + `//xops:failclosed`），保持 `core/v1.1.1` 冻结签名 `WithSocketSlot(ctx, path ControlSocketPath, opts SocketSlotOptions, fn)` 兼容并在 `SocketSlotOptions{ReplaceStale, FilePerm, PeerPolicy}` 中新增 `PeerPolicy` 字段（零值归一 `0o600 + SocketPeerOwnerOnly`，配 `DefaultSocketSlotOptions()` / `EffectiveFilePerm()` / `EffectivePeerPolicy()`）：
     - `SocketPeerPolicyUnset = 0`（零值最严默认）强制归一为 `SocketPeerOwnerOnly = 1`：Unix 强制 `SO_PEERCRED`/`LOCAL_PEERCRED` 同 UID、Windows 强制同 SID；`WithSocketSlot` 入口严格 fail-closed 校验——未知 `PeerPolicy`、`FilePerm & ^0o777 != 0` 以及 `EffectivePeerPolicy == SocketPeerOwnerOnly && EffectiveFilePerm & 0o077 != 0` 立即拒绝返回 `ErrInsecurePermissions`（包装 `ports.ErrInvalidArgument`）；
     - `SocketPeerFilesystemPerm = 2`（显式放权）：仅在 Unix StreamLocal `-L` 显式配置非属主掩码（`filePerm & 0o077 != 0`）时启用，委托内核 VFS 文件权限裁决；`ControlMaster`（`core/internal/sshnet/mux`）与 `(*SocketSlot).AcceptVerified()` 永久锁死同 UID/SID（`INV-A3` 不可绕过）。
   - **Unix 零暴露窗口建槽（0 `syscall.Umask`）**：在目录排他锁内于目标同目录经 `Mkdirat` + `openat(O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC)` + `unix.Fchmod(0o700)` + `unix.Fstat` 句柄级加固创建 `0o700` 私有暂存子目录（消除非 sticky 共享父目录上的路径级 `os.Chmod` TOCTOU）+ `net.ListenConfig.Control` 预绑定 `fchmod` + `os.Chmod` 精确赋权 + 原子 `os.Link` 发布至目标路径并清理暂存目录（`borrowedUnixListener.Addr()` 恒返回目标路径）；当暂存路径超 `sun_path` 上限时，全 Unix 统一严格要求父目录归属 `euid` 且 `perm & 0o077 == 0` 才允许直绑，共享可遍历父目录一律 fail-closed 返回 `ErrControlPathTooLong`。
   - **Windows 与跨平台（`fs_other.go`）诚实边界**：Windows 遇 `SocketPeerFilesystemPerm` 或 `filePerm & 0o077 != 0` 严禁静默忽略，立即 fail-closed 返回包装 `ports.ErrUnsupported` 的结构化错误（默认 `0177` 维持 Owner-Only DACL + SID 校验）；同步更新 `core/osfs/fs_other.go` 3 参 `listenSocketLockedOS` 签名并将 `SetUnlinkOnClose(false)` 隔离至平台 helper `disableUnixListenerAutoUnlinkOS`，保障全平台编译。
   - **单连接 `osfs.ErrUnauthorizedPeer` 隔离（防 1 包本地 DoS）**：`core/internal/sshnet/forward`（`acceptIntoNursery`）与 `core/internal/sshnet/mux`（`acceptLoop`）捕获 `osfs.ErrUnauthorizedPeer`（底层已关闭越权连接）时仅丢弃该单连接并 `continue`（若 `ctx.Err() != nil` 则退出），杜绝单次越权探测击穿监听器。
2. **`ports.ForwardBindOptions` 三字段对称覆写、拨号前四层策略激活、两步审批防篡改、`gate.IsGateError` 与 `-R` 独立投影**：
   - 在 `core/ports/session.go` 定义不可变 `ForwardBindOptions` / `ForwardBindOptionsSpec`（`//xops:opaque` + `//xops:failclosed`），三字段遵循统一对称覆写幺半群语义：`GatewayPortsUnset` 与 `StreamLocalBindUnlink`/`StreamLocalBindMask` 的 `Option.None` 均表示「不覆写，继承 `Forwarder.Config` 构造默认（其零值本身 fail-closed 为 `GatewayPortsNo` / `unlink=false` / `mask=0177`）」，显式设值（`GatewayPortsNo`/`Yes`/`ClientSpecified`、具体 bool/mask）时才覆写并支持 `json/v2` 无损往返；`DefaultForwardBindOptions()` 返回全维度不覆写的合法实例（零值 `ForwardBindOptions{}`、未知枚举值、无效掩码及 `0777 -> 0000` 全零权限掩码一律 fail-closed 拒绝），将 `ports.ForwarderPort.StartForward` 统一升级为接收 `opts ForwardBindOptions` 的单一入口（同步覆盖 `session`/`engine`/`forward`/`sim`/`tck`）；`core/engine` 导出纯单源辅助 `ForwardBindOptionsFromPolicy(pol option.EffectivePolicy) (ForwardBindOptions, error)`，供 `cmdssh` 与 `muxdaemon` 统一从四层折叠策略构造绑定选项。
   - **拨号前策略校验与 `ClearAllForwardings` 边界**：在任何 ControlMaster 启动、转发绑定或网络拨号之前，`xops ssh` 先完成 `ResolveTarget` 与 `PlanSSHPolicyActivation`（遇 `ForkAfterAuthentication=yes` 零网络副作用 fail-closed），`xops tunnel` 与 `muxdaemon` 先完成 `ResolveTarget`、`ClearAllForwardings` 过滤与 `ForwardBindOptionsFromPolicy` 求解；三者在 `ClearAllForwardings=yes` 下统一清空 CLI 与配置层端口/Unix 转发并保留 `-w` TUN 隧道（`muxdaemon` 同步保留显式 `ControlMaster=no` / `ControlPath=none` 约束，清空后既无主控诉求也无剩余转发时前置 fail-closed）；`xops exec` 单机/提权/批量全路径透传 `ExecutionOverride`（`BatchExecRequest.ExecutionOverride` 按 `CLI > Node > Global > server` 求解并纳入审批绑定）。
   - **两步审批参数绑定与风险提升**：`sessplan.BuildForwardBindingParams` 强制写入 `gateway_ports`、`stream_local_bind_unlink` 与 `stream_local_bind_mask` 锁定 Round-1/Round-2 摘要防篡改；`DefaultForwardRisk` 对非回环本地绑定或非属主 Unix 掩码单调提升默认风险至 `security.RiskDangerous`。
   - **`gate.IsGateError` 单源硬错误分类与 `ActivateSSHPolicyForwards` 精确语义**：`core/internal/gate` 导出 `IsGateError(err error) bool` 作为全仓门控/审批/审计/熔断/能力吊销硬错误的唯一权威判定源（覆盖本包全部导出 `Err*` 哨兵、`*ApprovalChallengeError`、`*OperationPanicError`、`ports.ErrAuditWriteFailed`/`ErrAuditPostWrite`/`ErrAuditHalted`/`ErrInvalidAuditEntry` 与 `*ports.AuditPostWriteError`）。`ActivateSSHPolicyForwards` 从 `req.Policy` 构造 `ForwardBindOptions` 透传并返回结构化 `SSHForwardsActivationResult`（含已启动与失败列表）；`ExitOnForwardFailure == true` 时任一失败立即 LIFO 回滚报错；`ExitOnForwardFailure == false` 仅跳过单条运行期绑定/监听/不支持失败并记入结果，对 `gate.IsGateError` 返回 `true` 的全部门控/审批/审计硬错误及取消/参数错误一律立即 LIFO 回滚并原样返回错误，彻底消除跨包哨兵子集漂移。
   - **`-R`（`ForwardRemote`）独立投影与 `SSHPolicyPlan.EscapeChar()`**：拆分本地（`-L`/`-D`）与远端（`-R`）端点投影，`-R` 绝不受本地客户端 `GatewayPorts` 影响且将通配绑定规范化为 `":port"`（同步在 `forward` 校验层将直调 `"*:port"` 规范化为 `":port"`）；在 `sessplan`/`session`/`engine` 的 `SSHPolicyPlan` 暴露只读 `EscapeChar() option.EscapeCharSpec`（完成四层折叠与只读投影，当前 `TerminalPort.Relay` 为透明字节流转发、不拦截本地 `~` 转义序列）。
3. **`SSHFPLookup` 单次查询去重与按同算法防降级**：
   - `core/internal/sshnet/dial/hostkey_cb.go` 仅在 `hostTrust` 未实现 `policyHostTrustVerifier` 时回退执行 SSHFP 查询，彻底消除与 `KnownHostsDB.VerifyHostKeyWithPolicy` 的重复 DNS 查询；SSHFP 记录评估收敛为单源算法并将 SHA-256 优先防降级粒度严格限定为**同公钥算法 `algoNum`**（同算法存在已认证 SHA-256 时拒 SHA-1 降级，不误杀跨算法记录；存在任意已认证 SSHFP 但不匹配时仍返回 `Mismatch`）。

### 3.6 持久化 `mcp:` 配置段与零白名单 HTTP Bearer Token 鉴权

1. **`ConfigDocument.MCP` DTO**：覆盖 `core/engine/facade_spec.go:577-585` 的 `engine.MCPConfig` 全部字段（`transport`、`listen`、`public_url`、`transfer_root`、`artifact_root`、`allow_non_loopback`、`allowed_origins`、`allowed_hosts`、`header_timeout`、`shutdown_timeout`、`max_sessions`、`max_tracked_handles`、`max_message_bytes`、`http_chunk_size`、`prune_superseded_journals`、`fail_on_corrupt_journal`）与 `auth` 子段，全部时长使用 `*algebraic.Duration`，优先级严格遵循 `CLI flags > config.yaml mcp > 默认值`。
2. **零新增明文白名单的并发安全 Bearer Token 鉴权与确定性停机排空**：
   - `mcp.auth` 支持三种严格互斥的令牌来源（严禁 YAML 明文 token）：
     - `token_ref: { store, item }`（推荐）：`cmd/xops` 装配 `mcpruntime` 的 `TokenVerifier` 回调，每次请求通过 `vault.WithSecret(ctx, ref, ...)` + `SecretBox.Equal`（`core/domain/secret/box.go:91`，非 `//xops:secretuse`，无需明文白名单）执行常量时间比对；
     - `token_file: <path>`（经 `osfs.ReadVerifiedPrivateFile` 句柄校验读入并经 `osfs.IsPathWithinRoot` 校验不落于 `TransferRoot`/`ArtifactRoot` 内）与 `token_env: <VAR>`（经 `ports.EnvPort` 读入）：在 `core/domain/secret` 新增并发安全、零明文驻留的值对象 **`secret.Verifier`** 及单源 Bearer 令牌原语 **`secret.{MaxBearerTokenBytes, IsValidBearerToken, NewBearerTokenVerifier, NewBearerTokenFileVerifier}`**——启动装配期由 `cmd/xops` 从 `ports.Entropy` 生成 32B 每进程随机密钥，在 `secret.WithBytes` 内直接完成语法校验（`NewBearerTokenVerifier` 严格原样校验；`NewBearerTokenFileVerifier` 剥离至多单个末尾 `\r\n` 或 `\n` 后校验非空、长度 `<= 4096B`、合法 UTF-8 且不含空白或控制字符 `b <= 0x20 || b == 0x7f`，绝不吞双换行或首尾空白，失败返回包装 `ErrSecretInvalid` 与 `ErrEmptyBearerToken`/`ErrInvalidBearerToken` 的静态结构化错误）并单次计算 `HMAC-SHA256(key, token)` 后立即 `clear()` 明文；每次请求计算 `HMAC-SHA256(key, reqToken)` 并以 `subtle.ConstantTimeCompare` 比对（零常驻明文、无长度侧信道、不触发 `secretbox/typeban.go`、零新增明文白名单包），`mcpruntime/transport_http_auth.go` 复用同一 `secret.IsValidBearerToken`。
   - **端点范围、非回环硬约束、防 SSE 饥饿与 LIFO 停机排空**：`/mcp` 与 `/transfers/*` 强制鉴权；`/healthz` 保持最小无敏感状态探针；监听地址为非 loopback（非 `127.0.0.1` / `::1` / `localhost`）且未配置有效 Bearer Token 时，**启动期直接 fail-closed 拒绝监听**；继承旧版 HTTP 鉴权并发槽机制防止 SSE 长连接占满造成鉴权饥饿；`mcpruntime.Server.ServeHTTPListener` 将 `handlerWG` 并入受 `mu` + `draining` 互斥门控的 `httpConnTracker`（`EnterHandler` / `LeaveHandler` / `OnState` / 幂等 `Drain`），顶层 Handler 遇 `draining == true` 直接返回 503 拒绝进入 `baseHandler` / `tokenVerifier`，停机时 `httpSrv.Shutdown(shutCtx)` 超时或异常立即回退调用 `httpSrv.Close()` 强断连接并经 `conns.Drain()` 在置位 `draining` 后同步等待 `handlerWG.Wait()` 与 `wg.Wait()` 100% 排空（`Serve` 提前报错同样强关并排空），数学确立全部 `EnterHandler` happens-before `Drain` 且 `MCPServer.Close()` 返回 happens-before 组合根 LIFO 执行 `Verifier.Wipe()` 并保持零 `goleak`。
3. **MCP `tool_exec` 显式目标节点提权与执行配置透传**：
   - `core/internal/mcpruntime/tools/tool_exec.go` 在解析托管与 OpenSSH 衍生目标节点构造 `TargetNodeSpec` 时，完整透传 `Privilege: resolved.Privilege()`、`PrivilegePasswordRef: resolved.PrivilegePasswordRef()` 与 `DefaultProfile: resolved.NodeExecution()`，确保受管节点的持久化提权配置在 MCP `strict_agent` 下准确进入 `RiskDangerous` 门控审批与 6 级执行继承链，与 CLI/Engine 边界完全一致。

### 3.7 全量满载包与临界单文件预拆解方案（`M0-T1`）

经源码全量统计，以下 **9 个主拆包**、**2 个高压观察包** 及 **10 个临界单文件** 必须在引入新能力前完成零语义变更预拆解，并严格遵循**「拆包三铁律」**：

1. **封闭和类型同包铁律**：含未导出 `sealed*()` 的封闭接口及其全部变体必须留在父包内（守 `sumexhaust`）。
2. **规范哈希同包铁律**：标 `//xops:canonicalhash` 的类型及其 `WriteCanonical` 必须留在父包内（守 `digestcover`）。
3. **跨父子包枚举零双事实源铁律**：凡父包与 `internal/*` 子包共享判别语义的枚举，严禁两侧各自维护独立 `iota` 或手写裸整数字面量镜像（更禁跳号子集）。统一优先由 `internal/*` 子包以完整连续 `iota` 定义唯一底层编码常量、显式有效上下界（如 `*MinValidCode`/`*MaxValidCode`）与 keyed 名称表，父包强类型枚举直接通过 `const X = ParentType(sub.XCode)` 编译期单源派生（原生兼容 `//xops:failclosed` 零值校验）；跨独立架构层的公开枚举则经显式 `switch`/全射查表映射，确需跨包数值恒等时必附编译期零开销双向无符号差值常量断言。

> **单文件体量预算说明**：下表「单逻辑文件 ≤ 420 / 声明文件 ≤ 650」为 `M0-T1` 预拆解阶段为 M1–M3 留足增量的**软目标**；全仓强门禁硬红线仍遵循 `AGENTS.md` §3（逻辑单文件 `<= 500 LOC`、声明式 `*_spec.go`/`*_variants.go`/`*_codec.go` `<= 800 LOC`、单包生产 `<= 3,000 LOC`、`gocognit <= 15`）。

| 包 / 文件路径 | 实测当前 LOC | 上限 | 预拆解策略（严守「拆包三铁律」） | 目标 LOC 预算 |
| :--- | :---: | :---: | :--- | :---: |
| `core/osfs` | **2,999** | 3,000 | 下沉平台无关辅助校验与字节编码至零特权纯辅助叶包 `core/osfs/internal/osfsutil`（归 `LayerCoreOSFSInternal`），裸 OS/ACL 原语与 `//nolint:` 特权严格留在精确 `core/osfs` 主包 | ≤ 2,500 |
| `core/engine` | **2,986** | 3,000 | 拆出双子包正交分层：`core/engine/internal/assembly` 专责 `Engine.New` 构造期有状态端口/服务装配（0 `gate.WithAuthorized`），`core/engine/internal/engineutil` 保持 100% 无状态纯配置归一化/错误映射辅助；运行期能力门控编排（含 `ProbePendingEnrollment` 的 `gate.WithAuthorized` + `pool.WithLease`）留归 `core/engine` | ≤ 2,450 |
| `core/ports` | **2,973** | 3,000 | 拆出纯编解码辅助表、单源枚举常量与边界校验至 `core/ports/internal/portscheck`（不移动导出接口与 `//xops:canonicalhash` 类型）；同步拆分 `core/ports/tck/system.go`（**500/500**）为 `system.go` + `system_interactive.go`，并将 `core/ports/tck` 无状态夹具/断言（`DeterministicEntropy`、`Must*`、`Require*`）下沉至无环内部子包 `core/ports/tck/internal/tckutil`（归属 `LayerCorePortsTCK`，`tck/doc.go` 保留一行式薄转发，压降 `core/ports/tck` 主包至 ≤ 2,500 LOC） | ≤ 2,450 |
| `core/internal/usecase/session` | **2,971** | 3,000 | 拆出提权策略求解、选项激活与转发拼装纯函数至 `core/internal/usecase/session/internal/sessplan`（单源派生 `RequestTTYMode`） | ≤ 2,350 |
| `core/internal/gate` | **2,958** | 3,000 | 扩展既有 `core/internal/gate/internal/`（与 `reasonmsg` 并列新增无锁纯函数包 `policyeval`，承接单源策略枚举、无状态策略摘要、黑名单 Glob 匹配与审批挑战绑定一致性校验；带锁 `OutcomeRecorder` 留归 `core/internal/gate`） | ≤ 2,450 |
| `core/domain/option` | **2,945** | 3,000 | 拆出 OpenSSH 选项表元数据、词法分词、转发/环境解析叶包至 `core/domain/option/internal/optparse`（`archbound` 已放行 `core/domain/option/**` 含 `crypto/sha1`），`ProxyRoute` `sealed*()` 变体与 `OptionLayer` 留主包 | ≤ 2,200 |
| `core/domain/security` | **2,937** | 3,000 | 拆出无状态 Glob/受保护规则匹配与单源风险/决策/升级枚举常量至 `core/domain/security/internal/secutil`，`Verdict`/`Decision` `sealed*()` 与 `ApprovalEnvelope` `//xops:canonicalhash` 留主包 | ≤ 2,400 |
| `core/domain/inventory` | **2,925** | 3,000 | 拆出标识符/字符集归一化、Tarjan DAG 纯图算子与单源枚举编码/名称表至 `core/domain/inventory/internal/invgraph`，`AuthMethod`/`NodeOrigin` `sealed*()` 变体留主包 | ≤ 2,350 |
| `internal/entry/cli/cmdasset` | **2,918** | 3,000 | 按子命令族内聚拆出共享渲染/解析辅助至 `internal/entry/cli/cmdasset/internal/assetfmt` 或独立子包 | ≤ 2,400 |
| `core/internal/mcpruntime/tools`（观察） | **2,817** | 3,000 | 按需拆出公共参数规范化至 `core/internal/mcpruntime/tools/internal/toolutil` | ≤ 2,500 |
| `core/internal/usecase/automation`（观察） | **2,783** | 3,000 | 拆分近限单文件 `playbook.go`（485）、`playbook_steps.go`（481）、`service.go`（465）并按需下沉重试/变量合并/终态归类纯函数至 `internal/autoplan`（保持 `autoplan` 单文件内聚拆分） | ≤ 2,400 |
| 其余临界单文件（6 个） | 462–755 | 500 / 800 | 同包拆分为内聚逻辑文件：`mcpruntime/transport_http.go`（487→加 `transport_http_auth.go`）、`mcpruntime/server.go`（480）、`sshnet/priv/escalator.go`（462）、`engine/facade_spec.go`（755→拆分 `facade_spec.go` 416 + `facade_mcp_spec.go` 263）、`yamlcodec/config_codec.go`（611→拆分 `mcp_exec_codec.go`）、`yamlcodec/option_codec.go`（559→拆分 `option_forward_codec.go`） | 单逻辑文件 ≤ 420 / 声明文件 ≤ 650（软目标） |

---

## 4. `xops` 主程序旧配置共存探测与 `YAMLInventoryStore` 契约修复

1. **修复 `CommitCAS` 静默丢段陷阱（关键数据防丢失）**：
   - `internal/host/store/inventory_store.go:180-187` 的 `commitLocked` 当前手工逐字段构造 `nextDoc := ConfigDocument{Version, Revision, Vault, Policy, Options, Inventory}`。
   - 在 `M2-T2` 扩展 `ConfigDocument` 新增顶层 `Execution` 与 `MCP` 时，**必须同步在 `commitLocked` 保留 `st.doc.Execution` 与 `st.doc.MCP`**，并添加覆盖全部顶层段（`Vault`/`Policy`/`Options`/`Execution`/`MCP`/`Inventory`）的 `CommitCAS` 无损往返回归测试，杜绝任何 `xops hosts/nodes` 写操作静默清空配置。
2. **合规的文件名级只读 `Lstat` 双通道共存探测（零软链穿透、零读取、零解析旧内容）**：
   - 鉴于 `YAMLInventoryStore.LoadDocument`（`inventory_store.go:85-88,136-147`）在文件缺失时捕获 `ports.ErrNotFound` 并返回空文档与 `nil` 错误，且 `internal/entry/cli/cmdops/doctor.go` 属 `LayerEntry`（被 `archbound/rules.go:298-301` 禁止导入 `core/osfs`/`core/ports`），采用以下双通道分离装配链路：
     - `YAMLInventoryStore` 显式提供 `StatConfig(ctx)`（基于 `root.Lstat`）返回 `config.yaml` 是否存在；
     - 组合根 `cmd/xops` 始终经 `ScopedRootFS` 对 `XOPS_HOME`（`stateDir`）及旧环境变量 `XOPS_CONFIG_DIR`（若设置且可读）下的 **`xops_config.yaml` 执行文件名级只读 `Lstat`**（拒绝目录与符号链接，绝不 `Open`、绝不读取字节、绝不解析 YAML）；
     - **通道一（巡检共存诊断）**：无论 `config.yaml` 是否存在，均将探测到的旧文件路径无条件注入 `engine.Config.LegacyConfigDetectedPath`，供 `inventory.Service.Doctor` 在「仅旧配置」与「新旧配置共存」场景下均稳定产出 `legacy_config_detected` 诊断项并填充结构化双轨 `Localized` 消息 `domi18n.KeyUCDoctorLegacyConfigDetected`；
     - **通道二（缺省配置 CLI 引导提示）**：仅当 `!cfgExists`（`config.yaml` 缺失）时才将该路径注入 `LegacyConfigHintPath`（经 `clikit.Runtime.WithEngine` 作用域内临时透传至回调并在返回前恢复，避免污染跨次复用的 `*Runtime`），由 `internal/i18n` 向非 JSON/非静默人类命令输出 stderr 迁移指引（提示运行 `xops-migrate plan` / `apply`），保持既有 JSON 错误码与退出码契约完全不变。

---

## 5. 独立迁移工具 `cmd/xops-migrate` + `internal/migrate/**` 详细架构

### 5.1 包结构职责切分

| 包路径 | 架构层 | 职责边界 |
| :--- | :---: | :--- |
| `internal/migrate/legacyschema` | `LayerMigrate` | 旧 Schema v2（`xops_config.yaml`）与旧 Playbook YAML 只读 DTO 解析器；识别旧 Schema v1 及 `secret.key`/`xops_passwords.json` 并返回明确升级指引哨兵错误。 |
| `internal/migrate/legacyvault` | `LayerMigrateVault` | **极窄只读解密叶包（0 `//nolint:`；外部库仅 `x/crypto/{argon2,ssh}`）**：专责旧离线库 `~/.xops/credentials` 无写副作用验签快照解码（`CURRENT`/`XOPSCURR` → `MetaHash` → `revisions/<rev>/vault.meta` `XOPSMETA` → 分块 `XOPSMANF` → `revisions/<rev>/items/<sha256(itemID)>.enc`，**严禁调 `osfs.WithSidecarLock`**；默认跳过已过期 `ExpiresAt` 条目入报告，支持 `--include-expired`），并承接 `INV-F1` 加密私钥口令解密补算公钥指纹的极窄无状态辅助函数（`ssh.ParsePrivateKeyWithPassphrase`，确保 `LayerMigrate` 零明文白名单扩张）。三平台旧钥匙串读取通过调用 `internal/host/vault/{wincred,keychain,secretservice}` 受控只读入口完成；显式授权的旧 `pass`/`helper v1` 通过 `ports.ProcessPort` 只读拉取。 |
| `internal/migrate/transform` | `LayerMigrate` | 纯函数无副作用转换引擎：构造 v2 `ConfigDocument`、`MigrationPlan`、`MigrationReport` 与 v2 Playbook AST（含字符集重映射、免口令 `.pub` 指纹补算与委派 `legacyvault` 加密私钥指纹补算、6 态 `SudoMode` 映射、Playbook 模板静态扫描）。 |
| `internal/migrate/apply` | `LayerMigrate` | 两阶段原子落盘执行器：阶段 1 写新离线库/OS 钥匙串并常量时间回读校验；阶段 2 原子写出 `config.yaml` 与新随机 32B `~/.xops/vault.key`、可选只读拷入 `known_hosts`，随后执行**同源引擎级 Dry-Load 自检**。 |
| `internal/migrate/wizard` | `LayerMigrate` | TTY 交互向导与非交互/CI 分层 Fail-Closed 决策器；检测并提示迁移 `XOPS_CONFIG_DIR` 等旧环境变量；全量走 `internal/i18n` 双语输出与 `--json` 结构化报告。 |
| `cmd/xops-migrate` | `LayerCmdMigrate` | 极薄 CLI 组合根（`plan`、`apply`、`playbook`、`version` 子命令 + 六重门控 `//xops:buildvar`）。 |

### 5.2 关键转换算法与防踩坑规则

1. **标识符与 `secret.Ref` 字符集收窄重映射**：
   - 检测不符合 v2 严格 ASCII 规范的旧 `HostID`/`IdentityID`/`NodeID`/`StoreID`/`ItemID`，生成确定性规范化映射表（冲突自动消歧后缀），联动重写全图引用（`HostRef`、`IdentityRef`、`ProxyJump`、各类 `*Ref`、Playbook `targets` 与迁移凭据目标槽位）；TTY 模式展示映射对照表供确认，非交互模式默认 fail-closed（传 `--allow-lossy` 或显式映射文件放行）。
2. **`INV-F1` 本地密钥指纹补算优先级**：
   - 遇到有 `passphrase_ref` 但缺失 `key_fingerprint` 的旧 `Identity` 时，**优先读取同路径 `<key_path>.pub` 公钥文件**计算 `SHA256:...`（免口令、非交互友好，由 `internal/migrate/transform` 使用 `golang.org/x/crypto/ssh` 完成）；若 `.pub` 缺失或指纹失配，再委派给唯一持有明文白名单的 **`internal/migrate/legacyvault`**，在 `SecretBox.Use` 内经 `golang.org/x/crypto/ssh.ParsePrivateKeyWithPassphrase`（`secrettaint` 精确净化器）内存解密私钥推导公钥指纹（确保 `LayerMigrate` 零明文白名单扩张）；两者皆失败则进入残余不兼容决策。
3. **三平台 OS 钥匙串迁移契约**：
   - **Linux**：从 `secretservice` 只读旧键（`xops-store`, `xops-item`）→ 经 `secret.WithBytes` 写入新键（`application=xops`, `xops_store`, `xops_item`）并常量时间回读校验 → **保留旧条目不删**。
   - **Windows**：从 `wincred` 只读旧 `TargetName`（`xops:<store>/<item>`）→ 写入新 `TargetName`（`xops:<store>:<item>`）并常量时间回读校验 → **保留旧条目不删**。
   - **macOS**：旧槽位（`service="xops:"+store, account=item`）与 v2 同槽位。当 `(store, item)` 合规时**仅执行只读存在性核验、严禁调 `PutAndVerify` 原地覆盖**；若遇到旧二进制签名/CDHash ACL 绑定导致 `SecKeychainSetUserInteractionAllowed(0)` 下触发 `errSecAuthFailed (-25293)` / `errSecInteractionNotAllowed (-25308)`，输出清晰诊断指引（在 Keychain Access 授权新二进制或改迁入离线库）；若 `(store, item)` 不符合 v2 字符集，则复制至新合规槽位并保留旧槽位。
4. **旧 Playbook 语义转换与静态防损**：
   - 自动补齐 `version: 2`、基于名称/路径派生的确定性 `id` 与 `step.id`；
   - 映射 `on_error`（`stop` → `fail_fast`、`continue` → `continue`、`abort_all` → `abort`）与 `step.ignore_error: true` → 步骤级 `on_error: continue`；
   - `targets.hosts` 结合迁移中配置或显式 `--config` 展开为对应 `nodes` 列表（无配置上下文时 fail-closed）；
   - **静态模板与提权防损扫描**：扫描所有非 `StepTemplate` 源文件内容字段（`shell`/`script`/`copy`/`ensure`/`template.src|dest`）中的 `{{` 模板语法，以及 `copy`/`template` 步骤上的 `sudo: true`——默认 fail-closed 报错并输出改写指引（TTY 向导可让用户确认对静态可求值的 `vars` 做预展开并记入差异报告），绝不静默产出运行期把字面量 `{{ .Var }}` 发往远端执行的坏 Playbook。
5. **落盘后同源引擎级 Dry-Load 自检**：
   - `apply` 阶段 2 原子写出 `config.yaml` 后，除调用 `yamlcodec.DecodeConfigDocumentYAML` 外，进一步跑通 `inventory.Graph` 拓扑与别名冲突校验、`OptionLayer` 52 项校验及全体 `SecretRef` 在目标 Vault 中的存在性核验，确保 `xops-migrate apply` 退出码 0 即等价于 `xops doctor` 零错误。

### 5.3 残余不兼容项处理矩阵（TTY 交互向导 + CI 分层 Fail-Closed）

| 残余不兼容项 | TTY 交互向导模式 | 非交互 / CI 模式 |
| :--- | :--- | :--- |
| `guardrail.disabled: true` / `no_elicit_fallback: allow\|downgrade` | 提示安全收紧为启用 / `challenge`，询问确认 | 默认 fail-closed 阻断（`--allow-lossy` 放行收紧） |
| `canonicalize_*` 5 个 OpenSSH 选项 | 提示暂不支持，询问是否忽略并继续 | 默认 fail-closed 阻断（`--allow-lossy` 放行忽略） |
| `type: pass` / `type: helper`（协议 v1） | 交互选择迁入指定 v2 Store / 保留为 v2 `external_helper` / 取消 | 默认 fail-closed 阻断（`--rehome-legacy-stores <store>` 或 `--keep-helpers-as-v2`） |
| 缺失 `key_fingerprint` 且本地无法补算的 `passphrase_ref` | 询问手工输入指纹或剥离 `passphrase_ref`（保留私钥路径） | 默认 fail-closed 阻断（`--allow-lossy` 仅保留私钥路径并告警） |
| 非合规旧标识符 / `secret.Ref` 字符 | 展示重映射表与受影响引用，询问确认 | 默认 fail-closed 阻断（`--allow-lossy` 启用确定性重映射） |
| 非 `StepTemplate` 的 `{{` 模板或 `copy`/`template` `sudo: true` | 展示精确步骤位置，询问静态展开/改写或中止 | 默认 fail-closed 阻断并输出手工改写清单 |
| `cache_ttl` & 旧 `mcp` 细粒度内部超时 | 汇总展示忽略清单（Warning） | 默认忽略并记入结构化报告 Warning |

### 5.4 安全、只读与回滚不变量

- **全程零修改旧资产**：绝不修改/删除旧 `xops_config.yaml`、`credentials/`、`credentials.key`、旧系统钥匙串条目，绝不在旧目录创建 `.lock` 文件。
- **密钥材料隔离**：v2 `key_file` 模式永远新生成独立 32B 随机 `~/.xops/vault.key`，与旧 `credentials.key` 零共享。
- **写盘前同源预检与两阶段防撕裂回滚**：`plan` 规划期与 `apply` 阶段 0 写盘前均复用同源解码器预检全图拓扑/ProxyJump DAG/Guardrail Glob/私钥安全，杜绝向磁盘写出损坏 `config.yaml`；阶段 1 任一凭据写入或常量时间回读校验失败即刻终止、关闭句柄并清理新建产物，绝不写出 `config.yaml`；默认拒绝覆盖已存在的 `config.yaml` / `vault/` / `vault.key`（需显式 `--target-dir` 或 `--overwrite`）；`--overwrite` 下对既有 `config.yaml`、`known_hosts` 做覆盖前快照、对独立离线 `vault/` 与 `vault.key` 做零明文入内存同目录原子 `Rename` 暂存，阶段 1–3 或句柄关闭任一失败自动恢复原位（仅在全部通过后清理暂存备份），同时在 CLI 帮助、运行期 `stderr` 警告及双语用户文档中明示系统钥匙串写入、同路径原地离线库与强杀中断的不可自动回滚边界；遵守 `Applied && !Durable` 停机语义。

---

## 6. 双语国际化（i18n）与零返工锁版边界

1. **`CoreKeys` 与 `core/v1.2.0` 接口冻结纪律**：
   - `M1` / `M2` 冻结前在 `core/domain/i18n` 新增的全部 `CoreKeys` 含 `KeyGateReasonBlockedCommand`（`gate.reason.blocked_command`，规范英文 `"command matched blocked pattern"`）、`KeyUCDoctorLegacyConfigDetected`（`uc.doctor.legacy_config_detected`，规范英文 `"legacy configuration file detected; run xops-migrate to migrate to v2"`）、`KeySecretEmptyBearerToken`（`secret.empty_bearer_token`，规范英文 `"bearer token is empty"`）与 `KeySecretInvalidBearerToken`（`secret.invalid_bearer_token`，规范英文 `"bearer token contains whitespace, control characters, or exceeds max length"`），须于锁定 `core/v1.2.0` Tag 前同步写入 `internal/i18n/locales/{en,zh}/` 对应双语词库分片，一次性冻结并保持 100% 双射。
   - **随 `core/v1.2.0` 冻结的核心接口与包结构**：
     - `core/domain/secret`：`Verifier`、`MaxBearerTokenBytes`、`ErrEmptyBearerToken`、`ErrInvalidBearerToken`、`IsValidBearerToken`、`NewBearerTokenVerifier`、`NewBearerTokenFileVerifier`；
     - `core/osfs`：`ReadVerifiedPrivateFile`、`ResolvePhysicalPath`、`IsPathWithinRoot`、`SocketPeerPolicy` / `SocketSlotOptions{ReplaceStale, FilePerm, PeerPolicy}`（兼容既有 `osfs.WithSocketSlot(ctx, path ControlSocketPath, opts SocketSlotOptions, fn)`）与零特权叶包 `core/osfs/internal/osfsutil`；
     - `core/ports` 与 `core/ports/tck`：`VaultUnlockMode`（`Invalid`/`Passphrase`/`KeyFile` + `ParseVaultUnlockMode`）、`VaultStatusSpec.{UnlockMode, NonInteractive, PromptTimeout}` 及 `VaultStatus.{UnlockMode, EffectiveUnlockMode, NonInteractive, PromptTimeout}`、`VaultControlRouter`、`ForwardBindOptions` / `ForwarderPort.StartForward(..., opts)`、`tck.KeyFileVaultControlFixture` / `RunKeyFileVaultControlSuite` 与 `core/ports/tck/internal/tckutil` 体量下沉结构；
     - `core/domain/execution` / `core/internal/usecase/**` / `core/engine`：`execution.CommandPlan.WithOuterDialect`、`inventory.ResolvedTarget.NodeExecution` / `EffectiveDefaultProfile`、`inventory.DoctorReport.StoreStatuses`、`engine.Config.RequireExplicitVaultStore`、`engine.{VaultUnlockMode, VaultUnlockModeInvalid, VaultUnlockModePassphrase, VaultUnlockModeKeyFile, ParseVaultUnlockMode}`、`engine.{VaultInitWithKeyFile, VaultUnlockWithKeyFile, ForwardBindOptionsFromPolicy}`、`engine.BatchExecRequest.ExecutionOverride`、`engine.SSHPolicyPlan.EscapeChar` / `engine.SSHForwardsActivationResult`、`core/internal/usecase/internal/cmdtexts` 单源命令提取叶包。
2. **迁移工具零新增 `CoreKeys`**：`M3`（`internal/migrate/**` 与 `cmd/xops-migrate`）100% 复用根模块 `internal/i18n`，在 `internal/i18n/internal/rootcatalog` 新增 `migrate.*` 域及配套双语 YAML 镜像，**绝不触碰 `core/domain/i18n`**，彻底避免锁 `core/v1.2.0` 后为迁移文案重发 `core/v1.2.1`。
3. **全仓 `i18nguard` 零违例**：`internal/migrate/**` 与 `cmd/xops-migrate` 严格遵守规则 1–5（零硬编码汉字/全角标点、零裸 `errors.New`/`fmt.Errorf`、`enLoc.RenderError(err) == err.Error()`）。

---

## 7. 双二进制发布、CI 覆盖与退役路径

1. **`Makefile` 与 `.github/workflows/release.yml` 产物卫生**：
   - `Makefile` 跨平台编译矩阵同步产出 `xops` 与 `xops-migrate`（含 Windows amd64 `xops.exe` / `xops-migrate.exe` 与各架构命名）；
   - **严防 `bin/xopsvet` 误上传且不漏 Windows amd64**：`release` 目标输出至独立目录 `dist/`（或将 `.github/workflows/release.yml:41` 从 `files: bin/*` 收紧为显式白名单 `bin/xops.exe`、`bin/xops-*`、`bin/xops-migrate.exe`、`bin/xops-migrate-*`、`bin/checksums.txt`，严格排除 `bin/xopsvet*`），并统一生成 `checksums.txt`。
2. **`scripts/ci/verify.go` 全覆盖**：`--stage=all` 与 `--stage=cross` 同步覆盖 `./cmd/xops-migrate` 跨平台编译、跨平台 `xopsvet` 与 `golangci-lint`。
3. **未来零残留退场路径**：待旧版升级窗口关闭后，单步移除 `cmd/xops-migrate`、`internal/migrate/**`、`internal/i18n/internal/rootcatalog` 的 `migrate` 分片、`LayerMigrate*` 护栏登记及三平台旧钥匙串只读辅助方法，即可零残留退场且不影响主二进制 `xops` 任何契约。
