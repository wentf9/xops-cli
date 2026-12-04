# 从旧版（v1）升级至 v2 迁移指南

XOps v2 主程序 `xops` 恪守零历史兼容设计，不会直接读取或解析旧版 `xops_config.yaml`。为了帮助既有用户低损、可回滚、自动化地升级至 XOps v2（`~/.xops/config.yaml`，`version: 2`），官方提供独立第二二进制 **`xops-migrate`**（ADR-018），一站式迁移旧版配置、离线加密凭据库、三平台系统钥匙串与旧版 Playbook。

> **共存探测提示**：当 `~/.xops/config.yaml` 尚未创建，但 `XOPS_HOME` 或 `XOPS_CONFIG_DIR` 下存在旧版 `xops_config.yaml` 时，`xops` 主程序会通过只读文件名级 `Lstat` 探测（不打开文件、不解析内容、不建 `.lock`）向非 JSON 人类命令的 `stderr` 输出迁移引导，并在 `xops doctor` 中报告 `legacy_config_detected`。即使 `config.yaml` 建立后与旧文件共存，`xops doctor` 仍会持续提示清理旧配置。

## 1. 前置条件与旧 Schema v1 拒载规则

- **仅支持旧版 Schema v2（`schema_version: 2`）作为直接迁移输入**（即凭据已采用 `{ store_id, item_id }` 引用的旧版 `xops_config.yaml`）。
- **旧版 Schema v1 与内联明文机密显式失败关闭**：若配置文件省略 `schema_version`、`schema_version < 2`（如 `schema_version: 1`），或在旧配置目录中检测到旧版 Schema v1 残留文件（`secret.key`、`xops_passwords.json`），`xops-migrate` 会立即以错误码 `legacy_schema_v1_unsupported` 拒绝迁移——请先使用旧版 `xops` 运行 `xops credential migrate` 升级至旧版 Schema v2，再执行 `xops-migrate`。若 `schema_version: 2` 文档仍包含内联明文机密字段，同样严格失败关闭并以错误码 `invalid_legacy_config` 拒绝。
- **获取 `xops-migrate`**：从 [GitHub Releases](https://github.com/wentf9/xops-cli/releases) 下载对应平台的 `xops-migrate` 二进制（随 `xops` 同批发布），或在源码仓库执行 `make build` / `go build -o bin/xops-migrate ./cmd/xops-migrate`。

## 2. 快速迁移流程

### 步骤 1：只读预览迁移计划（零写盘）

```bash
# 自动按 XOPS_CONFIG_PATH -> XOPS_CONFIG_DIR -> XOPS_HOME/~/.xops 探测 xops_config.yaml
xops-migrate plan

# 或显式指定旧配置与目标 v2 状态目录（支持 --json 输出规范报告）
xops-migrate plan --source ~/.xops/xops_config.yaml --target-dir ~/.xops --json
```

`xops-migrate plan` 100% 只读、零磁盘写入、零 `.lock` 产生，会完整列出主机/身份/节点/凭据迁移任务、阻断项（`blocking`）、告警（`warning`）、标识符重映射表以及遗留环境变量提示。

### 步骤 2：执行两阶段原子迁移（`apply`）

**交互式终端（推荐，内置 TTY 向导）**：

```bash
# 按向导逐项确认残余不兼容项，随后执行两阶段原子落盘与 Dry-Load 自检
xops-migrate apply

# 可选：若目标目录尚未存在 known_hosts，只读拷贝旧版 known_hosts
xops-migrate apply --copy-known-hosts
```

**非交互 / CI 自动化模式**：

```bash
# 显式传入放行策略、跳过最终确认，并输出规范 JSON/v2 报告
xops-migrate apply \
  --source /path/to/legacy/xops_config.yaml \
  --target-dir ~/.xops \
  --allow-lossy \
  --rehome-legacy-stores offline \
  --keep-helpers-as-v2 \
  --copy-known-hosts \
  --non-interactive \
  --yes \
  --json
```

> **组合使用提示**：当旧配置同时包含 `type: pass` 与 `type: helper` 存储时，**可同时传入 `--rehome-legacy-stores <store>` 与 `--keep-helpers-as-v2`**——`helper` 存储将保留并转换为 v2 `external_helper` 声明（无需立即搬迁其内部机密），而 `pass` 存储中的凭据会重入库迁入指定的 `<store>` 目标库。

### 步骤 3：迁移旧版 Playbook（可选）

```bash
# 1. 缺省 --output 或显式 -o -：先校验生成的 v2 AST，再向 stdout 输出 v2 Playbook YAML（摘要与告警路由至 stderr）
xops-migrate playbook --config ~/.xops/xops_config.yaml ./legacy-deploy.yaml

# 2. 原子写入新 v2 Playbook 文件（--config 同时接受旧版 xops_config.yaml 或已迁移的 v2 config.yaml）
xops-migrate playbook \
  --config ~/.xops/config.yaml \
  -o ./deploy.v2.yaml \
  ./legacy-deploy.yaml

# 3. 验收生成的 v2 Playbook
xops playbook validate ./deploy.v2.yaml
```

## 3. `xops-migrate` 命令与标志完整参考

### 全局选项

| 选项 | 说明 |
| --- | --- |
| `--lang <zh\|en>` | 显式指定界面显示语言（与 `xops` 同源优先级：`--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS Locale > en`；支持子命令前后及根级 `--` 后末次覆盖） |
| `--json[=bool]` | 在 `stdout` 输出规范确定性 JSON/v2 结构化结果（布尔值仅接受 `true\|1\|yes` 与 `false\|0\|no`） |
| `-h` / `--help` | 显示根帮助或子命令帮助（纯内存执行，零触盘；独立 `-h` 禁与其他短标志混写，`--help` 拒绝 `=value`） |
| `-V` / `--version` | 输出 `xops-migrate` 版本、提交哈希、构建时间与 Go 工具链信息（根级 `--` 之后不触发快捷路由；纯内存执行，零触盘） |

### 子命令与专属标志

| 子命令 | 标志 | 说明 |
| --- | --- | --- |
| `plan` | `--source <path>` / `--config <path>` | 旧版 `xops_config.yaml` 路径（两者取值不同时互斥报错） |
| | `--source-dir <dir>` | 指定旧配置所在目录（默认加载 `<dir>/xops_config.yaml`） |
| | `--target-dir <dir>` | 目标 v2 状态目录（默认 `XOPS_HOME` 或 `~/.xops`） |
| | `--allow-lossy` | 放行安全收紧、确定性 ASCII 标识符重映射以及无法推导指纹时剥离 `passphrase_ref`（**不自动放行 `pass`/`helper` 存储**） |
| | `--rehome-legacy-stores <store>` | 将旧版 `pass` / `helper`（v1）存储凭据迁入指定 v2 存储（若指定新合法存储名且旧配置无对应目标库，将自动合成口令解锁的 `offline_aead` 库） |
| | `--keep-helpers-as-v2` | 将旧版 `helper`（v1）存储声明保留并转换为 v2 `external_helper`（可与 `--rehome-legacy-stores` 组合使用） |
| | `--include-expired` | 在迁移计划中包含旧版离线库（及旧版 helper v1）中已过期的条目 |
| | `--non-interactive` | 禁用 TTY 向导，存在未解决阻断项时立即失败关闭 |
| `apply` | 继承 `plan` 全部标志，另增： | |
| | `--overwrite` | 允许覆盖目标目录中已存在的 v2 `config.yaml`、离线凭据库目录或 `vault.key`（覆盖前会暂存既有文件与独立离线库以便失败回滚；已写入的系统钥匙串条目、与目标目录同路径的离线库或进程强杀无法自动回滚，建议先备份或改用 `--target-dir`） |
| | `--copy-known-hosts` | 若目标目录缺失 `known_hosts`，只读校验常规文件（拒软链）并以 `0600` 复制过去；源目同目录时原地保留 |
| | `-y` / `--yes` | 交互模式下跳过执行落盘前的最终确认询问 |
| `playbook` | `<legacy_playbook.yaml>` / `-i` / `--input <path>` | 旧版 Playbook YAML 输入路径（支持位置参数或 `-i`/`--input`） |
| | `-o` / `--output <path>` | 输出 v2 Playbook YAML 路径；**省略或传 `-` 时**将已复验的 v2 YAML 写出至 `stdout`、人类报告写至 `stderr`（绝不创建名为 `-` 的文件）；搭配 `--json` 且未指定输出文件时仅向 `stdout` 输出规范 JSON 报告且零写盘 |
| | `--config <path>` / `--source <path>` | 旧版 `xops_config.yaml` 或新版 `config.yaml`，用于将 `targets.hosts` 展开为 v2 `target.nodes` 并联动节点/标签重映射 |
| | `--allow-lossy` / `--expand-vars` | 允许在无歧义时将非 `template` 步骤中的静态 <code v-pre>{{ .VarName }}</code> 按 `vars` 预展开（含函数/管道/未定义变量仍阻断） |
| | `--overwrite` | 允许覆盖已存在的输出文件 |
| | `--non-interactive` | 禁用 TTY 询问，遇到模板/提权不兼容项立即失败关闭 |
| `version` | `[--json] [--lang <zh\|en>]` | 输出构建版本元数据（纯内存零触盘） |
| `help` | `[plan\|apply\|playbook\|version]` | 显示指定子命令帮助文档 |

- **CLI 解析对齐（ADR-022）**：在严守 ADR-018 编译期隔离边界的同时，`xops-migrate` 与 `xops` 统一了 `--` 选项终止符（根级 `--` 结束根前缀与 `-h`/`-V` 快捷开关并对子命令区执行二段 `--lang`/`--json` 预扫描）、独立 `-h` 禁短簇混写（如 `-hy`/`-hi` 报退出码 `2`）、`true/1/yes`|`false/0/no` 布尔文法、`playbook` 短标紧贴值（`-i<path>`/`-o<path>`）与空/空白值零静默失败关闭，且后置 `-h`/`--help` 优先于位置参数个数校验短路输出帮助。
- **退出码**：`0` 成功、`1` 运行期/阻断/取消/落盘/自检失败、`2` 命令行参数语法错误。
- **JSON 错误码（`error_code`）**：`legacy_schema_v1_unsupported`、`unsupported_schema_version`、`invalid_legacy_config`、`invalid_legacy_playbook`、`migration_blocked`、`migration_canceled`、`target_exists`、`phase1_failed`、`phase2_failed`、`dry_load_failed`、`usage_error`、`not_found`、`migration_error`。

## 4. TTY 交互向导与非交互/CI 分层 Fail-Closed（6 类残余不兼容项）

XOps v2 绝不为了兼容而弱化安全边界。当前 v2 原生支持 **52 项** OpenSSH 选项（含自定义路径 `ForwardAgent` 均**无损直迁**）；原旧配置中的 5 项 `canonicalize_*` 选项已由 ADR-021 统一收敛至顶层 `dns:`（`dns.search_domains`），在迁移期降级为非阻断 `IncompatIgnoredField` 告警（引导迁移至 `dns.search_domains`，绝不阻断存量迁移）。面对无法 1:1 映射的 **6 类**残余不兼容项，`xops-migrate` 按以下矩阵执行 TTY 交互引导或非交互/CI 失败关闭：

| # | 残余不兼容项 | TTY 交互向导模式 | 非交互 / CI 模式 |
| :---: | --- | --- | --- |
| 1 | `guardrail.disabled: true` 或 `no_elicit_fallback: allow\|downgrade` | 展示安全收紧明细（启用护栏 / 收紧为 `challenge`），询问确认 | 默认 fail-closed 阻断；传入 `--allow-lossy` 放行收紧 |
| 2 | 旧版 `type: pass` 与 `type: helper`（协议 v1）外部存储 | 交互编号菜单选择迁入目标 v2 Store、将 `helper` 转为 v2 `external_helper` 或取消 | 默认 fail-closed 阻断（`--allow-lossy` 不自动放行）；必须显式传 `--rehome-legacy-stores <store>` 和/或 `--keep-helpers-as-v2` |
| 3 | 含 `passphrase_ref` 但缺失 `key_fingerprint` 的加密私钥（INV-F1） | 优先免口令读取 `<key_path>.pub` 自动补算，其次通过 `legacyvault` 内存解密私钥补算；仅两者均失败时询问输入 `SHA256:...`、输入 `strip` 剥离 `passphrase_ref` 或 `abort` | 自动补算失败时默认 fail-closed 阻断；传入 `--allow-lossy` 剥离 `passphrase_ref`（保留 `key_path`）并告警 |
| 4 | 不符合 v2 严格 ASCII 字符集的旧标识符或 `secret.Ref`（主机/身份/节点/别名/标签/存储/条目/规则名） | 展示完整重映射对照表（旧值 → 新值）并联动更新全图引用，询问确认 | 默认 fail-closed 阻断；传入 `--allow-lossy` 启用确定性重映射 |
| 5 | 旧版 Playbook 非 `StepTemplate` 源文件内容中的 <code v-pre>{{</code> 模板、`copy`/`template` 的 `sudo: true` 或缺少配置的 `targets.hosts` | 仅含纯静态 <code v-pre>{{ .VarName }}</code> 时展示精确步骤位置并询问预展开；`copy`/`template` 启用 `sudo: true` 及未展开/未匹配 `targets.hosts` **恒为硬阻断**，绝不产出坏 Playbook | 默认 fail-closed 阻断并输出精确步骤清单；纯静态 <code v-pre>{{ .VarName }}</code> 可通过 `--allow-lossy` / `--expand-vars` 预展开，`targets.hosts` 须提供 `--config` |
| 6 | 5 项旧 `canonicalize_*`（提示迁至顶层 `dns.search_domains`）、`cache_ttl`、旧 `mcp` 细粒度内部字段、旧 `guardrail.audit_log` 与未知旧字段 | 汇总展示非阻断告警（`warning`）后自动忽略 | 默认忽略并记入结构化报告 `warning`（其中 `cache_ttl` 为守零常驻明文边界刻意丢弃） |

## 5. 安全、只读与回滚不变量

1. **零修改旧资产、零 `.lock` 污染**：
   - `xops-migrate` 全程只读扫描旧目录，**绝不修改或删除**旧 `xops_config.yaml`、`credentials/`、`credentials.key` 及旧系统钥匙串条目。
   - 读取旧离线库 `~/.xops/credentials` 采用无锁验签快照读（校验 `CURRENT`/`XOPSCURR` → `MetaHash` → `vault.meta`/`XOPSMETA` → `XOPSMANF` → `items/<sha256(itemID)>.enc`），**严禁在旧目录创建 `.lock` 旁路锁**。
   - 相对旧配置目录的私钥 `key_path` 与 `mcp.token_file` 会在跨目录迁移时自动锚定为规范绝对路径；已过期的旧离线库条目默认跳过并记入报告（如需强制迁入请显式加 `--include-expired`）。
2. **独立新随机 32B `~/.xops/vault.key`**：
   - 当旧离线库使用 `unlock: key-file` 时，迁移后的 v2 `offline_aead`（`unlock: key_file`）会生成**全新独立的 32 字节加密随机 `~/.xops/vault.key`**（`0600` / Owner-Only DACL），绝不复用或共享旧 `credentials.key`。
3. **规划期预检 + 两阶段原子落盘 + 阶段 3 引擎级 Dry-Load 自检与失败回滚**：
   - **规划期与阶段 0 写盘前预检**：`plan` 与 `apply` 写盘前均执行同源 v2 文档往返校验，涵盖全图拓扑、ProxyJump DAG（自动联动重映射旧版默认 `user@host:port` 跳板节点 ID、拦截悬空/歧义跳板与环路）、52 项 OpenSSH 选项、Guardrail Glob、MCP `transfer_root`/`artifact_root` 沙箱互斥以及已有私钥文件权限/非软链校验；**任何校验失败均零写入拦截，绝不产出损坏 `config.yaml`**。
   - **阶段 1（凭据迁移与常量时间校验）**：初始化目标 v2 凭据库并逐条执行 `PutAndVerify` 常量时间回读核验；启用 `--overwrite` 时会先对既有独立离线 `vault/` 与 `vault.key` 执行零明文入内存的同目录原子 `Rename` 暂存；**任一凭据迁移失败立即中止、清零句柄并回滚新建产物与暂存备份，绝不进入阶段 2、绝不写出 `config.yaml`**。
   - **阶段 2（原子配置落盘）**：若启用 `--copy-known-hosts` 先核验源与目标 `known_hosts`（拒软链），并在 `--overwrite` 时快照覆盖前 `config.yaml` 与 `known_hosts`，随后以 `0600` 原子替换写出。
   - **阶段 3（同源引擎级 Dry-Load 自检与自动回滚）**：从磁盘重新读回刚刚写出的 `config.yaml`，完整校验资产图拓扑/DAG/别名唯一性、52 项 OpenSSH 选项、Guardrail UTF-8 Glob、MCP 沙箱互斥、非模板私钥路径常规文件权限以及目标 Vault 凭据可读性（对 `key_file` 离线库执行冷启动重读 `vault.key` 解包验签；对 `--keep-helpers-as-v2` 保留的 `external_helper` 跳过子进程探活并输出诊断提示）。仅在阶段 1–3 与 Vault 句柄关闭全部通过后才清理暂存备份；**任一阶段失败均自动恢复覆盖前 `config.yaml`、`known_hosts` 及暂存的独立离线 `vault/` 与 `vault.key`（首次迁移则清理新建产物，使修复后可直接不带 `--overwrite` 重跑）**，若回滚本身遇到磁盘/权限错误则以 `migrate.apply.rollback_failed` 明确报错提示排查。

> **警告（`--overwrite` 覆盖与回滚边界）**：
> 在已有正常 v2 状态的目标目录上使用 `--overwrite` 时，`xops-migrate` 会在 `stderr` 输出显式告警，并对既有 `config.yaml`、`known_hosts` 以及独立子目录离线 `vault/` 与 `vault.key` 执行失败回滚保护；但以下情形**无法自动回滚**：
> - 阶段 1 已写入系统钥匙串（Linux Secret Service / Windows Credential Manager）的新条目；
> - 离线库 `path` 与目标目录（`--target-dir`）完全重合、无法做目录原子暂存的原地清理路径；
> - 迁移中途进程遭 `SIGKILL` 强杀或机器断电（此时同目录可能残留 `.xops-migrate-bak-*` 暂存备份供人工恢复）。
>
> **最佳实践**：若目标目录已存有生产 v2 配置与凭据库，请先完整备份，或优先使用 `--target-dir <新目录>` 迁入独立目录并用 `xops doctor --check-vault` 验收无误后再切换。
4. **旧审计日志原位隔离**：
   - 旧版 `guardrail.audit_log` 原位保留在旧路径，**不会带入 v2 `config.yaml` 或混入 v2 `~/.xops/audit.jsonl`**，确保新版审计日志哈希链独立完整。
5. **环境变量切换至 `XOPS_HOME`**：
   - XOps v2 将旧版 `XOPS_CONFIG_DIR`、`XOPS_CONFIG_PATH`、`XOPS_CREDENTIAL_DIR`、`XOPS_KEY_PATH`、`XOPS_JOURNAL_DIR` 统一收敛为 **`XOPS_HOME`**。`xops-migrate` 会检测当前进程中的遗留环境变量并在报告中提示更新你的 Shell 配置文件或 systemd/CI 环境。

## 6. 三平台系统钥匙串差异与 macOS CDHash 授权指引

| 平台 | 旧版键位 | XOps v2 键位 | 迁移行为与回滚安全 |
| --- | --- | --- | --- |
| **Linux**（Secret Service / D-Bus） | 属性 `xops-store`、`xops-item` | 属性 `application=xops`、`xops_store`、`xops_item` | 通过 `osfs.DialUnixVerified` 安全 D-Bus 通道只读旧键、写入新键并常量时间回读校验；**保留旧条目不删** |
| **Windows**（Credential Manager） | `TargetName` `xops:<store>/<item>` | `TargetName` `xops:<store>:<item>` | 只读旧 `CREDENTIALW`、写入新 `TargetName` 并常量时间回读校验；**保留旧条目不删** |
| **macOS**（Keychain） | `service="xops:"+store`, `account=item` | `service="xops:"+store`, `account=item`（**同槽位**） | 当 `(store, item)` 合规且未重映射时，**仅执行只读存在性核验、严禁原地覆盖**；仅当因非 ASCII 触发重映射时复制至新合规槽位并保留旧槽位 |

### macOS Keychain `-25293` / `-25308`（CDHash / 二进制签名 ACL）排障

XOps v2 在 macOS 下默认设置 `SecKeychainSetUserInteractionAllowed(0)` 以防后台或非交互进程挂起。如果旧钥匙串条目绑定了旧版 `xops` 二进制的代码签名（CDHash）访问控制列表，迁移核验或新版 `xops` 读取时可能触发：

- `OSStatus -25293`（`errSecAuthFailed`）
- `OSStatus -25308`（`errSecInteractionNotAllowed`）

**处置方案（二选一）**：

1. 打开 macOS **钥匙串访问（Keychain Access）** → 搜索对应 `xops:<store>` 条目 → 进入「访问控制（Access Control）」标签 → 将新版 `xops` 与 `xops-migrate` 二进制加入允许访问列表并保存，随后重新运行 `xops-migrate apply`；
2. 若希望摆脱签名 ACL 束缚（例如 CI 或频繁自编译环境），可在旧配置中或迁移向导中选择将凭据迁入 v2 `offline_aead` 离线库（支持 `unlock: key_file` 无头解锁）。

## 7. 迁移后验收

完成 `xops-migrate apply` 后，建议按以下顺序验收：

```bash
# 1. 若使用了自定义状态目录，先切换至 XOPS_HOME（并清理旧 XOPS_CONFIG_DIR 等变量）
export XOPS_HOME=~/.xops

# 2. 运行只读健康诊断与凭据存在性核验（默认 --scope all 覆盖全部已配置存储，按需附加 --check-keys 校验私钥指纹）
xops doctor --check-vault
# 若已解锁或使用 key_file 离线库，还可校验本地私钥指纹：
xops doctor --check-vault --check-keys

# 3. 核对托管节点解析与跳板 DAG
xops hosts list
xops hosts validate-dag
xops hosts resolve <node_id>
```

确认全部连接、Playbook 与凭据工作正常后，可将旧 `xops_config.yaml`、`credentials/` 与 `credentials.key` 归档备份至安全位置并移出 `~/.xops/`，此后 `xops doctor` 中的 `legacy_config_detected` 告警即会消除。

## 相关文档

- [配置 Schema v2 参考](../reference/config)
- [凭据路由与密钥管理](./credentials)
- [离线加密凭据库（`offline_aead`）](./offline-store)
- [故障排查](../troubleshooting/)
