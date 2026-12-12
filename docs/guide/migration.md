# 从旧版（≤ v0.16.0）升级迁移指南

自 **`v0.17.0`** 起，`xops` 使用 `version: 2` 配置格式（`~/.xops/config.yaml`），不直接读取 `v0.16.0` 及更早版本的 `xops_config.yaml`。为了提供安全、可回滚的升级路径，发行包附带独立的迁移程序 **`xops-migrate`**，用于迁移上一版配置、离线加密凭据库、三平台系统钥匙串和旧版 Playbook。

> **生命周期与下线计划（冻结维护 · 下线时间表）**：
> `xops-migrate` 仅作为上一版配置（`v0.12.0` – `v0.16.0`）升级至 **`v0.17.0+`** 的一次性桥接工具，自 **`v0.17.0`** 起进入**冻结维护状态**：不再新增特性，仅修复阻断升级的缺陷。该工具保留在 `v0.17.x` 与 `v0.18.x` 两个版本周期内，计划于 **`v0.19.0`** 从主仓库及后续发行包中移除。移除后，包含 `xops-migrate` 的历史静态归档仍会保留在 [GitHub Releases](https://github.com/wentf9/xops-cli/releases)，供尚未迁移的环境下载使用。

> **旧配置共存提示**：当 `~/.xops/config.yaml` 尚未创建，但 `XOPS_HOME` 或 `XOPS_CONFIG_DIR` 中存在旧版 `xops_config.yaml` 时，`xops` 主程序会拦截业务命令并返回 `not_configured`。此时仅做只读文件名检查（不打开旧文件、不创建锁），并提示运行 `xops init` 初始化或运行 `xops-migrate` 迁移旧配置。创建 `config.yaml` 后，只要旧文件仍留在目录中，`xops doctor` 会持续报告 `legacy_config_detected` 提醒归档清理。

## 1. 版本配置演进与前置条件

XOps 历史上经历过三代配置文件格式（各版本的完整变更记录与升级说明见 [GitHub Releases](https://github.com/wentf9/xops-cli/releases)）：

| XOps 发行版本 | 配置文件与格式标识 | 定位与升级路径 |
| --- | --- | --- |
| **`v0.12.0` 之前**（`v0.1.0` – `v0.11.0`） | `xops_config.yaml`（无 `schema_version` 或 `schema_version: 1`，伴随 `secret.key` / `xops_passwords.json` 及内联密码） | **最早的配置格式**：不可直接由 `xops-migrate` 迁移；须先用 `v0.12.0` – `v0.16.0`（推荐 `v0.16.0`）升至上一版配置格式，再升级到 `v0.17.0+`。 |
| **`v0.12.0` – `v0.16.0`** | `xops_config.yaml`（标注 `schema_version: 2`，凭据使用 `{ store_id, item_id }` 引用） | **上一版配置格式**：引入多后端凭据库与离线加密存储（`v0.12.0` – `v0.13.0` 保留两版本过渡兼容，`v0.14.0` 起常规加载仅接受 `schema_version: 2`）。**`xops-migrate` 直接支持此区间配置迁移至 `v0.17.0+`。** |
| **`v0.17.0` 及以后** | `~/.xops/config.yaml`（标注 `version: 2`，状态目录统一由 `XOPS_HOME` 控制） | **当前新版配置格式**：采用严格校验的 `version: 2` Schema（注：`version: 2` 为配置文件 Schema 版本号，而非 CLI 发行版本号）。 |

- **支持直接迁移的输入**：上一版配置区间（**`v0.12.0` – `v0.16.0`**）中已使用 `schema_version: 2` 格式的 `xops_config.yaml`（凭据采用 `{ store_id, item_id }` 引用）。
- **拒绝早期配置与内联明文机密**：
  - 若旧配置文件来自 `v0.12.0` 之前（缺少 `schema_version` 或 `schema_version < 2`，如 `schema_version: 1`），或旧目录中仍残留 `secret.key`、`xops_passwords.json`，`xops-migrate` 会以错误码 `legacy_schema_v1_unsupported` 拒绝迁移。请先从 [GitHub Releases](https://github.com/wentf9/xops-cli/releases) 获取 `v0.12.0` – `v0.16.0` 版本（推荐 `v0.16.0`），运行 `xops credential migrate --to <store>` 升至 `schema_version: 2`，验证连接后运行 `xops credential finalize-migration` 清理早期文件，再执行 `xops-migrate`。
  - 若 `schema_version: 2` 文件中仍残留内联明文机密，`xops-migrate` 会以错误码 `invalid_legacy_config` 拒绝迁移。
- **获取 `xops-migrate`**：从 [GitHub Releases](https://github.com/wentf9/xops-cli/releases) 下载对应平台静态归档，或在源码仓库显式执行 `make build-migrate` 编译。

## 2. 迁移流程

### 步骤 1：只读预览迁移计划（零写盘）

```bash
# 按 XOPS_CONFIG_PATH -> XOPS_CONFIG_DIR -> XOPS_HOME/~/.xops 查找旧版 xops_config.yaml
xops-migrate plan

# 显式指定旧配置与目标目录（加 --json 输出结构化报告）
xops-migrate plan --source ~/.xops/xops_config.yaml --target-dir ~/.xops --json
```

`xops-migrate plan` 完全只读，不写入磁盘也不创建锁文件，会列出待迁移的主机/身份/节点/凭据数量、阻断项（`blocking`）、告警（`warning`）、标识符重映射表以及需要清理的旧环境变量。

### 步骤 2：执行原子迁移（`apply`）

**交互式终端（推荐，内置向导）**：

```bash
# 按向导逐项确认残余不兼容项，校验通过后原子落盘并复验
xops-migrate apply

# 可选：若目标目录尚未存在 known_hosts，只读拷贝旧版 known_hosts
xops-migrate apply --copy-known-hosts
```

**非交互 / CI 自动化模式**：

```bash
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

> **同时包含 `type: pass` 与 `type: helper` 时**：可以**同时传入 `--rehome-legacy-stores <store>` 与 `--keep-helpers-as-v2`**。旧 `helper` 存储会直接转为 `external_helper` 声明（无需搬迁内部机密），而 `pass` 存储中的凭据会迁入指定的 `<store>` 目标库。

### 步骤 3：转换旧版 Playbook（可选）

```bash
# 省略 --output 或传 -o -：校验通过后将转换后的 Playbook YAML 输出到 stdout（摘要与告警输出到 stderr）
xops-migrate playbook --config ~/.xops/xops_config.yaml ./legacy-deploy.yaml

# 原子写入转换后的 Playbook 文件（--config 同时接受旧版 xops_config.yaml 或新版 config.yaml）
xops-migrate playbook \
  --config ~/.xops/config.yaml \
  -o ./deploy.v2.yaml \
  ./legacy-deploy.yaml

# 离线校验转换后的 Playbook
xops playbook validate ./deploy.v2.yaml
```

## 3. `xops-migrate` 命令与标志参考

### 全局选项

| 选项 | 说明 |
| --- | --- |
| `--lang <zh\|en>` | 指定显示语言，与 `xops` 使用相同优先级：`--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > 系统区域 > en` |
| `--color <auto\|always\|never>` | 控制人类输出 ANSI 色彩，与 `xops` 共享同一 6 级优先级：`--json` > `--color` > `XOPS_COLOR` > `NO_COLOR`/`TERM=dumb`/`CLICOLOR=0` > `FORCE_COLOR`/`CLICOLOR_FORCE` > 双流独立 TTY 与 Windows VT 自动探测。`--json` 以及 `playbook` 省略 `-o` 或传 `-o -` 写往 `stdout` 的 YAML 严格不含 ANSI，摘要与告警在 `stderr` 独立判断 |
| `--json[=bool]` | 在 `stdout` 输出结构化 JSON（布尔值接受 `true\|1\|yes` 或 `false\|0\|no`） |
| `-h` / `--help` | 显示根帮助或子命令帮助（不读写磁盘；独立 `-h` 不可与其他短标志合并书写） |
| `-V` / `--version` | 输出 `xops-migrate` 版本与构建信息（仅独立根级调用生效，不读写磁盘） |

### 子命令与专属标志

| 子命令 | 标志 | 说明 |
| --- | --- | --- |
| `plan` | `--source <path>` / `--config <path>` | 旧版 `xops_config.yaml` 路径（同时传入不同路径会报错） |
| | `--source-dir <dir>` | 指定旧配置所在目录（加载 `<dir>/xops_config.yaml`） |
| | `--target-dir <dir>` | 目标新版状态目录（默认 `XOPS_HOME` 或 `~/.xops`） |
| | `--allow-lossy` | 放行安全收紧、非 ASCII 标识符自动重映射，以及无法自动推导指纹时剥离 `passphrase_ref`（**不会自动放行 `pass`/`helper` 存储**） |
| | `--rehome-legacy-stores <store>` | 将旧版 `pass` / `helper`（协议 v1）凭据迁入指定新版存储（若目标名尚未声明，将自动创建口令解锁的 `offline_aead` 库） |
| | `--keep-helpers-as-v2` | 将旧版 `helper`（协议 v1）声明转换为新版 `external_helper`（可与 `--rehome-legacy-stores` 同用） |
| | `--include-expired` | 一并迁移旧版离线库（及旧版 helper v1）中已过期的条目（默认跳过） |
| | `--non-interactive` | 禁用交互向导，遇未解决阻断项立即失败关闭 |
| `apply` | 继承 `plan` 全部标志，另增： | |
| | `--overwrite` | 允许覆盖目标目录中已存在的 `version: 2` `config.yaml`、离线凭据库目录或 `vault.key`（回滚边界见第 5 节） |
| | `--copy-known-hosts` | 若目标目录缺少 `known_hosts`，校验为常规文件（拒绝软链）并以 `0600` 权限复制 |
| | `-y` / `--yes` | 交互模式下跳过执行落盘前的最终确认 |
| `playbook` | `<legacy_playbook.yaml>` / `-i` / `--input <path>` | 旧版 Playbook YAML 输入路径（支持位置参数或 `-i`/`--input`） |
| | `-o` / `--output <path>` | 转换后的 Playbook 输出路径；省略或传 `-` 时将校验通过的 YAML 写到 `stdout`、摘要写到 `stderr`；搭配 `--json` 且未指定输出文件时仅向 `stdout` 输出 JSON 报告且零写盘 |
| | `--config <path>` / `--source <path>` | 旧版 `xops_config.yaml` 或新版 `config.yaml`，用于将 `targets.hosts` 展开为 `target.nodes` 并联动重映射节点与标签 |
| | `--allow-lossy` / `--expand-vars` | 允许在无歧义时将非 `template` 步骤中的静态 <code v-pre>{{ .VarName }}</code> 按 `vars` 预展开（含函数/管道/未定义变量仍阻断） |
| | `--overwrite` | 允许覆盖已存在的输出文件 |
| | `--non-interactive` | 禁用交互询问，遇到不兼容模板或提权配置立即失败关闭 |
| `version` | `[--json] [--lang <zh\|en>] [--color <auto\|always\|never>]` | 输出构建版本信息（零磁盘操作） |
| `help` | `[plan\|apply\|playbook\|version\|help]` | 显示指定子命令帮助 |

- **退出码**：`0` 成功、`1` 运行期/阻断/取消/落盘/校验失败、`2` 命令行语法错误。
- **JSON 错误码（`error_code`）**：迁移专属错误码包括 `legacy_schema_v1_unsupported`、`unsupported_schema_version`、`invalid_legacy_config`、`invalid_legacy_playbook`、`migration_blocked`、`migration_canceled`、`target_exists`、`phase1_failed`、`phase2_failed`、`dry_load_failed`、`usage_error` 与 `migration_error`；底层错误也会透传标准错误码（`not_found`、`authorization_denied`、`symlink_rejected`、`corrupt_data`、`limit_exceeded`、`canceled`、`timeout`）。

## 4. 6 类残余不兼容项处理规则

当前版本的 XOps 原生支持全部 **56 项** OpenSSH 选项（旧版可映射的 52 项含自定义路径 `ForwardAgent` 均按原样直接迁移）；旧版 5 项 `canonicalize_*` 选项已收敛至顶层 `dns.search_domains`，迁移时仅作为非阻断告警提示。对于无法 1:1 映射的 **6 类**残余不兼容项，`xops-migrate` 按如下规则处理：

| # | 不兼容项 | 交互式终端向导 | 非交互 / CI 模式 |
| :---: | --- | --- | --- |
| 1 | `guardrail.disabled: true` 或 `no_elicit_fallback: allow\|downgrade\|challenge`（旧版 `deny` 或省略直接静默移除） | 展示安全收紧明细（启用护栏 / 移除回退并改为默认拒绝），询问确认 | 默认阻断；传 `--allow-lossy` 放行 |
| 2 | 旧版 `type: pass` 与 `type: helper`（协议 v1）外部存储 | 菜单选择迁入目标新版存储、转为 `external_helper` 或取消 | 默认阻断（`--allow-lossy` 不放行）；须传 `--rehome-legacy-stores <store>` 和/或 `--keep-helpers-as-v2` |
| 3 | 含 `passphrase_ref` 但缺少 `key_fingerprint` 的加密私钥 | 自动先读 `<key_path>.pub`，再尝试内存解密旧私钥补算；两者均失败时提示输入 `SHA256:...`、`strip` 剥离 `passphrase_ref` 或 `abort` | 自动补算失败时默认阻断；传 `--allow-lossy` 剥离 `passphrase_ref`（保留 `key_path`）并告警 |
| 4 | 含非 ASCII 字符的旧名称或凭据引用（主机/身份/节点/别名/标签/存储/条目/规则名） | 展示旧值 → 新值对照表并同步更新全部引用，询问确认 | 默认阻断；传 `--allow-lossy` 启用确定性重映射 |
| 5 | 旧版 Playbook 中非 `template` 步骤的 <code v-pre>{{</code> 模板、`copy`/`template` 上的 `sudo: true`，或缺少 `--config` / 存在未匹配主机的 `targets.hosts` | 纯静态 <code v-pre>{{ .VarName }}</code> 展示步骤位置并询问预展开；`copy`/`template` 的 `sudo: true` 及未解析的 `targets.hosts` **恒为硬阻断** | 默认阻断并输出精确步骤清单；静态变量可加 `--allow-lossy` / `--expand-vars` 预展开，`targets.hosts` 须提供 `--config` |
| 6 | 5 项旧 `canonicalize_*`（改用 `dns.search_domains`）、`cache_ttl`、旧版 `mcp` 内部字段、旧 `guardrail.audit_log` 与未知字段 | 汇总为非阻断告警后忽略 | 默认忽略并记入报告 `warning`（`cache_ttl` 为避免常驻明文而刻意舍弃） |

## 5. 只读保护、原子回滚与安全边界

1. **绝不修改或删除旧资产**：
   - `xops-migrate` 全程只读扫描旧目录，绝不改动旧 `xops_config.yaml`、`credentials/`、`credentials.key`、旧系统钥匙串条目或旧版审计日志，也不在旧目录创建 `.lock` 文件。
   - 跨目录迁移时，相对路径的 `key_path` 与 `mcp.token_file` 会自动转为规范绝对路径；已过期的旧离线库条目默认跳过（可加 `--include-expired` 一并迁移）。
2. **独立生成新的 `vault.key`**：
   - 当旧离线库使用 `unlock: key-file` 时，迁移后的 `offline_aead` 库（`unlock: key_file`）会生成独立的新 32 字节随机 `~/.xops/vault.key`（仅属主可读），绝不复用旧 `credentials.key`。
3. **写盘前全量校验 + 失败自动回滚**：
   - `plan` 与 `apply` 在写入前都会完整校验目标 `version: 2` 配置与拓扑（跳板环路、56 项选项、安全护栏、MCP 沙箱隔离与私钥权限），任一校验失败直接零写入退出。
   - 迁移按“凭据写入并回读核验 → 原子写出 `config.yaml`（`0600`）→ 从磁盘重新加载新配置并自检凭据库”依次执行；任一步失败均自动恢复暂存备份（或清理新建文件以便无需 `--overwrite` 直接重试），不会留下半成品配置。
4. **环境变量统一为 `XOPS_HOME`**：
   - 旧版 `XOPS_CONFIG_DIR`、`XOPS_CONFIG_PATH`、`XOPS_CREDENTIAL_DIR`、`XOPS_KEY_PATH`、`XOPS_JOURNAL_DIR` 在新版中统一收敛为 **`XOPS_HOME`**。迁移报告会检测当前环境中的旧变量并提示清理。

> **警告（`--overwrite` 回滚限制）**：
> 对已存在新版状态的目录使用 `--overwrite` 时，工具会暂存旧 `config.yaml`、`known_hosts` 以及独立子目录离线 `vault/` 与 `vault.key` 以便失败回滚；但以下三种情况**无法自动回滚**：
> - 阶段 1 已写入系统钥匙串（Linux Secret Service / Windows Credential Manager）的新条目；
> - 离线库路径与 `--target-dir` 完全重合、无法整目录暂存的情况；
> - 迁移中途进程被强杀（`SIGKILL`）或系统断电（此时可从同目录残留的 `.xops-migrate-bak-*` 备份手工恢复）。
>
> **建议**：目标目录已有生产配置时，先手工备份，或先迁移至新目录 `--target-dir <新目录>` 并通过 `xops doctor --check-vault` 验收后再切换。

## 6. 三平台系统钥匙串差异与 macOS 授权排障

| 平台 | 旧版键位 | 新版键位 | 迁移方式 |
| --- | --- | --- | --- |
| **Linux**（Secret Service / D-Bus） | 属性 `xops-store`、`xops-item` | 属性 `application=xops`、`xops_store`、`xops_item` | 只读旧条目、写入新键并回读校验；**保留旧条目不删** |
| **Windows**（Credential Manager） | `TargetName` `xops:<store>/<item>` | `TargetName` `xops:<store>:<item>` | 只读旧条目、写入新 `TargetName` 并回读校验；**保留旧条目不删** |
| **macOS**（Keychain） | `service="xops:"+store`, `account=item` | `service="xops:"+store`, `account=item`（**同槽位**） | 名称合规且未重映射时**仅只读核验存在性、不原地覆盖**；仅当重映射改名时复制到新槽位并保留旧槽位 |

### macOS Keychain `-25293` / `-25308` 排障

XOps 在 macOS 下默认禁用钥匙串弹窗，以防后台或脚本命令挂起。如果旧钥匙串条目绑定了旧版 `xops` 二进制的代码签名访问控制列表，可能会触发 `OSStatus -25293`（`errSecAuthFailed`）或 `OSStatus -25308`（`errSecInteractionNotAllowed`）。

**解决方法（二选一）**：

1. 打开 macOS **钥匙串访问（Keychain Access）** → 搜索 `xops:<store>` 条目 → 进入「访问控制（Access Control）」→ 将新版 `xops` 与 `xops-migrate` 加入允许访问列表并保存，再重新运行 `xops-migrate apply`；
2. 若不希望受二进制签名 ACL 影响（如 CI 或频繁自编译环境），可在迁移向导中选择将凭据迁入 `offline_aead` 离线加密库（支持无头 `unlock: key_file`）。

## 7. 迁移后验收与旧资产清理

```bash
# 1. 如使用自定义目录，改用 XOPS_HOME 并清理旧 XOPS_CONFIG_DIR* 环境变量
export XOPS_HOME=~/.xops

# 2. 运行只读健康检查并核验全部凭据存在性
xops doctor --check-vault

# 若离线库已解锁或使用 key_file，还可一并校验本地私钥指纹
xops doctor --check-vault --check-keys

# 3. 核对托管节点、跳板 DAG 与最终连接计划
xops hosts list
xops hosts validate-dag
xops hosts resolve <node_id>
```

确认正常后，可将旧 `xops_config.yaml`、`credentials/` 与 `credentials.key` 归档移出 `~/.xops/`，此后 `xops doctor` 的 `legacy_config_detected` 告警即会消除。

### 清理旧版 Agent Skill（`xops-agent`）

自 **`v0.17.0`** 起，XOps 已移除仓库内置的 `skills/xops-agent/` 文件（`SKILL.md` 及 `references/`），不再维护静态离线 Skill，改由内置 MCP JSON Schema 与 CLI `--help` 提供实时契约。

若你在 `v0.16.0` 及更早版本中安装过旧版 `xops-agent` Skill，升级后请将其删除（旧版 Skill 仍描述已废弃的命令、参数与 `xops_config.yaml`，保留在本地会误导 AI 助手执行失效命令）：

- **通过 `npx skills` 安装**：执行 `npx skills remove xops-agent`（或按对应技能管理工具命令卸载 `xops-agent`）；
- **手工复制安装**：删除各 AI 客户端（如 Claude Code、Codex、Cursor、Antigravity 等）全局或项目技能目录中之前复制的 `xops-agent/` 目录及其 `SKILL.md`、`references/` 文件。

当前 AI 接入方式见 [AI 集成与安全边界概览](./agent-skill)。

## 相关文档

- [AI 集成与安全边界概览](./agent-skill)
- [配置参考](../reference/config)
- [凭据路由与密钥管理](./credentials)
- [离线加密凭据库 (AEAD)](./offline-store)
- [故障排查](../troubleshooting/)
