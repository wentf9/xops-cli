# 凭据路由与密钥管理

XOps 禁止在 `~/.xops/config.yaml`、导入文件或命令行参数中写入明文密码。配置文件和导入文件只保存 `<store>/<item>` 格式的凭据引用，实际机密存放在加密凭据后端中，用完后立即从内存清零。

## 凭据后端

在 `~/.xops/config.yaml` 的 `vault.stores` 中可以声明多个命名存储槽位，并通过 `vault.default_store` 指定默认存储。首次使用前需运行 `xops init`（`xops config init` 的别名）创建配置并初始化默认凭据库；未初始化时，业务命令会失败关闭并返回 `not_configured`。

```bash
# 自动选择后端（桌面优先 os_keychain，无头环境回退 offline）
xops init

# 显式初始化离线加密库（交互对比 passphrase 与 key_file 风险并建库）
xops init --store offline

# 无头/CI 非交互初始化 key_file 模式离线库
xops init --store offline --unlock key_file
```

当环境无桌面、无 D-Bus、系统钥匙串处于锁定状态或运行于 FreeBSD 时，`xops init` 会自动回退到 `offline` 并引导选择解锁模式。

| `kind` | 实现方式 | 适用场景 |
| --- | --- | --- |
| `os_keychain` | 平台原生系统钥匙串（纯 Go，零 CGO）：<br>- **Windows**：Windows Credential Manager<br>- **macOS**：`Security.framework` Keychain<br>- **Linux**：FreeDesktop Secret Service（D-Bus）<br>- 其他平台（如 FreeBSD）返回 `unsupported` | 桌面环境默认选择：免重复输入主口令 |
| `offline_aead` | 内置离线加密凭据库（Argon2id / 密钥文件 + XChaCha20-Poly1305 AEAD，支持同 UID 本地解锁代理与 MCP 启动期解锁；详见 [离线加密凭据库](./offline-store)） | 无头服务器、容器、便携离线环境、CI 与 MCP |
| `external_helper` | 通过 `stdin`/`stdout` JSON v2 子进程协议对接外部工具（如 `pass`、1Password CLI、Bitwarden 或内部 KMS 脚本） | 团队共享密钥库与 KMS 集成 |
| `none` | 显式禁用槽位，所有读写均返回 `unsupported` | 纯 `ssh-agent` 或禁止落盘凭据的环境 |

### 多后端配置示例（`~/.xops/config.yaml`）

```yaml
version: 2
vault:
  default_store: os_keychain
  remember_prompted: ask # always | ask | never
  stores:
    os_keychain:
      kind: os_keychain
      read_only: false
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: passphrase       # passphrase（默认）| key_file（32 字节密钥文件）
      # key_file: ~/.xops/vault.key # 仅 key_file 必填；仅属主可读，且须位于 MCP 沙箱外
      read_only: false         # 设为 true 时禁止写入、轮换和删除（MCP 下强制为 true）
      non_interactive: false   # 设为 true 时禁止口令交互并停用本地解锁代理
      unlock_idle_ttl: 15m     # 空闲自动锁库 TTL（默认 15m；MCP 下 passphrase 为 0，key_file 默认 5m）
      prompt_timeout: 2m       # 口令交互输入超时（默认 2m）
      unlock_timeout: 30s      # 解锁操作超时（默认 30s）
    corp_kms:
      kind: external_helper
      command: /usr/local/bin/xops-kms-helper
      args: ["--profile", "prod"]
      timeout: 15s
      read_only: false
    disabled_slot:
      kind: none
```

字段按后端类型严格校验：

- `path`、`unlock`、`key_file`、`non_interactive`、`unlock_idle_ttl`、`prompt_timeout`、`unlock_timeout` 仅适用于 `offline_aead`。
- `command`、`args`、`timeout` 仅适用于 `external_helper`。
- `read_only` 不适用于 `none`。

从 `v0.16.0` 及更早版本迁移旧版离线库或系统钥匙串至 `v0.17.0+`，请参阅 [从旧版升级迁移](./migration)。

## `xops creds` 命令

主命令为 `xops creds`（别名 `cred`、`vault`），全部子命令均支持 `--json` 与 `--policy`：

- 首次初始化默认配置和默认凭据库请使用 `xops init`。
- `xops creds init --store <custom>` 仅用于初始化已有 `config.yaml` 中额外声明的自定义 `offline_aead` 存储（或在 `os_keychain` 配置下补建的离线槽位）。
- 当 `default_store` 为 `os_keychain`（桌面默认）时，离线库生命周期命令（`status`、`init`、`unlock`、`lock`）须显式传入 `--store <name>`。
- 查看全部已配置存储的状态汇总，请运行 `xops creds doctor --json` 或 `xops doctor --check-vault --json`。

```bash
# 查看单个离线库状态（返回 state、unlock_mode 等字段）
xops creds status --store offline --json

# 初始化已有 config.yaml 中额外声明的离线库（key_file 模式免交互）
xops creds init --store corp_offline

# 手动解锁（写入本地解锁代理）或立即锁定（清零内存并驱逐代理缓存）
xops creds unlock --store offline
xops creds lock --store offline

# 全量凭据健康检查（--json 包含各存储 store_statuses；--skip-probe 仅检查元数据）
xops creds doctor
xops creds doctor --skip-probe --json
xops doctor --check-vault --json

# 查询凭据在资产图中的所有引用位置（密码、私钥口令、节点/Profile 提权、TOTP、质询规则）
xops creds refs offline/web01-pass

# 删除未被引用的单条凭据（仍被引用时返回 still_referenced）
xops creds delete offline/unused-item
xops creds rm offline/unused-item

# 批量回收候选凭据（保留仍有引用的条目，输出 deleted / retained / missing）
xops creds gc offline/cand-1 offline/cand-2 --json
```

### 本地解锁代理与按需自动解锁

以下机制适用于 CLI 模式下 `unlock: passphrase` 且 `non_interactive: false` 的 `offline_aead` 存储：

- **同 UID 本地解锁代理（`~/.xops/run/va.sock`）**：通过 `xops init`、`xops creds unlock` 或按需提示解锁后，DEK 会缓存在独立的同用户本地代理进程内存中（不落盘），每次连接均校验同用户对端凭证。普通 CLI 命令退出时仅清零自身进程内存、保留代理缓存，后续 CLI 命令在 `unlock_idle_ttl`（默认 `15m`）内免重复输口令。
- **交互式 CLI 按需解锁**：在交互终端运行 `ssh`、`exec`、`scp`、`sftp`、`tunnel`、`mux start`、`playbook run`、`hosts probe` 以及 `creds enroll-*`/`rotate`/`migrate`/`delete`/`gc` 时，若目标引用的 `passphrase` 离线库处于锁定态，XOps 会在拨号、并发派发或采密前串行提示输入主口令，并写入本地代理缓存。
- **非交互场景失败关闭**：在 MCP、`--policy strict_agent`、`--json`、`BatchMode=yes`、`non_interactive: true` 存储、TUI Alt-Screen（请在 TUI 内按 `Ctrl+U`）以及只读 `doctor` 下，XOps 不会弹窗提示，直接失败关闭并返回 `vault_locked`。
- **立即锁定与缓存驱逐**：运行 `xops creds lock [--store <store>]` 会立即清零本进程内存并从本地解锁代理中驱逐对应 DEK，代理内无活跃条目时自动退出。`restore`、`reencrypt` 以及切向 `key_file` 的 `rewrap` 也会同步驱逐旧缓存。
- **MCP 隔离**：持久运行的 `xops mcp` 不会连接 CLI 本地解锁代理，而是支持启动期一次性进程内只读解锁。详见 [离线加密凭据库](./offline-store) 与 [MCP 服务与 HTTP 流式传输](./mcp-http)。

### 交互式录入与原子轮换

XOps 禁止通过命令行参数传递明文密码。所有录入与轮换均通过交互提示采集机密，并在写入后执行原子校验：

```bash
# 录入登录密码并创建、原地升级无密身份或替换有密身份（省略 --store/--ref 默认写入 default_store）
xops creds enroll-password --id id-app --user app --desc "App login" --tag prod
xops creds enroll-password --id existing-agent-id                       # 无密身份（agent/password_prompt）免 --replace 原地升级并保留原元数据
xops creds enroll-password --id id-app --ref os_keychain/app-login --replace  # 已持 Vault 密文的身份仍需 --replace 回收旧密文
xops creds enroll-password --node web-01 --store offline               # 按节点快捷绑定（独占原地升级，共享/继承派生 id-<node> 并改绑）

# 录入加密私钥口令（本地校验解密并自动绑定 key_fingerprint）
xops creds enroll-key --id id-deploy --user deploy --key-path ~/.ssh/id_ed25519
xops creds enroll-key --id id-deploy --user deploy \
  --key-path ~/.ssh/id_ed25519 --cert-path ~/.ssh/id_ed25519-cert.pub \
  --fingerprint SHA256:... --store offline --replace

# 为节点绑定 sudo/su/doas 提权密码引用（默认使用 default_store）
xops creds set-node-privilege --node web-01

# 为已有身份录入 RFC 6238 TOTP（隐藏采密并生成规范 otpauth:// URI）
xops creds enroll-totp id-app --issuer Corp --account app@prod --algorithm SHA1 --digits 6 --period 30

# 挂载 keyboard-interactive 质询规则（secret_ref | command | login_password | totp）
xops creds enroll-challenge id-app --rule-kind secret_ref --pattern '(?i)passcode:' --secret-ref offline/app-otp --name otp-rule
xops creds enroll-challenge id-app --rule-kind command --pattern '(?i)hardware token:' --command /usr/local/bin/yubi-otp --timeout 10s

# 原子轮换凭据（写新并回读校验 -> 更新全部 6 类引用位置 -> 删除旧凭据）
xops creds rotate offline/old-pass --store offline
xops creds rotate offline/old-pass --new-ref os_keychain/new-pass --expected-revision <rev>
```

`rotate` 会同步替换资产图中全部 6 类引用位置（登录密码、私钥口令、节点提权、Profile 提权、TOTP 与质询规则）。

- **`enroll-password` 升级、防擦除与 `--node` 快捷绑定**：
  - **原地升级无密身份**：若目标 `--id` 已存在且不持有任何 Vault 密文引用（如 `agent` 或 `password_prompt`），无需 `--replace` 即可原地绑定密码并保留原元数据；若已持有 Vault 密文引用，仍须传入 `--replace` 以回收旧密文。
  - **保留元数据**：原地升级或 `--replace` 时，未显式传入的 `--user`、`--desc`、`--tag` 与 `sync_source` 均保持不变（新建身份时 `--user` 仍必填）。
  - **`--node <id|别名>`（与 `--id` 互斥）**：节点独占身份时原地升级/替换；共享或继承自模板/`default_identity` 时自动派生 `id-<node>` 独占身份并原子改绑该节点。
  - **其他录密入口**：交互终端下也可直接运行 `xops hosts identity add --auth-kind password` / `xops hosts add --auth-kind password`（详见 [主机资产、复用模板与配置同步](./hosts)），或在 [终端工作台 (TUI)](./tui) 节点表单选择 `password` 掩码直录，或通过 CLI `xops config import --enroll-passwords` 批量导入 CSV/XLSX 密码列。

- **自动记忆（`vault.remember_prompted`）**：在 `ssh`、`exec`、`scp`、`sftp`、`tunnel` 交互认证或提权成功后，XOps 按 `vault.remember_prompted`（`always | ask | never`）决定是否保存未入库节点与已验凭据。交互 CLI 默认为 `ask`，MCP、`strict_agent` 与 `BatchMode` 强制为 `never`，且从不保存失败凭据或 OTP/TOTP。单次调用可用 `--remember [--alias]` 或 `--no-remember` 覆盖；用户拒绝或写库报错不会中断当前会话。
- **离线库维护与 `pass` 集成**：`offline_aead` 的 `inspect`、`rewrap`、`reencrypt`、`clone`、`restore` 与 `prune` 命令见 [离线加密凭据库](./offline-store)。XOps 不内置 `pass` 直连后端，如需对接 `pass` 请使用下方的 `external_helper` 协议。

### 跨存储批量迁移（`xops creds migrate`）

如需在不重新输入明文密码的情况下，将资产图引用的凭据在两个已配置存储间批量迁移（如 `offline` 到 `os_keychain` 或 `external_helper`），可使用 `xops creds migrate`。该命令不通过 MCP 暴露。

```bash
# 预览迁移计划（不解锁、不读取密文、不修改配置）
xops creds migrate --from offline --to os_keychain --dry-run
xops creds migrate --from offline --to os_keychain --dry-run --json

# 迁移至系统钥匙串，提交后删除无引用的源条目并切换默认存储
xops creds migrate --from offline --to os_keychain --delete-source --set-default

# 迁回离线库或其他存储（可附乐观锁版本校验）
xops creds migrate --from os_keychain --to offline --expected-revision <rev> --json
```

迁移过程遵守以下安全规则：

- **存储校验与解锁顺序**：`--from` 与 `--to` 须为两个不同的已配置存储，不接受位置参数。存在待迁移凭据时，受控离线库按“先源后目标”自动解锁；`key_file` 可无头解锁，锁定的 `passphrase` 库在非交互模式下直接拒绝且零写入。
- **回读校验与单次原子提交**：覆盖资产图全部 6 类引用位置（登录密码、私钥口令、节点提权、Profile 提权、TOTP、质询规则，含组合认证）。每条凭据写入目标库后立即回读并以常量时间校验完整性，全部通过后再单次原子更新 `~/.xops/config.yaml`。
- **提交后清理与切换默认库**：`--delete-source` 仅在配置提交成功后执行，自动保留仍被引用或存在活跃暂存租约的条目（记入 `source_retained`，退出码仍为 `0`）。`--set-default` 同步更新 `vault.default_store`，且目标不能为 `kind: none`。

## 失败恢复与不确定持久性（`uncertain_durability`）

凭据录入、轮换与跨存储迁移同时涉及凭据库和 `config.yaml`：

- **确认未生效**：若在配置提交生效前失败，系统会自动清理已暂存的新密文（`compensated: true`），原配置与旧凭据保持不变。
- **持久性不确定（`uncertain_durability: true`、`do_not_retry: true`）**：例如文件重命名成功但目录同步报错。此时系统不自动重试，也不删除旧凭据或新凭据，并跳过 `--set-default`。请先核对 `~/.xops/config.yaml` 并运行 `xops creds doctor`，确认磁盘状态后再手动处理。

## 外部凭据助手协议（`external_helper`）

配置 `kind: external_helper` 后，XOps 通过子进程 `stdin`/`stdout` 与外部脚本交换严格 JSON v2 报文。机密明文只通过 `stdin` 传递，不出现在命令行参数或环境变量中。默认超时为 **15s**，单次响应上限为 **64 KiB**。

**请求（XOps → 助手 `stdin`）**：

```json
{"protocol_version":2,"non_interactive":true,"action":"get","store":"corp_kms","item":"web-pass"}
```

```json
{"protocol_version":2,"non_interactive":true,"action":"store","store":"corp_kms","item":"web-pass","secret_b64":"<base64>"}
```

```json
{"protocol_version":2,"non_interactive":true,"action":"erase","store":"corp_kms","item":"web-pass"}
```

**响应（助手 `stdout` → XOps，拒绝未知 JSON 字段）**：

- `get` 成功：`{"secret_b64":"<base64>"}`
- `store` / `erase` 成功：`{"code":"ok"}`（或退出码 `0` 且空输出）
- 受控错误码：`not_found`（别名 `not-found`）、`locked`、`denied`（别名 `permission_denied`、`permission-denied`）、`unavailable`、`invalid`、`unsupported`。
- 可选的 `message` 字段会被忽略。XOps 不会回显助手的原始诊断文本或 `stderr`，防止凭据意外反射泄露。
- 每次 `store` 后，XOps 都会立即执行 `get` 回读并以常量时间校验内容一致。

## 相关文档

- [离线加密凭据库 (AEAD)](./offline-store)
- [主机资产、复用模板与配置同步](./hosts)
- [配置参考](../reference/config)
- [故障排查](../troubleshooting/)
