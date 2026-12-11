# 故障排查

本页汇总 XOps 在配置解析、凭据库、安全护栏、审计熔断、MCP 沙箱认证、SFTP/SCP 传输与多路复用中的常见故障与处置流程。

### 常见错误速查表

| 报错关键词 / 错误码 | 对应章节 |
| --- | --- |
| `not_configured` / `unsupported schema version` / 未知 YAML 字段 / `legacy_config_detected` | [1. 未初始化配置、配置被拒绝或检出旧配置](#_1-未初始化配置-not-configured-、配置被拒绝或检出-legacy-config-detected) |
| `startup-configured MCP key allowlist` / MCP 私钥权限、软链或缺少口令 | [2. MCP 模式下私钥认证失败](#_2-mcp-模式下私钥认证失败) |
| `vault_locked` / `uninitialized` / MCP 口令启动解锁 / macOS `OSStatus -25293` / `-25308` | [3. 凭据库锁定、未初始化、MCP 启动解锁或系统钥匙串异常](#_3-凭据库锁定、未初始化、mcp-启动解锁或系统钥匙串异常) |
| `outcome_unknown` / `do_not_retry: true` / `uncertain_durability` | [4. 收到不确定终态或不确定持久性](#_4-收到-outcome-unknown-do-not-retry-true-或-uncertain-durability) |
| `engine_halted` / `gate_halted` / `SECURITY GATE HALTED` | [5. `strict_agent` 触发熔断](#_5-strict-agent-触发-engine-halted-security-gate-halted) |
| `host_key_unknown` / `host_key_mismatch` / `host_key_revoked` | [6. 主机密钥校验失败](#_6-主机密钥校验失败-host-key-unknown-host-key-mismatch-host-key-revoked) |
| `symlink_rejected` / `already_exists` / `remote_anchor_mismatch` / `patch_conflict` | [7. SFTP / SCP 软链、覆盖、锚点或中断恢复](#_7-sftp-scp-软链拒绝、覆盖保护、锚定失配或中断恢复) |
| ControlMaster 死套接字 / `mux daemon` 退出 / `unsupported` | [8. ControlMaster 套接字异常或后台守护退出](#_8-controlmaster-套接字异常或后台守护退出) |
| `-32002 elicitation_unsupported` / `400 invalid_header` / `403 session_mismatch` / 沙箱冲突 | [9. MCP 审批不可用、HTTP 鉴权或沙箱互斥报错](#_9-mcp-审批不可用、http-鉴权冲突、流端点校验或沙箱互斥报错) |
| 已配 `privilege` 未提权 / 缺失 `doas`/`sudo`（`not_found`） | [10. 提权未自动触发或缺失提权工具](#_10-提权未自动触发或缺失-doas-sudo-not-found) |

## 1. 未初始化配置（`not_configured`）、配置被拒绝或检出 `legacy_config_detected`

- **症状**：命令以退出码 `1` 报错 `not_configured`（提示缺失 `~/.xops/config.yaml`），或报错 `unsupported schema version`、未知 YAML 字段、禁止多文档、`config.yaml` 权限不安全，或 `xops doctor` 报 `legacy_config_detected`。
- **处置**：
  1. **缺失 `~/.xops/config.yaml`（`not_configured`）**：
     - 新版 XOps 不再在首次写盘时隐式补建配置，除 `init`、`config init`/`formats`/`schema`、`help`、`version`、`upgrade` 与 `--help` 外一律前置拦截。
     - 全新环境请运行 **`xops init`**（非交互/CI 离线环境使用 `xops init --store offline --unlock key_file`）初始化配置与默认凭据库。
     - 若同时检测到旧版 `xops_config.yaml`，请运行独立工具 **`xops-migrate plan`** 与 **`xops-migrate apply`** 无损升级。
  2. **拒绝旧版格式或 `legacy_config_detected`**：
     - `v0.17.0+` 仅读取 `version: 2` 的 `~/.xops/config.yaml`（`XOPS_HOME` 可覆写），不加载 `v0.16.0` 及更早版本的 `xops_config.yaml`（含 `< v0.12.0` 最早配置与 `v0.12.0` – `v0.16.0` 上一版配置）或明文密码字段。
     - 迁移验收后将旧 `xops_config.yaml` 归档或移走即可消除 `xops doctor` 的 `legacy_config_detected` 告警，详见 [从旧版升级迁移](../guide/migration)。
  3. **修正字段或重新导入**：对照 [配置参考](../reference/config) 检查字段名（例如旧版 `policy.guardrail.no_elicit_fallback` 已移除，须删除并显式配置 `approval_threshold` 或 `node_overrides`），或使用 `xops config import ~/.ssh/config` / `xops config import ./hosts.csv` 重新导入资产。
  4. **收敛权限与白名单修复**：
     - 确保 `~/.xops` 仅当前用户可访问（Unix `0700`，Windows 仅当前用户 ACL），且不要将 `policy.guardrail.audit_log` 直接放在裸 `$HOME` 根目录。
     - 先运行 `xops doctor --fix --dry-run` 预览修复，再执行 `xops doctor --fix --yes --class permissions,audit_reconcile,vault_prune,key_fingerprint`（如需清理孤儿资产可显式执行 `xops doctor --fix --yes --class orphan_prune`）。

## 2. MCP 模式下私钥认证失败

- **症状**：同一节点用 `xops ssh` 可以正常以本地私钥登录，但在 `xops mcp serve` 下连接失败并提示：
  - 不在启动期密钥白名单内（`startup-configured MCP key allowlist`）；
  - 私钥路径为符号链接（`symlink_policy_denied`）或文件权限过宽（`permission denied` / `execution_error`）；
  - 加密私钥缺少解密口令（`private key requires passphrase...` / `execution_error`）。
- **原因**：MCP 模式禁止任意读取宿主机文件也无本机终端弹窗，仅允许通过启动期从 `config.yaml` 冻结的只读白名单加载常规非软链、仅属主权限的私钥文件。
- **处置**：
  1. **新增/修改私钥后重启 MCP**：启动后通过 CLI 或 MCP `nodes` 新添加的私钥路径，须重启 `xops mcp serve` 才会进入白名单。
  2. **收敛权限并消除软链**：确保私钥不是符号链接且仅属主可读（Unix 执行 `chmod 600 ~/.ssh/id_ed25519`，Windows 设为仅当前用户 ACL），并确认私钥文件不在 `--transfer-root`/`--artifact-root` 沙箱目录内。
  3. **加密私钥无交互解密**（二选一）：
     - **录入 Vault**：先在 CLI 运行 **`xops creds enroll-key --id <id> --user <u> --key-path <path> --replace`**，将口令写入 MCP 可只读访问的凭据库（`os_keychain`、`unlock: key_file` 离线库，或启动 MCP 时一次性解锁的 `passphrase` 离线库），同时自动绑定 `passphrase_ref` 与 `key_fingerprint`。
     - **使用 `ssh-agent`**：提前将密钥加载至本机 **`ssh-agent`**（Unix 执行 `ssh-add` 并传入 `SSH_AUTH_SOCK`；Windows 启动 `ssh-agent` 服务并执行 `ssh-add`）。

## 3. 凭据库锁定、未初始化、MCP 启动解锁或系统钥匙串异常

- **排查命令**：

  ```bash
  xops creds status --store offline --json   # 检查指定离线库状态
  xops doctor --check-vault --json           # 一次检查全部已配置凭据存储（含 store_statuses）
  xops doctor --json
  ```

- **离线凭据库（`offline_aead`）**：
  - `uninitialized`：首次建立配置与默认离线库请运行 **`xops init`**（或 `xops init --store offline`）；若是在已有 `config.yaml` 中额外声明的自定义离线库，运行 `xops creds init --store <custom>` 初始化（**切勿在已有密文的目录删掉 `vault.meta.json` 重新初始化**）。
  - **`locked`（CLI 模式）**：
    - **交互式 CLI**：`ssh`、`exec`、`scp`、`sftp`、`tunnel`、`mux start`、`playbook run`、`hosts probe` 与 `creds` 会在需要时自动提示输入主口令，并将 DEK 缓存至同 UID 本地解锁代理（`~/.xops/run/va.sock`，默认空闲 `15m` 自动锁定并退出）。也可提前执行 **`xops creds unlock [--store <store>]`** 预解锁，或执行 `xops creds lock` 立即清零驱逐。
    - **非交互与只读场景**：在 `--json`、`BatchMode=yes`、`--policy strict_agent`、`non_interactive: true` 存储、TUI Alt-Screen（请在 TUI 内按 `Ctrl+U` 解锁）或只读 `doctor` 下，遇到锁定库会失败关闭并报 `vault_locked`。
    - **解决方式**：对 `non_interactive: false` 的 CLI `passphrase` 库可先在终端运行 `xops creds unlock`；无头自动化场景可通过 `xops creds rewrap --store offline --mode key_file --key-file ~/.xops/vault.key` 切换为 `key_file`（须指定尚未存在的新路径），或改用 `os_keychain`、`external_helper`、`ssh-agent`。
  - **MCP `passphrase` 离线库启动期解锁问题**：
    - 持久化 `xops mcp` **绝不连接 CLI 本地解锁代理（`run/va.sock`）**，也不在运行期触碰宿主机 TTY。无解锁通道直接无头启动时，MCP 不会阻塞启动，但会在 `stderr` 打印告警，运行期访问锁定库时返回 `vault_locked`。
    - 支持的启动期解锁方式：
      - `--transport http`（交互终端）：自动经 `stderr`/TTY 提示主口令（可加 `--unlock-vault` 强制要求）；
      - `--transport http`（无头管道）：传入 `--unlock-passphrase-stdin`（仅限 HTTP，传给 `stdio` 返回退出码 `2`）；
      - `http` 与 `stdio` 通用：传入 `--unlock-passphrase-env <VAR>`；
      - `--transport stdio`（带控制终端）：显式传 `--unlock-vault`，经 `/dev/tty` 提示而不污染 JSON-RPC `stdin`/`stdout`。
    - 存在多个锁定的 `passphrase` 离线库且使用单一秘密源（`--unlock-passphrase-stdin` 或 `--unlock-passphrase-env`）时，必须通过 `--unlock-store <store>` 指定目标库；库名错误、非 `passphrase` 库、未初始化库、空口令或错误口令都会在绑定监听前快速失败。
    - 启动期解锁的 `passphrase` 库在整个 MCP 进程生命周期内保持解锁（`UnlockIdleTTL = 0`，退出时清零），不会空闲 15 分钟后自锁；完全无人值守的无头 MCP 建议改用 `unlock: key_file`（默认 `5m` 空闲自动锁）。
  - 巡检与清理：运行 `xops creds inspect --store offline` 查看 KDF 参数与 DEK 世代；中断维护后的临时文件可用 `xops creds prune --store offline --dry-run` / `xops creds prune --store offline` 或 `xops doctor --fix --yes --class vault_prune --store offline` 清理。
- **Linux `os_keychain`**：需要用户 D-Bus 会话总线（`DBUS_SESSION_BUS_ADDRESS`）与运行中的 Secret Service（如 GNOME Keyring / KWallet）。无桌面服务器或容器请改用 `offline_aead` 或 `external_helper`。
- **macOS `os_keychain`（`OSStatus -25293` / `-25308`）**：升级后新二进制的代码签名变化可能导致 macOS Keychain ACL 拒绝静默读取旧条目并报 `OSStatus -25293`（`errSecAuthFailed`）或 `-25308`（`errSecInteractionNotAllowed`）。请在“钥匙串访问”中将新二进制加入条目访问控制列表，或迁移至 `offline_aead`（详见 [从旧版升级迁移](../guide/migration)）。

## 4. 收到 `outcome_unknown`（`do_not_retry: true`）或 `uncertain_durability`

- **症状**：命令执行退出码 `255` 且提示 `outcome_unknown` / `do_not_retry: true`，或 `xops creds` 录入/轮换/迁移返回 `uncertain_durability: true`。
- **处置原则（严禁盲目重试）**：
  1. **远端执行 `outcome_unknown`**：命令可能已在远端生效但回报通道中断。先通过只读命令（如 `xops sftp stat`、只读 `xops exec`）与 `xops audit tail` 核实远端状态，确认未生效后再手动决定是否重跑。
  2. **凭据操作 `uncertain_durability`**：严禁自动重试或手动删除旧/新凭据；先运行 `xops creds doctor` 与 `xops hosts list` 核对实际落盘的引用后再安全执行 `xops creds gc`。

## 5. `strict_agent` 触发 `engine_halted`（`SECURITY GATE HALTED`）

- **症状**：MCP 端点返回 HTTP `503`（`code: "gate_halted"`），或 CLI/TUI 提示 `engine_halted` / `安全门控已熔断`。
- **原因**：在 `strict_agent` 策略档下，终态审计写入 `audit.jsonl` 失败（磁盘满、权限被改或目录异常），系统触发不可逆熔断并吊销全部活跃受管句柄。
- **处置**：
  1. 检查磁盘剩余空间及 `~/.xops/` 与 `audit.jsonl` 权限。
  2. 运行 `xops audit reconcile --json` 对账并清理死亡进程锁，再用 `xops audit tail --limit 20` 复查最近记录。
  3. 排除底层存储故障后重启 MCP / 进程。

## 6. 主机密钥校验失败（`host_key_unknown` / `host_key_mismatch` / `host_key_revoked`）

- 非交互批处理、Playbook 或 MCP 模式下，默认 `StrictHostKeyChecking=ask` 遇未知主机密钥会拒绝连接（`host_key_unknown`）。请先在交互终端运行 `xops ssh <target>` 核验指纹并写入 `known_hosts`。
- 遇到 `host_key_mismatch` 或 `host_key_revoked` 时，先与基础设施负责人核实主机是否重装或存在中间人风险，切勿盲目跳过校验。

## 7. SFTP / SCP 软链拒绝、覆盖保护、锚定失配或中断恢复

- **`symlink_rejected`**：上传与下载默认采用最严 `--symlink-policy reject`（人类 `stderr` 会附带可用策略提示）。按方向可选：
  - `skip`：上传与下载（单文件/递归）均支持，安全跳过软链并统计数量；
  - `follow`：**仅下载侧**支持（受 40 跳上限、环路/越界检查与数量/体积上限保护，在本地仅写常规文件/目录；交互式 Shell 可用 `get -L` 或 `set symlink-policy follow`）；
  - `contained_relative`：**仅下载侧**支持，保留不越出目标根目录的相对软链；
  - `follow_operator_source`：**仅单文件上传**及本地脚本/文件输入支持（交互式 Shell 可用 `put -L`）；MCP 沙箱锁定为 `reject`。
- **非交互覆盖返回 `already_exists`**：
  - `scp`、`sftp` 与交互式 Shell 在交互终端下会写前提示确认（单文件 `[y/N]`，多文件/递归 `[y/n/a/s/q]`）。
  - 在非 TTY、`--json`、`BatchMode=yes`、多节点批量上传与 MCP 下默认拒绝覆盖。
  - CLI 脚本或批量覆盖请显式传 `-f`/`--force`（或 `-n`/`--no-clobber`，互斥）；MCP `file` / `transfer` 请显式传 `overwrite: true`（或在 `file` / 上传流式 `transfer` 上提供 `expected_anchor`）。
- **`remote_anchor_mismatch` / `patch_conflict`**：`sftp patch` / 原子写期间远端文件已被并发修改或替换为软链，请重新读取最新内容后再打补丁。
- **传输中断恢复**：运行 `xops sftp recover --json` 查看传输日志状态；健康未提交传输可用 `scp --resume` 或 MCP `transfer` `resume` 续传；对标记为不确定提交（`uncertain_commit`）的条目请先核对远端文件摘要再人工处置。

## 8. ControlMaster 套接字异常或后台守护退出

- 用 `xops mux check -S <socket> <target>` 探测既有套接字；重新运行 `xops mux start` 会自动探测并安全清理已崩溃主控残留的死套接字。
- 若前台无交互 `xops mux daemon` 立即退出，请检查是否配置了需要交互的 `ControlMaster=ask/autoask` 或交互式凭据。纯前台无交互模式须使用 `ControlMaster=yes` 与非交互认证方式；若需在认证期交互解锁后再脱离后台，请使用 `xops ssh -f` 或 `xops mux start -f`。
- 若启动前报 `unsupported`，请检查 Windows 是否为 `StreamLocalBindMask` 设置了非属主权限位（Windows 仅支持 `"0177"`），或是否请求了暂不支持的 L2 TUN `ethernet` 模式（当前仅支持 L3 `point_to_point`）。

## 9. MCP 审批不可用、HTTP 鉴权冲突、流端点校验或沙箱互斥报错

- **`-32002 elicitation_unsupported`**：
  - 确认客户端已协商 MCP **`2025-06-18`** 或 **`2025-11-25`**，并在 `initialize` 声明 Form Elicitation 能力（`capabilities.elicitation: {}` 或 `{"form": {}}`）。
  - 使用 Streamable HTTP 时，确认 `POST /mcp` 显式携带 **`Accept: application/json, text/event-stream`**（`*/*` 与 `q=0` 不视为支持 SSE）。
  - 在可信开发/测试环境中，如需免审批执行中风险操作，请在 `config.yaml` 中显式设置 `policy.guardrail.approval_threshold: dangerous` 或目标级 `node_overrides`。
- **HTTP `/transfers/{id}/stream` 报 `400 invalid_header` 或 `403 session_mismatch`**：旧版 `X-Xops-Approval` 头已移除，请去掉该请求头并先经 `/mcp` 完成 `start(upload)`/`resume` 审批；确保流端点携带与创建传输一致的 `Mcp-Session-Id`。
- **非回环拒绝启动**：使用 `--transport http --allow-non-loopback` 时必须配置 `--token-ref` / `--token-file` / `--token-env`（或 `config.yaml` `mcp.auth.*`）三选一；同时传入多个来源会直接报错。
- **沙箱互斥报错**：`vault.stores.<name>.key_file`、`mcp.auth.token_file` 以及 **已配置的 SSH 私钥文件**均不可位于 `transfer_root` 或 `artifact_root` 目录之内；请将它们存放在 `~/.xops/` 或 `~/.ssh/` 等独立私有目录并保持仅属主权限。

## 10. 提权未自动触发或缺失 `doas`/`sudo`（`not_found`）

- **已配置 `privilege` 但未自动提权**：XOps 全部 CLI 命令（`ssh`、`exec`、`scp`、`sftp`、`playbook run`）均采用**显式 Opt-In 提权**，不隐式继承节点的 `privilege` 配置。如需启用节点或模板配置的提权策略（未配置或为 `none` 时回落 `auto` 探测），请显式传入 **`--priv`**（或 `--sudo`/`--su`/`--doas`/`--privilege <method>`）。
- **缺失远端提权二进制报错 `not_found`**：若目标主机未安装 `doas`/`sudo`/`su`（退出码 `127`），XOps 会精确报 `not_found`（`not_started`）并附脱敏诊断，而不会误报密码认证失败（`auth_failed`）；请安装对应工具或改用 `--priv` / `--privilege auto`。
