# 离线加密凭据库（`offline_aead`）

XOps 内置的离线加密凭据库（`kind: offline_aead`）适用于无桌面钥匙串的 Linux 服务器、容器、FreeBSD、便携工作站与高审计合规环境。它采用版本化 **v2 存储格式（`format_version: 2`）**，所有读写均在受限目录内配合旁路文件锁原子完成。

## 加密架构与解锁模式

### 主密钥派生（KEK）解锁模式

- **`unlock: passphrase`（默认）**：使用 **Argon2id**（生产默认参数：`time = 3`、`memory = 64 MiB`、`threads = 1`，16 字节随机盐，派生 32 字节 KEK）。生产二进制通过独立自重入子进程 **`--kdf-helper`** 隔离执行 Argon2id，避免大块 KDF 工作内存滞留在主进程堆中。CLI 交互模式通过同 UID 本地解锁代理跨命令复用会话，持久运行的 MCP 支持启动期一次性只读解锁。
- **`unlock: key_file`（无头密钥文件模式）**：校验 32 字节密钥文件（如 `~/.xops/vault.key`）为普通文件（非软链）且仅属主可读（Unix `0600`，Windows 仅当前用户 ACL），使用 **HKDF-SHA-256**（32 字节盐，元数据记录 `kdf: "hkdf-sha256"`）派生 32 字节 KEK，适用于无 TTY 脚本与只读 MCP 服务。密钥文件严禁存放在 MCP 沙箱（`transfer_root` / `artifact_root`）内。

### 信封加密与条目保护

- **DEK 包装**：初始化时生成 32 字节随机数据加密密钥（DEK），使用 KEK 经 **XChaCha20-Poly1305 AEAD**（24 字节随机 Nonce + AAD `xops-vault-v2:dek`）封装并写入 `vault.meta.json`。
- **条目级 AEAD 与写后回读校验**：每条密文使用独立 24 字节随机 Nonce 与域分离 AAD 加密，防止跨条目或跨世代密文替换：
  - 初始世代（`generation == 0`）：`xops-vault-v2:item:<store>/<item>`
  - `reencrypt` 轮换后（`generation >= 1`）：`xops-vault-v2:item:gen-<N>:<store>/<item>`

  每次写入后立即从磁盘回读解密并以常量时间比对，校验失败即回滚。

## 目录结构

默认位于 `~/.xops/vault/`（可通过 `vault.stores.<name>.path` 自定义），目录权限为 `0700`，文件权限为 `0600`（Windows 为仅当前用户 ACL）：

```text
~/.xops/
├── vault.key                   # 可选：unlock: key_file 的 32 字节仅属主可读密钥文件（须位于 MCP 沙箱外）
├── run/
│   └── va.sock                 # 运行期：CLI passphrase 同 UID 本地解锁代理套接字（锁定/空闲后自动清理；MCP 不连接）
└── vault/
    ├── vault.meta.json         # 元数据：format_version、kdf、kdf_time、kdf_memory_kib、kdf_threads、salt_b64、wrap_nonce_b64、wrapped_dek_b64、stores、generation、dek_key_id
    ├── vault.meta.json.lock    # 旁路文件锁（兼容 Windows 文件锁语义）
    └── items/                  # generation == 0 条目目录（reencrypt 后切换至 items-gen-<N>/）
        ├── <sha256>.enc        # 单条密文 JSON：format_version、ref、nonce_b64、ciphertext_b64
        └── <sha256>.enc.lock   # 条目级可复用旁路锁
```

条目文件名采用 `hex(SHA-256(store + "\x00" + item)) + ".enc"`，避免 Windows NTFS 与 macOS APFS 大小写不敏感碰撞及路径过长问题；密文内部载荷与 AEAD AAD 仍严格绑定区分大小写的 `store/item` 引用。

## 配置、初始化与日常使用

### 配置示例（`~/.xops/config.yaml`）

```yaml
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: key_file          # passphrase（默认）| key_file
      key_file: ~/.xops/vault.key
      unlock_idle_ttl: 10m      # 空闲自动锁库 TTL（默认 15m；MCP 下 passphrase 为 0，key_file 默认 5m）
      read_only: false
      non_interactive: false
      prompt_timeout: 2m        # 交互口令超时（默认 2m）
      unlock_timeout: 30s       # 解锁超时（默认 30s）
```

**`key_file` 模式准备方式**：

- **首次初始化默认离线库**：运行 `xops init --store offline --unlock key_file`（或在交互式 `xops init` 中选择 `[2] key_file`），XOps 会自动生成 32 字节仅属主可读的 `~/.xops/vault.key`、完成建库并写入 `config.yaml`。
- **在已有 `config.yaml` 中新增自定义 `key_file` 库**：运行 `xops creds init --store <custom>` 前需先手工生成密钥文件（Linux/macOS 示例）：

  ```bash
  umask 077 && head -c 32 /dev/urandom > ~/.xops/custom-vault.key && chmod 600 ~/.xops/custom-vault.key
  ```

- **将已有 `passphrase` 库切换为 `key_file`**：直接运行 `xops creds rewrap --mode key_file`，不要提前创建同名密钥文件。`rewrap` 会自动生成新密钥文件，若目标路径已存在则报错退出。

### 初始化与状态管理

- 首次建立 `config.yaml` 与默认离线库请直接运行 `xops init`（或 `xops init --store offline`），无需再单独运行 `creds init`。
- `xops creds init --store <custom>` 仅用于初始化已有 `config.yaml` 中额外声明的自定义离线库。
- 桌面环境下若 `vault.default_store` 为 `os_keychain`，管理离线库生命周期（`status`、`init`、`unlock`、`lock`）须显式传入 `--store <name>`。

```bash
# 首次初始化配置与默认离线库（交互选择 passphrase / key_file，或传 --unlock key_file）
xops init --store offline

# 初始化已有 config.yaml 中额外声明的离线库（passphrase 交互输入；key_file 无头读取密钥文件）
xops creds init --store corp_offline

# 查看单个离线库状态（JSON state 为小写 uninitialized | locked | unlocked；key_file 锁态在人类输出中显示待机自动解锁）
xops creds status --store offline --json

# 手动解锁（写入本地解锁代理）或立即锁定（清零本地内存并驱逐代理缓存）
xops creds unlock --store offline
xops creds lock --store offline

# 只读健康检查（--json 包含所有已配置存储的 store_statuses）
xops creds doctor
xops doctor --check-vault --json
```

### 解锁会话模型

解密后的 DEK 始终仅驻留于内存，不以明文落盘。不同运行模式采用各自的生命周期与隔离规则：

#### 1. 同 UID 本地解锁代理（仅 CLI `passphrase` 模式，`~/.xops/run/va.sock`）

- 仅在 CLI 模式且存储满足 `unlock: passphrase` 与 `non_interactive: false` 时启用。MCP、`non_interactive: true` 存储与 `key_file` 存储不会连接代理。
- 代理作为独立脱离的同用户守护进程运行，监听仅属主可访问的 `AF_UNIX` 套接字（`<XOPS_HOME>/run/va.sock`），每次连接校验同 UID/SID 对端凭证，采用二进制帧协议，零落盘，并在 Linux 设置 `PR_SET_DUMPABLE=0`、Unix 设置 `RLIMIT_CORE=0` 禁用 core dump。
- 普通 CLI 命令退出时仅清零自身进程内存（`Close()`）并保留代理缓存，后续 CLI 命令在 `unlock_idle_ttl`（默认 `15m`）内免重复输口令。当全部条目到期或被驱逐后，代理自动清零内存并退出，不留空进程。
- 运行 `xops creds lock [--store <store>]` 会立即清零本进程内存并从代理驱逐对应 DEK。`restore`、`reencrypt` 及切向 `key_file` 的 `rewrap` 也会同步驱逐旧 DEK。

#### 2. 交互式 CLI 按需自动解锁

- 在交互终端运行 `ssh`、`exec`、`scp`、`sftp`、`tunnel`、`mux start`、`playbook run`、`hosts probe` 以及 `creds enroll-*`/`rotate`/`migrate`/`delete`/`gc` 时，若引用的 `passphrase` 离线库处于锁定态，XOps 会在拨号、并发派发或采密前串行提示输入主口令并写入本地代理。
- 命中活跃可复用的 `ControlMaster` 连接时，XOps 跳过跳点登录凭据的预解锁，仅按需解锁显式提权密码引用。
- 在 MCP、`--policy strict_agent`、`--json`、`BatchMode=yes`、`non_interactive: true` 存储、TUI Alt-Screen（请在 TUI 内按 `Ctrl+U`）以及只读 `doctor` 下，XOps 不会弹窗提示，直接失败关闭并返回 `vault_locked`。

#### 3. 持久化 MCP 启动期一次性解锁（不依赖 CLI 代理）

- 持久运行的 `xops mcp` 不会连接或拉起 CLI 本地解锁代理（不启用会话缓存，`SessionCache = nil`），运行期全程保持 `ReadOnly = true`、`NonInteractive = true` 且无运行期 TTY。
- 在绑定监听与加载 `--token-ref` 之前的启动引导阶段，支持对锁定的 `passphrase` 离线库执行一次性进程内只读解锁：
  - `--transport http` 交互终端自动提示（或显式传入 `--unlock-vault`）
  - `--unlock-passphrase-stdin`（仅 HTTP）
  - `--unlock-passphrase-env <VAR>`（支持 HTTP 与 `stdio`）
  - `--unlock-store <store>`（指定待解锁存储）
- MCP 中经启动期解锁的 `passphrase` 库采用进程级生命周期 `UnlockIdleTTL = 0`（随 MCP 进程存活，退出时清零，避免长驻服务空闲 15 分钟后自锁）；MCP 中的 `key_file` 库仍保持默认 `5m` 空闲自动锁 TTL，需要时自动无头重解。详见 [MCP 服务与 HTTP 流式传输](./mcp-http)。

## 运维维护命令（`inspect` / `rewrap` / `reencrypt` / `clone` / `restore` / `prune`）

全部维护命令均支持 `--store <name>` 与 `--json`。写操作持有独占锁；只读 `inspect` 与 `--dry-run` 持有共享锁且不修改磁盘：

```bash
# 只读查看元数据、KDF 参数、当前 DEK 世代（generation）、条目数与残留文件
xops creds inspect --store offline --json

# 修改主口令、调整 Argon2id 参数，或切换 passphrase <-> key_file（自动同步更新 config.yaml）
xops creds rewrap --store offline
xops creds rewrap --store offline --mode passphrase --kdf-time 4 --kdf-memory 131072 --kdf-threads 2
xops creds rewrap --store offline --mode key_file --key-file ~/.xops/vault.key

# 轮换 DEK 并原子重加密全部条目（从 generation 0 升至 generation 1+）
xops creds reencrypt --store offline --dry-run
xops creds reencrypt --store offline --expected-generation 0

# 原子克隆备份与校验恢复
xops creds clone --store offline --dest ./vault-backup --overwrite
xops creds restore --store offline --src ./vault-backup --force

# 清理中断维护残留的临时或旧世代文件（保留活跃 .lock；人类输出用 IEC 单位，--json 为整型字节）
xops creds prune --store offline --dry-run
xops creds prune --store offline
```

**`rewrap` 与迁移说明**：

- `--mode key_file --key-file <path>` 会生成全新的 32 字节随机密钥文件。若 `<path>` 已存在，`rewrap` 会返回 `already_exists` 以避免覆盖已有密钥，请指定尚未存在的新路径。
- 自定义 Argon2id 参数时，必须同时传入三个标志：`--kdf-time`（`1..64`）、`--kdf-memory`（单位为 **KiB**，范围 `64..1048576`，例如 `131072` = 128 MiB）与 `--kdf-threads`（`1..16`）。
- 如需在 `offline_aead` 与 `os_keychain`（或其他已配置存储）间无明文迁移凭据，请使用 `xops creds migrate --from <src> --to <dst>`，详见 [凭据路由与密钥管理](./credentials)。

### 运维与灾备注意事项

- **向前兼容 `generation == 0`**：早期 v2 初始化的离线库可直接运行 `xops creds reencrypt` 升级至 `generation == 1`（条目目录切换为 `items-gen-1/`），支持中断恢复并用 `prune` 清理旧世代。
- **不要在已有密文目录上重新初始化**：删除 `vault.meta.json` 后重跑 `xops creds init` 会生成新的随机 DEK，原有密文将无法解密。
- **主口令遗失不可恢复**：`offline_aead` 没有任何后门。若遗失主口令，只能轮换远端主机密码并重新录入凭据。

## 安全边界

- **保障范围**：明文机密不会写入配置文件、审计日志、结构化事件、CLI 报错、Playbook 摘要或标准输出。XOps 自有敏感内存缓冲（派生密钥、KDF 帧与临时明文缓冲）在离开作用域时显式清零。预留的 Go 1.27 `GOEXPERIMENT=runtimesecret` 寄存器/栈清理钩子**仅作为实验性 opt-in 保留，默认源码构建与正式发布二进制均不启用**。
- **已知限制**：同机高权限进程的内存转储，以及上游第三方库（如 `golang.org/x/crypto/ssh`）内部缓冲，不在进程内完全清零承诺范围内。请配合操作系统用户隔离、全盘加密与最小权限原则部署。

## 相关文档

- [凭据路由与密钥管理](./credentials)
- [从旧版升级迁移](./migration)
- [配置参考](../reference/config)
- [故障排查](../troubleshooting/)
