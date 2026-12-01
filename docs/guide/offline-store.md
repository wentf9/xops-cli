# 离线加密凭据库（`offline_aead`）

XOps v2 内置的离线加密凭据库（`kind: offline_aead`）专为无桌面密钥环、容器、跨平台便携与严格安全审计环境设计。它采用全新版本化 **v2 存储格式（`format_version: 2`）**，100% 经由 `*os.Root` 沙箱与旁路文件锁执行原子持久化。

## 1. 加密算法栈与双解锁模式

`offline_aead` 支持两种主密钥派生（KEK）解锁模式：

- **`unlock: passphrase`（默认）**：采用 **Argon2id**（默认生产参数：`time = 3`、`memory = 64 MiB`、`threads = 1`、16 字节加密安全随机盐值、派生 32 字节 KEK）。生产二进制默认通过四平台自重入子进程 **`--kdf-helper`** 隔离执行 Argon2id（在 `i18n.LoadCatalog()` 之前最前置分发，零触碰 `XOPS_HOME`，不依赖 Linux cgroup），防止大内存 KDF 工作集驻留主进程堆。
- **`unlock: key_file`（无头密钥文件模式）**：经 `core/osfs.ReadVerifiedPrivateFile` 严格校验属主与权限（Unix `0600`、Windows 受保护 Owner-Only DACL）读取 32 字节密钥文件（如 `~/.xops/vault.key`），通过 **HKDF-SHA-256**（元数据标记 `kdf: "hkdf-sha256"`）派生 32 字节 KEK，可在无 TTY 的自动化批处理与只读 MCP 服务中安全冷启动解包，且严禁将 `key_file` 放入 MCP `transfer_root`/`artifact_root` 沙箱内。
- **信封加密（DEK 包装）**：初始化时生成 32 字节随机数据加密密钥（DEK），使用 KEK 经 **XChaCha20-Poly1305 AEAD**（24 字节随机 Nonce + 域分离 AAD `xops-vault-v2:dek`）加密包装后存入 `vault.meta.json`。
- **条目级 AEAD 加密**：每条机密单独生成 24 字节随机 Nonce，使用 DEK 经 XChaCha20-Poly1305 加密，附加域分离 AAD `xops-vault-v2:item:<store>/<item>`，杜绝跨条目密文移花接木。
- **写后常量时间回读校验（`PutAndVerify`）**：每次写入条目后立即重新读取磁盘密文、解密并与内存借用 `SecretBox` 执行 `crypto/subtle` 常量时间比对；若校验失败自动回滚旧密文或删除新建文件。

## 2. 目录结构与跨平台设计

默认位于 `~/.xops/vault/`（可在 `vault.stores.<name>.path` 自定义目录，目录权限 `0700`，文件权限 `0600`，Windows 自动应用受保护 Owner-Only DACL）：

```text
~/.xops/
├── vault.key                   # 可选：unlock: key_file 对应的 32 字节 Owner-Only 密钥文件（须位于 MCP 沙箱外）
└── vault/
    ├── vault.meta.json         # 元数据：format_version=2、KDF（argon2id 或 hkdf-sha256）、salt、wrapped_dek、stores
    ├── vault.meta.json.lock    # 旁路文件锁（兼容 Windows 共享语义，绝不对数据文件本身加锁后 Rename）
    └── items/
        ├── <sha256>.enc        # 单条密文 JSON：format_version=2、ref、nonce_b64、ciphertext_b64
        └── <sha256>.enc.lock   # 条目级可复用旁路锁（Delete 时保留以维持 Unix flock inode 互斥）
```

> 条目文件名采用 `hex(SHA-256(store + "\x00" + item)) + ".enc"`，彻底消除 Windows NTFS / macOS APFS 大小写不敏感碰撞与长路径膨胀风险，同时密文内部与 AEAD AAD 仍严格绑定原始大小写敏感引用 `store/item`。

## 3. 初始化、状态与日常操作

在 `~/.xops/config.yaml` 中可为每个 `offline_aead` 存储细粒度配置解锁策略与超时：

```yaml
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: key_file          # passphrase（默认）| key_file
      key_file: ~/.xops/vault.key
      unlock_idle_ttl: 10m      # 空闲自动锁定周期（MCP 对 key_file 缺省注入 5m）
      read_only: false
      non_interactive: false
      prompt_timeout: 2m
      unlock_timeout: 30s
```

```bash
# 1. 初始化离线凭据库（passphrase 模式交互确认主口令；key_file 模式直接基于 vault.key 无头初始化；已存在时失败关闭）
xops creds init
xops creds init --store offline

# 2. 查看生命周期状态（Uninitialized / Locked / Unlocked，含多存储 unlock_mode）
xops creds status
xops creds status --store offline --json

# 3. 解锁或锁定（支持 --store 指定存储槽位）
xops creds unlock --store offline
xops creds lock --store offline

# 4. 运行只读健康诊断
xops creds doctor
xops doctor --check-vault --json
```

> **重要说明（进程级解锁与 MCP 只读边界）**：离线凭据库的解锁态（解密后的 DEK）仅保存在当前进程内存中，**绝不将未加密 DEK 写盘**。
> - 在长驻进程（如 TUI 或常驻引擎宿主）内解锁一次即可持续使用，直至达到 `unlock_idle_ttl` 自动锁定、显式 `lock` 或进程退出；
> - 对于短生命周期无人值守 CLI 批处理或 MCP 服务，可采用 **`offline_aead` 配合 `unlock: key_file`**（MCP 运行时强制所有 Vault 为 `read_only: true` 并为未设 TTL 的 `key_file` 存储注入默认 `5m` 空闲自动锁定），也可选用 **`os_keychain`**、**`external_helper`**，或对 SSH 私钥认证直接使用 **`ssh-agent`**。

## 4. 全生命周期运维命令（`inspect` / `rewrap` / `reencrypt` / `clone` / `restore` / `prune`）

XOps v2 为 `offline_aead` 提供完整的在线安全运维命令族（全部支持 `--store <name>` 与 `--json`，全部写运维操作均过 `CapMutate` / `RiskDangerous` 门控与跨进程 `LockExclusive` 锁，日常 `PutAndVerify`/`Delete` 持 `LockShared` 互斥防竞态）：

```bash
# 1. 只读检查元数据、KDF 参数、当前 DEK 世代（generation）、条目计数与残余垃圾文件
xops creds inspect --store offline --json

# 2. 修改主口令、调优 Argon2id 参数，或无损切换 passphrase <-> key_file（同步 CAS 更新 config.yaml）
xops creds rewrap --store offline
xops creds rewrap --store offline --mode passphrase --kdf-time 4 --kdf-memory 131072 --kdf-threads 2
xops creds rewrap --store offline --mode key_file --key-file ~/.xops/vault.key

# 3. 轮换数据加密密钥（DEK）并原子重加密全部条目（向前兼容 generation == 0 老库平滑升至 generation 1）
xops creds reencrypt --store offline --dry-run
xops creds reencrypt --store offline --expected-generation 0

# 4. 原子克隆备份与受控恢复（均经 ScopedRootFS 沙箱与元数据完整性校验）
xops creds clone --store offline --dest ./vault-backup --overwrite
xops creds restore --store offline --src ./vault-backup --force

# 5. 清理中断运维残留的临时/旧世代文件（严格保护活跃 .lock 旁路锁文件）
xops creds prune --store offline --dry-run
xops creds prune --store offline
```

### 运维与灾备守则

- **向前兼容 `generation == 0`**：早期 v2 初始化的离线库（`vault.meta.json` 缺省 `generation == 0`）可直接运行 `xops creds reencrypt` 平滑升级至 `generation == 1`，全过程支持中断后自恢复与 `prune` 清理。
- **严禁覆盖重新初始化**：切勿在已有密文的目录上删除 `vault.meta.json` 后重新 `xops creds init`——新生成的随机 DEK 将无法解密任何旧条目密文。
- **主口令遗失不可恢复**：`offline_aead` 零后门设计，主口令遗失后无法找回密文，只能重新录入新凭据并轮换远端主机密码。

## 5. 诚实安全边界

XOps v2 对内存机密保护坚持诚实边界声明：

- **有效防护**：阻断凭据明文泄露至配置文件、审计日志、结构化事件、CLI 错误输出、Playbook 摘要与标准输出；自有内存缓冲（`SecretBox`、派生密钥、KDF 帧）在作用域结束时显式 `clear()` 零化（并在 Go 1.27 `goexperiment.runtimesecret` 下预留寄存器/栈清理钩子）。
- **边界声明**：本机内存转储（如拥有同用户 root/debug 权限读取进程内存）与第三方底层库（如 `golang.org/x/crypto/ssh` 内部状态）不在进程内完全零化承诺范围内，请结合操作系统用户隔离、全盘加密与最小权限原则部署。
