# 主机资产与配置导入

XOps v2 将 SSH 资产建模为不可变强类型三实体资产图（**Host / Identity / Node**），持久化在 `~/.xops/config.yaml`（`version: 2`），并通过乐观并发 CAS（`--expected-revision`）、旁路文件锁（`config.yaml.lock`）与 Tarjan 跳板 DAG 校验保障一致性。

## 1. 三实体资产图模型

| 实体 | 职责 | 关键字段 |
| --- | --- | --- |
| **Host** | 网络端点与标签 | `address`、`port`（默认 `22`）、`aliases`（支持多别名）、`tags`、`description` |
| **Identity** | 登录用户与认证方式（封闭和类型） | `user`、`auth`（`agent` / `password`（`password_ref` 可选，省略时连接期惰性交互提示）/ `private_key` / `keyboard_interactive` / `composite`）、`tags`、`description` |
| **Node** | 绑定单个 Host 与 Identity 的连接目标 | `host`、`identity`、`aliases`、`tags`、`proxy`（`jump` / `command` / `disabled`）、`execution`、`privilege`（`method`/`non_interactive`/`prompt_pattern`）、`options`、`privilege_password_ref`、`origin` |

解耦三实体后，同一台服务器地址（Host）可同时关联运维账号（`deploy`）与审计账号（`audit`），各自拥有独立的认证身份、提权凭据与 OpenSSH 选项，互不串扰。

### 节点来源分类（`NodeOrigin`）

XOps v2 严格区分 4 类节点来源，以确定 OpenSSH 配置层（Tier-4）的合并规则：

1. `managed`：由 XOps 托管并持久化在 `config.yaml` 中的标准节点。
2. `openssh_virtual`：运行时直接从 `~/.ssh/config` 解析的只读虚拟主机。
3. `openssh_derived`：通过 `xops config import --format openssh` 导入生成的持久化派生节点。
4. `ad_hoc`：命令行临时输入的 `[user@]host[:port]` 目标（未命中任何已保存托管节点与 `~/.ssh/config` 虚拟主机）。

> **四级统一目标与 DNS 解析层**：全仓目标与域名寻址统一收敛至固定四级优先级：**`本地托管资产（Managed） > OpenSSH 配置（OpenSSH，含字面量/通配符/Match/条件 Include） > 自定义 DNS（Custom DNS，UDP/TCP/DoT/DoH 与分流路由） > 系统 DNS（System DNS）`**。除直接按节点 ID 或节点别名连接外，使用 `user@host:port`（含 `-l` / `-p`、IPv6/DNS 规范形式或 `Host` ID/别名）连接时，解析器会自动按精确端点 `(host, port)` 与用户匹配已保存的托管节点；若端口或用户不匹配则不复用既有凭据（守 `INV-E2`）；多节点同时命中时失败关闭并列出候选节点 ID。批量选择器（`exec`/`scp`/`playbook`/`hosts probe`/MCP）统一求值 `Node.Tags ∪ Host.Tags`，且 `--exclude-nodes`/`--exclude-tags` 零 DNS 恒最高优先级生效；资产管理命令（`get`/`update-host`/`update-node`/`rename-node`/`delete-node`/`delete-host`/`add-node --host`）均支持别名寻址。

## 2. 查询、解析与诊断资产

命令主名为 `xops hosts`（别名 `host`、`inventory`）：

```bash
# 列出节点（默认）、主机、身份或全量快照
xops hosts list
xops hosts list --tag web
xops hosts list --kind hosts
xops hosts list --kind identities
xops hosts list --kind all --json

# 查看单个资产详情与当前 CAS revision
xops hosts get web-01
xops hosts get --kind host h-web1 --json
xops hosts get --kind identity id-deploy

# 解析目标生效连接计划与四级溯源轨迹（默认启用 DNS 解析与只读地址探测；传 --no-dns 离线纯配置解析；传 --dns-server 临时覆写 DNS）
xops hosts resolve web-01
xops hosts resolve --no-dns web-01
xops hosts resolve --dns-server tls://1.1.1.1:853#cloudflare-dns.com web-short
xops hosts resolve -J bastion -p 2222 deploy@192.0.2.10 --json

# 主动探测远端 Shell / 解释器与可选提权工具（默认严格只读；仅传 --save 时对受管节点 CAS 写回元数据）
xops hosts probe web-01
xops hosts probe --tags web --exclude-nodes web-maint-01 --privilege --save --concurrency 5 --json

# 使用 Tarjan 强连通算法校验跳板机 DAG（检出环路与最大跳板深度）
xops hosts validate-dag

# 检索引用了指定凭据或存储的全部资产位置
xops hosts check-secret-refs --ref offline/web-pass
xops hosts check-secret-refs --store offline
```

## 3. 声明式 CRUD 与乐观锁 CAS

所有写操作支持传入 `--expected-revision <rev>` 执行乐观并发控制（若磁盘配置在读后被并发修改或手工编辑，提交将失败关闭返回 `revision_conflict`）：

```bash
# 创建与更新 Host（--alias / --aliases 支持逗号分隔多别名）
xops hosts create-host --id h-web1 --address 192.0.2.10:22 --aliases web1-ep,web1-vip --tag prod,web --desc "Primary web"
xops hosts update-host --id h-web1 --address 192.0.2.11:22 --expected-revision <rev>

# 创建与更新 Identity（--auth-kind 支持 agent | password | private_key）
xops hosts create-identity --id id-agent --user deploy --auth-kind agent
xops hosts create-identity --id id-key --user deploy --auth-kind private_key \
  --key-path ~/.ssh/id_ed25519 --cert-path ~/.ssh/id_ed25519-cert.pub
xops hosts create-identity --id id-pass --user app --auth-kind password --password-ref offline/app-login
# 省略 --password-ref 时创建惰性交互口令身份（仅在交互建连时按需提示输入密码）
xops hosts create-identity --id id-pass-prompt --user app --auth-kind password

# 若私钥带口令，passphrase_ref 与 key_fingerprint 必须成对出现（推荐使用 xops creds enroll-key 自动计算指纹）
xops hosts update-identity --id id-key --user deploy --auth-kind private_key \
  --key-path ~/.ssh/id_ed25519 --passphrase-ref offline/key-pass --key-fingerprint SHA256:... --gc-old-secrets

# 创建与更新 Node（支持 --jump / --proxy-command、--dialect / --interpreter / --login、--privilege*、--priv-password-ref）
xops hosts create-node --id web-01 --host h-web1 --identity id-key \
  --alias prod-web --tag prod,web --jump bastion \
  --dialect posix --interpreter bash --login disabled \
  --privilege auto --priv-password-ref offline/web01-sudo

# 一步创建三实体并在实测 SSH 首连验证通过后再原子 CAS 入库（add-node 为 create-node 别名）
xops hosts add-node --id edge-01 --address 192.0.2.50:22 --user deploy --auth-kind agent --tag edge --verify

# 或在日常 ssh / scp / sftp 首次建连成功时直接记忆建档（仅显式 CLI 可用，零明文密码，省略 --alias 时自动生成与 IP/端口解耦的 node-<8hex>）
xops ssh --remember --alias edge-02 deploy@192.0.2.51

# 原子重命名节点并级联重写全部下游 ProxyJump（保留 user@ 与 :port）与 OriginAdHoc.ParentNode
xops hosts rename-node bastion gw-01 --keep-alias --cascade-refs=true

# 修改 Host IP/端口时默认不静默改名并返回过期 NodeID 提醒；传 --sync-node-ids 单次 CAS 同步派生 NodeID 与下游跳板
xops hosts update-host --id 10.0.0.1-10039 --address 10.0.0.2:20022 --sync-node-ids

xops hosts update-node --id web-01 --host h-web1 --identity id-key \
  --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --cascade-refs --gc-old-secrets

# 删除资产（自动执行引用完整性检查；若仍被其他 Node 引用将拒绝删除）
xops hosts delete-node web-01 --delete-unused-secrets
xops hosts delete-identity id-key --require-unreferenced
xops hosts delete-host h-web1
```

> **提示**：创建密码身份或加密私钥口令身份时，更推荐使用交互式 [`xops creds enroll-password`](./credentials) 与 [`xops creds enroll-key`](./credentials)，可在单次 Saga 事务内安全采集口令、写入凭据库、自动绑定指纹并更新资产图。

## 4. 统一配置导入（`xops config import`）

XOps v2 通过 `ports.FormatImporter` 扩展接口支持外部清单导入（100% 零 v1 兼容代码；如需从旧版 `xops_config.yaml` 升级请使用独立工具 [`xops-migrate`](./migration)），内置 **`openssh`** 与 **`csv`** 两种格式：

```bash
# 列出可用格式
xops config formats

# OpenSSH 导入：先预览冲突/告警，再确认落盘
xops config import --format openssh --file ~/.ssh/config --plan
xops config import --format openssh --file ~/.ssh/config

# 从 stdin 导入或执行 dry-run
cat ./hosts.csv | xops config import --format csv --stdin --dry-run --json
```

### OpenSSH 导入规则（`--format openssh`）

- 纯内存流式解析，不主动建立远端 SSH 连接，也不跟踪外部 `Include` 磁盘文件（遇到 `Include` 会产出结构化 `ImportWarning`）。
- 自动将具名主机块转换为 `openssh_derived` 节点，保留 `ProxyJump` / `ProxyCommand` 与 OpenSSH `options` 策略层；无法直接导入的通配符或模板键路径会记录警告而非静默丢弃。

### CSV 导入规则（`--format csv`）

- 支持 **无表头 4 列紧凑格式**：`alias,address,port,user`（默认生成 `agent` 认证身份）。
- 支持 **带表头格式**（列名大小写无关，支持 `#` 注释行与 `;` 分隔多值字段）：
  - 必填列：`name`/`alias`/`id`/`node`/`node_id`、`host`/`address`/`hostname`、`user`/`username`
  - 可选列：`port`（默认 `22`）、`key_path`/`key_paths`/`identity_file`、`cert_path`/`cert_paths`/`certificate_file`、`proxy_jump`/`jump`、`aliases`、`tags`、`description`/`desc`
- **零明文铁律**：若 CSV 表头包含 `password`、`passwd`、`pass`、`passphrase`、`secret`、`token`、`private_key`、`key_content`、`totp_secret`、`sudo_password`、`privilege_password` 中的任意一列，导入器将**立即失败关闭**并拒绝导入。

```csv
name,address,port,user,key_path,proxy_jump,tags,description
bastion,bastion.example.com,22,deploy,~/.ssh/id_ed25519,,infra,Jump bastion
web-01,192.0.2.10,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 1
web-02,192.0.2.11,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 2
```

## 5. 四层 OpenSSH 选项优先级模型

当执行 `ssh`、`exec`、`scp`、`sftp`、`tunnel`、`mux` 或 `hosts resolve` 时，XOps v2 使用纯函数求解器按严格固定优先级折叠全部 **57 项** OpenSSH 选项（FirstWins 幺半群，含 5 项 `Canonicalize*` 与 4 态 `ForwardAgent`；完整键名与语义见 [配置 Schema v2 参考](../reference/config)）：

```text
Tier-1: CLI 命令行参数（-p / -l / -i / -J / -o / -M / -S / -A / -a / -g / -n / -c / -4 / -6 / -e / -s / -W）
   > Tier-2: 托管节点自身 options（inventory.nodes.<id>.options）
      > Tier-3: XOps 全局选项（config.yaml 顶层 options）
         > Tier-4: OpenSSH 配置文件（~/.ssh/config 或 -F 指定文件）
            > 内置安全默认层（ControlMaster=no, StrictHostKeyChecking=ask, ForwardAgent=no, PermitLocalCommand=no）
```

### 三态安全隔离裁剪规则（INV-D2）

- **`openssh_virtual` / `openssh_derived` 与显式 CLI `ad_hoc`**：完整继承 Tier-4（`~/.ssh/config`）的全部有效选项；启用两轮 DNS 解析时（`ssh` / `hosts resolve`）支持 `CanonicalizeHostname` 与 `Match canonical`/`!canonical`，并将规范化终点冻结进不可变 `SealedConnectionPlan` 防审批漂移。
- **`managed`（XOps 原生托管）与 MCP `ad_hoc`**：按 `INV-D2` 严格仅从 Tier-4 继承**多路复用与传输层选项**（`OptionClassMux ∪ OptionClassTransport`，如 `ControlMaster`/`ControlPath`/`ControlPersist`、超时/保活/算法）；托管节点拨号期经统一 DNS 层（`Custom DNS -> System DNS`，含 `dns.search_domains`）解析主机名，且仅当节点自身 `node.options.canonicalize_hostname`（Tier-2）显式开启时启用两轮规范化（Tier-3/Tier-4 裁剪）；MCP 下同时物理阻断外发规范化 DNS 与裸主机隐式升级为 `openssh_virtual`。
- 若需彻底禁用 Tier-4 读取，可在全局或任意命令传入 `-F none`（或 `--ssh-config none`）。
