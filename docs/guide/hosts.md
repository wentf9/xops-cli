# 主机资产、复用模板与配置同步

XOps v2 将 SSH 资产建模为不可变强类型资产图（**Host / Identity / Profile / Node** + 可选 `default_identity`），持久化在 `~/.xops/config.yaml`（`version: 2`），并通过乐观并发 CAS（`--expected-revision`）、旁路文件锁（`config.yaml.lock`）与 Tarjan 跳板 DAG 校验保障一致性。

## 1. 资产图模型与二态节点来源

| 实体 | 职责 | 关键字段 |
| --- | --- | --- |
| **Host** | 网络端点与标签 | `address`、`port`（默认 `22`）、`aliases`（支持多别名）、`tags`、`sync_source`、`description` |
| **Identity** | 登录用户与认证方式（封闭和类型） | `user`、`auth`（`agent` / `password`（`password_ref` 可选，省略时连接期惰性交互提示）/ `private_key` / `keyboard_interactive` / `composite`）、`tags`、`sync_source`、`description` |
| **Profile** | 命名复用模板（禁嵌套，物理无环） | `identity`、`proxy`、`execution`、`options`（禁 `hostname`/`port`/`user`/`proxy`）、`privilege` + `privilege_password_ref`、`tags`、`description` |
| **Node** | 绑定单个 Host 的连接目标（可选 `identity`，支持挂载最多 8 个有序去重 `profiles`） | `host`、`identity`（可省略，按 `Node > Profiles > default_identity` 静态解析）、`profiles`、`aliases`、`tags`、`proxy`、`execution`、`privilege` + `privilege_password_ref`、`options`、`origin`、`sync_source`、`description` |

解耦三实体并引入命名 **Profile** 与 `inventory.default_identity` 后，同一台服务器地址（Host）可同时关联多个角色账号，多台同环境节点则可直接复用同一组跳板、认证、提权与 OpenSSH 选项模板，大幅降低重复编写成本。

### 二态节点来源（`NodeOrigin`）与 3 级统一目标解析

XOps v2 在 ADR-021 中彻底移除了运行期 `~/.ssh/config` 动态虚拟节点解析与 `-F`/`--ssh-config`，`NodeOrigin` 收敛为清晰二态：

1. `managed`：持久化在 `~/.xops/config.yaml` 中的标准托管节点（包括经 `xops config import --format openssh` 离线导入/同步的节点）。
2. `ad_hoc`：命令行临时输入的 `[user@]host[:port]` 目标（未命中任何已保存托管节点）。

> **3 级统一目标与 DNS 解析层**：全仓目标与域名寻址统一收敛至固定 3 级优先级：**`本地托管资产（Managed：Node > Profiles[0..k-1] > DefaultIdentity > Global） > CLI 末跳临时规则（AdHocRule：顶层只读 adhoc_rules CIDR/域名后缀 -> Profile） > 统一 DNS（Custom DNS UDP/TCP/DoT/DoH 与分流路由 -> System DNS）`**。
> - 除直接按节点 ID 或节点别名连接外，使用 `user@host:port`（含 `-l` / `-p`、IPv6/DNS 规范形式或 `Host` ID/别名）连接时，解析器会自动按精确端点 `(host, port)` 与用户匹配已保存的托管节点；若端口或用户不匹配则不复用既有凭据（守 `INV-E2`）；多节点同时命中时失败关闭并列出候选节点 ID。
> - 批量选择器（`exec`/`scp`/`playbook`/`hosts probe`/MCP）统一求值 **`Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags`**，且 `--exclude-nodes`/`--exclude-tags`（含 `user@host` 排除规则，按 `EffectiveNodeIdentity` 计算）零 DNS 恒最高优先级生效；资产管理命令（`get`/`update-host`/`update-node`/`rename-node`/`delete-node`/`delete-host`/`add-node --host`）均支持别名寻址。
> - 拨号期始终经统一 `DNSResolverPort` 执行多 IP/双栈容错与 `dns.search_domains` 展开（计划期严禁对常规直连/代理目标冻结单 IP，`xops hosts resolve` 仅做只读诊断探针）。

## 2. 查询、解析与诊断资产

命令主名为 `xops hosts`（别名 `host`、`inventory`）：

```bash
# 列出节点（默认）、主机、身份、复用模板或全量快照
xops hosts list
xops hosts list --tag web
xops hosts list --kind hosts
xops hosts list --kind identities
xops hosts list --kind profiles
xops hosts list --kind all --json

# 查看单个资产详情与当前 CAS revision
xops hosts get web-01
xops hosts get --kind host h-web1 --json
xops hosts get --kind identity id-deploy
xops hosts get --kind profile prod-bastion

# 解析目标生效连接计划与 3 级溯源轨迹（默认启用只读 DNS 地址探针；传 --no-dns 离线纯配置解析；传 --dns-server 临时覆写 DNS；支持 8 项 OpenSSH 长别名）
xops hosts resolve web-01
xops hosts resolve --no-dns web-01
xops hosts resolve --dns-server tls://1.1.1.1:853#cloudflare-dns.com web-short
xops hosts resolve --proxy-jump bastion --port 2222 deploy@192.0.2.10 --json

# 主动探测远端 Shell / 解释器与可选提权工具（默认严格只读；支持 8 项 OpenSSH 长别名；--save 对受管节点 CAS 写回元数据，严格守 Profile 提权成对原子语义，不静默切断模板提权密码引用）
xops hosts probe web-01
xops hosts probe --tags web --exclude-nodes web-maint-01 --privilege --save --concurrency 5 --json

# 使用 Tarjan 强连通算法校验跳板机 DAG（检出环路与最大跳板深度，覆盖孤立 Profile.Proxy）
xops hosts validate-dag

# 检索引用了指定凭据或存储的全部 6 处资产位置（含 Profile.PrivilegePasswordRef）
xops hosts check-secret-refs --ref offline/web-pass
xops hosts check-secret-refs --store offline
```

## 3. 复用模板（`profiles`）、默认身份与低摩擦建档（`quick-add`）

推荐先定义默认身份与按环境/角色拆分的复用模板，再用 `quick-add` 一行建档新主机：

```bash
# 1. 创建常用认证身份并设为默认兜底身份（可随时用 --clear 清除）
xops hosts create-identity --id id-deploy --user deploy --auth-kind private_key --key-path ~/.ssh/id_ed25519
xops hosts set-default-identity id-deploy
# 如需取消默认身份：xops hosts set-default-identity --clear

# 2. 管理命名复用模板（profiles 支持 list | get | add|create | update | delete）
xops hosts profiles add --id prod-bastion \
  --jump bastion \
  --dialect posix --interpreter bash --login disabled \
  --privilege sudo --priv-password-ref offline/prod-sudo \
  --tag prod --desc "Production bastion profile"

xops hosts profiles list
xops hosts profiles get prod-bastion --json

# 更新模板采用按字段显式合并，未传入的字段（含 options 与 priv-password-ref）100% 无损保留
xops hosts profiles update --id prod-bastion --tag prod,managed --gc-old-secrets
xops hosts profiles delete --delete-unused-secrets --require-unreferenced prod-bastion

# 3. 低摩擦一行建档（自动派生 Host 与 Node；省略 --identity 时按 --profile 或 default_identity 继承；可选 --verify 首连验证后再落盘）
xops hosts quick-add --id web-01 --profile prod-bastion --tag web 192.0.2.10
xops hosts quick-add --profile prod-bastion --verify deploy@192.0.2.11:2222
```

### 多模板组合与提权原子规则

当节点声明 `profiles: [p1, p2]`（最多 8 个有序去重，左侧优先级高于右侧）时，组合规则严格确定：

- **Identity**：`Node > p1 > p2 > ... > inventory.default_identity`（静态校验必解出有效身份）。
- **Proxy**：`ComposeProxyRoute(Node.Proxy, p1.Proxy, p2.Proxy, ...)`（`disabled` 全屏蔽、`jump_disabled` 仅清除跳板）。
- **Options**：`FoldOptionLayers(Node.Options, p1.Options, p2.Options, ...)`。
- **Execution**：`Node > p1 > p2 > ...` 首个声明者进入 7 级执行继承链（`CLI > Playbook step > Playbook settings > Node > Profiles > Global > server`）。
- **Privilege + PrivilegePasswordRef（成对原子选取）**：在 `[Node, p1, p2, ...]` 中选取首个声明 `privilege` 的层并同时采用该层的 `(privilege, privilege_password_ref)`，绝不跨层拼接密码引用。
- **Tags**：`Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags`。

### 顶层只读 `adhoc_rules`（临时主机自动路由）

如需对未入库的网段或内网域名实现类似 OpenSSH `Host 10.20.*` 的即插即用体验，可在 `~/.xops/config.yaml` 顶层配置只读 `adhoc_rules`（详见 [配置 Schema v2 参考](../reference/config)）：

- 仅在显式 CLI 末跳 `ad_hoc` 且未传 `-o HostName` 时生效；**所有托管节点与中间跳 100% 免疫，MCP 沙箱物理恒禁用**。
- CIDR 仅匹配字面 IP（严格 IPv4/IPv6 地址族隔离，最长前缀优先），域名仅匹配标签边界后缀（零隐式 DNS 反查，最长后缀优先）。
- 命中带 Vault 认证或提权密码的 Profile 时受 `INV-E2` 保护：任何 `-o HostName`/`-l`/`-p`/`--dns-server` 覆写会立即剥离凭据；且当该 Profile 未设 `identity` 时绝不回落 `default_identity`。
- 在命中 `adhoc_rules` 的 CLI 目标上使用 `xops ssh --remember` 时，会自动优先记录 `profiles: [<matched>]` 以保真复现身份与代理策略。

## 4. 完整声明式 CRUD 与乐观锁 CAS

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

# 创建与更新 Node（--identity 在可从 --profile/--profiles 或 default_identity 继承时可省略）
xops hosts create-node --id web-01 --host h-web1 --profile prod-bastion --profile base-corp \
  --alias prod-web --tag web \
  --dialect posix --interpreter bash --login disabled \
  --privilege auto --priv-password-ref offline/web01-sudo

# 一步创建三实体并在实测 SSH 首连验证通过后再原子 CAS 入库（add-node 为 create-node 别名）
xops hosts add-node --id edge-01 --address 192.0.2.50:22 --user deploy --auth-kind agent --tag edge --verify

# 或在日常 ssh / scp / sftp 首次建连成功时直接记忆建档（仅显式 CLI 可用，零明文密码，省略 --alias 时自动生成与 IP/端口解耦的 node-<8hex>）
xops ssh --remember --alias edge-02 deploy@192.0.2.51

# 原子重命名节点并级联重写全部下游 Node.Proxy、Profile.Proxy（保留 user@ 与 :port）与 OriginAdHoc.ParentNode
xops hosts rename-node bastion gw-01 --keep-alias --cascade-refs=true

# 修改 Host IP/端口时默认不静默改名并返回过期 NodeID 提醒；传 --sync-node-ids 单次 CAS 同步派生 NodeID 与下游跳板
xops hosts update-host --id 10.0.0.1-10039 --address 10.0.0.2:20022 --sync-node-ids

xops hosts update-node --id web-01 --host h-web1 --identity id-key --profiles prod-bastion,base-corp \
  --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --cascade-refs --gc-old-secrets

# 删除资产（自动执行引用完整性检查；若仍被 Node / Profile / DefaultIdentity / AdHocRule 引用将拒绝删除）
xops hosts delete-node web-01 --delete-unused-secrets
xops hosts delete-identity id-key --require-unreferenced
xops hosts delete-host h-web1
```

> **提示**：创建密码身份或加密私钥口令身份时，更推荐使用交互式 [`xops creds enroll-password`](./credentials) 与 [`xops creds enroll-key`](./credentials)，可在单次 Saga 事务内安全采集口令、写入凭据库、自动绑定指纹并更新资产图。

## 5. 离线配置导入与声明式幂等同步（`xops config import`）

XOps v2 通过 `ports.FormatImporter` 与 `ports.FileFormatImporter` 扩展接口支持外部清单离线导入与幂等同步（100% 零 v1 兼容代码；如需从旧版 `xops_config.yaml` 升级请使用独立工具 [`xops-migrate`](./migration)），内置 **`openssh`** 与 **`csv`** 两种格式：

```bash
# 列出可用格式
xops config formats

# OpenSSH 离线递归导入与幂等同步：展开 Include 文件、先预览差异再正式同步
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --plan
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync

# 同步并两阶段安全裁剪源中已移除的同源托管资产（保护携带 Vault 凭据的实体与人工资产）
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --prune --plan
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --prune

# 显式指定规范同步作用域键与软链策略（默认 --symlink-policy reject 拒绝软链）
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync \
  --sync-source corp-ssh-config --symlink-policy follow_operator_source

# 从 stdin 导入或执行 dry-run（--stdin 与 --file 互斥，--follow-includes 仅支持本地 --file）
cat ./hosts.csv | xops config import --format csv --stdin --dry-run --json
```

### OpenSSH 离线导入与同步规则（`--format openssh`）

- **离线解析与递归 Include**：默认流式解析单文件；CLI 下传入 `--file <path> --follow-includes` 时离线展开 `Include`（支持 glob、环路/深度/大小防护与跨文件诊断聚合，遇旧版 `Canonicalize*`/`Match canonical`/`Match exec` 发射非致命告警；`--follow-includes` 仅 CLI 本地文件可用，MCP 物理禁止）。
- **请求级软链策略（`--symlink-policy`）**：默认最严 `reject`（拒绝根文件或子 Include 软链）；仅在明确信任操作员源文件时传入 `follow_operator_source`。
- **幂等 `--sync` 与两阶段 `--prune` 保护**：
  - 导入实体全部生成标准 `managed` 节点，并记录纯元数据 `sync_source`（`format`/`source_key`/`external_id`/`origin_file`）；同一 `Host` 在子 Include 文件间移动时保持 `source_key` 恒定、稳定更新无重复；裸 IP 重映射 `ssh-<8hex>` 节点即使重命名后仍以 `(format, source_key, external_id)` 稳定对账。
  - `--sync` 仅更新同源托管资产，**无条件保留用户手工维护的 `tags`/`aliases`/`profiles`/`execution`/`privilege`/`privilege_password_ref`/`description` 及手工改绑的 `identity`**；人工节点及被人工节点共享引用的同源 `Host`/`Identity` 均标 `Conflict` 防串改。
  - `--prune`（必须搭配 `--sync`）执行两阶段裁剪：先裁 `Nodes`（检查跳板与在途登记保护），再在剪后图上裁 `Hosts`/`Identities`（保护 `Profiles`/`default_identity`）；**任何携带 Vault `SecretRef` 的实体在裁剪时必标 `Conflict`（`entity_has_vault_secrets`）绝不误删**；空源导入恒 fail-closed，绝不清空存量资产。

### CSV 导入与同步规则（`--format csv`）

- 支持 **无表头 4 列紧凑格式**：`alias,address,port,user`（默认生成 `agent` 认证身份）。
- 支持 **带表头格式**（列名大小写无关，支持 `#` 注释行与 `;` 分隔多值字段）：
  - 必填列：`name`/`alias`/`id`/`node`/`node_id`、`host`/`address`/`hostname`、`user`/`username`
  - 可选列：`port`（默认 `22`）、`key_path`/`key_paths`/`identity_file`、`cert_path`/`cert_paths`/`certificate_file`、`proxy_jump`/`jump`、`aliases`、`tags`、`description`/`desc`
- 同样支持 `--sync [--prune]` 与 `--sync-source`（CSV 同步默认采用 `sync_native_metadata` 策略更新原生 `tags`/`aliases`/`description` 列）。
- **零明文铁律**：若 CSV 表头包含 `password`、`passwd`、`pass`、`passphrase`、`secret`、`token`、`private_key`、`key_content`、`totp_secret`、`sudo_password`、`privilege_password` 中的任意一列，导入器将**立即失败关闭**并拒绝导入。

```csv
name,address,port,user,key_path,proxy_jump,tags,description
bastion,bastion.example.com,22,deploy,~/.ssh/id_ed25519,,infra,Jump bastion
web-01,192.0.2.10,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 1
web-02,192.0.2.11,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 2
```

## 6. 原生 4 槽 52 项 OpenSSH 选项优先级模型

当执行 `ssh`、`exec`、`scp`、`sftp`、`tunnel`、`mux` 或 `hosts resolve` 时，XOps v2 使用唯一纯函数求解器按原生 **4 槽**优先级折叠全部 **52 项** OpenSSH 选项（FirstWins 幺半群，含 4 态 `ForwardAgent`；完整键名与语义见 [配置 Schema v2 参考](../reference/config)）：

```text
Slot 1: CLI 命令行参数（-p/--port, -l/--user, -i/--identity/--identity-file, -J/--jump/--proxy-jump, -o/--option, -c/--cipher, -4/--ipv4, -6/--ipv6, -S/--control-path/--socket, -M, -A, -a, -g, -n, -e, -s, -W）
   > Slot 2: 托管节点自身 options（inventory.nodes.<id>.options；ad_hoc 目标恒为空）
      > Slot 3: 复用模板 options（托管节点为 Fold(Node.Profiles.Options)；CLI 末跳 ad_hoc 命中 adhoc_rules 时为 MatchedRule.Profile.Options；MCP 下恒为空）
         > Slot 4: XOps 全局选项（config.yaml 顶层 options）
            > 内置安全默认层（ControlMaster=no, StrictHostKeyChecking=ask, ForwardAgent=no, PermitLocalCommand=no）
```

- 短主机名补全与内网分流不再依赖 OpenSSH `Canonicalize*` 两轮重写，而是统一在 `config.yaml` 顶层 **`dns:`**（`servers` / `routes` / `search_domains`）或运行期 `--dns-server` / `XOPS_DNS_SERVERS` 中配置。
- 原生运行期不读取 `~/.ssh/config`（已移除 `-F`/`--ssh-config`）；如需同步既有 `~/.ssh/config`，请使用上文 `xops config import --format openssh --file ~/.ssh/config --follow-includes --sync` 离线工作流。
