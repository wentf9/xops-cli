# 主机资产、复用模板与配置同步

XOps 将 SSH 资产划分为四类实体（**Host、Identity、Profile、Node**）和可选的 `default_identity`，统一保存在 `~/.xops/config.yaml`（`version: 2`）中。配置写入通过乐观并发检查（`--expected-revision`）、旁路文件锁（`config.yaml.lock`）和跳板环路校验保证一致性。

## 1. 资产模型与目标解析

| 实体 | 职责 | 关键字段 |
| --- | --- | --- |
| **Host** | 网络地址、端口与标签 | `address`、`port`（默认 `22`）、`aliases`（多别名列表）、`tags`、`sync_source`、`description` |
| **Identity** | 登录用户与认证方式 | `user`、`auth`（`agent` / `password` / `private_key` / `keyboard_interactive` / `composite`；`password` 可省略 `password_ref`，在连接时交互输入）、`tags`、`sync_source`、`description` |
| **Profile** | 命名复用模板（不可嵌套，不会成环） | `identity`、`proxy`、`execution`、`options`（不含 `hostname`/`port`/`user`/`proxy`）、`privilege` + `privilege_password_ref`、`tags`、`description` |
| **Node** | 绑定单个 Host 的可连接节点（最多挂载 8 个有序去重 `profiles`） | `host`、`identity`（可选，按 `Node > Profiles > default_identity` 解析）、`profiles`、`aliases`、`tags`、`proxy`、`execution`、`privilege` + `privilege_password_ref`、`options`、`origin`、`sync_source`、`description` |

同一台主机（Host）可以绑定多个不同账号的 Node，而跳板链、认证身份、提权方式和 OpenSSH 选项可以抽成 **Profile** 供多台节点共用。

### 节点来源与 3 级目标解析

XOps 运行期不隐式读取 `~/.ssh/config`（已移除 `-F`/`--ssh-config`），目标来源分为两种：

1. **托管节点（`managed`）**：保存在 `~/.xops/config.yaml` 中的节点，包括通过 `xops config import` 离线导入或同步的节点。
2. **临时目标（`ad_hoc`）**：命令行直接输入的 `[user@]host[:port]`，未匹配到任何已保存节点。

连接任意目标时，解析按 **3 级优先级**依次查找：

```text
1. 本地托管资产（Node > Profiles[0..k-1] > default_identity > 全局配置）
   > 2. CLI 末跳临时路由规则（顶层只读 adhoc_rules：按 CIDR / 域名后缀匹配 Profile）
      > 3. 统一 DNS 解析（自定义 DNS UDP/TCP/DoT/DoH 与分流路由 -> 系统 DNS）
```

- **自动匹配已保存节点**：除节点 ID 或别名外，传入 `user@host:port`（含 `-l`/`-p`、IPv6 或 Host 别名）也会按精确 `(host, port)` 和用户匹配唯一的已保存托管节点。端口或用户不一致时不会错用既有凭据；命中多个节点时列出候选 ID 并拒绝连接。
- **标签合并与排除优先**：批量命令（`exec`、`scp`、`playbook`、`hosts probe`、MCP）会自动合并节点自身、挂载的 Profiles 与底层 Host 的标签。`--exclude-nodes`（支持 `user@host` 形式）与 `--exclude-tags` 拥有最高排除优先级且不触发 DNS 查询。
- **拨号期多 IP 容错**：实际建连时动态执行统一 DNS 查询（含 `dns.search_domains` 展开与多 IP/双栈回退）；`xops hosts resolve` 的 DNS 输出仅用于只读排障预览。

## 2. 查询、解析与诊断资产

主命令为 `xops hosts`（别名 `host`、`inventory`）：

```bash
# 列出托管节点、主机、身份、模板或全部资产
xops hosts list
xops hosts list --wide
xops hosts list --tag web
xops hosts list --kind hosts
xops hosts list --kind identities
xops hosts list --kind profiles
xops hosts list --kind all --json

# 查看单个实体详情与当前版本号（用于乐观锁更新）
xops hosts get web-01
xops hosts host get h-web1 --json
xops hosts identity get id-deploy
xops hosts profile get prod-bastion

# 解析最终连接计划与来源追踪
xops hosts resolve web-01
xops hosts resolve --no-dns web-01
xops hosts resolve --dns-server tls://1.1.1.1:853#cloudflare-dns.com web-short
xops hosts resolve --proxy-jump bastion --port 2222 deploy@192.0.2.10 --json

# 探测远端 Shell / 解释器与可选提权工具（默认只读，--save 写回节点元数据）
xops hosts probe web-01
xops hosts probe web-01 web-02 web-03
xops hosts probe --tags web --exclude-nodes web-maint-01 --privilege --save --concurrency 5 --json

# 校验跳板链环路与最大跳板深度（覆盖独立 Profile 代理）
xops hosts validate-dag

# 查找引用指定凭据或存储的全部位置（身份、节点提权、Profile 提权）
xops hosts check-secret-refs --ref offline/web-pass
xops hosts check-secret-refs --store offline
```

- `hosts list` 默认输出对齐表格，`--wide` 展开更多列；资产为空时在交互终端显示引导提示，在管道或 `--json` 下保持干净输出。`--json` 会保留原始 `host`/`identity` ID，同时附带解析后的 `endpoint`/`user`/`auth_kind` 及生效的 `execution`/`privilege`/`tags`。
- `hosts resolve` 默认执行只读 DNS 探测，加 `--no-dns` 可纯离线解析，并支持 `--dns-server` 及 OpenSSH 长别名（如 `--proxy-jump`、`--port`）。

## 3. 复用模板（`profile`）、默认身份与快捷添加（`hosts add`）

可以先定义默认身份与按环境拆分的复用模板，再用 `hosts add` 添加主机（支持 `<name> [user@]host[:port]` 两参简写）：

```bash
# 1. 创建认证身份并设为默认兜底身份（取消：xops hosts default-identity --clear）
xops hosts identity add --id id-deploy --user deploy --auth-kind private_key --key-path ~/.ssh/id_ed25519
xops hosts default-identity id-deploy

# 2. 管理复用模板（profile|profiles：list | get | add|create | update | delete | attach | detach）
# 注：add/update 的 --tag 是附加给挂载节点的继承标签，不会按标签自动匹配已有节点
xops hosts profile add --id prod-bastion \
  --jump bastion \
  --dialect posix --interpreter bash --login disabled \
  --privilege sudo --priv-password-ref offline/prod-sudo \
  --tag prod --desc "Production bastion profile"

xops hosts profile list
xops hosts profile get prod-bastion --json

# 局部更新模板（未传入的字段如 options 和 priv-password-ref 保持不变）
xops hosts profile update prod-bastion --tag prod,managed --gc-old-secrets
xops hosts profile attach prod-bastion --tag prod --clear-identity --dry-run
xops hosts profile detach prod-bastion --nodes web-01,web-02
xops hosts profile delete --delete-unused-secrets --require-unreferenced prod-bastion

# 3. 快捷添加节点（自动派生 Host 与 Node；--verify 先测连通再落盘）
xops hosts add web-01 192.0.2.10 --profile prod-bastion --tag web
xops hosts add web-02 192.0.2.12 --user deploy --tag web
xops hosts add web-03 root@192.0.2.13 --auth-kind password            # 交互 TTY 直录 Vault，非 TTY/--json 回落 password_prompt
xops hosts add --profile prod-bastion --verify deploy@192.0.2.11:2222
```

使用 `hosts add` 时，若省略 `--identity`，会自动继承 `--profile` 或 `default_identity`。

### 批量挂载与解绑模板（`hosts profile attach|detach`）

`hosts profile add|update` 的 `--tag` 仅定义附加给挂载节点的**继承标签**，不会按标签自动匹配已有节点。如需为现有节点批量绑定或解绑模板，请使用 `attach` / `detach`（或在 TUI 主机视图按大写 **`P`**）：

```bash
# 按生效标签（OR 匹配）或节点 ID/别名批量挂载模板，并可选先 --dry-run 预览
xops hosts profile attach prod-bastion --tag prod,web --clear-identity --dry-run
xops hosts profile attach prod-bastion --nodes web-01,web-02 --expected-revision <rev>

# 批量解绑模板（校验解绑后节点仍具备有效身份且代理 DAG 无环）
xops hosts profile detach prod-bastion --nodes web-01,web-02
```

- `--clear-identity`（仅 `attach` 支持）：清除节点原有的直接身份引用以改继承模板身份；变为孤儿的**无密身份**会被自动裁剪，**持有 Vault 密文的孤儿身份**会被保留并打印告警。
- **身份遮蔽告警**：若目标节点仍保留直接身份而目标模板也定义了 `identity`，`attach`（含 `--dry-run`）会告警列出被遮蔽的节点 ID（JSON `shadowed_nodes`）。
- 同样校验单节点模板上限（8 个）、`ValidateProxyDAG` 与 `--expected-revision`。

### 多模板继承与提权配对规则

当节点挂载多个模板 `profiles: [p1, p2]`（最多 8 个有序去重，**左侧优先于右侧**）时，各字段按以下规则合并：

| 字段 | 合并优先级与说明 |
| --- | --- |
| **Identity** | `Node > p1 > p2 > ... > inventory.default_identity` |
| **Proxy（跳板/代理）** | 按 `Node > p1 > p2 > ...` 合并；`disabled` 清除全部代理，`jump_disabled` 仅清除跳板 |
| **OpenSSH 选项** | 按 `Node > p1 > p2 > ... > 全局 options > 内置默认` 逐项取首个设置值 |
| **Execution（Shell/解释器）** | `Node > p1 > p2 > ...` 首个声明者进入 7 级执行链（`CLI > Playbook step > Playbook settings > Node > Profiles > Global > server`） |
| **Privilege + 提权密码引用** | **成对选取**：从 `[Node, p1, p2, ...]` 中取首个声明 `privilege` 的层，同时沿用该层的 `privilege_password_ref`，不跨层混用密码 |
| **Tags** | 合并 Node、所有挂载 Profiles 与 Host 的标签并去重 |

### 顶层只读 `adhoc_rules`（临时主机自动路由）

如需对未入库的内网网段或域名实现类似 OpenSSH `Host 10.20.*` 的自动跳板或选项路由，可在 `~/.xops/config.yaml` 顶层配置 `adhoc_rules`（详见 [配置参考](../reference/config)）：

- 仅对 CLI 末跳临时目标且未指定 `-o HostName` 时生效；**所有托管节点与中间跳不受影响，MCP 模式物理禁用 `adhoc_rules`**。
- CIDR 仅匹配字面 IP（IPv4/IPv6 严格隔离，最长前缀优先）；域名仅匹配完整标签后缀（不触发反向 DNS 查询，最长后缀优先）。
- 安全边界：若命中的 Profile 带有 Vault 凭据引用或 `privilege_password_ref`，命令行覆盖 `-o HostName`/`-l`/`-p`/`--dns-server` 时会自动剥离这些凭据，防止误发至其他目标；若 Profile 未设置 `identity`，不会隐式回落到 `default_identity`。
- 对命中 `adhoc_rules` 的目标使用 `xops ssh --remember` 时，会自动记录 `profiles: [<matched>]` 以保留其路由与认证配置。

## 4. 层级化资产 CRUD、局部更新与乐观锁

`xops hosts` 提供 4 组正交资源子命令：`node|nodes`、`host|hosts`、`identity|identities`、`profile|profiles`，均支持 `list|get|add|update|[rename]|delete`。所有 `update` 命令均执行**局部更新**（可传位置 `<id|alias>` 或 `--id`，仅修改传入字段，其余字段保持不变），并支持 `--expected-revision <rev>` 防止并发覆盖（版本不一致时返回 `revision_conflict`）。

### 创建与局部更新

```bash
# Host（--alias / --aliases 支持逗号分隔多别名）
xops hosts host add --id h-web1 --address 192.0.2.10:22 --aliases web1-ep,web1-vip --tag prod,web --desc "Primary web"
xops hosts host update h-web1 --address 192.0.2.11:22 --expected-revision <rev>

# Identity（--auth-kind：agent | password | private_key，默认 agent）
xops hosts identity add --id id-agent --user deploy --auth-kind agent
xops hosts identity add --id id-key --user deploy --auth-kind private_key \
  --key-path ~/.ssh/id_ed25519 --cert-path ~/.ssh/id_ed25519-cert.pub
xops hosts identity add --id id-pass --user app --auth-kind password --password-ref offline/app-login
xops hosts identity add --id id-pass-live --user app --auth-kind password --store offline   # 交互掩码直录 Vault（也可用 --enroll）
xops hosts identity add --id id-pass-prompt --user app --auth-kind password --prompt-only   # 仅每次连接手动输入

# 带口令私钥：--passphrase-ref 与 --key-fingerprint 须成对提供（推荐用 xops creds enroll-key）
xops hosts identity update id-key --passphrase-ref offline/key-pass --key-fingerprint SHA256:... --gc-old-secrets

# Node（可从 --profile 或 default_identity 继承时可省略 --identity）
xops hosts node add --id web-01 --host h-web1 --profile prod-bastion --profile base-corp \
  --alias prod-web --tag web \
  --dialect posix --interpreter bash --login disabled \
  --privilege auto --priv-password-ref offline/web01-sudo

xops hosts node update web-01 --identity id-key --profiles prod-bastion,base-corp \
  --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --gc-old-secrets

# 内联创建/更新三实体（--verify 先测 SSH 连通；内联改地址自动清理原独占孤儿）
xops hosts node add --id edge-01 --address 192.0.2.50:22 --user deploy --auth-kind agent --tag edge --verify
xops hosts node update edge-01 --address 192.0.2.55:22 --user deploy --auth-kind agent --gc-old-secrets
```

- **密码身份统一体验（`hosts identity add|update`、`hosts add`、`hosts node add|update` 内联模式）**：
  - 当 `--auth-kind password` 且未传 `--password-ref` 与 `--prompt-only` 时：在交互 TTY（非 `--json`）或显式传入 `--enroll` / `--store <store>` 时直接走掩码录密原子写入 Vault 并更新资产图（`hosts add` / `hosts node add` 支持与 `--verify` 协同）；非交互或 `--json` 且未传 `--enroll` / `--store` 时向后兼容创建 `password_prompt`（非 JSON 模式下在 stderr 打印提示）。
  - `--password-ref`、`--prompt-only` 与 `--store`/`--enroll` 互斥；`--prompt-only`、`--enroll` 与 `--store` 仅适用于 `--auth-kind password`。
  - `hosts node update` 交互录密暂不支持与 `--new-id`、`--sync-id` 或 `--cascade-refs` 同用；`hosts identity update` 交互录密不支持与 `--sync-node-ids` 同用。
- 使用 `--address` 内联更新节点时，若原独占 Host 或 Identity 变为孤儿会自动级联清理，并可搭配 `--gc-old-secrets` 回收未引用凭据。

### 自动记忆、重命名与删除清理

```bash
# 在 ssh / exec / scp / sftp / tunnel 交互认证成功后记忆节点与凭据
xops ssh --remember --alias edge-02 deploy@192.0.2.51

# 原子重命名节点并级联更新下游跳板引用（保留 user@ 与 :port）
xops hosts node rename bastion gw-01 --keep-alias --cascade-refs=true

# 更新 Host IP/端口并同步派生节点 ID 与下游跳板引用
xops hosts host update 10.0.0.1-10039 --address 10.0.0.2:20022 --sync-node-ids

# 删除资产（自动清理独占孤儿并校验引用完整性）
xops hosts node delete web-01 --delete-unused-secrets
xops hosts identity delete id-key --require-unreferenced
xops hosts host delete h-web1

# 清理历史残留的无引用孤儿 Host/Identity/Profile（保护 adhoc_rules 引用的模板）
xops doctor --fix --dry-run --class orphan_prune
xops doctor --fix --yes --class orphan_prune
```

- **交互记忆控制**：`vault.remember_prompted` 在 CLI 交互模式下默认为 `ask`，可在 `ssh`/`exec`/`scp`/`sftp`/`tunnel` 中通过 `--remember [--alias <name>]` 强制保存或 `--no-remember` 禁用本次保存；MCP、`strict_agent` 与 `BatchMode` 下恒禁用。
- **修改 Host 地址**：`hosts host update` 修改 IP/端口时默认不静默改名并返回提示；加 `--sync-node-ids` 可原子同步派生节点 ID 与下游跳板引用。
- **删除保护**：若资产仍被其他 Node、Profile、`default_identity` 或 `adhoc_rules` 引用，删除操作会拒绝执行。

> **提示**：录入密码身份或加密私钥口令时，推荐使用交互式 [`xops creds enroll-password`](./credentials) 与 [`xops creds enroll-key`](./credentials)，可在单次操作中采集口令、写入凭据库、自动绑定密钥指纹并更新资产。

## 5. 离线配置导入与幂等同步（`xops config import`）

XOps 内置 **`openssh`**、**`csv`** 与 **`xlsx`** 三种离线导入与幂等同步格式（`.xlsx` 纯标准库零依赖解析，拒绝旧版 `.xls` OLE2 文件；从旧版 `xops_config.yaml` 升级请使用独立的 [`xops-migrate`](./migration)）：

```bash
# 查看可用格式与 CSV / XLSX / OpenSSH 列规范
xops config formats
xops config schema --format csv
xops config schema --format xlsx --json

# OpenSSH 离线递归导入与幂等同步（先 --plan 预览，确认后再落盘）
xops config import ~/.ssh/config --follow-includes --sync --plan
xops config import ~/.ssh/config --follow-includes --sync

# 同步并裁剪源文件中已移除的同源托管资产（保护带 Vault 凭据的实体与人工资产）
xops config import ~/.ssh/config --follow-includes --sync --prune --plan
xops config import ~/.ssh/config --follow-includes --sync --prune

# 显式指定格式、同步作用域键与软链策略（默认 --symlink-policy reject）
xops config import --format openssh ~/.ssh/config --follow-includes --sync \
  --sync-source corp-ssh-config --symlink-policy follow_operator_source

# 从 CSV / XLSX 导入（省略 --format 时自动识别）
xops config import ./hosts.csv --plan
xops config import ./inventory.xlsx --sheet Servers --profile prod-pw --ignore-unknown-columns --plan
xops config import ./hosts.csv --column-map "机器IP=host" --default-user deploy --auth-kind password_prompt
cat ./hosts.csv | xops config import --format csv --stdin --dry-run --json

# 本地 CLI 批量将表格密码列加密录入凭据库（默认无此标志仍严格拒绝明文密码列）
xops config import ./hosts.xlsx --enroll-passwords --store offline --plan
xops config import ./hosts.xlsx --enroll-passwords --store offline --sync
```

`--stdin` 与文件路径互斥；`--follow-includes` 仅支持本地文件。

### OpenSSH 导入与同步规则（`--format openssh`）

- **离线解析与递归 `Include`**：默认只解析单文件。CLI 下传入本地文件（位置参数 `<file>` 或 `--file <path>`）并加 `--follow-includes` 时，会离线展开 `Include`（支持 glob 通配符，并内置环路、深度与体积限制）。遇到旧版 `Canonicalize*`、`Match canonical` 或 `Match exec` 时仅输出告警不中断。`--follow-includes` 在 MCP 中禁用。
- **软链策略（`--symlink-policy`）**：默认为 `reject`（拒绝根文件或子 `Include` 软链）；仅在明确信任本地符号链接源时传入 `follow_operator_source`。
- **幂等 `--sync` 与两阶段 `--prune` 保护**：
  - 导入实体生成标准 `managed` 节点并记录 `sync_source` 元数据；同一 `Host` 在多个 `Include` 文件间移动时仍能稳定更新，不产生重复节点。
  - `--sync` 仅更新同源导入的托管资产，**完整保留手工维护的 `tags`、`aliases`、`profiles`、`execution`、`privilege`、`privilege_password_ref`、`description` 与手工改绑的 `identity`**；手工资产或被手工节点共享引用的实体会标记冲突防止误改。
  - `--prune`（须配合 `--sync`）分两阶段先裁剪节点，再裁剪无引用主机与身份。**凡绑定了 Vault 凭据引用的实体都会标记 `entity_has_vault_secrets` 冲突，绝不静默删除**；空源文件直接报错，防止误清空资产库。

### CSV 与 XLSX 导入、同步及批量录密规则（`--format csv|xlsx`）

- **编码、表头与格式容错**：
  - **CSV**：自动识别并转码 `UTF-8`、`UTF-8-BOM`、`UTF-16` 与 `GB18030`（GBK）；自动跳过 `#` 注释行、空行与前置标题/说明行。
  - **XLSX**：纯标准库解析 `.xlsx`（明确拒绝 `.xls` OLE2 文件），支持 `--sheet <名称|从1开始的序号>`（默认读第 1 张表；存在多张非空表时发出告警）。单包限制：`max_zip_entries: 256`、`max_entry_bytes: 32 MiB`、`max_total_bytes: 64 MiB`、`max_rows: 10000`、`max_columns: 128`。
- **无表头紧凑 4 列格式**：`alias,host,port,user`（默认使用 `agent` 认证）。
- **带表头格式**（列名大小写无关、支持中英文别名、顺序任意；多值字段 `key_path`/`cert_path`/`aliases` 用 `;`，`tags`/`profiles` 用 `;` 或 `,`）：
  - **必填列**：`host`（英文别名：`address`/`hostname`/`addr`/`ip`/`ip_address`/`host_ip`/`endpoint`；中文别名：`地址`/`主机地址`/`ip地址`/`服务器地址`/`内网ip`/`公网ip`；支持 `host:port`）。
  - **可选列**：
    - `name`（`alias`/`id`/`node`/`node_id`/`server`；`名称`/`节点`/`节点名`/`主机名`/`别名`/`服务器名`）— 省略时按主机确定性派生节点 ID 并发出告警。
    - `user`（`username`/`login`/`login_user`/`account`；`用户`/`用户名`/`账号`/`登录用户`）— 可由 `identity`、`profiles`、`--identity`、`--profile`、`--default-user` 或 `default_identity` 提供时省略（支持单列 `host` 清单）。
    - `port`（`ssh_port`；`端口`/`端口号`，默认 `22`）
    - `auth_kind`（`auth`/`auth_type`；`认证方式`/`认证类型`）：`agent` | `password_prompt` | `private_key` | `password`（`password` 须配 `password_ref`，或在 `--enroll-passwords` 下配密码列，二者互斥）
    - `identity`（`identity_id`；`身份`/`身份id`）：复用已有身份 ID（与行内显式认证列互斥）
    - `profiles`（`profile`/`template`/`templates`；`模板`/`复用模板`）：最多 8 个模板 ID
    - `password_ref`（`secret_ref`；`密码引用`/`凭据引用`）：Vault `<store>/<item>` 引用（非明文密码）
    - `key_path`（`key_paths`/`identity_file`；`私钥`/`私钥路径`）、`cert_path`（`cert_paths`/`certificate_file`；`证书`/`证书路径`）、`proxy_jump`（`jump`/`bastion`；`跳板机`/`跳板`）、`aliases`（`附加别名`）、`tags`（`tag`；`标签`/`分组`）、`description`（`desc`/`remark`/`remarks`/`note`/`notes`/`comment`；`描述`/`备注`/`说明`）
- **导入期常用选项与模板解耦**：
  - `--sheet <名称|序号>`：选择 XLSX 工作表。
  - `--ignore-unknown-columns`：跳过未知非机密列并发出告警（高危机密列永不忽略）。
  - `--column-map <源=目标>`：可重复，将自定义表头重映射为规范列（如 `机器IP=host`）；永禁机密列绝不可作为源或目标参与映射；未传 `--enroll-passwords` 时受控密码列也不可参与映射；传 `--enroll-passwords` 时受控密码列不可映射为非密码列（仅可保持/映射为 `password`）。
  - `--profile <id,...>`（可重复，上限 8）、`--identity <id>`、`--auth-kind <agent|password_prompt|private_key>`、`--default-user <用户>`：导入行未显式覆写身份时，挂载含 `identity` 的 `--profile` 会直接继承模板身份，不再生成遮蔽性的 `ident-<node>(agent)`。
- **同步与零明文默认拦截**：
  - 同样支持 `--sync [--prune]` 与 `--sync-source`（表格同步会同步更新源表中自带的 `tags`/`aliases`/`description` 列，且源表 `profiles` 非空时也会同步更新 `profiles`）。
  - **默认禁止明文列**：未传 `--enroll-passwords` 时，表头出现受控密码列（`password`/`passwd`/`pass`、`密码`/`口令`/`登录密码`）或永禁机密列（`passphrase`/`secret`/`token`/`private_key`/`key_content`/`totp_secret`/`sudo_password`/`privilege_password`、`私钥内容`）均立即拒绝导入。
- **本地 CLI 批量录入密码（`--enroll-passwords [--store <store>]`）**：
  - **仅限 CLI `csv`/`xlsx`**：拒绝 `openssh` 与 `--follow-includes`；`--store` 必须与 `--enroll-passwords` 同用；**在 MCP 与 `--policy strict_agent` 中物理禁用**。
  - **受控范围与零明文落盘**：仅允许受控密码列，永禁机密列即使加上 `--enroll-passwords` 或 `--ignore-unknown-columns` 仍被拒绝；支持同一表格混排有密码行与无密码行；`config.yaml`、审计参数与日志中绝不含明文密码（仅记录 `<store>/<item>` 引用）。
  - **只读预览（`--plan` / `--dry-run`）**：不解锁凭据库、不写入 Vault，仅报告 `passwords_to_enroll`。
  - **幂等 `--sync` 复用与轮换**：同 `--store` 下以常量时间比对未变化密码并复用原引用（`reused_passwords`），密码变更时轮换并回收旧条目；跨 `--store` 时写入目标存储并在提交成功后回收旧条目（按 `SyncSource` 识别重命名的同步身份）。若发生 `uncertain_durability`，绝不自动删除或重试。
  - **源表清理提醒**：从本地文件实际提交且 `enrolled_passwords > 0` 后，会向 `stderr` 打印提醒，提示安全删除本地明文表格。

```csv
name,host,port,user,profiles,auth_kind,tags,description
bastion,bastion.example.com,22,deploy,,agent,infra,Jump bastion
web-01,192.0.2.10,22,,prod-pw,,prod;web,Web server 1
web-02,192.0.2.11,2222,ops,,password_prompt,prod;web,Web server 2
```

## 6. OpenSSH 56 项选项优先级模型

在 `ssh`、`exec`、`scp`、`sftp`、`tunnel`、`mux` 与 `hosts resolve` 中，全部 **56 项** OpenSSH 选项按统一的 **4 层优先级**自高向低取首个设定值（完整键名与语义见 [配置参考](../reference/config)）：

```text
1. CLI 命令行参数（-p/--port, -l/--user, -i/--identity/--identity-file, -J/--jump/--proxy-jump, -o/--option, -c/--cipher, -4/--ipv4, -6/--ipv6, -S/--control-path/--socket, -M, -A, -a, -X, -Y, -x, -g, -n, -e, -s, -W）
   > 2. 托管节点自身 options（inventory.nodes.<id>.options；临时目标为空）
      > 3. 复用模板 options（托管节点按 profiles 顺序合并；CLI 临时目标命中 adhoc_rules 时使用对应模板；MCP 下为空）
         > 4. 全局 options（config.yaml 顶层 options）
            > 内置安全默认（ControlMaster=no, StrictHostKeyChecking=ask, ForwardAgent=no, ForwardX11=no, PermitLocalCommand=no）
```

- 短主机名补全与内网域名分流请配置在 `config.yaml` 顶层 **`dns:`**（`servers` / `routes` / `search_domains`）或运行期 `--dns-server` / `XOPS_DNS_SERVERS`，不再使用 OpenSSH `Canonicalize*`。
- 运行期不读取 `~/.ssh/config`；如需保持与 `~/.ssh/config` 同步，可随时执行 `xops config import ~/.ssh/config --follow-includes --sync`。

## 相关文档

- [配置参考](../reference/config)
- [凭据路由与密钥管理](./credentials)
- [SSH、隧道与多路复用](./ssh)
- [命令执行与批量并发](./exec)
