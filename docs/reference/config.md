# 配置参考（~/.xops/config.yaml）

XOps（自 `v0.17.0` 起）采用严格校验的 **`version: 2`** YAML 配置文件，默认路径为 `~/.xops/config.yaml`（可通过环境变量 `XOPS_HOME` 覆写根目录）。首次使用前运行 `xops init` 生成配置与默认凭据库；缺失时除初始化与离线元命令外一律报 `not_configured` 拦截。

- **仅接受 `version: 2`**：缺失版本、非 2 版本、多份 YAML 文档或任何未知字段都会在加载时直接报错拒绝（`version: 2` 为配置 Schema 版本号，而非 CLI 发行版本号）。从上一版配置（`v0.12.0` – `v0.16.0` 的 `xops_config.yaml`）或更早配置（`< v0.12.0`）升级请参阅 [从旧版升级迁移](../guide/migration)。
- **零明文机密**：凭据与 MCP 令牌只能通过 `{ store, item }` 引用、受权限校验的私钥/令牌文件或环境变量提供，禁止明文密码或明文 `token` 字段。
- **标准时长格式**：所有时长字段（如 `timeout`、`approval_ttl`、`unlock_idle_ttl`、`connect_timeout`、`server_alive_interval`）均使用 Go 时长串（如 `10s`、`5m`、`1h`）。

### 顶层配置段快速导航

[`version` / `revision`](#version-与-revision) · [`vault`](#vault) · [`policy`](#policy) · [`execution`](#execution-顶层全局默认执行配置) · [`mcp`](#mcp-持久化-mcp-server-配置) · [`dns`](#dns-顶层统一自定义-dns-配置) · [`adhoc_rules`](#adhoc-rules-顶层只读临时主机自动路由规则) · [`options`](#options-全局-profile-节点-56-项-openssh-选项) · [`inventory`](#inventory-资产图关键字段)

## 1. 极简配置（约 15 行）

大多数日常场景只需十余行配置即可使用（也可运行 `xops init` 自动生成基础配置；未声明 `vault.stores` 时运行期会自动挂载 `os_keychain` 与 `offline`）。仓库入门模板见 [`config.minimal.yaml`](https://github.com/wentf9/xops-cli/blob/master/config.minimal.yaml)，完整模板见 [`config.example.yaml`](https://github.com/wentf9/xops-cli/blob/master/config.example.yaml) 及下方第 2 节：

```yaml
version: 2
vault:
  default_store: os_keychain      # 桌面优先系统钥匙串；无头/容器环境改为 offline
inventory:
  hosts:
    h-web1:
      address: 192.0.2.10
  identities:
    id-deploy:
      user: deploy
      auth:
        kind: agent
  nodes:
    web-01:
      host: h-web1
      identity: id-deploy
```

## 2. 完整配置示例

以下示例覆盖多后端 Vault、安全护栏、MCP Server、分流 DNS、`adhoc_rules`、OpenSSH 选项与完整资产图（与仓库根目录 [`config.example.yaml`](https://github.com/wentf9/xops-cli/blob/master/config.example.yaml) 对齐）：

```yaml
version: 2
revision: 1

vault:
  default_store: os_keychain
  remember_prompted: ask          # always | ask | never
  stores:
    os_keychain:
      kind: os_keychain
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: passphrase          # passphrase（默认）| key_file
      unlock_idle_ttl: 15m        # 空闲自动锁库 TTL（默认 15m；MCP 对 passphrase 进程期有效为 0，对 key_file 默认 5m；须为正时长）
      prompt_timeout: 2m          # 交互口令输入超时（默认 2m）
      unlock_timeout: 30s         # 解锁操作超时（默认 30s）
    offline_ci:
      kind: offline_aead
      path: ~/.xops/vault-ci
      unlock: key_file            # 无头密钥文件解锁（HKDF-SHA-256）
      key_file: ~/.xops/vault.key # 仅 unlock: key_file 时允许且必填
      read_only: true             # 只读保护：阻断写入与删除
      non_interactive: true
      unlock_idle_ttl: 5m
    corp_helper:
      kind: external_helper
      command: /usr/local/bin/xops-secret-helper
      args: ["--env", "prod"]
      timeout: 15s
      read_only: false

policy:
  cli_default: direct_operator    # direct_operator | strict | strict_operator | strict_agent
  mcp_default: strict_agent
  guardrail:
    approval_threshold: moderate  # safe | moderate | dangerous
    audit_log: ~/.xops/audit.jsonl
    audit_command_mode: redacted  # redacted | full | off
    approval_ttl: 5m              # 有效范围 (0, 24h]
    protected_paths:
      - "/etc/**"
      - "C:/Windows/**"
    blocked_patterns:             # OS 无关 UTF-8 Glob 命令黑名单（全配置档命中即拒绝）
      - "rm -rf /*"
      - "*mkfs.*"
      - "curl* | sh"
    node_overrides:
      "prod-*":
        approval_threshold: safe
        decision_floor: need_approval # allow | need_approval | deny
      "staging-*": moderate

# 顶层全局默认执行环境（建议保持 server + inherit 兼容跨平台，节点/Profile 按需覆盖）
execution:
  interpreter: server             # server（内置默认）| sh | bash | zsh | fish | csh | tcsh | powershell | pwsh | cmd
  login: inherit                  # inherit（server 必填）| disabled | login
  # launch_dialect: posix         # 显式指定解释器时配置: posix | fish | csh | powershell | cmd | raw

# 持久化 MCP Server 运行与 HTTP Bearer Token 鉴权配置（CLI flags > config.yaml mcp > 默认值）
mcp:
  transport: http                 # stdio | http
  listen: 127.0.0.1:8080
  # public_url: https://mcp.example.com
  enabled_tools:                  # 默认 core（6 个无头核心工具，gui 默认关闭）；可填 core | all | 单工具名
    - core
  transfer_root: ~/.xops/transfers
  artifact_root: ~/.xops/artifacts
  allow_non_loopback: false
  allowed_origins:
    - "http://127.0.0.1:8080"
  allowed_hosts:
    - "127.0.0.1:8080"
  header_timeout: 10s
  shutdown_timeout: 5s
  max_sessions: 64
  max_tracked_handles: 256
  max_auth_concurrency: 64
  max_message_bytes: 4194304
  http_chunk_size: 1048576
  prune_superseded_journals: true
  fail_on_corrupt_journal: false
  auth:
    token_ref:                    # token_ref / token_file / token_env 严格三选一互斥
      store: offline
      item: mcp-bearer-token
    # token_file: ~/.xops/mcp.token
    # token_env: XOPS_MCP_TOKEN

# 顶层统一 DNS 解析配置（优先级：--dns-server > XOPS_DNS_SERVERS > config.yaml dns > 系统 DNS）
dns:
  servers:                        # 支持 UDP（默认 :53）、tcp://、tls://（DoT，可附 #sni）、https://（DoH）
    - "10.0.0.53"
    - "tls://1.1.1.1:853#cloudflare-dns.com"
    - "https://dns.corp.internal/dns-query"
  routes:                         # 按域名后缀精准分流（最长标签后缀匹配，命中即权威失败关闭）
    - domains:
        - "corp.internal"
      servers:
        - "10.10.0.53:53"
  search_domains:                 # 仅作用于单标签主机名的拨号解析（取代旧版 canonicalize_* 选项）
    - corp.internal
  timeout: 3s                     # 单次 DNS 查询超时（范围 [100ms, 30s]，默认 3s）
  fallback_to_system: true        # 全局 servers 均未命中时是否回退系统 DNS（默认 true；分流 routes 命中时不回退）
  trust_ad: false                 # 是否采信 AD=1 标志用于 SSHFP（仅允许 tls:///https:// 或回环 IP）

# 顶层只读临时主机自动路由规则（仅 CLI 末跳临时目标生效；托管节点免疫；MCP 禁用）
adhoc_rules:
  - name: corp-vpc-net
    cidrs:
      - "10.20.0.0/16"
      - "fd00:20::/48"
    domains:
      - "prod.internal"
    profile: prod-bastion

# 顶层全局 OpenSSH 选项层（支持全部 56 项选项）
options:
  address_family: any             # any | inet | inet6
  connect_timeout: 15s            # 内置默认 15s；设 0s 关闭（YAML 中不接受 none）
  server_alive_interval: 30s
  server_alive_count_max: 3
  tcp_keep_alive: true
  strict_host_key_checking: ask   # yes | ask | accept-new | no
  hash_known_hosts: false
  verify_host_key_dns: no         # no | yes | ask
  pubkey_authentication: true
  password_authentication: true
  kbd_interactive_authentication: true
  identities_only: false
  preferred_authentications:
    - publickey
    - keyboard-interactive
    - password
  forward_agent: false            # bool (false|true) 或 string ("no"|"yes"|"$SSH_AUTH_SOCK"|"/path/to/agent.sock")
  forward_x11: false              # bool；默认关闭（CLI 可用 -X/-Y/-x 覆盖）
  forward_x11_trusted: false      # bool；默认 false（启用后提升风险至 dangerous 且不限时）
  forward_x11_timeout: 20m        # 整秒时长（默认 20m，上限 596h；设 0s 或 none 禁用）
  # xauth_location: /usr/bin/xauth # 可选：自定义本机 xauth 路径（留空自动探测）
  gateway_ports: no               # no | yes | clientspecified
  exit_on_forward_failure: false
  clear_all_forwardings: false
  stream_local_bind_unlink: false
  stream_local_bind_mask: "0177"
  request_tty: auto               # no | yes | force | auto
  escape_char: "~"
  session_type: default           # default | none | subsystem
  stdin_null: false
  fork_after_authentication: false
  set_env:
    - name: XOPS_ENV
      value: production
  control:
    master: auto                  # no | yes | auto | ask | autoask
    path: "~/.xops/mux-%C"
    persist: "10m"

inventory:
  default_identity: id-agent      # 可选：节点与 profiles 均未指定 identity 时的静态兜底身份
  known_stores:
    - offline
    - offline_ci
    - os_keychain
    - corp_helper
  profiles:                       # 命名复用模板（不可嵌套）
    base-corp:
      identity: id-agent
      execution:
        launch_dialect: posix
        interpreter: bash
        login: disabled
      options:
        server_alive_interval: 20s
      tags: [corp]
      description: "Corporate baseline defaults"
    prod-bastion:
      proxy:
        kind: jump
        hops: [bastion]
      privilege:
        method: sudo              # none | sudo | su | doas | auto
        non_interactive: false
      privilege_password_ref:
        store: offline
        item: web01-sudo
      tags: [prod]
  hosts:
    h-bastion:
      address: bastion.example.com
      port: 22
      tags: [infra]
    h-web1:
      address: 192.0.2.10
      port: 22
      aliases: [web1-ip, web1-primary]
      description: "Production web 1"
      tags: [prod, web]
      sync_source:                # 可选：离线 --sync 导入产生的只读同步元数据
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
        origin_file: "/home/ops/.ssh/config.d/prod.conf"
  identities:
    id-agent:
      user: deploy
      auth:
        kind: agent
    id-key:
      user: deploy
      auth:
        kind: private_key
        key_paths: ["~/.ssh/id_ed25519"]
        cert_paths: ["~/.ssh/id_ed25519-cert.pub"]
        passphrase_ref:
          store: offline
          item: deploy-key-pass
        key_fingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
    id-pass:
      user: app
      auth:
        kind: password
        password_ref:
          store: offline
          item: app-login-pass
    id-pass-prompt:
      user: operator
      auth:
        kind: password            # 省略 password_ref：仅在交互终端惰性触发口令输入
    id-mfa:
      user: ops
      auth:
        kind: composite
        methods:
          - kind: agent
          - kind: keyboard_interactive
            rules:
              - kind: totp
                name: "authenticator-otp"
                prompt_pattern: "(?i)verification code|otp"
                totp_secret_ref:
                  store: offline
                  item: ops-totp
  nodes:
    bastion:
      host: h-bastion
      identity: id-agent
      tags: [infra]
    web-01:
      host: h-web1
      identity: id-key            # 可选：省略时按 Node > Profiles > default_identity 解析
      profiles: [prod-bastion, base-corp] # 最多 8 个有序去重，左侧优先级高于右侧
      aliases: [prod-web-1]
      tags: [prod, web]
      proxy:
        kind: jump
        hops: [bastion]
      execution:
        launch_dialect: posix
        interpreter: bash
        login: disabled
      privilege:
        method: sudo
        non_interactive: false
      privilege_password_ref:
        store: offline
        item: web01-sudo
      sync_source:
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
        origin_file: "/home/ops/.ssh/config.d/prod.conf"
      description: "Primary web server"
```

## 3. 顶层段字段说明

### `version` 与 `revision`

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `version` | `2`（必填） | Schema 版本号，必须为 `2` |
| `revision` | `uint64`（可选） | 配置修订计数，由 XOps 每次原子写入自动递增，并参与乐观并发版本号（`--expected-revision`）校验 |

### `vault`

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `default_store` | `string` | 默认存储名（若 `stores` 非空须为其键之一）。省略时：若 `stores` 为空或同时包含 `os_keychain` 与 `offline`，自动探测系统钥匙串并在不可用时回退 `offline`；若 `stores` 仅声明了单个自定义存储，默认选用该唯一存储；若声明了多个自定义存储且无 `os_keychain`/`offline`，默认为空（须显式传 `--store` 或 `<store>/<item>`） |
| `remember_prompted` | `always` \| `ask` \| `never` | 交互认证/提权后自动保存未入库节点与已验凭据的策略（交互 CLI 默认 `ask`；MCP、`strict_agent` 与 `BatchMode=yes` 强制 `never`；普通非 TTY CLI 默认不隐式保存，但显式 `--remember` 仍可触发）；单次可用 `--remember [--alias <name>]` 或 `--no-remember` 覆盖 |
| `stores.<name>.kind` | `offline_aead` \| `os_keychain` \| `external_helper` \| `none` | 凭据后端类型（字段严格按后端类型校验，跨后端混填报错） |
| `stores.<name>.path` | `string` | 仅 `offline_aead`：离线库目录（默认 `~/.xops/vault`） |
| `stores.<name>.unlock` | `passphrase` \| `key_file` | 仅 `offline_aead`：解锁模式（默认 `passphrase`；`key_file` 使用 HKDF-SHA-256 无头解锁） |
| `stores.<name>.key_file` | `string` | 仅 `offline_aead` 且 `unlock: key_file` 时允许且必填；32 字节仅属主可读密钥文件，**不可位于 MCP `transfer_root`/`artifact_root` 内** |
| `stores.<name>.read_only` | `bool` | 适用于 `offline_aead`/`os_keychain`/`external_helper`（`none` 禁止）；开启后阻断写入与删除 |
| `stores.<name>.non_interactive` | `bool` | 仅 `offline_aead`：开启后禁止 `passphrase` 交互弹窗与本地解锁代理（不影响 `key_file`） |
| `stores.<name>.unlock_idle_ttl` | `Duration` | 仅 `offline_aead`：空闲自动锁库正时长（默认 `15m`，同时作用于 CLI 本地解锁代理；MCP 启动期解锁的 `passphrase` 库运行期使用进程级 `0`，MCP `key_file` 库默认 `5m`） |
| `stores.<name>.prompt_timeout` / `unlock_timeout` | `Duration` | 仅 `offline_aead`：交互输入超时（默认 `2m`）/ 解锁超时（默认 `30s`），须为正时长 |
| `stores.<name>.command` / `args` / `timeout` | `string` / `[]string` / `Duration` | 仅 `external_helper`：可执行路径（必填）、参数与正时长超时（默认 `15s`） |

> `version: 2` 配置刻意移除旧版 `cache_ttl` 字段，不在内存中长期缓存明文凭据。

### `policy`

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `cli_default` / `mcp_default` | `direct_operator` \| `strict` \| `strict_operator` \| `strict_agent` | CLI 与 MCP 的默认策略档 |
| `guardrail.approval_threshold` | `safe` \| `moderate` \| `dangerous` | 全局审批风险阈值（默认 `moderate`） |
| `guardrail.audit_log` | `string` | 审计日志路径（不可直接放在裸 `$HOME` 根目录，建议放在 `$XOPS_HOME` 内） |
| `guardrail.audit_command_mode` | `redacted` \| `full` \| `off` | 审计命令记录模式（默认 `redacted` 脱敏内联凭据与 PEM 私钥，上限 4 KiB；`full` 记完整命令但仍隔离 Vault/提权口令与环境变量值；`off` 仅存 `command_digest`） |
| `guardrail.approval_ttl` | `Duration` | 受信任人工审批窗口有效期（默认 `5m`，范围 `(0, 24h]`） |
| `guardrail.protected_paths` | `[]string` | 受保护路径模式（省略时默认 `["/etc/**", "C:/Windows/**"]`；显式写 `[]` 可清空默认值） |
| `guardrail.blocked_patterns` | `[]string` | 与 OS 无关的原始命令字符串 UTF-8 Glob **防误操作护栏**（非正则）；**全策略档（含 `direct_operator`）命中即不可审批拒绝**。非不可绕过的 Shell 语义沙箱（引号拼接、脚本编码或间接解释器执行均可绕过），真正安全边界由 `strict_agent` 人工审批、审计熔断与远端 OS 最小权限兜底 |
| `guardrail.node_overrides` | `map[pattern]NodeOverride` | 节点通配符护栏覆写（标量简写或 `{approval_threshold, decision_floor}`，多条命中自动取最严） |

> 旧版 `policy.guardrail.no_elicit_fallback` 已彻底移除（残留将导致启动校验失败）。命中审批阈值且无可用受信任审批通道（真实 TTY 或 MCP `elicitation/create`）时无条件拒绝；可信开发/测试环境请显式调整 `approval_threshold` 或 `node_overrides`。

### `execution`（顶层全局默认执行配置）

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `launch_dialect` | `posix` \| `fish` \| `csh` \| `powershell` \| `cmd` \| `raw` | 远端登录壳启动方言 |
| `interpreter` | `server` \| `sh` \| `bash` \| `zsh` \| `fish` \| `csh` \| `tcsh` \| `powershell` \| `pwsh` \| `cmd` | 目标脚本/命令解释器 |
| `login` | `disabled` \| `login` \| `inherit` | 登录 Shell 模式 |

- 遵循 **7 级继承链**：`CLI > Playbook step > Playbook settings > Node > Profiles > Global > server`。
- `csh` / `tcsh` 支持普通命令与零参脚本，携带非空参数的脚本会返回 `unsupported`。

### `mcp`（持久化 MCP Server 配置）

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `transport` | `stdio` \| `http` | MCP 传输模式（也接受 `streamable-http` / `streamable_http`） |
| `listen` | `host:port` | HTTP 监听地址（默认 `127.0.0.1:8080`） |
| `public_url` | `http://...` \| `https://...` | 对外公共 origin（严格 `scheme://host[:port]`，禁止子路径/凭据/查询串/通配符） |
| `enabled_tools` | `[]string` | 启用的 MCP 工具/预设列表（省略时默认 `core`，即 6 个无头核心工具，`gui` 默认关闭；接受 `core`、`all` 或 `nodes`/`terminal_exec`/`terminal_session`/`file`/`transfer`/`tunnel`/`gui`，显式空数组 `[]` 或未知名称失败关闭） |
| `transfer_root` / `artifact_root` | `string` | MCP 文件传输与产物/截图沙箱根目录（默认 `$XOPS_HOME/transfers` 与 `$XOPS_HOME/artifacts`；启动校验强制隔离 `vault.stores.<name>.key_file`、已配置 **SSH 私钥文件**与 `mcp.auth.token_file`） |
| `allow_non_loopback` | `bool` | 允许非回环监听（开启时**强制要求**配置有效 Bearer Token） |
| `allowed_origins` / `allowed_hosts` | `[]string` | HTTP Origin / Host 白名单 |
| `header_timeout` / `shutdown_timeout` | `Duration` | 读请求头超时（默认 `10s`）与优雅停机超时（默认 `5s`），须为正时长 |
| `max_sessions` / `max_tracked_handles` / `max_auth_concurrency` | `int` | 并发会话上限（默认 `64`）、活跃句柄上限（默认 `256`）与鉴权并发上限（默认 `64`，范围 `1..4096`） |
| `max_message_bytes` / `http_chunk_size` | `int64` | 单 JSON-RPC 报文上限（默认 `4 MiB`，范围 `(0, 32 MiB]`）与 HTTP 流分片大小（默认 `1 MiB`，范围 **`[4 KiB, 64 MiB]`**） |
| `prune_superseded_journals` / `fail_on_corrupt_journal` | `bool` | 启动恢复时清理旧世代传输日志（默认 `true`）/ 遇损坏日志失败关闭（默认 `false`） |
| `auth.token_ref` / `token_file` / `token_env` | `{ store, item }` / `string` / `string` | HTTP Bearer Token 严格**三选一互斥**（严禁明文 `token`；`token_file` 不可位于沙箱内） |

生效优先级：`CLI flags > config.yaml mcp > 默认值`。

### `dns`（顶层统一自定义 DNS 配置）

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `servers` | `[]string` | 全局自定义 DNS 服务器列表：支持 `IP`、`IP:port`、`udp://`（自动 `TC=1` TCP 回退）、`tcp://`、`tls://host[:port][#sni]`（DoT）、`https://host[:port][/path]`（DoH，拒绝重定向与 `>65535B` 响应） |
| `routes` | `[]object` | 分流规则（每项 `{ domains: [...], servers: [...] }`）：最长标签边界后缀匹配，**命中即权威失败关闭**，不回退全局或系统 DNS |
| `search_domains` | `[]string` | 仅在拨号解析单标签主机名时按序拼接（取代旧版 `canonicalize_*` 选项） |
| `timeout` | `Duration` | 单次查询超时，范围 `[100ms, 30s]`（默认 `3s`） |
| `fallback_to_system` | `bool` | 未命中 `routes` 且全部 `servers` 失败时是否回退系统 DNS（默认 `true`） |
| `trust_ad` | `bool` | 是否采信 DNS `AD=1` 用于 `VerifyHostKeyDNS` SSHFP 校验（默认 `false`，仅对 TLS 传输或回环 IP 服务器生效） |

运行期优先级：`--dns-server > XOPS_DNS_SERVERS > config.yaml dns > 系统 DNS`（运行期覆写会清空 `routes`）。

### `adhoc_rules`（顶层只读临时主机自动路由规则）

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `name` | `string` | 唯一规则名（顶层上限 256 条） |
| `cidrs` | `[]string` | 字面 IP CIDR 前缀列表（每条最多 64 项，与 `domains` 至少填一项；IPv4/IPv6 严格隔离，最长前缀优先） |
| `domains` | `[]string` | 标签边界域名后缀列表（每条最多 64 项，零反向 DNS 查询，最长后缀优先） |
| `profile` | `string` | 命中后套用的模板名（须指向 `inventory.profiles` 中的有效模板） |

- 仅对 CLI 末跳临时目标且未设 `-o HostName` 时生效；托管节点与中间跳不受影响，MCP 物理禁用且禁止 `allow_mcp` 字段。
- `strict_agent` 与 MCP 禁止修改被引用的模板；CLI `xops hosts profile delete <id>`（及 MCP `nodes` `delete_profile`）拒绝删除仍被 `adhoc_rules` 引用的模板。

### `options`（全局 / Profile / 节点，56 项 OpenSSH 选项）

> 旧版 5 项 `canonicalize_*` 选项已移除并由顶层 `dns:` 取代；含废弃键的配置会在加载时直接报错。

- **端点与传输（8）**：`hostname`、`port`、`user`、`address_family`（`any|inet|inet6`）、`connect_timeout`（默认 `15s`，交互提示期间暂停计时；**YAML 中设 `0s` 关闭**，`none` 仅适用于 CLI `-o ConnectTimeout=none`）、`server_alive_interval`（默认 `30s`，`0s` 关闭）、`server_alive_count_max`（默认 `3`）、`tcp_keep_alive`（默认 `true`）
- **代理与复用（5）**：`proxy`（`{ kind: unset|disabled|jump|command, hops?, command?, scope?: all|jump_only }`，对应 `ProxyJump`/`ProxyCommand`）、`control`（`master`、`path`、`literal_path`、`persist`，对应 `ControlMaster`/`ControlPath`/`ControlPersist`）
- **加密算法策略（4）**：`ciphers`、`macs`、`kex_algorithms`、`host_key_algorithms`（`{ op: exact|append|remove|prepend|unset, tokens: [...] }`）
- **认证与主机信任（15）**：`identity_files`、`certificate_files`（`{ state: set|disabled|unset, items: [...], terminated?: bool }`）、`identity_agent`、`pubkey_authentication`、`password_authentication`、`kbd_interactive_authentication`、`identities_only`、`preferred_authentications`、`batch_mode`、`strict_host_key_checking`、`user_known_hosts_files`、`global_known_hosts_files`（`{ state, items }`）、`hash_known_hosts`、`verify_host_key_dns`（`no|yes|ask`）、`forward_agent`（`bool | string`：`false`/`true` 或自定义 Agent 套接字路径）
- **转发与隧道（14）**：`forward_x11`（默认 `false`）、`forward_x11_trusted`（默认 `false`，启用时提升至 `dangerous` 风险）、`forward_x11_timeout`（默认 `20m`，整秒时长字符串，上限 `596h`，设 `0s` 或 `none` 禁用）、`xauth_location`（可选自定义 `xauth` 绝对路径、`~/...` 或命令名，留空自动探测）、`local_forwards`、`remote_forwards`、`dynamic_forwards`、`gateway_ports`（`no|yes|clientspecified`）、`exit_on_forward_failure`、`clear_all_forwardings`、`stream_local_bind_unlink`、`stream_local_bind_mask`（如 `"0177"`）、`tunnel`（`no|point-to-point|ethernet|yes`）、`tunnel_device`（如 `"any:any"`）
- **会话与终端（10）**：`request_tty`（`no|yes|force|auto`）、`send_env`（`{ clear: [...], added: [...] }`）、`set_env`（`[{ name, value }]`）、`remote_command`、`escape_char`、`session_type`（`default|none|subsystem`）、`stdin_null`、`fork_after_authentication`、`permit_local_command`、`local_command`

> **范围与平台边界**：4 层优先级为 `CLI > 节点 options > Profiles options > 全局 options > 内置默认`；`nodes.<id>.options` 与 `profiles.<id>.options` 禁设 `hostname`/`port`/`user`/`proxy`（允许其余 51 项）。`tunnel: ethernet` 与 Windows 下含组/其他权限位的 `stream_local_bind_mask` 返回 `unsupported`。

### `inventory`（资产图关键字段）

- **`inventory.default_identity`**：可选全局兜底身份 ID（须指向已存在的身份，删除受引用保护）。
- **`inventory.known_stores`**：可选已知凭据存储名称列表，与 `vault.stores` 键合并用于校验配置中的所有 `{store, item}` 引用。
- **`inventory.profiles.<id>`**：命名复用模板，支持 `identity`、`proxy`、`execution`、`options`（禁设 `hostname`/`port`/`user`/`proxy`）、`privilege` + `privilege_password_ref`（未设 `privilege` 或 `method: none` 时不可设 `privilege_password_ref`）、`tags`、`description`。不支持嵌套模板；独立模板中的 `proxy` 同样参与跳板存在性与最大深度校验。
- **`inventory.hosts.<id>`**：`address`、`port`、`aliases`（多别名）、`tags`（自动与节点及模板标签合并）、`sync_source`、`description`。所有实体键名与 `aliases` 均禁止使用裸 IPv4/IPv6 或点分纯数字伪 IP 字面量。
- **`sync_source`（适用于 `hosts` / `identities` / `nodes`）**：离线 `xops config import --sync` 维护的只读同步元数据 `{ format, source_key, external_id, origin_file? }`。
- **`inventory.identities.<id>`**：`user`、`auth`、`tags`、`sync_source`、`description`：

| `auth.kind` | 字段 | 约束 |
| --- | --- | --- |
| `agent` | 可选 `agent_spec` | 禁止携带其他认证字段 |
| `password` | 可选 `password_ref: {store, item}` | 省略时仅在交互终端惰性提示密码；禁止携带其他认证字段 |
| `private_key` | 必填 `key_paths`；可选 `cert_paths`、成对 `passphrase_ref` + `key_fingerprint` | `passphrase_ref` 与 `key_fingerprint` 必须同时提供或同时省略 |
| `keyboard_interactive` | 必填非空 `rules` | 每条规则均须填 `prompt_pattern`（可选 `instruction_pattern`）；`kind` 支持 `totp`（`totp_secret_ref`）、`secret_ref`（必填 `name` 与 `secret_ref`）、`command`（`command`/`args`/`timeout`）、`login_password` |
| `composite` | 必填非空 `methods` | 按顺序组合多段子认证方法 |

- **`inventory.nodes.<id>`**：

| 字段 | 说明 |
| --- | --- |
| `host` | 必填，指向 `inventory.hosts` 中的主机 ID |
| `identity` | 可选；省略时静态按 `Node > Profiles[0..k-1] > default_identity` 解析 |
| `profiles` | 有序去重模板列表（最多 8 个，左侧优先于右侧） |
| `aliases` / `tags` / `description` | 节点别名列表、标签列表与描述 |
| `proxy` | 节点代理路由（持久化 `hops` 仅允许节点 ID/别名，与 Profile 代理按顺序组合） |
| `execution` / `options` | 节点级执行环境与 OpenSSH 选项（`options` 禁设 `hostname`/`port`/`user`/`proxy`） |
| `privilege` / `privilege_password_ref` | `{ method: none\|sudo\|su\|doas\|auto, non_interactive?, prompt_pattern? }`；`prompt_pattern` 仅允许 `su`/`doas`（`<= 256B` 正则）；与 `privilege_password_ref` 在 `[Node, Profiles]` 中成对选取；CLI 运行期严格显式 Opt-In（须传 `--priv` 或 `--sudo`/`--su`/`--doas`） |
| `origin` / `sync_source` | `origin` 仅支持 `managed` \| `ad_hoc`（`ad_hoc.parent_node` 须指向图中其他节点）；`sync_source` 为只读同步元数据 |
