# 配置 Schema v2 参考（`~/.xops/config.yaml`）

XOps v2 采用严格判别式 **YAML vNext（`version: 2`）** 配置文件，默认路径为 `~/.xops/config.yaml`（可通过环境变量 `XOPS_HOME` 覆写根目录）。

- **零 v1 兼容**：`xops` 主程序仅接受 `version: 2`，任何缺失版本、非 2 版本、多份 YAML 文档或未知字段（`KnownFields(true)`）均失败关闭。若需从旧版 `xops_config.yaml` 升级，请使用独立迁移工具 [`xops-migrate`](../guide/migration)。
- **零明文机密**：认证凭据与 MCP 令牌仅通过 `{ store, item }` 引用、受控私钥/令牌文件或环境变量间接提供，严禁在 YAML 中出现明文密码或明文 `token` 字段。
- **强时长语法**：所有时长字段（`timeout`、`approval_ttl`、`unlock_idle_ttl`、`prompt_timeout`、`unlock_timeout`、`header_timeout`、`shutdown_timeout`、`connect_timeout`、`server_alive_interval`）遵循 Go 标准时长串（如 `10s`、`5m`、`1h`）。

## 1. 完整配置示例

```yaml
version: 2
revision: 1

vault:
  default_store: offline
  remember_prompted: ask          # always | ask | never
  stores:
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: passphrase          # passphrase（默认）| key_file
      unlock_idle_ttl: 15m        # 空闲自动锁库 TTL（须为正时长）
      prompt_timeout: 2m
      unlock_timeout: 30s
    offline_ci:
      kind: offline_aead
      path: ~/.xops/vault-ci
      unlock: key_file            # 无头密钥文件解锁（HKDF-SHA-256）
      key_file: ~/.xops/vault.key # 仅 unlock: key_file 时允许且必填
      read_only: true             # 只读保护：阻断写入与删除
      non_interactive: true
      unlock_idle_ttl: 5m
    os_keychain:
      kind: os_keychain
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
    no_elicit_fallback: challenge # deny | challenge
    audit_log: ~/.xops/audit.jsonl
    approval_ttl: 5m              # 有效范围 (0, 24h]
    protected_paths:
      - "/etc/**"
      - "/root/**"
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

# 顶层全局默认执行环境（7 级继承链 Global 槽位）
execution:
  launch_dialect: posix           # posix | fish | csh | powershell | cmd | raw
  interpreter: bash               # server | sh | bash | zsh | fish | csh | tcsh | powershell | pwsh | cmd
  login: disabled                 # disabled | login | inherit

# 持久化 MCP Server 运行与 HTTP Bearer Token 鉴权配置（CLI flags > config.yaml mcp > 默认值）
mcp:
  transport: http                 # stdio | http
  listen: 127.0.0.1:8080
  # public_url: https://mcp.example.com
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
  servers:                        # 支持 UDP（默认 :53）、tcp://、tls://（DoT，RFC 7858，可附 #sni）、https://（DoH，RFC 8484）
    - "10.0.0.53"
    - "tls://1.1.1.1:853#cloudflare-dns.com"
    - "https://dns.corp.internal/dns-query"
  routes:                         # 按域名后缀精准分流（最长标签后缀匹配，命中即权威失败关闭，绝不泄漏至其他服务器或系统 DNS）
    - domains:
        - "corp.internal"
      servers:
        - "10.10.0.53:53"
  search_domains:                 # 仅作用于单标签主机名的 A/AAAA 拨号解析（取代原 5 项 canonicalize_* 选项）
    - corp.internal
  timeout: 3s                     # 单次 DNS 查询超时（范围 [100ms, 30s]，默认 3s）
  fallback_to_system: true        # 全局 servers 均未命中时是否回退系统 DNS（默认 true；分流 routes 命中时强制不回退）
  trust_ad: false                 # 是否采信应答 AD=1 标志用于 SSHFP（仅允许对 tls:///https:// 或回环 127.0.0.0/8、::1 生效）

# 顶层只读临时主机自动路由规则（仅 CLI 末跳 OriginAdHoc 生效；托管节点 100% 免疫；MCP 物理禁用且禁设 allow_mcp）
adhoc_rules:
  - name: corp-vpc-net
    cidrs:
      - "10.20.0.0/16"
      - "fd00:20::/48"
    domains:
      - "prod.internal"
    profile: prod-bastion

# 顶层全局 OpenSSH 选项层（4 槽求解中的 Global 槽位，支持全部 52 项选项；原 5 项 canonicalize_* 已移除）
options:
  address_family: any             # any | inet | inet6
  connect_timeout: 15s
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
  profiles:                       # 命名复用模板（Profile 间禁嵌套，物理无环）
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
      sync_source:                # 可选：离线 --sync 导入产生的纯元数据同步来源（运行期零触盘）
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
      # identity 可选：若省略，静态按 Node > Profiles[0..k-1] > inventory.default_identity 解析
      identity: id-key
      profiles: [prod-bastion, base-corp] # 有序去重（上限 8），左侧优先级高于右侧
      aliases: [prod-web-1]
      tags: [prod, web]
      proxy:
        kind: jump
        hops: [bastion]
      execution:
        launch_dialect: posix     # posix | fish | csh | powershell | cmd | raw
        interpreter: bash         # server | sh | bash | zsh | fish | csh | tcsh | powershell | pwsh | cmd
        login: disabled           # disabled | login | inherit
      privilege:
        method: sudo              # none | sudo | su | doas | auto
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

## 2. 顶层段字段说明

### `vault`

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `default_store` | `string` | 默认存储名称（若配置了 `stores`，必须为其键之一） |
| `remember_prompted` | `always` \| `ask` \| `never` | 保留声明字段（经 Schema 强校验但当前版本默认零隐式写盘；显式持久化建档请使用 CLI `--remember` 或 `xops creds enroll-*`） |
| `stores.<name>.kind` | `offline_aead` \| `os_keychain` \| `external_helper` \| `none` | 凭据后端类型（解码期严格按 `kind` 校验字段属主白名单，跨后端混填报错） |
| `stores.<name>.path` | `string` | `offline_aead` 目录路径（默认 `~/.xops/vault`） |
| `stores.<name>.unlock` | `passphrase` \| `key_file` | 仅 `offline_aead`：解锁模式（默认 `passphrase`；`key_file` 使用 HKDF-SHA-256 无头解锁） |
| `stores.<name>.key_file` | `string` | 仅 `offline_aead` 且 `unlock: key_file` 时允许且必填；须为 Owner-Only 权限的 32B 密钥文件且**禁落 MCP `transfer_root`/`artifact_root` 内** |
| `stores.<name>.read_only` | `bool` | 适用于 `offline_aead`/`os_keychain`/`external_helper`（`none` 禁止）；开启后由路由器阻断全部写入与删除 |
| `stores.<name>.non_interactive` | `bool` | 仅 `offline_aead`：开启后禁止 `passphrase` 交互弹窗（`key_file` 无头解锁不受其阻断） |
| `stores.<name>.unlock_idle_ttl` | `Duration` | 仅 `offline_aead`：空闲自动锁库清零内存 AEAD 的正时长（MCP 下 `key_file` 库未设时默认注入 `5m`） |
| `stores.<name>.prompt_timeout` / `unlock_timeout` | `Duration` | 仅 `offline_aead`：交互输入等待超时 / 解锁操作超时（须为正时长） |
| `stores.<name>.command` / `args` / `timeout` | `string` / `[]string` / `Duration` | 仅 `external_helper`：可执行路径（必填）、参数与正时长超时 |

> **安全红线**：v2 刻意不支持旧版 `cache_ttl` 内存凭据缓存字段，以坚守 `SecretBox` 零常驻明文边界。

### `policy`

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `cli_default` / `mcp_default` | `direct_operator` \| `strict` \| `strict_operator` \| `strict_agent` | CLI 与 MCP 的默认策略配置档 |
| `guardrail.approval_threshold` | `safe` \| `moderate` \| `dangerous` | 全局审批风险阈值（默认 `moderate`，严格三态） |
| `guardrail.no_elicit_fallback` | `deny` \| `challenge` | 非交互环境回退策略（默认 `deny`） |
| `guardrail.audit_log` | `string` | 审计日志路径（禁止直接放在裸 `$HOME` 根目录，建议放在 `$XOPS_HOME` 或独立私有目录） |
| `guardrail.approval_ttl` | `Duration` | 两步审批信封有效期（默认 `5m`，范围 `(0, 24h]`） |
| `guardrail.protected_paths` | `[]string` | 受保护路径模式列表（默认 `/etc/**`、`/root/**`、`C:/Windows/**`） |
| `guardrail.blocked_patterns` | `[]string` | OS 无关 UTF-8 通配符 Glob 命令黑名单（如 `"*.sh"`、`"curl*"`）；**全配置档（含 `direct_operator`）命中即不可审批地拒绝**并纳入审批策略摘要防重放（交互式直连 PTY 原始按键流不经文本 Glob 拦截） |
| `guardrail.node_overrides` | `map[pattern]NodeOverride` | 节点通配符护栏覆写（支持标量简写或 `{approval_threshold, decision_floor}`） |

### `execution`（顶层全局默认执行配置）

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `launch_dialect` | `posix` \| `fish` \| `csh` \| `powershell` \| `cmd` \| `raw` | 远端登录壳启动方言 |
| `interpreter` | `server` \| `sh` \| `bash` \| `zsh` \| `fish` \| `csh` \| `tcsh` \| `powershell` \| `pwsh` \| `cmd` | 目标脚本/命令解释器 |
| `login` | `disabled` \| `login` \| `inherit` | 是否以登录 Shell 方式启动 |

- 遵循严格 **7 级确定性继承链**：**`CLI > Playbook step > Playbook settings > Node > Profiles > Global > server`**（其中 `Profiles` 按节点声明顺序从左向右选取首个设置 `execution` 的模板）。
- 边界说明：`csh` / `tcsh` 解释器支持零参数脚本与普通命令，但当脚本步骤携带非空 `args` 时会 fail-closed 返回不支持（因 `csh -s` 不支持 POSIX `--` 参数注入）。

### `mcp`（持久化 MCP Server 配置）

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `transport` | `stdio` \| `http` | MCP 传输模式（兼容 `streamable-http` / `streamable_http` 别名） |
| `listen` | `host:port` | HTTP 监听地址（默认 `127.0.0.1:8080`） |
| `public_url` | `http://...` \| `https://...` | 反代/对外访问基址（仅允许规范 origin，禁止凭据/子路径/查询串/通配符） |
| `transfer_root` / `artifact_root` | `string` | `ScopedRootFS` 传输与 GUI 产物沙箱根目录 |
| `allow_non_loopback` | `bool` | 允许非回环地址监听；**非回环监听且未配置有效 Bearer Token 时启动期直接 fail-closed 拒绝** |
| `allowed_origins` / `allowed_hosts` | `[]string` | HTTP Origin / Host 白名单（DNS Rebinding / CSRF 防护） |
| `header_timeout` / `shutdown_timeout` | `Duration` | HTTP 读请求头超时与优雅停机超时（须为正时长） |
| `max_sessions` / `max_tracked_handles` / `max_auth_concurrency` | `int` | 最大并发会话、受管句柄上限与鉴权并发槽上限（`max_auth_concurrency` 范围 `1..4096`，防 SSE 饥饿） |
| `max_message_bytes` / `http_chunk_size` | `int64` | 单 JSON-RPC 报文上限（`<= 32 MiB`）与 HTTP 流分片大小（`>= 4 KiB`） |
| `prune_superseded_journals` / `fail_on_corrupt_journal` | `bool` | 启动期清理过期传输 WAL / 遇损坏 WAL 直接报错 |
| `auth.token_ref` | `{ store, item }` | 推荐：从 Vault 引用读取 HTTP Bearer Token（常量时间 `SecretBox.Equal`） |
| `auth.token_file` | `string` | 从句柄级 Owner-Only 权限校验文件读取 Bearer Token（启动期经 HMAC-SHA-256 `secret.Verifier` 零明文驻留校验；**禁落 `transfer_root`/`artifact_root` 内**） |
| `auth.token_env` | `string` | 从进程环境变量名读取 Bearer Token（同经 `secret.Verifier` 零明文驻留校验） |

- `mcp.auth` 严格要求 `token_ref`、`token_file`、`token_env` **三选一互斥**，严禁明文 `token` 字段；生效优先级为 **`CLI flags > config.yaml mcp > 默认值`**。

### `dns`（顶层统一自定义 DNS 配置）

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `servers` | `[]string` | 全局自定义 DNS 服务器列表（按序轮询）：支持裸 `IP` / `IP:port` / `udp://`（自动 `TC=1` TCP 回退）、`tcp://`、`tls://host[:port][#sni]`（DoT，TLS 1.2+）、`https://host[:port][/path]`（DoH，RFC 8484，拒绝重定向与 `>65535B` 响应） |
| `routes` | `[]DNSRouteDTO` | 分流规则列表（每项 `{ domains: [...], servers: [...] }`）：按标签边界最长后缀匹配（如 `corp.internal` 匹配 `web.corp.internal` 但不匹配 `badcorp.internal`），**命中即权威失败关闭**，绝不回退全局 `servers` 或系统 DNS |
| `search_domains` | `[]string` | 仅在拨号期 `LookupIP` 单标签主机名查询时按序拼接尝试（取代原 5 项 `canonicalize_*` 选项），不扩展多段域名 |
| `timeout` | `Duration` | 单次查询超时，有效范围 `[100ms, 30s]`（默认 `3s`） |
| `fallback_to_system` | `bool` | 未命中 `routes` 且全部 `servers` 失败/NXDOMAIN 时是否回退系统 DNS（默认 `true`） |
| `trust_ad` | `bool` | 是否采信 DNS 应答 `AD=1` 位用于 `VerifyHostKeyDNS` SSHFP 核验（默认 `false`；即使设为 `true`，也仅对 TLS 加密传输或本机回环 IP 服务器生效） |

- **运行期覆写优先级**：CLI `--dns-server <spec1,spec2>` > 环境变量 `XOPS_DNS_SERVERS` > `config.yaml` `dns:` > 系统 DNS；显式运行期覆写会清空 `routes` 以防止隐式泄露至旧分流规则，并在目标为 DNS 域名时立即触发 `INV-E2` 凭据剥离保护。
- **全仓 3 级统一目标解析优先级**：**`本地托管资产（Managed） > CLI 末跳临时规则（AdHocRule） > 统一 DNS（Custom DNS -> System DNS）`**。拨号期始终经统一 `DNSResolverPort` 执行多 IP/双栈容错连接（计划期严禁对常规连接冻结单 IP，`xops hosts resolve` 仅做只读诊断探针）。

### `adhoc_rules`（顶层只读临时主机自动路由规则）

| 字段 | 类型 / 允许值 | 说明 |
| --- | --- | --- |
| `name` | `string` | 规则唯一名称（顶层最多 256 条规则） |
| `cidrs` | `[]string` | 字面 IP CIDR 前缀列表（每条规则最多 64 项，至少配置 `cidrs` 或 `domains` 之一）：仅匹配字面 IP，严格保持 IPv4/IPv6 地址族隔离（不调用 `Unmap`，带 zone IPv6 返回不匹配），按最长前缀 `Bits()` 优先、平局按声明顺序首条胜出 |
| `domains` | `[]string` | 标签边界域名后缀列表（每条规则最多 64 项）：仅匹配输入主机名，零隐式 DNS 反查，按最长后缀优先、平局按声明顺序首条胜出 |
| `profile` | `ProfileID` | 命中后应用的命名模板（必须指向 `inventory.profiles` 中的有效模板） |

- **严格安全边界**：
  - 仅在显式 CLI 末跳 `OriginAdHoc` 且未传 `-o HostName` 时生效；**所有托管节点（`OriginManaged`）与多跳中间跳（`depth > 0`）100% 免疫**。
  - **MCP 沙箱物理恒禁用**且 Schema 严禁 `allow_mcp` 字段；`strict_agent` 与 MCP 禁止修改被 `adhoc_rules` 引用的 `Profile`（阻断跨界投毒人类 CLI），`delete-profile` 拒绝删除仍被 `adhoc_rules` 引用的模板。
  - 命中带 Vault 凭据或提权密码的 `Profile` 时，强制受 `INV-E2` 作用域绑定守卫（任何 `-o HostName`/`-l`/`-p`/`--dns-server` 偏离立即剥离凭据），且当模板未设 `identity` 时**绝不回落** `inventory.default_identity`。

### `options`（OpenSSH `OptionLayerDTO`，4 槽求解：全局 / Profile / 节点，共 52 项）

> **破坏性契约（ADR-021）**：原 5 项 `canonicalize_*` 选项（`canonicalize_hostname`、`canonical_domains`、`canonicalize_max_dots`、`canonicalize_fallback_local`、`canonicalize_permitted_cnames`）已彻底移除并由顶层 `dns:` 取代；含废弃键的旧 `config.yaml` 在 `KnownFields(true)` 下直接 fail-closed 报错。

- **端点与传输（8）**：`hostname`、`port`、`user`、`address_family`（`any|inet|inet6`）、`connect_timeout`、`server_alive_interval`、`server_alive_count_max`、`tcp_keep_alive`
- **代理与复用（5）**：`proxy`（`kind: unset|disabled|jump|command`，对应 `ProxyJump`/`ProxyCommand`）、`control`（`master`、`path`、`literal_path`、`persist`，对应 `ControlMaster`/`ControlPath`/`ControlPersist`）
- **加密算法策略（4）**：`ciphers`、`macs`、`kex_algorithms`、`host_key_algorithms`（格式 `{ op: exact|append|remove|prepend|unset, tokens: [...] }`）
- **认证与主机信任（15）**：`identity_files`、`certificate_files`（`{ state: set|disabled|unset, items: [...], terminated?: bool }`）、`identity_agent`、`pubkey_authentication`、`password_authentication`、`kbd_interactive_authentication`、`identities_only`、`preferred_authentications`、`batch_mode`、`strict_host_key_checking`、`user_known_hosts_files`、`global_known_hosts_files`（`{ state, items }`）、`hash_known_hosts`、`verify_host_key_dns`（`no|yes|ask`）、`forward_agent`（双兼容 `bool | string`：`false`/`true` 或自定义 agent 套接字路径）
- **转发与隧道（10）**：`local_forwards`、`remote_forwards`、`dynamic_forwards`、`gateway_ports`（`no|yes|clientspecified`）、`exit_on_forward_failure`、`clear_all_forwardings`、`stream_local_bind_unlink`、`stream_local_bind_mask`（八进制如 `"0177"`）、`tunnel`（`no|point-to-point|ethernet|yes`）、`tunnel_device`（如 `"any:any"`）
- **会话与终端（10）**：`request_tty`（`no|yes|force|auto`）、`send_env`（`{ clear: [...], added: [...] }`）、`set_env`（`[{ name, value }]`）、`remote_command`、`escape_char`、`session_type`（`default|none|subsystem`）、`stdin_null`、`fork_after_authentication`、`permit_local_command`、`local_command`

> **诚实边界说明**：
> - 全平面统一按原生 **4 槽**求解全部 **52 项**选项：**`CLI > Node.Options > Fold(Profiles.Options) > GlobalOptions > 内置默认`**；`nodes.<id>.options` 与 `profiles.<id>.options` 严禁设置 `hostname`/`port`/`user`/`proxy`（对应 5 项选项键，剩余 **47 项**可在节点与模板级配置）。
> - `local_forwards`/`remote_forwards`/`dynamic_forwards`/`tunnel`/`remote_command`/`local_command`/`fork_after_authentication` 仅在显式 CLI `ssh`/`tunnel`/`muxdaemon` 入口并取得对应 `gate` 能力令牌时激活，MCP/`ProbeShell`/SFTP/Playbook 绝不隐式触发。
> - `tunnel: ethernet`（L2 TAP）当前明确返回 `ErrUnsupported`；L3 `point-to-point` 在 Linux/macOS 完整支持 OpenSSH 4 字节 AF 帧头互通。
> - Windows 下为 `stream_local_bind_mask` 指定非属主掩码（允许组/其他用户位）会诚实 fail-closed 返回 `ErrUnsupported`（默认 `"0177"` 维持 Owner-Only DACL + SID 校验）。

### `inventory`（资产图关键字段）

- **`inventory.default_identity`**：可选全局默认 `IdentityID`；当节点自身及其 `profiles` 均未指定 `identity` 时作为静态兜底（须指向 `inventory.identities` 中存在的身份，删除受引用保护）。
- **`inventory.profiles.<id>`**：命名复用模板，可配置 `identity`、`proxy`、`execution`、`options`（同节点一样禁设 `hostname`/`port`/`user`/`proxy`）、`privilege` + `privilege_password_ref`（禁在未设 `privilege` 或 `privilege.method: none` 时携带 `privilege_password_ref`；为第 6 处持久化凭据引用位置）、`tags`、`description`。**结构上不含 `profiles` 字段**，彻底禁止嵌套继承、物理无环；孤立 `Profile.Proxy` 同样纳入 Tarjan DAG 存在性与最大跳板深度校验。
- **`inventory.hosts.<id>`**：`address`、`port`、`aliases`（字符串列表，支持多别名并参与全图唯一性校验与统一寻址）、`tags`（生效标签参与 `--tags`/`--exclude-tags` 与 `hosts list --tag`，与节点及模板标签取并集 `Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags`）、`sync_source`、`description`。标识不变量 **`INV-ID1`**：`hosts` / `identities` / `profiles` / `nodes` 键名与全部 `aliases` 严禁为裸 IPv4/IPv6 或点分纯数字伪 IP 字面量，杜绝节点改 IP 后劫持旧 IP 流量。
- **`sync_source`（适用于 `hosts` / `identities` / `nodes`）**：纯元数据声明式同步来源 `{ format, source_key, external_id, origin_file? }`（运行期零触盘），由离线 `xops config import --sync` 维护（MCP 手工资产 CRUD 禁伪造或改写 `sync_source`，更新时自动无损保留原值）。
- **`inventory.identities.<id>`**：`user`、`auth`（封闭认证和类型）、`tags`、`sync_source`、`description`：

| `kind` | 专属字段 | 约束 |
| --- | --- | --- |
| `agent` | 可选 `agent_spec` | 禁止携带其他认证字段 |
| `password` | 可选 `password_ref: {store, item}` | 省略 `password_ref` 时仅在交互终端惰性触发口令输入（非交互/`BatchMode`/MCP 下复合认证跳过、单独使用 fail-closed）；禁止携带其他认证字段 |
| `private_key` | 必填非空 `key_paths`；可选 `cert_paths`、成对 `passphrase_ref` + `key_fingerprint` | `passphrase_ref` 与 `key_fingerprint` 必须同时提供或同时省略（INV-F1） |
| `keyboard_interactive` | 必填非空 `rules` | 规则 `kind` 支持 `totp`（`totp_secret_ref`）、`secret_ref`、`command`（`command`/`args`/`timeout`）、`login_password` |
| `composite` | 必填非空 `methods` | 组合多段子认证方法按序尝试 |

- **`inventory.nodes.<id>`**：`host`、`identity`（可选，静态按 `Node > Profiles[0..k-1] > inventory.default_identity` 必解出有效身份）、`profiles`（有序去重 `ProfileID` 列表，上限 **8** 个，左侧优先级高于右侧）、`aliases`、`tags`、`proxy`（节点代理权威字段，持久化 `hops` 仅允许符号引用 `NodeID`/`NodeAlias`；与 `Profiles.Proxy` 按 `ComposeProxyRoute` 组合）、`execution`、`options`（严禁重复设置 `hostname`、`port`、`user`、`proxy`——四者由 `host`/`identity`/`node.proxy` 独占承载，顶层全局 `options` 不受此限）、`privilege`（`{ method: none|sudo|su|doas|auto, non_interactive?, prompt_pattern? }`——`prompt_pattern` **仅 `su`/`doas` 允许配置**，上限 256 字节 RE2，运行期施加 4 KiB 认证头有界窗口；`sudo`/`none`/`auto` 配置 `prompt_pattern` 失败关闭；与 `privilege_password_ref` 在 `[Node, Profiles[0..k-1]]` 上**成对原子选取**首个声明 `privilege` 的层，绝不跨层混配密码引用）、`privilege_password_ref`、`origin`（严格二态：`managed` | `ad_hoc`，其中 `ad_hoc.parent_node` 须指向图中存在的非自身节点；原 `openssh_virtual`/`openssh_derived` 及相关字段已彻底移除并在 `KnownFields(true)` 下失败关闭）、`sync_source`、`description`。
