# Playbook、护栏与审计

XOps 将声明式多节点编排（`xops playbook` / `xops play`）、分级安全护栏（`policy.guardrail`）与本地同步审计日志（`xops audit`）结合在一起，让批量变更可以先离线校验，再按策略审批并记录完整审计日志。

## 1. 声明式 Playbook

Playbook 支持 **YAML** 和严格 **JSON** 格式，文件顶层必须声明 `version: 2`。校验器会拒绝未知字段、重复键、YAML 别名引用、JSON `null` 动作、嵌套 `ensure` 以及被篡改的摘要。

### 完整示例（`deploy.yaml`）

```yaml
version: 2
id: deploy-web
name: "Deploy Web Application"
description: "Install nginx, render config, and reload service"
on_error: fail_fast # fail_fast | continue | abort
settings:
  concurrency: 4
  timeout: 10m
  execution:
    launch_dialect: posix
    interpreter: sh
    login: disabled
  privilege:
    method: sudo           # none | sudo | su | doas | auto（仅作用于 shell / script 动作）
    non_interactive: true
target:
  tags: [web]
  exclude_nodes: [web-maint-01]
vars:
  app_port: "8080"
  env_name: "prod"
steps:
  - id: ensure-nginx
    name: "Ensure nginx package is installed"
    action:
      kind: ensure
      check:
        kind: shell
        command: "command -v nginx >/dev/null 2>&1"
      action:
        kind: shell
        command: "apt-get update && apt-get install -y nginx"
        timeout: 3m
      max_retries: 1       # 范围 0..10；仅重试确认未启动（not_started）的尝试

  # 注意：template / copy 走纯 SFTP，不继承 settings.privilege。
  # 写入 /etc 等系统目录时，应先上传到可写暂存路径（如 /tmp），再由带权限的 shell 步骤原子安装。
  - id: stage-conf
    name: "Render nginx config to writable staging path"
    action:
      kind: template
      source: "./templates/nginx.conf.tmpl"
      dest: "/tmp/xops-app.conf"
      vars:
        listen_port: "8080"
      mode: "0644"
      overwrite: true
      atomic: true

  - id: install-and-reload
    name: "Install nginx config and reload service"
    action:
      kind: shell
      command: "install -m 0644 /tmp/xops-app.conf /etc/nginx/conf.d/app.conf && rm -f /tmp/xops-app.conf && nginx -t && systemctl reload nginx"
      timeout: 30s

  - id: copy-static
    name: "Copy release manifest"
    when_tags: [frontend]
    action:
      kind: copy
      source: "./manifest.json"
      dest: "/srv/www/manifest.json"
      mode: "0644"
      overwrite: true
      atomic: true

  - id: verify-script
    name: "Run post-deploy check script"
    on_error: continue
    retries: 2               # 安全步骤重试（范围 0..10，不可与 ensure 同用）；不确定终态绝不重试
    retry_delay: 3s          # 可选正时长退避（需 retries > 0，设 0s 将校验失败）
    action:
      kind: script
      source: "./scripts/verify.sh"
      args: ["--strict"]
      privilege:
        method: none         # 覆盖 settings.privilege，以普通用户运行校验脚本
      work_dir: "/srv/www"
      env:
        APP_ENV: "prod"
      timeout: 30s
```

### 顶层 `settings` 与安全重试规则

- **顶层 `settings`**：配置 Playbook 级别的默认 `concurrency`、`timeout`、`execution` 和 `privilege`。
  - `execution` 参与 7 级继承：`CLI > 步骤 > settings > 节点 > Profiles > 全局 execution: > server`。
  - `privilege` 支持 `method`（`none` / `sudo` / `su` / `doas` / `auto`）、`non_interactive`，以及仅限 `su`/`doas` 的 `prompt_pattern`。
- **步骤重试（`retries` / `retry_delay`）**：
  - `retries` 允许范围为 `0..10`，仅在明确可重试的失败（`not_started` 或非零退出）下触发；一旦进入不确定终态（`unknown` / `do_not_retry`），立即停止重试。
  - `retry_delay` 可选，省略时不等待；显式填写时必须为正时长（如 `3s`，设为 `0s` 会校验失败），且要求 `retries > 0`。
  - `ensure` 步骤禁止设置步骤级 `retries` 和 `retry_delay`。
- **`ensure` 与 `max_retries` 语义**：`ensure` 按 `check` →（检查失败时执行一次）`action` → `post_check` 做单轮收敛，不会在 `action` 或 `post_check` 失败后循环重跑变更。可选的 `max_retries`（`0..10`）仅重试确认未启动（`not_started`）的尝试，遇到 `unknown` 立即停止。
- **提权与模板边界**：
  - 仅 `shell` 和 `script` 动作支持提权；`copy` 和 `template` 走纯 SFTP，不支持 `privilege`，也不继承 `settings.privilege`。
  - `vars` 与 `--var` 仅用于渲染 `template` 源文件，不对 `shell`、`script`、`copy`、`ensure` 字段插值，以保持静态摘要与 `blocked_patterns` 检查的确定性。

### 5 类步骤动作（`action.kind`）

| `kind` | 必填字段 | 可选字段 | 说明 |
| --- | --- | --- | --- |
| `shell` | `command` | `profile`、`privilege`、`work_dir`、`env`、`timeout` | 在远端执行单条命令 |
| `script` | `source` | `symlink_policy`、`args`、`profile`、`privilege`、`work_dir`、`env`、`timeout` | 读取本地脚本并在远端执行（`csh`/`tcsh` 禁止非空 `args`；显式声明 `profile` 时禁止 `interpreter: server` 或 `cmd`） |
| `copy` | `source`、`dest` | `symlink_policy`、`mode`（3/4 位八进制串如 `"0644"`）、`overwrite`、`atomic` | 将本地文件上传到远端路径（**不支持 `privilege`**） |
| `template` | `source`、`dest` | `symlink_policy`、`vars`、`mode`、`overwrite`、`atomic` | 渲染本地模板并上传到远端（**不支持 `privilege`**） |
| `ensure` | `check`、`action` | `max_retries`（`0..10`） | 单轮幂等收敛：`check`（仅允许 `shell` \| `script`）失败时执行一次 `action`（允许 `shell` \| `script` \| `copy` \| `template`）并复查（禁止嵌套 `ensure`） |

### 错误策略（`on_error`）

- `fail_fast`：当前节点首个步骤失败后停止该节点后续步骤，其他节点继续。
- `continue`：记录失败并继续执行当前节点的后续步骤。
- `abort`：任一节点步骤失败后立即取消整批 Playbook 剩余任务。

### 常用命令（生成骨架、查看 Schema、校验与运行）

```bash
# 1. 生成带注释的最小 Playbook 骨架（省略路径或传 '-' 输出到 stdout；指定路径时不覆写已有文件）
xops playbook init deploy.yaml
xops playbook init -

# 2. 查看字段速查表或 Draft 2020-12 JSON Schema（可用于 IDE 自动补全）
xops playbook schema
xops playbook schema --json

# 3. 纯离线校验（不联网、不初始化引擎；报告精确行列号、缺失字段与规范 Digest）
xops playbook validate deploy.yaml
xops playbook validate deploy.yaml --json

# 4. 运行 Playbook（默认展示按节点对齐的步骤执行树）
#    支持 OpenSSH 长别名及 --var、--target、--concurrency、--timeout、--local-root、
#    --dialect/--interpreter/--login、--priv/--sudo/--su/--doas/--privilege*、--password-ref、--prompt-password
xops playbook run deploy.yaml --var app_port=8081 --concurrency 3
xops playbook run deploy.yaml --priv --json   # 显式启用节点/模板持久化提权（未配置或为 none 时回落 auto）
xops play run deploy.yaml --target web-01 --port 2222 --local-root ./release-bundle \
  --privilege auto --password-ref offline/web01-sudo --json
xops playbook run deploy.yaml --sudo --prompt-password

# 5. 从标准输入读取 Playbook（--stdin 或 '-'）
cat deploy.yaml | xops playbook validate --stdin --json
cat deploy.yaml | xops playbook run --stdin --policy strict_operator
```

> 如需将旧版（`v0.16.0` 及更早版本）Playbook 转换为 `version: 2` 格式，请使用 `xops-migrate playbook`（详见 [从旧版升级迁移](./migration)）。

### Playbook 提权链与并发口令提示

- **显式提权链**：`xops playbook run` 默认不隐式继承节点的 `privilege` 配置，按 `CLI 标志 > 步骤 action.privilege > settings.privilege > 不提权` 解析。显式传入 `--priv` 后，若步骤和 `settings` 均未声明提权，则回退到节点/模板配置；仍未配置或为 `none` 时回退到 `auto` 探测。
- **口令解析优先级**：启用提权且未设 `non_interactive` 时，依次按以下顺序求解：`显式 --password-ref > 显式 --prompt-password > 节点/模板 privilege_password_ref > 目标节点 Vault 登录密码复用（仅 sudo/doas；su 严禁复用）`。
- **并发提示串行化**：多节点并发运行且无静态密码时先尝试免密提权。交互终端中若多个节点同时触发口令提示，XOps 会逐个节点串行询问以避免终端输出交错；非 TTY 与 `BatchMode=yes` 下直接失败关闭，不弹提示。与批量 `xops exec` 的区别在于，`exec` 会先并发跑完免密节点，再按 `sudo`/`doas` 与 `su` 分组提示重试（详见 [命令执行与批量并发](./exec)）。

## 2. 安全护栏策略（`policy.guardrail`）

在 `~/.xops/config.yaml` 中设置默认策略档，按需通过 `--policy` 单次覆盖：

| 策略档 | 默认归属 | 行为说明 |
| --- | --- | --- |
| `direct_operator` | CLI 默认 | 完整记录审计并强制拦截黑名单；日常人工 CLI 操作不因常规风险阈值反复弹窗 |
| `strict_operator`（别名 `strict`） | 按需开启 | 启用风险阈值、`node_overrides`、受保护路径检查与受信任人工审批（CLI 真实 TTY / MCP `elicitation/create`）；审计写入失败时报错但不永久锁死短命 CLI |
| `strict_agent` | MCP 默认 | 全量护栏与审批校验，且任何终态审计写失败立即触发不可逆熔断（`engine_halted`），吊销全部活跃句柄并拒绝新请求 |

### 护栏配置示例（`~/.xops/config.yaml`）

```yaml
version: 2
policy:
  cli_default: direct_operator
  mcp_default: strict_agent
  guardrail:
    approval_threshold: moderate    # safe | moderate（默认）| dangerous
    audit_log: ~/.xops/audit.jsonl
    audit_command_mode: redacted    # redacted（默认脱敏）| full（完整命令）| off（仅存摘要）
    approval_ttl: 5m                # 范围 (0, 24h]
    blocked_patterns:               # 与 OS 无关的 UTF-8 Glob 命令黑名单（非正则）
      - "*rm -rf /*"
      - "*mkfs.*"
    protected_paths:                # 省略时默认 ["/etc/**", "C:/Windows/**"]；显式设 [] 可清空默认路径
      - "/etc/**"
      - "C:/Windows/**"
    node_overrides:
      "prod-*":
        approval_threshold: safe
        decision_floor: need_approval # allow | need_approval | deny
      "staging-*": moderate         # 标量简写，等价于仅设置 approval_threshold
```

- **`blocked_patterns` 防误操作拦截**：
  - 使用 UTF-8 Glob 语法（`?`、`*`、`[...]`，非正则）。命中的命令在全部策略档（含 `direct_operator`）下均直接拒绝，且不可审批。
  - 该机制基于原始命令字符串，用于防止误操作，并非不可绕过的 Shell 语义沙箱（引号拼接、脚本编码或子进程间接执行均可绕过纯文本匹配）。实际执行边界由 `strict_agent` 人工审批、审计熔断与远端 OS 最小权限共同提供。
- **风险分级（详见 `xops help policy`）**：
  - **`safe`**：结构化只读操作，如 `sftp ls/stat/read`、`hosts list/get/resolve/probe`、只读 `doctor` 与 `audit` 查询。
  - **`moderate`**：任意远端 Shell/命令执行（`exec`、`ssh`、`playbook`，含 `hostname`/`uptime`）及远端写、改、删操作。在默认 `approval_threshold: moderate` 的 `strict_agent` 下须审批，拒绝时 `--json` 附带 `approval_context`。
  - **`dangerous`**：提权、命中 `protected_paths`、`ssh -A`、非回环或 TUN 转发，以及高危凭据维护操作。
- **最严优先与无条件失败关闭**：命中多条 `node_overrides` 时，无论配置顺序如何，始终取最严格规则。没有可用受信任人工审批通道（真实 TTY 或 MCP `elicitation/create`）时无条件拒绝，不存在自签审批参数。可信开发或测试环境如需免审批，请显式调高 `approval_threshold` 或配置 `node_overrides`。

## 3. 审计日志与崩溃对账（`xops audit`）

每次门控操作都会按阶段（`denied`、`authorized`、`finalized`）同步写入 `~/.xops/audit.jsonl`，并由 `audit.jsonl.lock` 保护。日志恒为规范英文 JSON，不受 `--lang` 影响。每条记录包含节点、动作、风险、`command_digest`、操作摘要（`summary`）以及按 `audit_command_mode` 记录的执行命令（上限 4 KiB，含黑名单拒绝记录）：

- **`redacted`（默认）**：自动将内联凭据（`Bearer`/`Basic`、`user:pass@host`、`sshpass -p`、`mysql -p...`、`redis-cli -a`、`-u user:pass` 等）替换为 `[REDACTED]`，将 PEM 私钥块替换为 `[REDACTED_PRIVATE_KEY]`；环境变量仅记键名，不记录 Vault 或提权密码。
- **`full`**：记录完整命令文本，但仍会清洗控制字符、限制在 4 KiB 内，并隔离 Vault/提权密码与环境变量值。
- **`off`**：不保存命令文本，仅保留 `command_digest` 哈希（非命令工具保留操作摘要）。

### 异常崩溃自动对账

每个运行中的 XOps 进程都在 `~/.xops/run/` 下持有进程锁以追踪在途操作。正常退出时，下次启动不会扫描审计日志；若进程因 `SIGKILL` 或断电异常中止，下次启动（或手动运行 `xops audit reconcile`）会自动检测失效锁文件并向 `audit.jsonl` 补写 `outcome: aborted_by_crash`。

### 审计查询命令

```bash
# 查看最近 20 条聚合操作终态
# list 从头取，tail 从尾取；默认按 operation_id 聚合为单行，加 --all-phases 展开各阶段
xops audit tail --limit 20
xops audit tail --all-phases --limit 20
xops audit list --phase finalized --outcome outcome_unknown --json
xops audit list --node web-01 --trace-id <trace_id>
xops audit tail --search "systemctl" --limit 20

# 按完整 operation_id 或 8 位起前缀查看单次操作的完整详情卡片（未命中或前缀有歧义返回退出码 1）
xops audit inspect <operation_id|prefix>
xops audit inspect <operation_id> --json

# 手动触发跨进程崩溃锁对账
xops audit reconcile --json
```

## 4. 健康诊断与 5 类安全白名单修复（`xops doctor --fix`）

不带 `--fix` 时，`xops doctor` 严格只读、不写盘，用于检查资产图、跳板环路、私钥指纹与全部凭据存储。需要执行本地修复时显式传入 `--fix`，且必须搭配 `--dry-run` 或 `-y`/`--yes`，所有修复操作均写入审计日志：

```bash
# 1. 只读健康检查
xops doctor --check-vault --check-keys --json

# 2. 预览默认 4 类非破坏性安全修复（不写盘）
xops doctor --fix --dry-run --json

# 3. 执行默认 4 类修复，或指定修复类别（--store 仅作用于 vault_prune）
xops doctor --fix --yes
xops doctor --fix --yes --class permissions,vault_prune --store offline --json

# 4. 显式启用第 5 类 orphan_prune 清理无引用孤儿资产（默认不包含在 --fix 中）
xops doctor --fix --dry-run --class orphan_prune --json
xops doctor --fix --yes --class orphan_prune
```

| `--class` 值 | 安全修复内容 |
| --- | --- |
| `permissions` | 收紧 `~/.xops` 目录、配置文件以及所有已配置离线凭据库目录与文件的权限（Unix `0700`/`0600`；Windows 仅当前用户 ACL） |
| `audit_reconcile` | 清理 `~/.xops/run/` 下已死亡进程的残留锁文件并向 `audit.jsonl` 补写 `aborted_by_crash` |
| `vault_prune` | 清理离线凭据库中因中断维护残留的临时文件（保留活跃 `.lock` 文件；可用 `--store <name>` 指定目标库） |
| `key_fingerprint` | 为本地加密私钥补算缺失或待对齐的 SHA-256 指纹并原子写回配置 |
| `orphan_prune`（须显式指定） | 清理不再被任何 `Node`、`Profile`、`default_identity` 或 `adhoc_rules` 引用的孤儿 `Host`/`Identity`/`Profile`（严格保护 `default_identity` 与 `adhoc_rules` 引用的模板） |

## 相关文档

- [命令执行与批量并发](./exec)
- [配置参考](../reference/config)
- [凭据路由与密钥管理](./credentials)
- [故障排查](../troubleshooting/)
