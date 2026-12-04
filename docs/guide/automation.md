# Playbook v2、护栏与审计

XOps v2 将声明式多节点编排（`xops playbook` / `xops play`）、能力门控护栏（`PolicyProfile` + `policy.guardrail`）与同步 Fail-Closed 审计日志（`xops audit`）深度整合，保证每一次远端变更均经过统一风险评估、确定性摘要绑定与可追溯审计闭环。

## 1. Playbook v2 声明式编排

Playbook v2 同时支持 **YAML** 与严格 **JSON** 文档，且统一经过 `core/domain/playbook` 判别式校验器：强制 `version: 2`，严格拒绝未知字段、重复键、YAML 别名引用、JSON `null` 动作、嵌套 `ensure` 与篡改摘要。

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
    method: sudo           # none | sudo | su | doas | auto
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
      max_retries: 1

  - id: upload-conf
    name: "Render and atomically publish nginx config"
    action:
      kind: template
      source: "./templates/nginx.conf.tmpl"
      dest: "/etc/nginx/conf.d/app.conf"
      vars:
        listen_port: "8080"
      mode: "0644"
      overwrite: true
      atomic: true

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
    retries: 2               # 安全步骤重试（0..255）；遇 OutcomeUnknown 绝不重试
    retry_delay: 3s          # 基于注入时钟的可取消等待（零 time.Sleep）
    action:
      kind: script
      source: "./scripts/verify.sh"
      args: ["--strict"]
      privilege:
        method: none         # 覆盖 settings.privilege，以普通用户执行校验脚本
      work_dir: "/srv/www"
      env:
        APP_ENV: "prod"
      timeout: 30s
```

### 顶层 `settings` 与步骤级安全重试

- **顶层 `settings`**：统一声明 Playbook 级默认 `concurrency`、`timeout`、`execution`（参与 7 级 `LaunchProfile` 继承：`CLI > 步骤 > settings > Node > Profiles > 全局 execution: > server`）与 `privilege`（`method: none|sudo|su|doas|auto`、`non_interactive`、以及仅限 `su`/`doas` 的 `prompt_pattern`）。
- **步骤级安全重试（`retries` / `retry_delay`）**：
  - `retries`（`0..255`）与 `retry_delay`（默认 `0s`，使用时钟可取消退避）仅在确认可安全重放的失败（如 `not_started` 或非零退出）下触发；**一旦进入 `OutcomeUnknown`（不确定远端是否已执行），系统立即中止重试并标记 `do_not_retry`**。
  - `ensure` 步骤遵循幂等状态机（`EnsureFSM`），每次收敛循环受 `max_retries` 约束且遇 `OutcomeUnknown` 立刻停机。
- **动作级 `privilege` 与模板插值边界**：仅 `shell` 与 `script` 动作支持内联 `privilege` 覆写（纯 SFTP 动作 `copy`/`template` 拒绝 `privilege`）；`vars` 与 `extra_vars` 永久仅在 `template` 源文件内容渲染时生效，不对 `shell`/`script`/`copy`/`ensure` 字段做 <code v-pre>{{ .Var }}</code> 插值，确保静态 AST 摘要与 `blocked_patterns` 审计的确定性。

### 5 类封闭步骤动作（`action.kind`）

| `kind` | 必填字段 | 可选字段 | 说明 |
| --- | --- | --- | --- |
| `shell` | `command` | `profile`、`privilege`、`work_dir`、`env`、`timeout` | 在远端执行单条命令 |
| `script` | `source` | `symlink_policy`、`args`、`profile`、`privilege`、`work_dir`、`env`、`timeout` | 读取本地脚本并按启动配置在远端执行（`csh`/`tcsh` 禁止非空 `args`） |
| `copy` | `source`、`dest` | `symlink_policy`、`mode`（3/4 位八进制串如 `"0644"`）、`overwrite`、`atomic` | 将本地文件上传至远端目标路径（**拒绝 `privilege`**） |
| `template` | `source`、`dest` | `symlink_policy`、`vars`、`mode`、`overwrite`、`atomic` | 渲染本地模板并上传至远端（**拒绝 `privilege`**） |
| `ensure` | `check`、`action` | `max_retries` | 幂等状态收敛：`check` 失败时执行 `action` 并复查（禁止嵌套 `ensure`） |

### 错误策略（`on_error`）

- `fail_fast`：当前节点首个步骤失败后立即停止该节点后续步骤，其他节点继续执行。
- `continue`：记录失败并继续执行当前节点的后续步骤。
- `abort`：任一节点步骤失败后立即取消整批 Playbook 剩余任务。

### 校验与运行命令

```bash
# 1. 纯离线 AST / Schema 校验（不初始化 Engine、不触碰远端、输出规范 Digest）
xops playbook validate deploy.yaml
xops playbook validate deploy.yaml --json

# 2. 运行 Playbook（支持 8 项 OpenSSH 长别名 --port/--user/--identity/--proxy-jump/--cipher/--ipv4/--ipv6/--option，以及 --var、--target、--concurrency、--timeout、--scoped-root、--dialect/--interpreter/--login、--privilege*、--privilege-password-ref、--prompt-privilege-password 与 '--' 分隔符）
xops playbook run deploy.yaml --var app_port=8081 --concurrency 3
xops play run deploy.yaml --target web-01 --port 2222 --scoped-root ./release-bundle \
  --privilege auto --privilege-password-ref offline/web01-sudo --json
xops playbook run deploy.yaml --privilege sudo --prompt-privilege-password

# 3. 从标准输入读取 Playbook（--stdin 或 '-'；位置参数 <file> 与生效中的 --file/--stdin 互斥，--file 与 --stdin 互为末次覆盖，拒绝空白路径，支持 --stdin=false 撤销先前 --stdin）
cat deploy.yaml | xops playbook validate --stdin --json
cat deploy.yaml | xops playbook run --stdin --policy strict
```

> 若 Playbook 运行报告中包含 `OutcomeUnknown` 步骤，CLI 将返回非零退出码并明确警示检查远端状态后再决定后续操作，严禁自动重试不确定变更。如需将旧版 Playbook 转换为 v2 YAML，请使用 `xops-migrate playbook`（详见 [从旧版升级至 v2](./migration)）。

### 提权口令解析优先级与并发交互契约

- **唯一 4 级口令优先级（`xops playbook run`）**：当步骤、`settings.privilege` 或 CLI `--privilege` 启用提权且未启用 `non_interactive: true` / `--privilege-non-interactive` 时，凭据严格按以下顺序求解：
  `显式 --privilege-password-ref > 显式 --prompt-privilege-password > 节点/模板 privilege_password_ref > 目标跳 Vault 登录密码自动复用（仅限 sudo、doas 及 auto 探测为 sudo/doas，经 INV-E2 作用域校验；su 严禁复用登录密码）`。
  即使节点已配置 `privilege_password_ref`，显式传入 `--prompt-privilege-password` 也会优先采用交互输入；显式/节点引用认证失败、以及策略/权限硬拒绝（如不在 `sudoers` 或缺少控制终端 `requiretty`）均立即失败关闭，绝不降级弹窗。
- **并发按需提示串行化（`PromptGuard`）与非交互失败关闭**：多节点并发运行 Playbook 且无适用静态密码时，先尝试免密（`NOPASSWD`/root 零弹窗通过）；在交互式终端中，当并发节点触发按需提权口令询问（或隐式复用的登录密码被远端拒绝）时，共享 **`PromptGuard`** 互斥守卫将按节点串行化终端提示，杜绝多协程抢占 TTY 与提示交错，且全部取密位于连接池租约之外，严守 `SecretBox` 单协程零逃逸不变量。在非 TTY、`BatchMode=yes` 或 MCP（显式 `PrivilegePromptDeny` 且 `Interaction == nil`）下严格零弹窗失败关闭。
- **与批量 `xops exec` 的延迟提示分组区分**：与 Playbook 按节点经 `PromptGuard` 串行按需提示不同，多节点批量 `xops exec` 在并发阶段不中断工作协程，而是将确需交互口令的节点延迟到主协程汇合后，按提权方法分组（`sudo`/`doas` 用户口令组与 `su` 目标用户口令组分开）各提示一次并顺序重试（详见 [命令执行与批量并发](./exec)）。

## 2. 安全护栏策略（`PolicyProfile` & `policy.guardrail`）

XOps v2 通过**策略配置档（`PolicyProfile`）**与**护栏规则（`policy.guardrail`）**实现统一防线，可在 `~/.xops/config.yaml` 中设定默认值，并在每次调用时经 `--policy` 覆写：

| 策略配置档 | 默认归属 | 行为说明 |
| --- | --- | --- |
| `direct_operator` | CLI 默认 | 执行完整审计闭环与显式 `Deny` 拦截；不因常规风险阈值对直接人工 CLI 操作重复弹窗 |
| `strict` / `strict_operator` | 按需开启 | 启用完整风险阈值、`node_overrides`、受保护路径检查与审批挑战；审计写失败时向调用方报错但不永久锁死短命 CLI |
| `strict_agent` | MCP 默认 | 启用全量护栏与审批校验，且任何终态审计写失败（`AuditPostWriteError`）立即触发不可逆 **`Halted` 熔断态**，吊销全部活跃受管句柄并拒绝所有新请求 |

### 护栏配置示例（`~/.xops/config.yaml`）

```yaml
version: 2
policy:
  cli_default: direct_operator
  mcp_default: strict_agent
  guardrail:
    approval_threshold: moderate    # safe | moderate | dangerous（三态）
    no_elicit_fallback: challenge   # deny（零值默认）| challenge（两步审批信封）
    audit_log: ~/.xops/audit.jsonl
    approval_ttl: 5m                # 范围 (0, 24h]
    blocked_patterns:               # 与操作系统无关的 UTF-8 Glob 命令黑名单（非正则）
      - "*rm -rf /*"
      - "*mkfs.*"
    protected_paths:
      - "/etc/**"
      - "/root/**"
      - "C:/Windows/**"
    node_overrides:
      "prod-*":
        approval_threshold: safe
        decision_floor: need_approval # allow | need_approval | deny
      "staging-*": moderate         # 标量简写，等价于仅设置 approval_threshold
```

- **`blocked_patterns` 强制拒绝**：按与操作系统无关的 UTF-8 Glob 语法（`?`/`*`/`[...]`，不解析正则）匹配远端命令文本；一旦命中，在**全部策略档（包括 `direct_operator`、`strict_operator`、`strict_agent`）**下均直接 `Deny` 拒绝，并被编码进 `PolicyDigest` 摘要（修改规则将使未过期的旧审批信封立即失效）。
- 命中 `protected_paths` 时风险级别至少提升至 `dangerous`。
- 节点通配符匹配规则遵循并半格折叠（多重命中自动取最严判定，与声明顺序无关）。
- `no_elicit_fallback: deny` 在非交互环境中遇到需审批操作直接拒绝；`challenge` 则签发带加密摘要（`envelope_digest`）与有效期（`approval_ttl`）的 `ApprovalEnvelope` 供客户端展示并二次提交核验（防重放、防目标篡改）。

## 3. 审计日志与 O(1) 跨进程崩溃对账（`xops audit`）

每次授权操作均按生命周期写入 `~/.xops/audit.jsonl`（每行规范英文 JSON/v2，不受 `--lang` / `XOPS_LANG` 影响，经 `audit.jsonl.lock` 旁路锁保护），阶段包括 `denied`、`authorized` 与 `finalized`。

### O(1) 进程锁崩溃对账机制

- 每个运行中的 XOps 引擎进程在 `~/.xops/run/<ProcessInstanceID>.lock` 持有内核独占锁，并以只追加协议（`+<opID>` / `-<opID>`）追踪在途未闭合操作。
- **干净启动 O(1)**：若 `run/` 下没有已死亡进程的残留锁文件，启动阶段完全不扫描 `audit.jsonl`。
- **异常崩溃恢复**：当发现某进程被 `SIGKILL`/断电中止遗留的 `.lock` 文件时，通过非阻塞 `TryLock` 确认原进程已死亡，对比 `audit.jsonl` 补写 `outcome: aborted_by_crash` 记录，并在持锁态安全截断清空后删除残留锁文件。

### 审计查询与手工对账命令

```bash
# 查看最近 50 条审计记录（list 从头取，tail 从尾取）
xops audit tail --limit 20
xops audit list --phase finalized --outcome outcome_unknown --json
xops audit list --node web-01 --trace-id <trace_id>

# 按 OperationID 检视单次操作的完整生命周期轨迹
xops audit inspect <operation_id> --json

# 显式触发跨进程崩溃锁对账（CLI 引擎与 MCP Server 启动时亦会自动执行）
xops audit reconcile --json
```

## 4. 健康诊断与 4 类确定性安全修复（`xops doctor --fix`）

`xops doctor` 在不传 `--fix` 时**恒严格只读、零磁盘写副作用**（全面检查资产图、Tarjan DAG、私钥指纹与全部已配置凭据库）。需要原地安全修复时，可显式启用 `--fix`（强制要求同时传入 `--dry-run` 或 `-y`/`--yes`，经 `CapMutate` 门控与完整审计记录）：

```bash
# 1. 默认只读健康诊断
xops doctor --check-vault --check-keys --json

# 2. 先预览 4 类安全白名单修复计划（零写盘）
xops doctor --fix --dry-run --json

# 3. 确认应用全部或指定类别的确定性修复
xops doctor --fix --yes
xops doctor --fix --yes --class permissions,audit_reconcile --store offline --json
```

`--fix` 仅允许以下 **4 类确定性安全白名单**（绝不执行猜测性删除或重写配置逻辑）：

| `--class` 值 | 修复行为 |
| --- | --- |
| `permissions` | 经 `ports.PermissionTightener` 收紧 `~/.xops` 目录与配置文件权限（Unix `O_NOFOLLOW` + `uid == euid` `Fchmod` `0700`/`0600`；Windows Owner-Only DACL） |
| `audit_reconcile` | 复用 O(1) 进程锁崩溃对账，清理死亡进程残留 `.lock` 并补写 `aborted_by_crash` |
| `vault_prune` | 调用离线库安全 `Prune` 清理中断维护残留临时文件（严禁删除活跃 `.lock`） |
| `key_fingerprint` | 按 `INV-F1` 为本地加密私钥补算缺失或待对齐的规范 SHA-256 指纹（CAS 写回） |
