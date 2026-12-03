# 命令执行与批量并发

`xops exec` 统一处理单目标远端命令、单目标与批量受控提权（`sudo`/`su`/`doas`）、脚本执行（`--shell <file|->` 与管道 stdin 脚本）以及多节点并发批量执行，并在全部路径上严格落实启动配置校验与三态执行结果追踪。

## 1. 单目标命令执行

```bash
# 基本用法（支持 -- 分隔远端命令中的 -flag）
xops exec web-01 -- uname -a
xops exec -p 2222 -l deploy -J bastion 192.0.2.10 -- df -h

# 设置工作目录、环境变量、超时与最大捕获字节数
xops exec --workdir /srv/app --env APP_ENV=prod --timeout 30s --max-output-bytes 1048576 web-01 -- ./healthcheck.sh

# 强制分配 PTY（-t / -tt）或禁用 PTY（-T）
xops exec -t web-01 -- top -b -n 1

# 规范 JSON/v2 输出（含 exit_code、outcome_kind、stdout、stderr、do_not_retry）
xops exec --json web-01 -- hostname
```

> 默认最大捕获输出上限为 **4 MiB**（可配置上限 **64 MiB**），单条命令文本上限 **1 MiB**。超过上限时返回结果中会显式标记 `truncated: true`。此外，`--lang <en|zh>` 与 `--json` 须置于 `<target>` 及 `--` 之前，远端命令自带参数（如 `xops exec --lang zh web-01 -- echo --lang=fr`）会原样透传；`--json` 输出中的结构字段名、`outcome_kind`、`do_not_retry` 与 `error_code` 恒为规范英文。

## 2. 受控提权执行（单目标与批量）

`xops exec` 在单目标与批量模式下均支持快捷标志 `--sudo` / `--su` / `--doas`，以及完整策略标志 `--privilege <none|sudo|su|doas|auto>`、`--privilege-non-interactive` 与 `--privilege-prompt-pattern <re2>`（快捷标志不可与 `--privilege*` 策略标志混用）：

```bash
# 使用 Vault 中的提权密码引用（推荐，支持单机与完整并发批量）
xops exec --sudo --password-ref offline/web01-sudo web-01 -- systemctl status nginx
xops exec --tags web --concurrency 5 --sudo --password-ref offline/fleet-sudo -- systemctl reload nginx

# 使用自动探测提权（auto）或自定义 su/doas 口令提示正则
xops exec --privilege auto --password-ref offline/web01-sudo web-01 -- id
xops exec --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --password-ref offline/root-pass web-01 -- id

# 指定目标提权用户（默认 root）或以 --privilege none 临时覆写节点持久化提权策略
xops exec --sudo --privilege-user postgres --password-ref offline/web01-sudo web-01 -- id
xops exec --privilege none web-01 -- id

# 交互式输入提权口令（零明文 CLI 标志；批量模式下自动以单协程顺序执行，避免 TTY 抢占）
xops exec --sudo --prompt-password web-01 -- cat /etc/shadow
xops exec --nodes web-01,web-02 --sudo --prompt-password -- systemctl status nginx
xops exec --su --prompt-password web-01 -- id
xops exec --doas --prompt-password web-01 -- id
```

- **节点级持久化提权策略**：若目标节点已在 `config.yaml` 中配置 `privilege`（`method` / `non_interactive` / `prompt_pattern`）与/或 `privilege_password_ref`（可通过 `xops hosts create-node`/`update-node --privilege ...` 与 `xops creds set-node-privilege --node <id> --store <store>` 设置），未传 CLI 标志时会自动继承生效；传入 `--privilege none` 可显式禁用本次提权。
- **`--privilege-prompt-pattern` 边界**：仅允许在 `su` 与 `doas` 下使用（`sudo`/`none`/`auto` 拒绝）；须为合法 RE2 正则（长度 `<= 256` 字节），仅在有界 **4 KiB** 认证首部窗口内匹配且受 `readyToken` 优先约束。
- **批量提权并发契约**：在批量模式下使用 `--password-ref`、节点持久化 `privilege_password_ref` 或 `--privilege-non-interactive` 时，完整享受 `--concurrency N` 并发度；使用 `--prompt-password`（未指定 `--password-ref`）时，一次读取口令并在同步回调内以**单协程顺序循环（有效并发 = 1）**逐节点执行，严守 `SecretBox` 单协程零逃逸不变量。

## 3. 脚本执行（`--shell <file|->` 与管道 stdin 模式）

`xops exec` 支持执行本地脚本文件或从标准输入管道直接读取脚本文本（受 **1 MiB** 上限约束，自动解析首行可选 `#!` shebang 推导解释器，并与批量选择器及提权完全兼容）：

```bash
# 执行本地脚本文件（--shell 须置于目标主机之前，与位置命令和 -t/-tt PTY 互斥）
xops exec --shell ./scripts/check.sh web-01
xops exec --tags web --concurrency 5 --shell ./scripts/check.sh

# 显式从 stdin 读取脚本（--shell -）
cat ./scripts/check.sh | xops exec --shell - web-01

# 省略位置命令且 stdin 为管道（非 TTY）时自动进入 stdin 脚本模式
printf '#!/usr/bin/env bash\nuname -a\n' | xops exec --tags web

# 存在位置命令时，100% 保持既有 stdin 透传给远端命令的行为（不会被当作脚本）
cat ./data.txt | xops exec web-01 -- grep ERROR
```

| `--shell` 标志 | 位置命令 | `stdin` 是否 TTY | 行为 |
| --- | --- | --- | --- |
| `--shell <path>` | 必须为空 | 任意 | 经 `OperatorReadFS` 读取本地脚本（`<= 1 MiB`）按脚本模式执行 |
| `--shell -` | 必须为空 | 任意 | 读取 `stdin` 至 EOF（`<= 1 MiB`）按脚本模式执行 |
| 未指定 | **非空** | 非 TTY（管道） | 保持既有命令模式，将 `stdin` 透传给远端命令标准输入 |
| 未指定 | **为空** | 非 TTY（管道） | 自动进入 `stdin` 脚本模式（空输入报退出码 `2`） |
| 未指定 | **为空** | TTY | 报用法错误（退出码 `2`） |

> **说明**：`-I` / `--ifile` 主机列表文件永久不支持；多目标请统一使用 `--all`/`--nodes`/`--tags`/`--exclude-*` 或 `xops config import`。

## 4. 多节点并发批量执行

指定 `--all`、`--nodes`、`--tags` 或多个 `--target` 时，`xops exec` 自动进入多节点并发批量模式：

```bash
# 按标签并发执行并排除维护节点
xops exec --tags web --exclude-nodes web-maint-01 --concurrency 5 -- uptime

# 按节点 ID 列表执行，开启实时带前缀流式输出（--stream）与快速失败（--fail-fast）
xops exec --nodes web-01,web-02,web-03 --concurrency 3 --stream --fail-fast -- df -h

# 对全部托管节点执行（排除 canary 标签），并将每节点日志写入沙箱目录（ScopedRootFS）
xops exec --all --exclude-tags canary --out-dir ./batch-logs --timeout 1m -- uname -r

# 显式传入多个任意目标规格
xops exec --target web-01 --target deploy@192.0.2.20 --json -- hostname
```

### 批量选择器与运行时标志

| 标志 | 说明 |
| --- | --- |
| `--all` | 选中资产库中全部托管节点 |
| `--nodes <id,...>` | 按节点 ID 选择（逗号分隔，可重复） |
| `--tags <tag,...>` | 按标签选择（逗号分隔，可重复） |
| `--target <spec,...>` | 显式目标规格（可重复；指定多个时自动进入批量模式） |
| `--exclude-nodes <id,...>` | 批量模式下排除指定节点 ID |
| `--exclude-tags <tag,...>` | 批量模式下排除带指定标签的节点 |
| `--concurrency <n>` | 最大并发节点数 |
| `--fail-fast` | 首个节点失败后立即取消其余待执行节点 |
| `--stream` | 实时将各节点输出按节点前缀流式打印 |
| `--out-dir <dir>` | 通过 `ScopedRootFS` 将每节点 stdout/stderr 落盘到指定目录 |

## 5. 启动配置矩阵（`LaunchProfile`）与 7 级继承

默认情况下，`xops exec` 使用 **`interpreter: server` + `login: inherit`** 直通模式，直接将命令载荷原样发给远端 SSH 默认 Shell，**不假设远端预装 Bash**（Alpine、macOS zsh、fish、csh/tcsh、Windows OpenSSH 均可直接工作）。

全仓启动配置遵循统一 **7 级优先级**：`CLI 标志 > Playbook 步骤 > Playbook settings > 节点 Node.execution > 复用模板 Profiles.execution > 全局 config.yaml execution: > 内置默认（server）`。当需要显式指定解释器、登录模式或跨平台方言引用时，可使用 `--dialect`、`--interpreter`、`--login`：

- `--dialect`：`posix` | `fish` | `csh` | `powershell` | `cmd` | `raw`
- `--interpreter`：`server` | `sh` | `bash` | `zsh` | `fish` | `csh` | `tcsh` | `powershell` | `pwsh` | `cmd`
- `--login`：`disabled` | `login` | `inherit`

```bash
# 显式使用 POSIX bash 或 fish / csh / tcsh
xops exec --dialect posix --interpreter bash --login disabled web-01 -- 'echo "$PATH"'
xops exec --dialect fish --interpreter fish web-01 -- 'status is-login; echo $PATH'
xops exec --dialect csh --interpreter tcsh bsd-01 -- 'echo $path'

# 在 Windows OpenSSH 节点上显式调用 PowerShell / pwsh / cmd
xops exec --dialect powershell --interpreter pwsh win-01 -- 'Get-Service | Select-Object -First 5'
xops exec --dialect cmd --interpreter cmd win-01 -- 'ver'
```

> 若仅提供其中部分参数，CLI 会依据兼容性矩阵自动推导其余默认值（如仅传 `--interpreter bash` 自动补全 `dialect=posix, login=disabled`）；对不合法组合（如 `sh` + `login=login` 或 `raw` + 非 `server`）立即返回退出码 `2`（`usage_error`）。此外，Playbook `script` 动作使用 `csh` / `tcsh` 且携带非空 `args` 时会明确失败关闭（`ErrUnsupportedExecutionCombination`）。

## 6. 三态执行结果与退出码规范

XOps v2 在领域核将所有远端执行结果建模为封闭三态和类型 `ExecutionOutcome`，绝不把不确定故障静默归类为失败或成功：

| `outcome_kind` | 含义 | 可否自动重试 | 退出码 / `do_not_retry` |
| --- | --- | :---: | --- |
| `completed` | 远端进程已结束并回报明确退出状态（退出码或 POSIX 信号） | 视业务幂等性 | 进程退出码（规范化至 `0..255`）或 `128 + signal`；若终态审计写失败则强制非零 |
| `not_started` | 在建连、认证、护栏拒绝或启动前失败，远端命令**确定未开始** | **是** | `255`（`ExitSSHError`） |
| `unknown` | 命令已启动但中途断连、超时或未收到退出状态，**无法确定远端是否已生效** | **严禁自动重试** | `255`，JSON 中强制置位 `"do_not_retry": true` |

> **安全铁律**：收到 `outcome_unknown`（或 `do_not_retry: true`）后，切勿盲目重放写操作或变更命令；请先通过只读命令或 `xops audit tail` 确认远端实际状态。
