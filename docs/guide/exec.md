# 命令执行与批量并发

`xops exec` 支持单机命令执行、显式提权（`sudo`/`su`/`doas`）、本地或管道脚本执行（`--shell <file|-> -- <args...>`）以及多节点并发批量执行，并在所有模式下记录明确的三态执行结果。

## 1. 单目标命令执行

```bash
# 基本用法（用 -- 分隔远端命令自带的 -flag）
xops exec web-01 -- uname -a
xops exec web-01 -vvv uname -a
xops exec --port 2222 --user deploy --proxy-jump bastion 192.0.2.10 -- df -h

# 工作目录、环境变量、超时与输出上限
xops exec --workdir /srv/app --env APP_ENV=prod --timeout 30s --max-output-bytes 1048576 web-01 -- ./healthcheck.sh

# 分配或禁用 PTY（策略级 RequestTTY 仅适用于 xops ssh）
xops exec -t web-01 -- top
xops exec -tt web-01 -- htop

# 结构化 JSON 输出（-t/-tt 交互 PTY 不支持 --json）
xops exec web-01 --json -- hostname
```

### 常用单目标执行标志

| 标志 | 说明 |
| --- | --- |
| `--workdir <remote_path>` | 在指定远端工作目录下运行命令 |
| `--env <K=V>` | 注入环境变量（可重复） |
| `--timeout <duration>` | 单次命令执行超时 |
| `--max-output-bytes <n>` | 捕获输出上限（默认 **4 MiB**，最大 **64 MiB**；超限时结果标记 `truncated: true`） |
| `--encoding <auto\|utf8\|raw>` | 输出编码模式：`auto`（默认，自动解码 Windows `cmd` 非 UTF-8/GBK 文本）\| `utf8` \| `raw`（原样输出二进制字节） |
| `-t` / `-tt` / `-T` | 分配 PTY / 强制分配 PTY / 禁用 PTY（与 `--json` 及 `--shell` 互斥） |
| `-S` / `--control-path` / `--socket <path>` | 复用指定 ControlMaster 套接字 |
| `-p`/`--port`、`-l`/`--user`、`-i`/`--identity`、`-J`/`--proxy-jump`、`-o`/`--option`、`-c`/`--cipher`、`-4`/`--ipv4`、`-6`/`--ipv6`、`-v`/`--verbose`、`-q`/`--quiet` | 标准 OpenSSH 连接与诊断选项 |

- **参数拼接**：位置命令词按空格拼接后交给远端 Shell 执行（与 OpenSSH 一致）。复合逻辑或嵌套引号建议整体加单引号（如 `'cmd1 && cmd2'`）或改用 `--shell -`。单条命令文本上限为 **1 MiB**。
- **标志解析**：已知本地标志（含 `--lang`、`--color`）可写在目标主机之前或之后，持续识别至首个远端命令词或 `--`，其后参数原样透传（如 `xops exec --lang zh --color=never web-01 -- ls --color=always`）。
- **输出透传与 JSON**：单目标的远端 `stdout`/`stderr` 原始字节流原样输出，不添加 ANSI 转义码。`--json` 输出包含 `exit_code`、`outcome_kind`、`stdout`、`stderr` 与 `do_not_retry`。

## 2. 受控提权执行（显式启用，单机与批量）

`xops exec` 采用显式提权策略：未传入提权标志时，不会隐式继承节点或 Profile 中保存的 `privilege` 配置，避免常规查询意外提权。需要提权时显式传入 `--priv`、`--sudo`、`--su`、`--doas` 或 `--privilege <none|sudo|su|doas|auto>`（互相互斥）：

```bash
# 使用节点/模板配置的提权策略（未配置、为 none 或临时主机时回落 auto 探测）
xops exec --priv web-01 -- id
xops exec --nodes web-01,web-02 --priv -- systemctl status nginx

# 使用 Vault 提权密码引用（支持完整批量并发）
xops exec --sudo --password-ref offline/web01-sudo web-01 -- systemctl status nginx
xops exec --tags web --concurrency 5 --sudo --password-ref offline/fleet-sudo -- systemctl reload nginx

# 自动探测、指定目标用户、自定义 su/doas 提示正则或握手超时（超时仅单目标）
xops exec --privilege auto --password-ref offline/web01-sudo web-01 -- id
xops exec --sudo --privilege-user postgres --privilege-timeout 20s web-01 -- id
xops exec --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --password-ref offline/root-pass web-01 -- id
xops exec --privilege none web-01 -- id

# 交互输入提权口令（无明文 CLI 参数；免密 sudoers 不弹窗）
xops exec --sudo web-01 -- cat /etc/shadow
xops exec --sudo --prompt-password web-01 -- cat /etc/shadow
xops exec --nodes web-01,web-02 --sudo --prompt-password -- systemctl status nginx

# 交互式 Raw-TTY 提权单命令（-t/-tt 支持按键、缩放与 ~. 断连）
xops exec -t --sudo web-01 -- top

# 单目标位置参数模式的自动记忆覆写（批量模式与 --target 不支持 --remember）
xops exec --remember --alias edge-01 deploy@192.0.2.50 -- uname -a
xops exec --no-remember deploy@192.0.2.50 -- uname -a
```

### 提权口令、超时与并发要点

- **口令解析优先级**：
  - 未启用 `--privilege-non-interactive` 时，按 `显式 --password-ref > 显式 --prompt-password > 节点/模板 privilege_password_ref > 目标节点 Vault 登录密码复用` 顺序求解（仅限 `sudo`/`doas`，`su` 禁止复用登录密码）。
  - 无可用凭据时先尝试免密，仅在交互终端下按需提示输入并复用热连接；非 TTY、`BatchMode=yes` 与 MCP 模式下直接失败关闭。
  - 标志区分：修改节点持久化提权引用使用 `xops hosts node update --priv-password-ref`（或 `xops creds set-node-privilege`），`xops exec` 运行期使用 `--password-ref`。
- **失败隔离**：远端缺失 `sudo`/`doas`/`su`、不在 `sudoers` 或缺少控制终端（`requiretty`）会立即报错并归类为 `not_started`，不会误报密码错误或重复弹窗。
- **`--privilege-non-interactive`**：仅允许免密提权（如 `sudo -n` / `doas -n`），不读取凭据库密码也不弹窗。
- **`--privilege-timeout <duration>`**：仅限单目标模式，批量模式拒绝。
- **`--privilege-prompt-pattern <regex>`**：仅允许配合 `su` / `doas`（正则长度 `<= 256` 字节，仅在认证首部 4 KiB 窗口内匹配）。
- **批量提权并发**：
  - 使用 `--password-ref`、节点持久化 `privilege_password_ref`、自动复用登录密码或 `--privilege-non-interactive` 时，按完整的 `--concurrency N` 并发执行。
  - 显式传入 `--prompt-password` 时，提示输入一次后按单协程顺序执行。
  - 未传 `--prompt-password` 的并发批量中，若个别节点需要交互口令，待其余并发节点完成后，按凭据域分组（`sudo`/`doas` 组与 `su` 组隔离）分别交互提示，并复用热连接顺序重试。

## 3. 脚本执行（`--shell <file|->` 与管道 stdin）

`xops exec` 支持执行本地脚本文件或管道传入的脚本（上限 **1 MiB**，自动识别 `#!` shebang），可通过 `-- <args...>` 安全传递位置参数 `$1..$N`，并与批量模式及提权兼容：

```bash
# 本地脚本（--shell 可写在目标前后，与位置命令及 -t/-tt 互斥；参数写在 -- 后）
xops exec --shell ./scripts/check.sh web-01
xops exec web-01 --shell ./scripts/deploy.sh -- "release v2" --dry-run
xops exec --tags web --concurrency 5 --shell ./scripts/deploy.sh -- prod canary

# 跟随操作员本地脚本软链（默认 --symlink-policy reject；仅对 --shell <file> 生效）
xops exec --shell ./scripts/current.sh --symlink-policy follow_operator_source web-01 -- --check

# 从标准输入读取脚本并传参
cat ./scripts/deploy.sh | xops exec --shell - web-01 -- arg1 "arg 2"

# 省略位置命令与 -- 且 stdin 为管道时，自动进入零参 stdin 脚本模式
printf '#!/usr/bin/env bash\nuname -a\n' | xops exec --tags web

# 提供位置命令时保持标准 stdin 透传（不作为脚本解析）
cat ./data.txt | xops exec web-01 -- grep ERROR
```

| `--shell` 标志 | `--` / 位置命令 | `stdin` 类型 | 行为 |
| --- | --- | --- | --- |
| `--shell <path>` | 无位置命令；可选 `-- <args...>` | 任意（**不转发本机 `stdin`**） | 读取本地脚本（`<= 1 MiB`，默认拒绝软链）并独占远端 `stdin` 传输脚本文本；`--` 后参数作为 `$1..$N` |
| `--shell -` | 无位置命令；可选 `-- <args...>` | 任意 | 读取本机 `stdin` 至 EOF（`<= 1 MiB`）作为脚本执行；`--` 后参数作为 `$1..$N` |
| 未指定 | **非空位置命令**（含 `-- <cmd>`） | 非 TTY（管道） | 普通命令模式，将本机 `stdin` 透传给远端命令 |
| 未指定 | **无位置命令且无 `--`** | 非 TTY（管道） | 自动进入零参 `stdin` 脚本模式（空输入返回退出码 `2`） |
| 未指定 | **无位置命令** | TTY | 用法错误（退出码 `2`） |

> **注意**：`--shell <file>` 独占远端标准输入用于传输脚本，**不会转发本机 `stdin`**（避免在 `while read h; do xops exec --shell ...; done < hosts.txt` 循环中吞掉宿主输入）。需要向脚本传参请用 `-- <args...>`；需要向远端命令透传管道数据请使用普通位置命令模式。

## 4. 多节点并发批量执行

传入 `--all`、`--nodes`、`--tags` 或多个 `--target` 时，`xops exec` 自动进入并发批量模式（位置目标 `<target>` 与批量选择器严格互斥）：

```bash
# 按标签并发执行并排除维护节点
xops exec --tags web --exclude-nodes web-maint-01 --concurrency 5 -- uptime

# 按节点 ID 列表执行，开启实时带前缀流式输出（--stream）与快速失败（--fail-fast）
xops exec --nodes web-01,web-02,web-03 --concurrency 3 --stream --fail-fast -- df -h

# 对全部托管节点执行（排除 canary），并将每节点日志落盘到独立目录
xops exec --all --exclude-tags canary --out-dir ./batch-logs --timeout 1m -- uname -r

# 显式传入多个目标规格
xops exec --target web-01 --target deploy@192.0.2.20 --json -- hostname
```

### 批量选择器与运行时标志

| 标志 | 说明 |
| --- | --- |
| `--all` | 选中全部托管节点 |
| `--nodes <id,...>` | 按节点 ID 选择（逗号分隔，可重复） |
| `--tags <tag,...>` | 按标签选择（逗号分隔，可重复） |
| `--target` / `--targets <spec,...>` | 显式目标规格（可重复；指定多个时进入批量模式） |
| `--exclude-nodes <id,...>` | 排除指定节点 ID（支持 `user@host`） |
| `--exclude-tags <tag,...>` | 排除带指定标签的节点 |
| `--concurrency <n>` | 最大并发节点数 |
| `--fail-fast` | 首个节点失败后立即取消其余待执行节点 |
| `--stream` | 按节点别名逐行（`[alias]`）实时流式打印输出（启用色彩时按节点标签确定性分配 6 种 ANSI 前景色，远端载荷字节原样输出） |
| `--out-dir <dir>` | 将每节点输出写入指定沙箱目录（`node-<alias>.std*.log`） |
| `--encoding <mode>` | 输出编码：`auto`（默认）\| `utf8` \| `raw` |

- **别名保留与多目标校验**：输出标题、`--stream` 前缀、`--out-dir` 文件名及 `--json` 的 `display_target` 均保留用户输入别名。若误把逗号分隔的多目标写成位置参数（如 `xops exec a,b uname`），CLI 会直接提示改用 `--nodes a,b`。
- **状态徽章与着色**：人类输出区分 `[成功]`、`[失败 exit=N]`、`[信号终止 SIG...]`、`[未启动]` 与 `[终态未知 - 严禁重试]`。`--color <auto|always|never>`（以及 `XOPS_COLOR`、`NO_COLOR`）统一控制状态徽章、节点标题与 `--stream` 的确定性 6 色 `[alias]` 前缀着色，每条前缀后立即重置样式，不改写远端输出字节。
- **结构化输出字段**：批量 `--json` 包含每节点 `display_target`、`exit_code`、`signal`、`stdout`、`stderr`、`stdout_bytes`、`stderr_bytes` 与截断标记。

## 5. 执行环境配置（方言、解释器与跨平台兼容）

默认情况下，`xops exec` 使用 **`interpreter: server` + `login: inherit`** 直通模式，直接将命令交给远端默认 SSH Shell，不假设远端预装 Bash（Linux/Alpine、macOS zsh、fish、BSD csh/tcsh、Windows OpenSSH 均可直接工作）。

配置按 7 级优先级生效：`CLI 标志 > Playbook 步骤 > Playbook settings > 节点 execution > Profile execution > 全局 execution > 内置默认（server）`。需要显式指定时使用：

- `--dialect`：`posix` | `fish` | `csh` | `powershell` | `cmd` | `raw`
- `--interpreter`：`server` | `sh` | `bash` | `zsh` | `fish` | `csh` | `tcsh` | `powershell` | `pwsh` | `cmd`
- `--login`：`disabled` | `login` | `inherit`

```bash
# 显式使用 POSIX bash、fish 或 FreeBSD tcsh
xops exec --dialect posix --interpreter bash --login disabled web-01 -- 'echo "$PATH"'
xops exec --dialect fish --interpreter fish web-01 -- 'status is-login; echo $PATH'
xops exec --dialect csh --interpreter tcsh bsd-01 -- 'echo $path'

# Windows OpenSSH 节点（PowerShell / pwsh / cmd）
xops exec --dialect powershell --interpreter pwsh win-01 -- 'Get-Service | Select-Object -First 5'
printf 'Write-Output "HELLO $args"; exit 42\n' | xops exec --dialect powershell --shell - win-01 -- world
xops exec --dialect cmd --interpreter cmd win-01 -- 'ver'
xops exec --encoding raw win-01 -- 'type data.bin' > data.bin
```

- **Windows 编码与输出**：PowerShell 自动启用 UTF-8 并抑制进度噪音；`cmd` 默认按 `--encoding auto` 解码中文 GBK 等非 UTF-8 文本，导出二进制数据时请加 `--encoding raw`。
- **部分覆写与组合校验**：只传部分参数时会自动补齐兼容默认值（如 `--interpreter bash` 自动补全 `dialect=posix, login=disabled`）；非法组合（如 `sh` + `login=login`）立即返回退出码 `2`。
- **`--shell` 解释器解析**：
  - 按 `CLI --interpreter > #! shebang > sh` 顺序解析；省略 `--dialect` 时自动继承节点/模板/全局的外层登录壳方言，使带参 `#!/bin/bash` 脚本可在 `csh`/`fish` 登录壳主机上运行。
  - Windows `cmd` 节点未指定方言、解释器或 `#!` 时会直接报错并提示传入 `--dialect powershell`；`csh`/`tcsh` 脚本解释器不支持传递非空位置参数。

## 6. 三态执行结果与退出码

XOps 将每台主机的执行终态严格区分为三种状态，避免将不确定断连误判为失败或成功：

| `outcome_kind`（JSON） | 含义 | 自动重试 | 单目标退出码 | 批量模式退出码 |
| --- | --- | :---: | --- | --- |
| `completed` | 远端进程已结束并回报明确状态 | 视命令幂等性 | 远端退出码（`0..255`）或 `128 + signal`（审计写失败强制非零） | 全部节点成功为 `0`；任一节点非零/失败/未启动/未知时返回 **`1`** |
| `not_started` | 建连、认证、护栏拒绝或启动前失败，远端**确定未执行** | **可以** | `255` | **`1`** |
| `unknown` | 命令已启动但中途断连、超时或丢失退出状态，**无法确认是否生效** | **禁止自动重试** | `255`（交互文本模式 `Ctrl-C` 返回 `130`；`--json` 模式返回 `255`）；JSON 置 `"do_not_retry": true` | **`1`**（节点级标记 `"do_not_retry": true`） |

> **重试安全规则**：JSON 返回 `"outcome_kind": "unknown"`（错误信封 `error_code: "outcome_unknown"`）或 `"do_not_retry": true` 时，切勿盲目重放写操作；请先用只读检查或 `xops audit tail` 核实远端状态。

## 相关文档

- [SSH、隧道与多路复用](./ssh)
- [主机资产、复用模板与配置同步](./hosts)
- [凭据路由与密钥管理](./credentials)
- [Playbook、护栏与审计](./automation)
