# SFTP 与 SCP 文件传输

XOps 提供三套互补的文件传输工具，本机侧统一启用目录沙箱与防路径穿越保护，远端侧严格遵循 SFTP v3 原子替换语义：

| 场景 | 推荐命令 | 特点 |
| --- | --- | --- |
| 上传/下载文件或目录、批量多目标分发、双远端直转 | `xops scp` | 并行分片、断点续传、写前覆盖确认、IEC 尺寸与进度条 |
| 脚本与自动化中的单步原子远端文件操作 | `xops sftp <子命令>` | 15 项单步原子操作（含 `patch` 文本修补与 `--json` 输出），无需远端 Shell |
| 交互式浏览、批量传输与探索远端文件 | `xops sftp <target>` | 常驻会话纯 Go 交互式 Shell，支持 Tab 补全、类 Zsh 历史搜索与多级 Glob |

## 1. 并行可续传传输（`xops scp`）

`xops scp` 支持单目标上传、单目标下载、批量多目标上传以及双远端零本地落盘流式直转。人类输出使用 IEC 字节单位（`B`/`KiB`/`MiB`/`GiB`），`--json` 保留精确字节整型与可选的 `files_skipped` 字段。动态宽度进度条仅输出到 `stderr`（着色受 `--color`、`XOPS_COLOR`、`NO_COLOR` 独立控制，遇 `--json`、`-q`/`--quiet`、`--no-progress`、`TERM=dumb` 或非 TTY 自动关闭）：

```bash
# 上传本地文件（交互终端遇已存在目标先确认；-f 覆盖，-n 跳过/拒绝）
xops scp ./release.tar.gz web-01:/srv/releases/
xops scp -f ./release.tar.gz web-01:/srv/releases/release.tar.gz
xops scp -n --perm 0644 ./app.conf web-01:/etc/app/app.conf

# 递归上传目录（并行分片、断点续传、保留权限与时间，或跳过软链）
xops scp -r -p --resume --concurrency 4 --chunk-size 1048576 ./dist web-01:/srv/app/
xops scp -r --symlink-policy skip ./dist web-01:/srv/app/

# 批量多目标上传（默认拒绝覆盖，需覆盖请显式加 -f）
xops scp -f --tags web --exclude-nodes web-maint-01 --concurrency 5 --fail-fast ./app.conf /etc/app/app.conf

# 远端到远端零本地落盘流式直转（可选 --src-privilege / --dst-privilege 分别提权）
xops scp web-01:/srv/backup.tar.gz web-02:/srv/restore/backup.tar.gz
xops scp --src-privilege sudo --dst-privilege sudo --password-ref offline/fleet-sudo web-01:/etc/app.conf web-02:/etc/app.conf

# 提权 sftp-server 写入受限目录（显式启用；--priv 沿用节点/模板配置或回落 auto）
xops scp --priv ./nginx.conf web-01:/etc/nginx/nginx.conf
xops scp --sudo --password-ref offline/web01-sudo ./nginx.conf web-01:/etc/nginx/nginx.conf

# 下载远端文件或目录（默认拒绝软链；可选 skip、follow 或 contained_relative）
xops scp web-01:/var/log/app.log ./app.log
xops scp -r --symlink-policy follow --local-root ./downloads --max-files 500 --max-bytes 1073741824 web-01:/srv/artifacts ./artifacts

# 单目标自动记忆覆写，或校验 SHA-256 摘要并输出 JSON
xops scp --remember --alias edge-01 ./probe.txt deploy@192.0.2.50:/tmp/probe.txt
xops scp --expected-digest sha256:<hex> --json web-01:/srv/release.bin ./release.bin
```

> **前置提示**：`xops scp` 要求远端目标父目录已存在；若缺失请先执行 `xops sftp mkdir <target> <dir>`（如需自动创建父目录，也可使用单步 `xops sftp write --create-parents`）。Windows 远端路径请统一使用正斜杠（如 `win:/C:/Users/admin/file.txt`）。

### `xops scp` 常用标志

| 标志 | 说明 |
| --- | --- |
| `-P`/`--port`、`-l`/`--user`、`-i`/`--identity`、`-J`/`--proxy-jump`、`-c`/`--cipher`、`-4`/`--ipv4`、`-6`/`--ipv6`、`-v`/`--verbose`、`-q`/`--quiet`、`-o`/`--option` | OpenSSH 连接与诊断选项（注意端口短标为大写 `-P`；`-q`/`--quiet` 同时静音进度条） |
| `-p` / `--preserve` | 保留修改时间（上传与双远端直转同时保留文件权限位；下载保留修改时间） |
| `-r` / `--recursive` | 递归传输目录（双远端直转拒绝自拷贝与目录子树重叠） |
| `-f` / `--force`、`-n` / `--no-clobber` | 强制覆盖 / 拒绝或跳过已有目标（互斥）。未传二者时：交互终端写前提示 `[y/N]`（单文件）或 `[y]覆盖 / [n]跳过 / [a]全部覆盖 / [s]全部跳过 / [q]中止`（多文件/递归，`q` 零写入中止）；非 TTY、`--json`、`BatchMode=yes` 与批量模式默认拒绝覆盖（`already_exists`） |
| `--all` / `--nodes` / `--tags` / `--target` / `--exclude-*` / `--fail-fast` | 批量多目标上传选择器（位置参数为 `<local_src> <remote_dest>`；不支持 `-I`/`--ifile`） |
| `--resume` / `--no-progress` | 开启断点续传（带摘要校验） / 关闭进度条 |
| `--expand-into-dir[=bool]` | 目标为已存在远端目录时是否自动拼接源文件名（默认 `true`） |
| `--symlink-policy <policy>` | 符号链接安全策略（默认 `reject`，详见下方矩阵） |
| `--local-root <dir>` / `--perm <octal>` | 显式指定本地沙箱根目录 / 远端文件八进制权限（`0001..0777`） |
| `--chunk-size` / `--concurrency` / `--max-files` / `--max-bytes` | 分片大小、并发度、递归最大文件数与总字节上限 |
| `--expected-digest <sha256>` | 校验传输内容 SHA-256 摘要，不匹配即失败 |
| `--priv` / `--sudo` / `--doas` / `--privilege*` / `--sftp-server <abs_path>` | 显式启用非 PTY 提权 `sftp-server`（不隐式继承节点配置；支持 `--sudo` 与免密 `--doas --privilege-non-interactive`，不支持 `--su`；直转另支持 `--src-privilege` / `--dst-privilege`） |
| `--remember [--alias <name>]` / `--no-remember` | 单目标传输认证成功后保存节点与凭据，或禁用本次保存 |

### 符号链接策略矩阵（`--symlink-policy`）

默认全部方向均采用最严格的 **`reject`**（报错时人类 `stderr` 会附带可用策略提示，不污染 `--json`）：

| 策略值 | 适用场景 | 行为说明 |
| --- | --- | --- |
| `reject`（默认） | 全部模式（双远端直转与 MCP 强制锁定） | 遇到任何符号链接立即拒绝（`symlink_rejected`） |
| `skip` | 单文件/递归上传与下载 | 安全跳过符号链接并统计跳过数 |
| `follow` | **仅下载侧**（`scp` 下载、`sftp get`、Shell `get`） | 受 40 跳上限、环路/越界检查与数量/体积上限保护，在本地始终落盘为常规文件/目录（不创建本地软链）；悬空软链或特殊设备对象会明确报错 |
| `contained_relative` | **仅下载侧**（`scp` 下载、`sftp get`、Shell `get`） | 仅保留解析后严格留在目标沙箱根目录内的相对符号链接（越界链接拒绝；上传侧不跟随软链，Shell `put` 显式拒绝） |
| `follow_operator_source` | **仅单文件上传与本地只读输入**（单文件 `scp`/`sftp put`/`sftp write --file`） | 允许跟随操作员指定的单个本地软链源文件（递归上传仅支持 `reject` \| `skip`） |

### 提权与批量传输补充规则

- **统一口令优先序**：与 `xops exec` 一致（`显式 --password-ref > 显式 --prompt-password > 节点/模板 privilege_password_ref > 目标节点 Vault 登录密码复用`，无凭据时先试免密再按需交互提示）。非 PTY SFTP 不支持 `su`，`--doas` 须配合 `--privilege-non-interactive` 免密使用。
- **批量并发提权**：传 `--password-ref`、持久化 `privilege_password_ref` 或免密时，按完整的 `--concurrency N` 并发执行。显式 `--prompt-password` 提示一次后顺序上传；并发批量中个别需输入口令的节点会延迟到并发任务结束后，在主协程单次提示并顺序重试。
- **双远端直转顺序**：任一端启用提权时，严格按 **`源端 (src) → 目标端 (dst)`** 顺序解析并验证凭据，进入数据流后不再重试。

## 2. 单步远端 SFTP 子命令（`xops sftp <子命令>`）

`xops sftp <子命令>` 提供 15 项单步原子远端文件操作（含别名 `cat`、`rename` 共 17 个入口：`ls`、`stat`、`read`/`cat`、`get`、`put`、`write`、`patch`、`mkdir`、`mv`/`rename`、`rm`、`rmdir`、`chmod`、`realpath`、`readlink`、`recover`），不依赖远端 Shell。

所有子命令均支持 OpenSSH 与诊断长别名（端口用 `-P`/`-p`/`--port`，保留属性用 `--preserve`）、`--json` 与显式提权标志（`recover` 除外）。SSH 与通用标志可写在子命令前（如 `xops sftp --port 2222 ls web-01 /srv/app`）；越过 `--` 后不再匹配子命令（`xops sftp -- ls` 会连接名为 `ls` 的主机）：

```bash
# 列举目录、查看元数据（stat 默认不跟随软链，加 --follow-symlinks 跟随）与软链目标
xops sftp ls web-01 /srv/app --json
xops sftp stat web-01 /srv/app/app.ini
xops sftp stat --follow-symlinks web-01 /srv/app/current
xops sftp realpath web-01 /srv/app/current
xops sftp readlink web-01 /srv/app/current

# 有界读取（read / cat，默认上限 16 MiB）与单步下载/上传（get / put）
xops sftp cat --max-bytes 65536 web-01 /srv/app/app.ini
xops sftp get --resume web-01 /srv/app/release.tar.gz ./release.tar.gz
xops sftp put --sudo --password-ref offline/web01-sudo web-01 ./nginx.conf /etc/nginx/nginx.conf

# 原子写入（省略 --file 或传 --file - 从 stdin 读取，默认上限 16 MiB；--file 支持 --symlink-policy）
xops sftp write --file ./app.ini --perm 0644 --create-parents web-01 /srv/app/app.ini
printf 'mode=prod\n' | xops sftp write --no-clobber web-01 /srv/app/mode.env

# 锚定文本补丁（若读后文件被并发修改，返回 remote_anchor_mismatch / patch_conflict）
xops sftp patch --old "debug=true" --new "debug=false" web-01 /srv/app/app.ini
xops sftp patch --old "v1" --new "v2" --all web-01 /srv/app/app.ini

# 目录与元数据维护（get / put / write / mv / rename 均支持互斥的 -f / -n 覆盖策略）
xops sftp mkdir --perm 0755 web-01 /srv/app/releases/v2
xops sftp mv --no-clobber web-01 /srv/app/app.ini.new /srv/app/app.ini
xops sftp chmod web-01 0640 /srv/app/app.ini
xops sftp rm web-01 /srv/app/tmp.bak
xops sftp rmdir web-01 /srv/app/empty-dir

# 恢复中断的大文件流式传输日志（不传参数扫描全部日志，--prune 清理旧世代）
xops sftp recover --json
xops sftp recover --prune web-01 <transfer_id>
```

> 每个单步子命令均可查看专属离线帮助（如 `xops help sftp patch` 或 `xops sftp write --help`）。

## 3. 交互式 SFTP Shell（`xops sftp <target>`）

直接传入目标主机即可进入常驻交互式 SFTP Shell（拒绝 `--json`，退出码 `2`；支持 `<target>:<remote_dir>` 或 `--dir <remote_dir>` 指定初始目录）：

```bash
xops sftp web-01
xops sftp --dir /srv/app -p 2222 --concurrency 8 --preserve --resume web-01
xops sftp -f --chunk-size 1048576 --sudo web-01:/etc/nginx
xops sftp -n --no-history --no-progress --sudo --prompt-password web-01:/etc/nginx
xops sftp web-01 | tee sftp-session.log
```

- **启动参数透传**：启动时传入的 `-r`/`--recursive`、`--preserve`、`--resume`、`--symlink-policy`、`--concurrency` 和 `--chunk-size` 会成为对应传输/复制命令的会话默认值（不会让 `rm`/`lrm` 自动递归）。`-f`/`-n`（互斥）控制默认覆写与删除确认策略，单条命令中可再次传 `-f`/`-n` 按次覆盖。
- **常驻会话与保活**：
  - 整个会话复用同一 SSH 连接与常驻 `sftp-server` 子系统（默认开启 30s × 3 SSH KeepAlive），无需每条命令重复握手。
  - 非提权或免密提权会话的子系统异常中断且底层 SSH 仍存活时会自动重建；交互式口令提权会话在握手后即清零内存口令，不再弹窗，子系统断开时直接退出会话。
- **信号、管道与历史**：
  - 交互期间按 `Ctrl+C` 仅取消当前慢传输或确认提示并返回 `sftp>` 提示符（进入 `shell`/`lshell`/`exec`/`!` 时正常交给子进程）。
  - `stdout` 重定向到管道时（如 `| tee`）自动抑制 `stdout` ANSI 控制符。
  - 历史记录（上限 500 行，忽略空行与前导空格行）通过旁路锁合并写入 `~/.xops_sftp_history`（`0600`，`--no-history` 可禁用）。
- **色彩输出与 `TERM=dumb` 降级（`--color`）**：
  - 支持 `--color <auto|always|never>` 及 `XOPS_COLOR`、`NO_COLOR`、`FORCE_COLOR` 对 `stdout`/`stderr` 独立裁决，覆盖 `ls`/`ll` 文件类型着色（目录、符号链接、可执行与特殊文件）、`sftp>` 提示符、Tab 补全面板、`Ctrl+R` 历史搜索高亮以及 `stderr` 进度条着色。
  - 在 `TERM=dumb` 下自动禁用 ANSI 色彩与覆写式动态进度条并回退纯文本；`cat` 输出的远端文件原始字节始终保持原样。

### 交互式行编辑与历史搜索快捷键

| 快捷键 | 场景 | 作用 |
| --- | --- | --- |
| `Tab` / `Shift+Tab` | 编辑态 / 补全面板 | 触发异步远端/本地补全（最多 6 行/页）并循环选中候选；`PageUp`/`PageDown` 翻页，`Enter` 接受回编辑态，`Esc` 关闭 |
| `↑` / `↓`（`Ctrl+P` / `Ctrl+N`） | 编辑态 | 类 Zsh 前缀历史回溯：空行按时间翻阅，已输入前缀时仅检索同前缀历史 |
| `Ctrl+R` / `Ctrl+S` | 全局 | 打开类 Zsh 交互式历史搜索面板：空查询显示倒序完整历史列表（带序号），输入关键词实时按智能大小写与多词子串过滤，显示匹配计数 `(当前/总数)` 并高亮匹配（每页 6 行，自适应分页） |
| `↓`/`Ctrl+R`/`Ctrl+N`、`↑`/`Ctrl+S`/`Ctrl+P`、`Tab`/`Shift+Tab`、`PageUp`/`PageDown` | 历史搜索 | 在候选列表中向更早/更新移动、循环选中或翻页 |
| `Enter` / `Esc` / `←` / `→` / `Home` / `End` | 历史搜索 | 接受当前选中历史回到编辑态（不直接执行；方向键接受后立即移动光标） |
| `Ctrl+G` / `Ctrl+C` | 历史搜索 | 取消搜索并还原原有草稿 |
| `Backspace` / `Ctrl+W` / `Alt+Backspace` / `Ctrl+U` / `Ctrl+L` | 编辑态 / 历史搜索 | 删字 / 删词 / 清空行或搜索词 / 清屏重绘 |

- 支持括号粘贴（64 KiB 上限；粘贴换行不会自动执行，历史搜索态粘贴会自动清洗换行并追加为搜索词）、UTF-8/CJK/Emoji 宽字符水平视口与 `SIGWINCH` 无残影重排。
- Linux/macOS 支持含 `:` 等字符的本机 POSIX 文件名；Windows 保留 `C:\Users\demo`、末尾 `C:\` 以及引号路径 `"C:\test\"`。

### 交互式 Shell 内置命令

导航、列举、传输与批量变更命令支持多级 Glob（上限 1,000 条命中 / 深度 16 / 256 次目录列举；引号或转义保持字面量）。目录上传/下载自动递归并渲染双行并发进度条；`put` 传输前还会经 `statvfs@openssh.com` 检查远端剩余空间，不足时给出提醒。

#### 导航与查看
- `pwd`、`cd [remote|glob]`、`ls [-l] [-a] [-h] [-1] [remote|glob]...`、`ll [-a] [-h] [remote|glob]...`、`glob <pattern>...`
- `lpwd`、`lcd <local|glob>`、`lls [-l] [-a] [-h] [-1] [local|glob]...`、`lll [-a] [-h] [local|glob]...`

#### 传输与远端操作
- `put [-r] [-f|-n] [--resume] [-p] [-L|--symlink-policy <mode>] <local|glob>... [remote]`（自动识别目录、拼接已有目标目录，多文件提示 `[y]覆盖 / [n]跳过 / [a]全部覆盖 / [s]全部跳过 / [q]中止`；`put -L` 等价 `follow_operator_source`）
- `get [-r] [-f|-n] [--resume] [-p] [-L|--symlink-policy <mode>] <remote|glob>... [local]`（`get -L` 等价 `follow`）
- `cp [-r] [-f|-n] [-p] <src|glob>... <dst>`、`mv|rename [-f|-n] <old|glob>... <new>`
- `cat <remote>`、`write [-f|-n] [-p] <remote> <text>`、`mkdir [-p] [-m <octal>] <remote>`、`rm [-r] [-f] <remote|glob>...`、`rmdir <remote>`

#### 元数据与检查
- `chmod <octal-mode> <remote>`、`chtimes [atime] <mtime> <remote>`（RFC3339 或 Unix 时间戳）
- `stat [-L] <remote>`（**注意**：Shell 中 `stat` 默认跟随软链，`lstat <remote>` 不跟随；与单步 `xops sftp stat` 默认不跟随区分）、`realpath <remote>`、`readlink <remote>`

#### 受安全门控的本机与远端 Shell 扩展
- `lmkdir [-p] [-m <octal>] <local>`、`lrm [-r] [-f] <local|glob>...`、`lcp [-r] [-f|-n] <src|glob>... <dst>`、`lmv [-f|-n] <src|glob>... <dst>`
- `lshell`（在当前 `lpwd` 启动交互式本机 Shell）、`!<cmd>` / `lexec <cmd>`（在当前 `lpwd` 执行本机命令）、`shell`（远端交互式 SSH Shell）、`exec <cmd>`（继承当前远端 `cd` 目录与提权）
- 以上全部操作均严格经过 XOps 安全策略与 `blocked_patterns` 校验（MCP 模式不开放交互式 SFTP Shell 与本机命令执行）。

#### 会话控制
- `set [symlink-policy <mode>]`（查看或修改会话默认软链策略）、`help [command]`（或 `?`）、`exit` / `quit` / `bye`

## 4. 安全与原子性边界

- **本地侧**：下载与递归目录上传全程锁定在不可越界的目录沙箱内，通过临时文件写入、刷盘与旁路锁原子替换，防止路径穿越与软链逃逸。
- **远端侧**：原子写入与 `patch` 先以非截断方式校验远端文件类型与身份锚点，再通过同目录临时文件 + OpenSSH `posix-rename@openssh.com` 原子发布；若远端服务不支持或并发修改导致锚点变化，会明确报错而不静默覆盖。

## 相关文档

- [SSH、隧道与多路复用](./ssh)
- [命令执行与批量并发](./exec)
- [MCP 服务与 HTTP 流式传输](./mcp-http)
- [故障排查](../troubleshooting/)
