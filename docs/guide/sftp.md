# SFTP 与 SCP 文件传输

XOps v2 的文件与传输体系区分**本地 `os.Root` 强沙箱原子语义**与**远端 SFTP v3 协议语义**，提供支持单目标、批量多目标上传与双远端流式直转的 `xops scp`、17 个脚本友好单步 `xops sftp` 子命令以及内置纯 Go 行编辑器的交互式 SFTP Shell。

## 1. 并行可续传文件传输（`xops scp`）

`xops scp` 支持四种传输形态（单目标上传、单目标下载、批量多目标上传、双远端纯内存流式直转），并内置仅输出到 `stderr` 的纯 Go ANSI 进度条（遇 `--json`、`-q`/`--quiet`、`--no-progress` 或非 TTY 自动静默）：

```bash
# 上传单个本地文件到远端目录或精确文件路径
xops scp ./release.tar.gz web-01:/srv/releases/
xops scp --no-clobber --perm 0644 ./app.conf web-01:/etc/app/app.conf

# 递归上传目录（并行分片 + 断点续传 + SHA-256 摘要校验 + 保留权限/时间戳）
xops scp -r -p --resume --concurrency 4 --chunk-size 1048576 ./dist web-01:/srv/app/

# 批量多目标上传（使用强类型选择器，永久不支持 -I/--ifile）
xops scp --tags web --exclude-nodes web-maint-01 --concurrency 5 --fail-fast ./app.conf /etc/app/app.conf

# 远端到远端零本地落盘流式直转（可选 --src-privilege / --dst-privilege 分别提权）
xops scp web-01:/srv/backup.tar.gz web-02:/srv/restore/backup.tar.gz
xops scp --src-privilege sudo --dst-privilege sudo --password-ref offline/fleet-sudo web-01:/etc/app.conf web-02:/etc/app.conf

# 经提权 sftp-server 读写受限路径（非 PTY 限定 sudo 或免密 doas -n，支持 7 路径自动探测或 --sftp-server）
xops scp --sudo --password-ref offline/web01-sudo ./nginx.conf web-01:/etc/nginx/nginx.conf

# 下载远端文件或目录到本机（默认自动锚定至 ScopedRootFS 沙箱）
xops scp web-01:/var/log/app.log ./app.log
xops scp -r --local-root ./downloads --max-files 500 --max-bytes 1073741824 web-01:/srv/artifacts ./artifacts

# 单目标传输成功后记忆建档为受管节点，或校验 SHA-256 摘要并输出 JSON 报告
xops scp --remember --alias edge-01 ./probe.txt deploy@192.0.2.50:/tmp/probe.txt
xops scp --expected-digest sha256:<hex> --json web-01:/srv/release.bin ./release.bin
```

### `xops scp` 核心标志与安全约束

| 标志 | 说明 |
| --- | --- |
| `-P` / `--port <port>`、`-l` / `--user`、`-i` / `--identity` / `--identity-file`、`-J` / `--jump` / `--proxy-jump`、`-c` / `--cipher`、`-4` / `--ipv4`、`-6` / `--ipv6`、`-v` / `--verbose`、`-q` / `--quiet`、`-o` / `--option` | 标准 OpenSSH 连接与诊断选项及其长别名（注意端口短标为大写 `-P`；`-q`/`--quiet` 同步静音诊断与进度条；`--ipv4`/`--ipv6` 拒绝 `=value`） |
| `-p` / `--preserve` | 保留文件修改时间（上传同时保留权限位） |
| `-r` / `--recursive` | 递归传输目录（递归上传强制 `--symlink-policy=reject` 并走 `ScopedRootFS` 沙箱；远端直转拒绝自拷贝与目录子树重叠） |
| `--all` / `--nodes` / `--tags` / `--target` / `--exclude-*` / `--fail-fast` | 批量多目标上传选择器（位置参数为 `<local_src> <remote_dest>`；永久拒绝 `-I`/`--ifile`） |
| `--resume` / `--no-clobber` / `--no-progress` | 开启断点续传 / 拒绝覆盖已有目标 / 关闭 `stderr` 交互式进度条 |
| `--expand-into-dir[=bool]` | 上传目标为已存在远端目录时是否自动展开文件名（默认 `true`） |
| `--symlink-policy <policy>` | 软链策略：`reject`（默认最严）\| `contained_relative` \| `follow_operator_source`（下载仅许 `reject` 或 `contained_relative`） |
| `--local-root <dir>` / `--perm <octal>` | 显式指定本地 `ScopedRootFS` 沙箱根目录 / 远端文件八进制权限（`0001..0777`） |
| `--chunk-size` / `--concurrency` / `--max-files` / `--max-bytes` | 分片大小、并行度、递归文件数与总字节数硬上限 |
| `--expected-digest <sha256>` | 验证内容 SHA-256 摘要，不匹配则失败关闭 |
| `--sudo` / `--doas` / `--privilege*` / `--sftp-server <abs_path>` | 非 PTY 提权 `sftp-server`（支持 `--password-ref`/`--prompt-password`/`--privilege-user`/`--privilege-non-interactive`；中继另支持 `--src-privilege` / `--dst-privilege`） |
| `--remember [--alias <name>]` | 单目标传输成功后将已验主机密钥的目标记忆建档为受管节点（零明文密码） |

## 2. 单步远端 SFTP 子命令（`xops sftp <op>`）

无需打开交互终端或依赖远端 Shell，直接执行 17 个原子远端文件操作（`ls`/`stat`/`read`/`cat`/`get`/`put`/`write`/`patch`/`mkdir`/`mv`/`rename`/`rm`/`rmdir`/`chmod`/`realpath`/`readlink`/`recover`，全部支持 10 项 OpenSSH/诊断长别名 `-P`/`-p`/`--port`、`--user`、`--identity`/`--identity-file`、`--jump`/`--proxy-jump`、`--cipher`、`--ipv4`/`--ipv6`、`--option`、`--verbose`、`-q`/`--quiet`（同步静音进度条），以及 `--lang <en|zh>`、`--json`、`--policy`、`--sudo`/`--doas`/`--privilege*`/`--sftp-server` 与 `--remember [--alias]`（`recover` 除外））。SSH、诊断与通用标志可置于可选子命令之前（例如 `xops sftp --port 2222 ls web-01 /srv/app`）；可选子命令仅匹配一次，且越过 `--` 后不再匹配子命令（如 `xops sftp -- ls` 连接名为 `ls` 的主机）：

```bash
# 目录列举、元数据与软链检查
xops sftp ls web-01 /srv/app --json
xops sftp stat web-01 /srv/app/app.ini
xops sftp stat --follow-symlinks web-01 /srv/app/current
xops sftp realpath web-01 /srv/app/current
xops sftp readlink web-01 /srv/app/current

# 有界读取（read / cat）与单步上传/下载（get / put，支持 --no-progress）
xops sftp cat --max-bytes 65536 web-01 /srv/app/app.ini
xops sftp get --resume web-01 /srv/app/release.tar.gz ./release.tar.gz
xops sftp put --sudo --password-ref offline/web01-sudo web-01 ./nginx.conf /etc/nginx/nginx.conf

# 原子写入（从本地文件或 stdin "-" 写入；支持 --perm、--no-clobber、--create-parents）
xops sftp write --file ./app.ini --perm 0644 --create-parents web-01 /srv/app/app.ini
printf 'mode=prod\n' | xops sftp write --file - --no-clobber web-01 /srv/app/mode.env

# FSTAT 锚定文本补丁（若远端文件在读后被并发篡改将触发 remote_anchor_mismatch / patch_conflict）
xops sftp patch --old "debug=true" --new "debug=false" web-01 /srv/app/app.ini
xops sftp patch --old "v1" --new "v2" --all web-01 /srv/app/app.ini

# 目录与元数据维护
xops sftp mkdir --perm 0755 web-01 /srv/app/releases/v2
xops sftp mv --no-clobber web-01 /srv/app/app.ini.new /srv/app/app.ini
xops sftp chmod web-01 0640 /srv/app/app.ini
xops sftp rm web-01 /srv/app/tmp.bak
xops sftp rmdir web-01 /srv/app/empty-dir

# 恢复中断的双代 WAL 流式传输日志（不传参数时扫描全部日志，--prune 可清理旧世代）
xops sftp recover --json
xops sftp recover --prune web-01 <transfer_id>
```

## 3. 交互式 SFTP Shell（`xops sftp <target>`）

直接传入目标主机（可选 `--dir <remote_dir>`、`<target>:<remote_dir>`、`--no-history`、`--no-progress`、`--sudo`/`--doas`/`--privilege*`、`--sftp-server`、`--remember [--alias]`）进入交互式 SFTP Shell：

```bash
xops sftp web-01
xops sftp --dir /srv/app web-01
xops sftp --sudo --prompt-password --no-history web-01:/etc/nginx
```

### 纯 Go 行编辑器与交互特性

- **零外部依赖行编辑器**：原生支持 UTF-8 与 CJK 宽字符列宽编辑、Bracketed Paste（粘贴换行绝不自动执行命令）、`Ctrl+R` 反向历史增量检索、命令/远端/本地路径 Tab 补全，以及动态清洗后的 `sftp:<cwd>> ` 提示符。
- **持久化历史与批处理**：交互模式自动持久化最多 **500 行**历史至 `~/.xops_sftp_history`（`0600`，空格开头行自动忽略不落盘，传入 `--no-history` 可禁用）；非 TTY 管道输入自动以批处理模式运行并遇错即停。
- **优雅中断与双语**：交互式 SFTP Shell 拒绝 `--json`，自动继承 `--lang <en|zh>` / `XOPS_LANG`；执行慢传输命令时按 `Ctrl+C` 仅取消当前命令并安全返回提示符，同时内置 `stderr` 进度条与目标覆写交互确认（`-f` 可跳过确认）。

### 交互式 SFTP Shell 内置命令

| 分类 | 命令与用法 |
| --- | --- |
| **导航与匹配** | `pwd`、`cd [remote-path]`、`ls [-l] [-a] [remote-path]`、`ll [-a] [remote-path]`（长列表别名）、`glob <pattern>`（远端通配符展开，上限 1,000 项）、`lpwd`、`lcd <local-path>`（零 `os.Chdir` 副作用）、`lls [-l] [-a] [local-path]` |
| **传输与远端操作** | `put [-r] [-n] [-f] [--resume] [-p] <local> [remote]`、`get [-r] [-n] [-f] [--resume] [-p] <remote> [local]`、`cp <src> <dst>`（远端文件复制）、`cat <remote>`、`write [-n] [-p] <remote> <text>`、`mv\|rename [-n] <old> <new>`、`mkdir [-m <octal>] <remote>`、`rm <remote>`、`rmdir <remote>` |
| **元数据与探查** | `chmod <octal-mode> <remote>`、`chtimes <mtime> <remote>`（或 `chtimes <atime> <mtime> <remote>`，支持 RFC3339 与 Unix 时间戳）、`stat [-L] <remote>`（默认跟随软链）、`lstat <remote>`（不跟随软链）、`realpath <remote>`、`readlink <remote>` |
| **受门控本地写与命令执行** | `lmkdir <local>`、`lrm [-r] <local>`（后序递归删除）、`lcp <src> <dst>`、`lmv <src> <dst>`、`!<cmd>` / `lexec <cmd>`（本机受控命令）、`shell`（进入远端交互 SSH）、`exec <cmd>`（远端单次执行）；**上述扩展命令 100% 经 `core/engine` 能力门控、`ScopedRootFS` 与 `blocked_patterns` 校验，零绕过** |
| **控制** | `help [command]`（或 `?`）、`exit` / `quit` / `bye` |

## 4. 诚实安全与原子语义边界

- **本机侧（`core/osfs` `*os.Root`）**：下载落盘与递归目录上传全程锁定在不可越界的 `os.Root` 沙箱内，通过临时文件写入 + 刷盘 + 旁路锁协调原子替换，彻底阻断路径穿越与软链逃逸。
- **远端侧（SFTP v3 协议边界）**：写与补丁路径采用非截断打开 + `SSH_FXP_FSTAT` 文件类型与 `(dev, ino)` 锚定比对，随后通过同目录临时文件 + OpenSSH `posix-rename@openssh.com` 原子替换目标；若远端 SFTP 服务不支持 `posix-rename` 扩展或并发修改导致锚点变化，会明确报错而非静默损坏。
