# SSH、隧道与多路复用

XOps v2 在命令体验上对齐 OpenSSH `ssh(1)`，同时基于纯函数原生 4 槽 52 项策略求解、结构化并发连接池与受监督多路复用守护（`muxdaemon`）提供跨平台一致的连接、转发与复用能力。

## 1. 交互式 SSH 与单次命令（`xops ssh`）

```bash
# 使用托管资产节点 ID 或别名登录
xops ssh web-01

# 临时直连地址或覆写端口、用户、私钥与跳板链（支持 OpenSSH 短选项与可读长别名，以及目标主机后书写本地选项）
xops ssh -p 2222 -l deploy -i ~/.ssh/id_ed25519 192.0.2.10
xops ssh web-01 -vvv
xops ssh --proxy-jump bastion1,bastion2 --port 2222 deploy@192.0.2.10

# 传递 OpenSSH -o/--option 选项覆盖（全部 52 项）与自定义 DNS 覆写
xops ssh -o ConnectTimeout=10 --option ServerAliveInterval=30 web-01

# 分配或禁用伪终端执行远端命令（支持目标主机后继续解析已知本地标志，直至首个远端命令词或 -- 后完整透传给远端）
xops ssh -t web-01 top
xops ssh -tt web-01 htop
xops ssh web-01 -T uname -a

# 非交互命令可附加 --json 输出规范 JSON/v2 结果（目标主机前后均可）
xops ssh web-01 --json uname -a
```

### 常用 OpenSSH 兼容标志与可读长别名

| 标志 | 说明 |
| --- | --- |
| `-p` / `--port <port>`、`-l` / `--user <user>` | 覆写远端端口 / 登录用户名 |
| `-i` / `--identity` / `--identity-file <file>` | 指定私钥文件（可重复；支持 `<key>-cert.pub` 自动发现、`IdentitiesOnly=yes` 配合 agent 公钥过滤及未入库加密私钥惰性口令提示） |
| `-J` / `--jump` / `--proxy-jump <hops>` | 单级或多级跳板链（逗号分隔，如 `jump1,jump2`） |
| `-o` / `--option <Key=Value>` | OpenSSH 选项覆盖（可重复，按 FirstWins 折叠入 CLI 槽位，支持全部 52 项选项） |
| `-A` / `-a` | 启用 / 显式禁用 SSH Agent 转发（亦可经 `-o ForwardAgent=<path>` 指定自定义 agent 套接字路径） |
| `-g` / `-n` / `-c` / `--cipher <ciphers>` | 允许非回环端口转发（`GatewayPorts=yes`） / 重定向 stdin 至空设备（`StdinNull=yes`） / 指定加密算法列表（`Ciphers`） |
| `-4` / `--ipv4`、`-6` / `--ipv6` | 强制仅使用 IPv4（`AddressFamily=inet`）或 IPv6（`AddressFamily=inet6`）；长别名拒绝 `=value` |
| `-t` / `-tt` / `-T` | 请求 PTY / 即使本地无 TTY 仍强制分配 PTY / 禁用 PTY |
| `-e <char\|none>` | 设置或禁用交互式本地转义前缀字符（默认 `~`，支持 `~.` 断连、`~^Z` 挂起、`~#` 活跃通道、`~?` 帮助、`~~` 字面发送） |
| `-s` | 将远端参数作为 SSH Subsystem 启动（如 `xops ssh -s web-01 sftp`） |
| `-L` / `-R` / `-D` / `-w` | 本地转发、远端转发（含 `-R [bind:]port` 反向动态 SOCKS5）、动态 SOCKS5（含 `-D /path.sock` Unix 套接字）、L3 TUN 转发（均可重复） |
| `-W <host:port>` | Stdio 转发（支持 `%h`/`%p` 延迟展开与半关闭，可直接用作 `ProxyCommand`） |
| `-M` / `-MM` | 启用 ControlMaster（`-M` = `yes`，`-MM` = `ask`） |
| `-S` / `--control-path` / `--socket <ctl_path>` | 指定 ControlPath 控制套接字路径（传 `none` 禁用；控制子命令按字面路径匹配，不展开 `~`/`%C`） |
| `-O <ctl_cmd>` | 控制活跃 ControlMaster：`check` \| `forward` \| `cancel` \| `exit` \| `stop` \| `proxy` \| `conninfo` \| `channels`（`forward`/`cancel` 支持单次批量） |
| `-N` / `-f` | 不执行远端命令 / 认证后跨进程脱离后台运行（支持 `xops ssh -f host cmd`、`-N` 与配置级转发，四平台同构） |
| `-G` | 输出目标的 52 项生效 OpenSSH 配置（不建立网络连接；支持 `xops ssh web-01 -G --json`） |
| `-v` / `--verbose`（`-vv`/`-vvv`）、`-q` / `--quiet` | 分级输出脱敏诊断日志至 `stderr`（`--verbose=false` 归零） / 静默模式（`--quiet=false` 清除；零污染 `stdout` 及 `--json` 输出） |
| `--tun-mode <mode>` | `-w` 隧道模式：L3 `point_to_point`（默认，OpenSSH 4 字节 AF 帧头）；L2 `ethernet` 当前返回 `unsupported` |
| `--sudo` / `--su` / `--doas` / `--privilege <method>` | 以提权方式进入交互式 Shell 或执行单条命令（支持 `--privilege-user`、`--privilege-non-interactive`、`--privilege-prompt-pattern`、`--password-ref`、`--prompt-password`） |
| `--remember [--alias <name>]` | 连接与主机密钥验证成功后，将临时目标记忆建档为受管节点（命中 `adhoc_rules` 时优先保留模板绑定，仅 CLI 可用，零明文密码，拒绝覆盖同名受管节点） |
| `--lang <en\|zh>` | 显式覆盖界面语言（可置于目标主机前或目标主机后、远端命令或 `--` 之前；远端命令参数如 `xops ssh web-01 mytool --lang=fr` 原样透传，独立 `-h` 不得与其他短标志混写） |

### 交互式提权（`--sudo` / `--su` / `--doas`）与首连记忆（`--remember`）

```bash
# 交互式提权登录（sudo/doas 未单独指定提权凭据时自动复用节点 Vault 登录密码；无密码且远端需密时在交互终端自动按需询问，免密 sudoers 零弹窗）
xops ssh --sudo web-01
xops ssh --sudo --password-ref offline/web01-sudo web-01
xops ssh --doas --privilege-user postgres web-01
xops ssh --su --prompt-password web-01

# 交互式 Raw-TTY 提权单命令（-t / -tt、-o RequestTTY=yes 或节点持久化 request_tty: yes 均完整支持键盘输入、窗口缩放与 ~. 转义）
xops ssh -t --sudo web-01 top
xops ssh -o RequestTTY=yes --sudo web-01 less /var/log/syslog

# 首次连接临时目标并在认证与主机密钥确认成功后自动保存为受管节点
xops ssh --remember --alias web-edge deploy@192.0.2.50
```

- **零启发式 128-bit `readyToken` 握手与原生 Raw-TTY 提权单命令**：交互式提权 Shell 及 `xops ssh -t --sudo <target> <cmd>`（以及通过 `-tt`、`-o RequestTTY=yes|force` 或配置级 `request_tty: yes|force` 启用 PTY 的提权单命令）统一走原生 Raw-TTY 提权流，经短引导器在认证完成后输出加密随机 `readyToken` 再启动目标登录 Shell 或命令，完整支持实时键盘输入、窗口尺寸同步与行首转义序列（如 `~.` 断连），并杜绝自定义 `PS1`/MOTD 误判或口令回显泄露；若目标启用了原生 OpenSSH `ControlMaster`，`ControlMaster=auto/autoask` 会自动回退直连，显式 `-S`/`ControlMaster=yes` 则失败关闭返回 `unsupported`（XOps 自研 `xops-stream-mux@xops.dev` 完整支持提权握手）。
- **可取消终端输入与管道 `stdin` 干净退出**：无论是非 TTY 管道 `stdin` 透传，还是交互终端下（含 `-o RequestTTY=yes` / 持久化 `request_tty: yes` 与 `stdout` 重定向管道）运行的普通/提权单命令，均借助可取消终端输入契约在远端进程结束后即时收敛退出，绝不挂起。
- **凭据优先级与硬拒绝精准隔离**：提权口令按 `显式 --password-ref > 显式 --prompt-password > 节点/模板 privilege_password_ref > 目标跳 Vault 登录密码自动复用（仅 sudo/doas 及 auto 探测为 sudo/doas，经 INV-E2 校验；su 严禁复用）` 求解，无凭据时先试免密并在交互终端按需询问（非 TTY、`BatchMode=yes` 与 MCP 恒零弹窗失败关闭）。策略/权限硬拒绝（如不在 `sudoers` / `not allowed to execute` → `ErrPermissionDenied`）与缺少控制终端（如 `requiretty` / `a tty is required` → `ErrUnsupported`）均严格区分于口令认证失败，立即失败关闭、不触发无效二次弹窗。
- **`--remember` 安全边界**：仅允许在显式 CLI 中使用（MCP 物理禁用），必须通过主机密钥核验（`StrictHostKeyChecking!=no`），绝不落盘明文密码，且不会静默覆盖已有同名受管节点。

### 52 项 OpenSSH 选项与运行时诚实边界

原生 4 槽求解器（`CLI > Node > Fold(Profiles) > Global > Default`）完整支持全部 **52 项** OpenSSH 选项（含 4 态 `ForwardAgent`、`AddressFamily`、`VerifyHostKeyDNS`、`ClearAllForwardings`、`GatewayPorts`、`StreamLocalBindMask`、`StreamLocalBindUnlink`、`EscapeChar`、`ForkAfterAuthentication`、`LocalCommand`/`PermitLocalCommand` 等；原 5 项 `Canonicalize*` 已由顶层统一 `dns:` 取代，完整键名见 [配置 Schema v2 参考](../reference/config)）。关键运行时与安全边界如下：

- **`EscapeChar`**：交互式 PTY 会话实时拦截行首转义序列（`~.` 终止会话、`~^Z` 在满足进程组挂起条件 `INV-E1` 时挂起、`~#` 列出活跃通道、`~?` 输出本地化帮助、`~~` 发送字面前缀），并与远端输出单写者串行化；可通过 `-e none` 或 `EscapeChar none` 关闭。
- **`ForkAfterAuthentication` / `-f` 与 `ControlPersist`**：通过 `~/.xops/run/` 下一次性 `0600` Owner-Only `AF_UNIX` 握手套接字 + `DetachSelf` 实现四平台同构跨进程后台脱离（离线 Vault 处于锁定时自动切换交互式脱离以便采集解锁口令，且父进程确定性回收防僵尸）。
- **`LocalCommand` 与 `ProxyCommand`**：均采用先引号感知分词、拦截未引用 Shell 元字符、再单遍无重叠展开 `%` 令牌（`LocalCommand` 额外白名单放行 `%T`）后直接 `exec` 的零 Shell 策略；若确需管道或重定向请显式包裹 `sh -c '...'`。`LocalCommand` 严格在认证后执行并过 `blocked_patterns` 校验，在 MCP 与中间跳下物理禁用。
- **`SSH_ASKPASS` / `SSH_ASKPASS_REQUIRE`**：仅在 SSH 认证（密码、未入库私钥惰性口令）与主机密钥确认时按 OpenSSH 语义调用 `SSH_ASKPASS`；**Vault 解锁与安全护栏 `PromptApproval` 审批物理拒绝走 `SSH_ASKPASS`**（仅接受真实控制 TTY）。已登记 Vault 的加密私钥严守 `INV-F1` 绝不回退交互口令。
- **TUN 隧道（`-w`）**：Linux（`/dev/net/tun`）与 macOS（`utun`）完整支持 L3 `point_to_point` 及 OpenSSH `tun@openssh.com` **4 字节 OpenBSD AF 帧头**（含经 ControlMaster 复用的长度前缀单包帧防粘包）；**L2 `ethernet` 模式明确返回 `unsupported`**；Windows 与 FreeBSD 返回 `unsupported`。
- **`StreamLocalBindMask`（Windows）**：默认值 `"0177"` 在 Windows 强制执行 Owner-Only DACL 与属主 SID 校验；若显式配置任何非属主权限位（`filePerm & 0o077 != 0`），Windows 会明确失败关闭返回 `unsupported`（`ErrUnsupported`）。

## 2. SSH 隧道与转发（`xops tunnel` / `xops forward`）

除通过 `xops ssh -N -L/-R/-D/-w/-W` 启动外，XOps v2 提供专用 `xops tunnel`（别名 `forward`）命令族，支持在可选子命令（`start`/`local`/`remote`/`dynamic`/`tun`/`help`）之前或之后书写 SSH 与诊断标志（含 `--port`/`--user`/`--identity`/`--proxy-jump`/`--option`/`--cipher`/`--ipv4`/`--ipv6`/`--verbose`/`--quiet` 长别名），以及统一 `--json` 就绪摘要与干净信号退出清理：

```bash
# 本地端口转发（-L）：支持在子命令前或后传递 SSH 选项
xops tunnel local web-01 127.0.0.1:18080:127.0.0.1:80
xops tunnel --port 2222 local web-01 127.0.0.1:18080:127.0.0.1:80

# 远端端口转发（-R）：远端 127.0.0.1:9000 -> 本地 127.0.0.1:3000
xops tunnel remote worker-01 127.0.0.1:9000:127.0.0.1:3000

# 反向动态 SOCKS5 转发（-R [bind:]port，省略目标地址；客户端本机解析，默认拒绝 loopback/link-local 防 SSRF）
xops ssh -N -R 127.0.0.1:1088 worker-01

# 动态 SOCKS5 代理（-D，支持 TCP 与本地 Unix 套接字）
xops tunnel dynamic web-01 127.0.0.1:1080
xops tunnel dynamic web-01 /tmp/xops-socks5.sock

# 同一会话组合多条转发规则（StreamLocal Unix 套接字遵循 OpenSSH 路径语法，以 /、./、../ 或 ~/ 开头）
xops tunnel start -L 127.0.0.1:5432:127.0.0.1:5432 -L /tmp/app.sock:/run/app.sock -D 127.0.0.1:1080 web-01

# L3 TUN 隧道转发（-w / tun，OpenSSH 4 字节 AF 帧头互通）
xops tunnel tun --tun-mode point_to_point gateway-01 0:0
```

### 平台支持说明

- **TCP `-L`/`-R`（含反向动态 SOCKS5）/`-D` 与 StreamLocal Unix 套接字**：全平台（Linux / macOS / Windows）均原生支持。
- **TUN (`-w` / `tunnel tun`)**：Linux 通过 `/dev/net/tun`、macOS 通过 `AF_SYSTEM` `utun` 原生支持 L3 `point_to_point`（需相应内核设备权限）；L2 `ethernet` 与 Windows/FreeBSD 返回明确的 `unsupported` 错误。
- **安全与生命周期**：所有转发在收到 `SIGINT`/`SIGTERM` 时严格按逆序排空并关闭本地监听与远端通道；`-R` 反向动态 SOCKS5 默认拒绝访问本机回环与链路本地地址以防 SSRF；默认请绑定回环地址 `127.0.0.1`，仅在明确授权时暴露非回环网卡。

## 3. ControlMaster 多路复用与后台守护（`xops mux`）

XOps v2 同时支持跨平台 `xops-stream-mux@xops.dev` 与 Unix 双向原生 OpenSSH `PROTOCOL.mux` v4（`SCM_RIGHTS`）互操作，可通过 `xops ssh -M/-S/-O/-f` 或专用 `xops mux` 命令操作（全部 `mux` 子命令同步支持 11 项 OpenSSH/诊断/控制套接字长别名，含 `-S`/`--control-path`/`--socket` 与 `-f`/`--daemon`）：

```bash
# 1. 启动 ControlMaster（-f 认证后跨进程脱离后台运行；--daemon 在当前前台运行供 systemd/容器托管）
xops ssh -M -f -N -S /tmp/xops-mux-web01.sock -o ControlPersist=10m web-01
# 若目标在 config.yaml（节点、Profile 或全局 options）启用了 ControlMaster=auto 与 ControlPersist，普通 xops ssh 会自动拉起后台 Master：
xops ssh web-01 uptime

# 2. 检查主控连接存活状态、连接元信息与活跃通道列表（显式 -S 传具体字面路径；配置了 options.control.path 时可省略 -S）
xops mux check -S /tmp/xops-mux-web01.sock web-01 --json
xops mux info -S /tmp/xops-mux-web01.sock web-01 --json
xops mux channels -S /tmp/xops-mux-web01.sock web-01 --json
xops ssh -O check -S /tmp/xops-mux-web01.sock web-01
xops ssh -O conninfo -S /tmp/xops-mux-web01.sock web-01
xops ssh -O channels -S /tmp/xops-mux-web01.sock web-01

# 3. 向已运行的主控批量动态增删转发（支持单次多条 -L/-R/-D，配合 ExitOnForwardFailure 失败自动 LIFO 回滚）
xops mux forward -S /tmp/xops-mux-web01.sock -L 127.0.0.1:18080:127.0.0.1:80 -D 127.0.0.1:1080 web-01
xops mux cancel  -S /tmp/xops-mux-web01.sock -L 127.0.0.1:18080:127.0.0.1:80 -D 127.0.0.1:1080 web-01

# 4. 通过主控以 stdio 代理模式运行（-O proxy）
xops mux proxy -S /tmp/xops-mux-web01.sock web-01

# 5. 优雅停止接受新会话（stop）或立即退出主控（exit）
xops mux stop -S /tmp/xops-mux-web01.sock web-01
xops mux exit -S /tmp/xops-mux-web01.sock web-01
```

### ControlMaster 关键机制

- **安全套接字与残余探测**：本地控制套接字经 `core/osfs` 创建并校验所有者权限（Linux/macOS 使用 `AF_UNIX` 对端凭证与 `0600` 权限，Windows 使用原生 `AF_UNIX` + Owner-Only DACL）；若检测到异常崩溃遗留的死套接字，自动探活并安全清理后再绑定。
- **跨进程脱离与前台守护**：`xops ssh -f`、`ForkAfterAuthentication=yes` 及显式 CLI `xops ssh` 下的 `ControlMaster=auto + ControlPersist` 均通过一次性 `0600` 握手套接字派生独立后台守护进程并在认证完成后返回父进程；如需在 systemd / 容器中由外部进程管理器前台监管，请使用 `xops mux start --daemon` 或 `xops mux daemon`。
- **Unix 双向原生 `/usr/bin/ssh` `SCM_RIGHTS` 互操作**：
  - **出站（`xops` → 原生 OpenSSH Master）**：`xops` 客户端可透明复用由系统 `/usr/bin/ssh -M` 建立的控制套接字执行命令、PTY（含 `SIGWINCH` 尺寸同步）、`-W` Stdio 转发、SFTP 及 `-O check/forward/cancel/exit`（原生 Master 不支持 XOps 扩展的 `-O conninfo`/`channels` 与自定义路径 `-o ForwardAgent=<path>` 时返回 `unsupported`）。
  - **入站（系统 `/usr/bin/ssh` → `xops` Master）**：在 CLI `direct_operator` 策略下，系统 `/usr/bin/ssh` 可直接复用 `xops` Master 执行会话与 `-W` 转发；每条入站原生会话强制经 `gate.WithAuthorized` 记录完整终态审计与 `blocked_patterns`/`NodeOverrides` 校验，拒绝 X11 转发，且 `strict_*` 与 MCP 模式物理禁用入站原生会话。
- **`ForwardAgent` 5×4 复用矩阵**：禁用代理转发的 Master（`-a` 或未启用 `-A`）仅接受 `-a` 乘客并拒绝所有代理转发请求；已启用默认 `-A`（`ForwardAgent=yes`）但未绑定自定义路径的 Master 仅接受 `-a` 或默认 `ForwardAgent=yes`（拒绝自定义路径返回权限错误）；已绑定自定义路径的 Master 仅接受 `-a` 或精确同路径会话；在 `ControlMaster=auto/autoask` 下，不兼容的代理转发请求会经 `WithoutLeafControlPolicy()` 自动回落至独立直连而不污染连接池。
- **字面 `-S` 与配置模板路径**：`xops mux check/info/channels/forward/cancel/proxy/stop/exit` 与 `xops ssh -O` 显式传入 `-S` 时会按字面路径直连套接字（不展开 `~` 或 `%C`）。如需自动按 `~` 与 `%C`/`%h`/`%p`/`%r` 令牌展开，请在 `~/.xops/config.yaml` 的节点或全局 `options.control` 中配置 `master`、`path`（如 `"~/.xops/mux-%C"`）与 `persist`（如 `"10m"`），并在控制命令中省略 `-S`。
- **OpenSSH `-O` 规范英文控制输出**：无论 `--lang` 或 `XOPS_LANG` 为何值，`xops ssh -O` 与 `xops mux check/info/channels/forward/cancel/stop/exit` 的文本控制回执（如 `mux check: master running (pid=...)`）均保持 OpenSSH 兼容的规范英文机器契约。

## 4. 主机密钥信任（KnownHosts & SSHFP）

- 默认遵循 `StrictHostKeyChecking=ask`（交互式终端核对指纹确认，非交互或 `StrictHostKeyChecking=yes` 下遇到未知主机密钥严格失败关闭返回 `host_key_unknown`）。
- 已知主机指纹失配或吊销分别返回 `host_key_mismatch` 与 `host_key_revoked`，严禁自动忽略。
- 本地 `known_hosts` 读写全程走 `ScopedRootFS` 与旁路锁，避免并发写损坏。
