# SSH、隧道与多路复用

XOps v2 在命令体验上对齐 OpenSSH `ssh(1)`，同时基于纯函数四层策略求解、结构化并发连接池与受监督多路复用守护（`muxdaemon`）提供跨平台一致的连接、转发与复用能力。

## 1. 交互式 SSH 与单次命令（`xops ssh`）

```bash
# 使用资产节点别名或 ~/.ssh/config 虚拟主机登录
xops ssh web-01

# 临时直连地址或覆写端口、用户、私钥与跳板链
xops ssh -p 2222 -l deploy -i ~/.ssh/id_ed25519 192.0.2.10
xops ssh -J bastion1,bastion2 deploy@192.0.2.10

# 传递 OpenSSH -o 选项与替代配置文件（-F none 禁用 ~/.ssh/config）
xops ssh -o ConnectTimeout=10 -o ServerAliveInterval=30 -F ~/.ssh/config.work web-01

# 分配或禁用伪终端执行远端命令（遇到首个位置参数后，后续 -flag 完整透传给远端命令）
xops ssh -t web-01 top
xops ssh -tt web-01 htop
xops ssh -T web-01 uname -a

# 非交互命令可附加 --json 输出规范 JSON/v2 结果
xops ssh --json web-01 uname -a
```

### 常用 OpenSSH 兼容标志

| 标志 | 说明 |
| --- | --- |
| `-p <port>` / `-l <user>` | 覆写远端端口 / 登录用户名 |
| `-i <identity_file>` | 指定私钥文件（可重复） |
| `-J <proxy_jump>` | 单级或多级跳板链（逗号分隔，如 `jump1,jump2`） |
| `-o <Key=Value>` | OpenSSH 选项覆盖（可重复，按 FirstWins 折叠入 Tier-1） |
| `-F <configfile>` | 替代 OpenSSH 配置文件路径（传 `none` 禁用） |
| `-t` / `-tt` / `-T` | 请求 PTY / 即使本地无 TTY 仍强制分配 PTY / 禁用 PTY |
| `-L` / `-R` / `-D` / `-w` | 本地转发、远端转发、动态 SOCKS5、TUN/TAP 转发（均可重复） |
| `-W <host:port>` | 仅作 CLI 兼容解析，当前会严格失败关闭返回 `unsupported`（退出码 `255`）；请改用 `-J`（`ProxyJump`）或 `-O proxy` / `xops mux proxy` |
| `-M` / `-MM` | 启用 ControlMaster（`-M` = `yes`，`-MM` = `ask`） |
| `-S <ctl_path>` | 指定 ControlPath 控制套接字路径（传 `none` 禁用；控制子命令按字面路径匹配，不展开 `~`/`%C`） |
| `-O <ctl_cmd>` | 控制活跃 ControlMaster：`check` \| `forward` \| `cancel` \| `exit` \| `stop` \| `proxy` |
| `-N` / `-f` | 不执行远端命令 / 移交进程内 `muxdaemon` 同步守护运行（无 OS `fork()` 脱离，需置于后台或受管会话；需配合 `-N`/`-M` 或转发规则，不可附带远端命令） |
| `--tun-mode <mode>` | `-w` 隧道模式：`point_to_point`（默认）\| `ethernet` |
| `--lang <en\|zh>` | 显式覆盖界面语言（须置于目标主机与 `--` 之前；目标主机后的远端命令参数如 `xops ssh web mytool --lang=fr` 会原样透传，不被误拦截） |

> **提权说明**：在 XOps v2 中，非交互与受控 `sudo`/`su`/`doas`/`auto` 提权由 [`xops exec --sudo|--su|--doas|--privilege`](./exec) 及节点 `Node.privilege` 策略统一承载（支持从 Vault 引用 `--password-ref` 或 `--prompt-password` 交互采集，零明文参数）。

### 52 项 OpenSSH 选项与运行时诚实边界

四层求解器完整支持 **52 项** OpenSSH 选项（含 `AddressFamily`、`VerifyHostKeyDNS`、`ClearAllForwardings`、`GatewayPorts`、`StreamLocalBindMask`、`StreamLocalBindUnlink`、`EscapeChar`、`ForkAfterAuthentication` 等；**明确不支持 `canonicalize_*` 5 项选项**；完整键名见 [配置 Schema v2 参考](../reference/config)）。其中三项存在明确的运行时与平台边界：

- **`EscapeChar`**：已完成四层折叠并只读投影到生效 `SSHPolicyPlan`，但交互式 `TerminalPort.Relay` 按透明字节流直通，当前**不拦截**本地 `~.` 等转义序列。
- **`ForkAfterAuthentication`**：因 Go 多线程运行时禁止进程内 `fork()`，当配置或 `-o ForkAfterAuthentication=yes` 生效时，`xops ssh` 会在建连与转发启动前明确失败关闭返回 `unsupported`。
- **`StreamLocalBindMask`（Windows）**：默认值 `"0177"` 在 Windows 强制执行 Owner-Only DACL 与属主 SID 校验；若显式配置任何非属主权限位（`filePerm & 0o077 != 0`），Windows 会明确失败关闭返回 `unsupported`（`ErrUnsupported`）。

## 2. SSH 隧道与转发（`xops tunnel` / `xops forward`）

除通过 `xops ssh -N -L/-R/-D/-w` 启动外，XOps v2 提供专用 `xops tunnel`（别名 `forward`）命令族，支持统一 `--json` 就绪摘要与干净信号退出清理：

```bash
# 本地端口转发（-L）：本地 127.0.0.1:18080 -> 远端 127.0.0.1:80
xops tunnel local web-01 127.0.0.1:18080:127.0.0.1:80

# 远端端口转发（-R）：远端 127.0.0.1:9000 -> 本地 127.0.0.1:3000
xops tunnel remote worker-01 127.0.0.1:9000:127.0.0.1:3000

# 动态 SOCKS5 代理（-D）
xops tunnel dynamic web-01 127.0.0.1:1080

# 同一会话组合多条转发规则（StreamLocal Unix 套接字遵循 OpenSSH 路径语法，以 /、./、../ 或 ~/ 开头）
xops tunnel start -L 127.0.0.1:5432:127.0.0.1:5432 -L /tmp/app.sock:/run/app.sock -D 127.0.0.1:1080 web-01

# TUN/TAP 隧道转发（-w / tun）
xops tunnel tun --tun-mode point_to_point gateway-01 0:0
```

### 平台支持说明

- **TCP `-L`/`-R`/`-D` 与 StreamLocal**：全平台（Linux / macOS / Windows）均原生支持。
- **TUN/TAP (`-w` / `tunnel tun`)**：Linux 通过 `/dev/net/tun`、macOS 通过 `AF_SYSTEM` `utun` 原生支持（需相应内核设备权限）；Windows 与 FreeBSD 返回明确的 `unsupported` 错误。
- **安全与生命周期**：所有转发在收到 `SIGINT`/`SIGTERM` 时严格按逆序排空并关闭本地监听与远端通道；默认请绑定回环地址 `127.0.0.1`，仅在明确授权时暴露非回环网卡。

## 3. ControlMaster 多路复用与后台守护（`xops mux`）

XOps v2 支持 OpenSSH 兼容的 ControlMaster 协议与受结构化并发监督的 `muxdaemon`，可通过 `xops ssh -M/-S/-O/-f` 或专用 `xops mux` 命令操作：

```bash
# 1. 启动 ControlMaster（--daemon / -f 在当前进程同步运行 muxdaemon，不会 OS fork() 脱离，请在后台或受管会话中启动）
xops mux start -S /tmp/xops-mux-web01.sock -o ControlPersist=10m --daemon web-01 &
# 等价 OpenSSH 写法：
xops ssh -M -f -N -S /tmp/xops-mux-web01.sock -o ControlPersist=10m web-01 &

# 2. 检查主控连接存活状态与 PID（显式 -S 传具体字面路径；若已在 config.yaml 配置 options.control.path，可省略 -S）
xops mux check -S /tmp/xops-mux-web01.sock web-01 --json
xops ssh -O check -S /tmp/xops-mux-web01.sock web-01

# 3. 向已运行的主控动态增删转发
xops mux forward -S /tmp/xops-mux-web01.sock -L 127.0.0.1:18080:127.0.0.1:80 web-01
xops mux cancel  -S /tmp/xops-mux-web01.sock -L 127.0.0.1:18080:127.0.0.1:80 web-01

# 4. 通过主控以 stdio 代理模式运行（-O proxy）
xops mux proxy -S /tmp/xops-mux-web01.sock web-01

# 5. 优雅停止接受新会话（stop）或立即退出主控（exit）
xops mux stop -S /tmp/xops-mux-web01.sock web-01
xops mux exit -S /tmp/xops-mux-web01.sock web-01
```

### ControlMaster 关键机制

- **安全套接字与残余探测**：本地控制套接字经 `core/osfs` 创建并校验所有者权限（Linux/macOS 使用 `AF_UNIX` 对端凭证与 `0600` 权限）；若检测到异常崩溃遗留的死套接字，自动探活并安全清理后再绑定。
- **字面 `-S` 与配置模板路径**：`xops mux check/forward/cancel/proxy/stop/exit` 与 `xops ssh -O` 显式传入 `-S` 时会按字面路径直连套接字（不展开 `~` 或 `%C`）。如需自动按 `~` 与 `%C`/`%h`/`%p`/`%r` 令牌展开，请在 `~/.xops/config.yaml` 的节点或全局 `options.control` 中配置 `master`、`path`（如 `"~/.xops/mux-%C"`）与 `persist`（如 `"10m"`），并在控制命令中省略 `-S`。
- **进程内同步守护与无交互限制**：`xops mux start --daemon`、`xops mux daemon` 与 `xops ssh -f` 均在当前进程内同步运行 `muxdaemon` 直至 `ControlPersist` 空闲过期、收到 `mux exit` 或 `SIGINT`/`SIGTERM`（不执行 OS `fork()` 脱离），脚本与 AI 助手需将其置于后台或独立受管会话中；且其运行于无交互输入流下，若配置了 `ControlMaster=ask/autoask` 或需人工解锁密钥，将会严格失败关闭而非挂起等待。
- **OpenSSH `-O` 规范英文控制输出**：无论 `--lang` 或 `XOPS_LANG` 为何值，`xops ssh -O` 与 `xops mux check/forward/cancel/stop/exit` 的文本控制回执（如 `mux check: master running (pid=...)`）均保持 OpenSSH 兼容的规范英文机器契约。

## 4. 主机密钥信任（KnownHosts & SSHFP）

- 默认遵循 `StrictHostKeyChecking=ask`（交互式终端核对指纹确认，非交互或 `StrictHostKeyChecking=yes` 下遇到未知主机密钥严格失败关闭返回 `host_key_unknown`）。
- 已知主机指纹失配或吊销分别返回 `host_key_mismatch` 与 `host_key_revoked`，严禁自动忽略。
- 本地 `known_hosts` 读写全程走 `ScopedRootFS` 与旁路锁，避免并发写损坏。
