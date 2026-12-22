# CLI 命令参考

本页汇总 XOps 全部 18 个顶层命令、别名、核心标志、退出码、`--json` 错误信封与环境变量。当前已安装二进制的精确参数请以 `xops <command> --help` 或 `xops help <command>` 为准。

## 全局选项

常用全局选项可写在子命令之前或子命令参数内：

| 选项 | 说明 |
| --- | --- |
| `--lang <en\|zh>` | 指定本次运行的界面语言（前置/后置均可，末次生效，不写入配置，`--help`/`version` 不触盘）；在 `--` 以及 `ssh`/`exec` 首个远端命令词处停止扫描，远端参数原样透传；非法或缺值返回退出码 `2` |
| `--color <auto\|always\|never>` | 控制本次运行的 ANSI 色彩输出（前置/后置均可，末次生效，不写入配置，`--help`/`version` 不触盘，与 `XOPS_COLOR` 及标准色彩环境变量按优先级共同生效）；在 `--` 以及 `ssh`/`exec` 首个远端命令词处停止扫描，远端 `--color` 等参数原样透传；非法或缺值返回退出码 `2` |
| `--json[=true\|1\|yes\|false\|0\|no]` | 在 `stdout` 输出规范确定性 JSON；自动禁用 `/dev/tty` 审批弹窗（需审批时立即返回 `approval_required`）；`exec`/`scp`/`sftp`/`playbook run` 自动附带对齐审计日志的 `operation_id`/`trace_id`；交互式 `tui`、交互式 `ssh`、`exec -t` 与交互式 `sftp <target>` 拒绝 `--json` |
| `--policy <profile>` | 安全策略档：`direct_operator`（CLI 默认）\| `strict_operator`（别名 `strict`）\| `strict_agent`（MCP 默认；CLI 下遇 `--json` 或非 TTY `stdin` 绝不打开 `/dev/tty`）；`help`、`version` 与 `upgrade` 之后不接受该标志；详见 `xops help policy` |
| `--dns-server <spec,...>` | 覆写自定义 DNS 服务器（支持 UDP/TCP/`tls://`/`https://`，优先于 `XOPS_DNS_SERVERS` 与 `config.yaml` `dns:`）；`help`、`version` 与 `upgrade` 之后不接受该标志 |
| `-h` / `--help` | 显示根帮助或子命令帮助（不初始化引擎、不触盘）；独立 `-h` 不可与其他短标志混写（如 `-vh`/`-hl` 报退出码 `2`），`--help` 不接受 `=value` |
| `-V` / `--version` | 输出构建版本元信息（**仅作为独立根命令选项使用**，可搭配 `--lang`/`--color`/`--json`，不可写在其他子命令前，根级 `--` 之后不触发快捷路由） |

### 统一参数解析规则

- **目标后本地标志（`ssh` / `exec`）**：已知本地标志可写在目标主机之前或之后（例如 `xops ssh node1 -vvv`、`xops ssh node1 --port 2222 uname -a`、`xops exec node1 --shell ./check.sh -- arg1`）；遇首个远端命令词或 `--` 后原样透传。
- **OpenSSH 可读长别名**：远程命令统一支持 `--port`（`-p`；`scp` `-P`、`sftp` `-P`/`-p`）、`--user`（`-l`）、`--identity`/`--identity-file`（`-i`）、`--jump`/`--proxy-jump`（`-J`）、`--option`（`-o`）、`--cipher`（`-c`）、`--ipv4`（`-4`）、`--ipv6`（`-6`）；`ssh`/`exec`/`scp`/`sftp`/`tunnel`/`mux` 另支持 `--verbose`（`-v`）与 `--quiet`（`-q`，在 `scp`/`sftp` 同步静音进度条）；`ssh`/`exec`/`mux` 另支持 `--control-path`/`--socket`（`-S`）。
- **独立 `-h`、`--` 与布尔值语法**：`-h` 不可混写于短标志簇；`--` 终止当前层级的选项解析；布尔长标志仅接受 `true`/`1`/`yes` 与 `false`/`0`/`no`；`--help`/`--ipv4`/`--ipv6` 拒绝 `=value`。
- **可选子命令前置标志（`tunnel` / `sftp` / `mcp`）**：SSH 与通用标志可写在可选子命令前（如 `xops sftp --port 2222 ls web-01 /etc`），越过 `--` 后不再匹配子命令（`xops sftp -- ls` 连接名为 `ls` 的主机）。

## 顶层命令总览

| 命令 | 别名 | 说明 |
| --- | --- | --- |
| [`ssh`](#ssh、tunnel、mux) | — | 交互式登录（显式提权、`--remember`/`--no-remember`）、执行单条命令、端口/TUN 转发或 `-M/-S/-O/-f` 连接复用 |
| [`exec`](#exec) | — | 单目标或批量并发命令、显式 Opt-In 提权与 `--shell <file\|->` / 管道 stdin 脚本执行 |
| [`scp`](#scp-与-sftp) | — | 并行分片可续传传输（单目标上传/下载、批量多目标上传、双远端流式直转） |
| [`sftp`](#scp-与-sftp) | — | 常驻交互式 SFTP Shell（含类 Zsh 历史搜索、Tab 补全与多级 Glob）或 15 项单步原子远端文件子命令 |
| [`init`](#init、hosts、creds、config) | — | 初始化 `~/.xops/config.yaml` 与默认凭据库（`config init` 快捷入口；无需已有配置） |
| [`hosts`](#init、hosts、creds、config) | `host`, `inventory` | 资产图管理：快捷查询/建档/解析/探测，以及 `node`/`host`/`identity`/`profile` 完整局部更新 CRUD |
| [`creds`](#init、hosts、creds、config) | `cred`, `vault` | 凭据库生命周期（`status`/`init`/`unlock`/`lock`）、离线库维护（`inspect`/`rewrap`/`reencrypt`/`clone`/`restore`/`prune`）、交互录入、轮换、跨存储迁移（`migrate`）与安全 GC |
| [`tunnel`](#ssh、tunnel、mux) | `forward` | 独立本地（`-L`）、远端（`-R`）、动态 SOCKS5（`-D`）、StreamLocal 与 L3 TUN（`-w`）转发 |
| [`mux`](#ssh、tunnel、mux) | — | OpenSSH 兼容 ControlMaster 多路复用管理（双语人类输出，与规范英文 `ssh -O` 分层） |
| [`playbook`](#playbook、doctor、audit、mcp、tui) | `play` | 声明式 Playbook（YAML/JSON）：模板生成（`init`）、Schema（`schema`）、离线 `line:col` 校验（`validate`）与步骤树运行（`run`） |
| [`doctor`](#playbook、doctor、audit、mcp、tui) | — | 资产图与凭据库健康诊断（默认严格只读；支持 `--fix [--dry-run] [--yes]` 5 类安全白名单修复） |
| [`audit`](#playbook、doctor、audit、mcp、tui) | — | 崩溃锁对账（`reconcile`）与本地 `audit.jsonl` 查询（`list`/`tail` 默认聚合操作终态，`inspect <id\|8位起前缀>` 查看详情） |
| [`config`](#init、hosts、creds、config) | — | 初始化配置（`init`）、离线查看导入格式（`formats`）与字段规范（`schema`），以及离线导入/同步（`import`） |
| [`mcp`](#playbook、doctor、audit、mcp、tui) | — | 启动内置沙箱 MCP 服务端（`stdio` 或 Streamable HTTP；共 7 个工具，默认启用 6 个无头核心工具，`gui` 按需开启） |
| [`tui`](#playbook、doctor、audit、mcp、tui) | — | 启动实时交互式终端工作台（主机 CRUD、指标、日志/Docker 日志、Vault 加解锁、按 `L` 实时切语言） |
| [`upgrade`](#upgrade) | `self-update` | 检查最新版本，或对脚本安装的二进制执行原地自升级（受包管理器托管时拒绝覆盖并提示对应升级命令；不初始化引擎、不暴露给 MCP） |
| `version` | `-V`, `--version` | 输出版本、Commit、构建时间与 Go 版本（零磁盘读写） |
| `help` | `-h`, `--help` | 查看根帮助或任意命令/子命令/主题帮助（如 `xops help policy`、`xops help sftp patch`） |

## 各命令语法速查

### `ssh`、`tunnel`、`mux`

```text
xops ssh [flags] [user@]host [local-flags] [--] [command [args...]]
  -p|--port <port>  -l|--user <user>  -i|--identity|--identity-file <key> (可重复)
  -J|--jump|--proxy-jump <jumps>  -o|--option <K=V> (可重复)  -c|--cipher <ciphers>  -4|--ipv4 / -6|--ipv6
  -A / -a  -X / -Y / -x  -g  -n  -e <char|none>  -s  -W <host:port>
  -L/-R/-D/-w <spec> (可重复)  --tun-mode point_to_point|ethernet
  -M (-MM)  -S|--control-path|--socket <ctl_path>  -O check|forward|cancel|exit|stop|proxy|conninfo|channels
  -N  -f  -G（打印生效的 56 项配置）  -v|--verbose (-vv/-vvv)  -q|--quiet  -t (-tt)  -T
  --priv | --sudo | --su | --doas | --privilege none|sudo|su|doas|auto
  --privilege-user <user>  --privilege-non-interactive  --privilege-prompt-pattern <regex>
  --privilege-timeout <dur>  --password-ref <s/i>  --prompt-password
  --remember [--alias <name>] | --no-remember  --policy <p>  --dns-server <spec,...>  --lang <zh|en>  --color <auto|always|never>  --json

xops tunnel [ssh-flags] [start] [ssh-flags] (-L|-R|-D|-w <spec>)... <target>
xops tunnel [ssh-flags] local|remote|dynamic|tun [ssh-flags] <target> <spec>
  # 支持 OpenSSH/诊断长别名与 --remember [--alias <name>] / --no-remember

xops mux start|check|status|info|conninfo|channels|forward|cancel|exit|stop|proxy|daemon [ssh-flags] [-S|--control-path|--socket <socket>] [-f|--daemon] [-L/-R/-D/-w ...] <target>
  # mux start <target> 前台常驻（适合 systemd/容器）；mux start -f / --daemon 后台脱离；daemon 为内部前台无交互入口
  # 套接字路径上限：Linux/Windows 107 字节，macOS/FreeBSD 103 字节
```

### `exec`

```text
xops exec [flags] <target> [local-flags] [--] <command [args...]>
xops exec [flags] --shell <file|-> <target> [local-flags] [-- <args...>]
xops exec [flags] (--all | --nodes <id,...> | --tags <tag,...> | --target <t>...) [--] <command [args...]>
xops exec [flags] --shell <file|-> (--all | --nodes <id,...> | --tags <tag,...> | --target <t>...) [-- <args...>]
  SSH 控制: -S|--control-path|--socket <ctl_path>  -p|--port <port>  -l|--user <user>
            -i|--identity|--identity-file <key>  -J|--jump|--proxy-jump <jumps>
            -c|--cipher  -4|--ipv4 / -6|--ipv6  -o|--option <K=V>  -v|--verbose / -q|--quiet  -t/-tt/-T
  批量控制: --all  --nodes <id,...>  --tags <tag,...>  --target|--targets <t>  --exclude-nodes  --exclude-tags
            --concurrency <n>  --fail-fast  --stream  --out-dir <dir>
  脚本输入: --shell <file|->（目标主机前后均可，<= 1 MiB；脚本参数置于 '-- <args...>' 后；
            --shell <file> 不转发本机 stdin；--symlink-policy reject|follow_operator_source 仅对本地 --shell <file> 生效；
            无位置命令、无 '--' 且 stdin 为管道时自动进入零参 stdin 脚本模式）
  执行计划: --timeout <dur>  --max-output-bytes <n>  --workdir <remote_path>  --env <K=V>
            --encoding auto|utf8|raw（默认 auto）
            --dialect posix|fish|csh|powershell|cmd|raw
            --interpreter server|sh|bash|zsh|fish|csh|tcsh|powershell|pwsh|cmd
            --login disabled|login|inherit
  显式提权: --priv | --sudo | --su | --doas | --privilege none|sudo|su|doas|auto
            --privilege-non-interactive  --privilege-prompt-pattern <regex>
            --privilege-user <user>  --privilege-timeout <dur>（仅单目标）  --password-ref <s/i>  --prompt-password
  自动记忆: --remember [--alias <name>] | --no-remember（仅单目标位置模式，批量与 --target 拒绝）
```

### `scp` 与 `sftp`

```text
xops scp [flags] <local_src> [user@]host:<remote_dest>
xops scp [flags] [user@]host:<remote_src> <local_dest>
xops scp [flags] (--all | --nodes <id,...> | --tags <tag,...> | --target <t>...) <local_src> <remote_dest>
xops scp [flags] [user@]host1:<src_path> [user@]host2:<dst_path>
  -P|--port <port>  -p|--preserve  -r|--recursive  -l|--user  -i|--identity|--identity-file
  -J|--jump|--proxy-jump  -c|--cipher  -4|--ipv4 / -6|--ipv6  -v|--verbose / -q|--quiet  -o|--option
  --all  --nodes <id,...>  --tags <t,...>  --target <t>  --exclude-nodes  --exclude-tags  --fail-fast（永久禁 -I/--ifile）
  -f|--force  -n|--no-clobber  --resume  --no-progress  --expand-into-dir[=bool]
  --symlink-policy reject|skip|follow|contained_relative|follow_operator_source
    # 默认 reject；上传单文件 reject|skip|follow_operator_source（递归仅 reject|skip）；下载 reject|skip|follow|contained_relative；双远端直转仅 reject
  --local-root <dir>  --perm <octal>  --chunk-size <bytes>  --concurrency <n>
  --max-files <n>  --max-bytes <n>  --expected-digest <sha256>
  --priv | --sudo | --doas | --privilege <mode>  --privilege-user <user>  --privilege-non-interactive
  --password-ref <s/i>  --prompt-password  --sftp-server <remote_abs_path>
  --src-privilege <mode>  --dst-privilege <mode>  --remember [--alias <name>] | --no-remember
    # 非 PTY SFTP 不支持 --su；--doas 须配 --privilege-non-interactive；远端目标父目录须已存在

xops sftp [ssh-flags] [--dir <remote_dir>] [-f|--force | -n|--no-clobber] [-r|--recursive]
          [--preserve] [--resume] [--symlink-policy <mode>] [--concurrency <n>] [--chunk-size <bytes>]
          [--no-history] [--no-progress]
          [--priv|--sudo|--doas|--privilege <mode>] [--privilege-user <user>] [--privilege-non-interactive]
          [--password-ref <s/i>|--prompt-password] [--sftp-server <path>]
          [--remember [--alias <name>] | --no-remember] <target>[:<remote_dir>]
xops sftp [ssh-flags] ls|stat|read|cat|get|put|write|patch|mkdir|mv|rename|rm|rmdir|chmod|realpath|readlink|recover [flags] ...
  # 端口支持 -P/-p/--port（保留属性用 --preserve）；交互式 Shell 拒绝 --json；不支持 --su，--doas 须配 --privilege-non-interactive
  # 单步子命令另支持 -f|--force / -n|--no-clobber / --follow-symlinks / --max-bytes / --file / --symlink-policy / --perm / --create-parents / --old / --new / --all / --local-root / --max-files / --expected-digest / --prune
```

### `init`、`hosts`、`creds`、`config`

```text
xops init        [--store auto|os_keychain|offline] [--unlock passphrase|key_file] [--key-file <path>] [--force] [--json]
xops config init [--store auto|os_keychain|offline] [--unlock passphrase|key_file] [--key-file <path>] [--force] [--json]
  # 初始化 config.yaml 与默认凭据库（回退 offline 时交互展示安全风险；--json/非交互须传 --unlock key_file；--force 绝不破坏已有 vault.meta.json）

xops hosts list|ls [--wide] [--kind nodes|hosts|identities|profiles|all] [--tag <tag>]
xops hosts get|show [--kind node|host|identity|profile] <id|alias>
xops hosts add [--id <id> | --name <id>] [--user <name>] [--auth-kind agent|password|private_key] [--key-path <p>...] [--cert-path <p>...]
               [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] [--passphrase-ref <s/i> --key-fingerprint <fp>] [--agent-spec <spec>]
               [--profile <id>...] [--profiles <id,...>] [--identity <id>] [--tag <t>...] [--alias <a>...] [--desc <d>] [--verify] [--expected-revision <rev>]
               [<name>] [user@]host[:port]
xops hosts resolve [ssh-flags] [--no-dns | --resolve-dns] <target>
xops hosts probe [ssh-flags] (<target>... | --all | --nodes <id,...> | --tags <t,...>) [--exclude-nodes <id,...>] [--exclude-tags <t,...>] [--privilege] [--save] [--concurrency N] [--timeout <dur>]
xops hosts validate-dag
xops hosts check-secret-refs (--ref <store/item> | --store <store_id>)
xops hosts default-identity (<identity_id> | --clear) [--expected-revision <rev>]

# 正交资源组（支持单复数：node|nodes、host|hosts、identity|identities、profile|profiles；add 支持位置 [<id>] 或 --id；update 支持局部更新）
xops hosts node list|ls [--wide] [--tag <tag>]
xops hosts node get|show <id|alias>
xops hosts node add|create [<id>] [--id <id>] (--host <h> | --address <host:port> [--user <u>] [--auth-kind <k>] [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] ...) [--identity <i>] [--profile <id>...] [--profiles <id,...>] [--verify] ...
xops hosts node update [<id|alias>] [--id <id>] [--new-id <id> | --sync-id] [--keep-alias] [--cascade-refs] [--host <h>] [--identity <i>] [--profile <id>...] [--profiles <id,...>] [--address <host:port> [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] ...]
                       [--alias <a>...] [--tag <t>] [--jump <hops>] [--proxy-command <cmd>]
                       [--dialect <d>] [--interpreter <i>] [--login <m>]
                       [--privilege none|sudo|su|doas|auto] [--privilege-non-interactive] [--privilege-prompt-pattern <regex>] [--priv-password-ref <s/i>] [--gc-old-secrets]
xops hosts node rename [--keep-alias] [--cascade-refs=true|false] [--strict-policy-drift] [--expected-revision <rev>] <old-id|alias> <new-id>
xops hosts node delete|rm [--delete-unused-secrets] [--require-unreferenced] [--expected-revision <rev>] <id|alias>

xops hosts host list|ls [--wide] [--tag <tag>]
xops hosts host get|show <id|alias>
xops hosts host add|create [<id>] [--id <id>] --address <host:port> [--alias <a>...] [--desc <d>] [--tag <t>] [--expected-revision <rev>]
xops hosts host update [<id|alias>] [--id <id>] [--address <host:port>] [--alias <a>...] [--sync-node-ids] [--desc <d>] [--tag <t>] [--expected-revision <rev>]
xops hosts host delete|rm [--expected-revision <rev>] <id|alias>

xops hosts identity list|ls [--wide] [--tag <tag>]
xops hosts identity get|show <id>
xops hosts identity add|create [<id>] [--id <id>] --user <u> [--auth-kind agent|password|private_key] [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] [auth-flags]   # --auth-kind 默认 agent
xops hosts identity update [<id>] [--id <id>] [--user <u>] [--auth-kind agent|password|private_key] [--password-ref <s/i> | --prompt-only | [--enroll] [--store <store>]] [auth-flags] [--sync-node-ids] [--gc-old-secrets]
xops hosts identity delete|rm [--delete-unused-secrets] [--require-unreferenced] [--expected-revision <rev>] <id>

xops hosts profile list|ls [--wide] [--tag <tag>]
xops hosts profile get|show <id>
xops hosts profile add|create [<id>] [--id <id>] [--identity <id>] [--jump <hops>] [--proxy-command <cmd>]
                              [--dialect <d>] [--interpreter <i>] [--login <m>]
                              [--privilege none|sudo|su|doas|auto] [--privilege-non-interactive] [--privilege-prompt-pattern <regex>] [--priv-password-ref <s/i>]
                              [--tag <t>...] [--desc <d>] [--expected-revision <rev>]
xops hosts profile update [<id>] [--id <id>] [--identity <id>] [--jump <hops>] [--proxy-command <cmd>]
                          [--dialect <d>] [--interpreter <i>] [--login <m>]
                          [--privilege none|sudo|su|doas|auto] [--privilege-non-interactive] [--privilege-prompt-pattern <regex>] [--priv-password-ref <s/i>]
                          [--tag <t>...] [--desc <d>] [--gc-old-secrets] [--expected-revision <rev>]
xops hosts profile delete|rm [--delete-unused-secrets] [--require-unreferenced] [--expected-revision <rev>] <id>
xops hosts profile attach <id> (--tag <t,...> | --nodes <n,...>) [--clear-identity] [--dry-run] [--expected-revision <rev>]
xops hosts profile detach <id> (--tag <t,...> | --nodes <n,...>) [--dry-run] [--expected-revision <rev>]

xops creds status|init|unlock|lock [--store <store>]
  # 首次建库请用 'xops init'；creds init 用于额外自定义离线库；CLI passphrase 下 unlock/lock 联动同 UID 本地解锁代理（run/va.sock）
xops creds doctor [--skip-probe]
xops creds refs <store>/<item>
xops creds delete|rm <store>/<item>
xops creds gc <store>/<item> [...]
xops creds enroll-key --id <id> --user <u> --key-path <path> [--store <store>] [--cert-path <p>] [--fingerprint <fp>] [--replace]
xops creds enroll-password (--id <id> | --node <id|alias>) [--user <u>] [--store <store> | --ref <store>/<item>] [--replace] [--desc <d>] [--tag <tags>] [--expected-revision <rev>]
xops creds enroll-totp (<identity> | --id <id> | --identity-id <id>) [--store <store> | --ref <store>/<item>] [--issuer <s>] [--account <s>] [--algorithm SHA1|SHA256|SHA512] [--digits N] [--period N] [--replace] [--expected-revision <rev>] [--gc-old-secrets]
xops creds enroll-challenge (<identity> | --id <id> | --identity-id <id>) --rule-kind secret_ref|command|login_password|totp --pattern <regex> [--instruction-pattern <regex>] [--name <n>] [--secret-ref <s/i>] [--command <path>] [--arg <a>...] [--timeout <dur>] [--replace] [--expected-revision <rev>] [--gc-old-secrets]
  # --rule-kind secret_ref 时 --name 与 --secret-ref 必填
xops creds set-node-privilege --node <node_id> [--store <store> | --ref <store>/<item>] [--expected-revision <rev>]
xops creds rotate <old_store>/<item> (--store <store> | --new-ref <store>/<item>) [--expected-revision <rev>]
xops creds migrate --from <src> --to <dst> [--delete-source] [--set-default] [--dry-run] [--expected-revision <rev>] [--json]
xops creds inspect [--store <store>]
xops creds rewrap [--store <store>] [--mode passphrase|key_file] [--key-file <path>] [--kdf-time N --kdf-memory KiB --kdf-threads N]
xops creds reencrypt [--store <store>] [--dry-run] [--expected-generation N]
xops creds clone --dest <dir> [--store <store>] [--overwrite]
xops creds restore --src <dir> [--store <store>] [--force]
xops creds prune [--store <store>] [--dry-run]

xops config init [--store auto|os_keychain|offline] [--unlock passphrase|key_file] [--key-file <path>] [--force] [--json]
xops config formats [--json]   # 离线执行，无需已有 config.yaml
xops config schema [--format csv|xlsx|openssh] [--json]   # 离线执行，无需已有 config.yaml
xops config import [<file>] [--format openssh|csv|xlsx] [--file <path> | --stdin] [--sheet <name|index>]
                   [--profile <id,...>] [--identity <id>] [--auth-kind agent|password_prompt|private_key] [--default-user <u>]
                   [--ignore-unknown-columns] [--column-map <src=dst>] [--enroll-passwords [--store <store>]]
                   [--follow-includes] [--sync] [--prune] [--sync-source <key>] [--plan] [--dry-run] [--expected-revision <rev>] [--source-name <name>] [--symlink-policy <policy>]
```

### `playbook`、`doctor`、`audit`、`mcp`、`tui`

```text
xops playbook init [<file>|-] [--json]
xops playbook schema [--json]
xops playbook validate (<file> | --file <file> | --stdin) [--json]
xops playbook run [flags] (<file> | --file <file> | --stdin)
  -p|--port  -l|--user  -i|--identity|--identity-file  -J|--jump|--proxy-jump  -c|--cipher  -4|--ipv4 / -6|--ipv6  -o|--option
  --target <spec,...>  --concurrency <n>  --timeout <dur>  --var <K=V>  --local-root <dir>
  --symlink-policy <p>  --dialect <d>  --interpreter <i>  --login <m>
  --priv | --sudo | --su | --doas | --privilege none|sudo|su|doas|auto
  --privilege-non-interactive  --privilege-prompt-pattern <regex>
  --privilege-user <user>  --password-ref <s/i>  --prompt-password

xops doctor [--scope all|inventory|vault] [--check-vault] [--check-keys] [--skip-vault-probe]
            [--fix [--dry-run] [-y|--yes] [--store <store>] [--class permissions|audit_reconcile|vault_prune|key_fingerprint|orphan_prune] [--expected-revision <rev>]] [--json]

xops audit reconcile [--json]
xops audit list|tail [--limit N] [--all-phases] [--phase denied|authorized|finalized] [--outcome ...] [--node <id>] [--op-id <id>] [--trace-id <id>] [--search <text>] [--json]
xops audit inspect <operation_id|prefix> [--json]

xops mcp [serve] [--transport stdio|http] [--listen <addr>] [--public-url <url>]
                 [--tools <list>]
                 [--token-ref <store/item> | --token-file <path> | --token-env <var>]
                 [--unlock-vault] [--unlock-store <store>...]
                 [--unlock-passphrase-stdin | --unlock-passphrase-env <var>]
                 [--transfer-root <dir>] [--artifact-root <dir>]
                 [--allow-non-loopback] [--allowed-origin <o>] [--allowed-host <h>]
                 [--header-timeout <dur>] [--shutdown-timeout <dur>]
                 [--max-sessions <n>] [--max-tracked-handles <n>] [--max-auth-concurrency <n>]
                 [--max-message-bytes <n>] [--http-chunk-size <n>]
                 [--prune-superseded-journals] [--fail-on-corrupt-journal]
  # --tools 默认 core（6 个无头核心工具，gui 关闭）；支持 core|all|逗号分隔工具名

xops tui [--node <id>] [--refresh <duration>] [--no-alt-screen] [--policy <profile>] [--dns-server <spec,...>] [--lang <en|zh>] [--color <auto|always|never>]
```

### `upgrade`

```text
xops upgrade [--check] [--version <tag>] [--repo <owner/repo>] [--force]
             [--lang <en|zh>] [--color <auto|always|never>] [--json] [-h|--help]
xops self-update ...   # upgrade 别名；仅接受 --lang/--color/--json/-h/--help，不初始化引擎、无需 config.yaml
```

- **标志说明**：
  - `--check`：只读检查最新版本（适用于全部安装渠道，含包管理器安装；不下载不替换二进制，退出码 `0`）。
  - `--version <tag>`：升级、降级或固定至指定 Release 标签（如 `v0.17.0` 或 `0.17.0`，支持预发布版本；非法标签语法返回退出码 `2`）。
  - `--repo <owner/repo>`：指定 Release 仓库（默认取自 `~/.xops/install-receipt.json` 或 `wentf9/xops-cli`；非法仓库语法返回退出码 `2`）。
  - `--force`：在已是目标版本时强制重装、允许 `dev` / `git describe`（如 `v0.17.0-4-g81f2dcb9`）/ `-dirty` 开发构建在不传 `--version` 时升级，或确认替换非包管理器托管的 `unknown` 渠道二进制；**仍严格拒绝覆盖包管理器托管的二进制**。
- **安装渠道护栏与安全替换**：
  - 仅原地升级主程序 `xops`，默认仅对安装脚本安装的二进制执行原地替换（依据 `~/.xops/install-receipt.json`、运行时物理路径与 `/usr/share/xops/install-channel` 判定；非包管理器托管的 `unknown` 渠道需显式传 `--force` 确认）。
  - 检测到 **Homebrew / Scoop / Chocolatey / APT / RPM / APK / Winget / Nix / FreeBSD `pkg`** 时，非 `--check` 升级拒绝覆盖（退出码 `1`）并输出对应的包管理器升级命令。
  - 全程强制 HTTPS（TLS >= 1.2，跨主机重定向自动剥离 `Authorization`，支持 `GITHUB_TOKEN`/`GH_TOKEN`），强制校验 SHA-256 与单条目归档完整性。
  - 在同目录写入临时文件并预检 `<staged> version --json`，经 `~/.xops/run/upgrade.lock` 防并发重入后执行原子替换（Unix 原子 `rename`；Windows 将运行中映像改名为 `.xops.exe.<rand>.old` 并在失败时自动回滚）。
  - 常规命令不联网；`upgrade` 不暴露给 MCP 服务端。
- **规范英文 `--json` 输出字段**：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `action` | `string` | 本次结果动作：`check` \| `up_to_date` \| `upgraded` \| `managed_externally` |
| `channel` | `string` | 识别出的安装渠道：`script` \| `homebrew` \| `scoop` \| `chocolatey` \| `apt` \| `rpm` \| `apk` \| `winget` \| `nix` \| `pkg` \| `unknown` |
| `current_version` | `string` | 当前可执行文件版本 |
| `target_version` | `string` | 解析后的目标 Release 版本标签 |
| `update_available` | `bool` | 是否存在更新版本 |
| `repo` | `string` | 查询的 GitHub 仓库（`owner/repo`） |
| `binary_path` | `string` | 当前 `xops` 可执行文件的真实物理路径 |
| `asset_name` | `string` | 匹配的平台发布归档文件名 |
| `sha256` | `string` | 校验通过的资产 SHA-256 十六进制摘要 |
| `release_url` | `string` | 目标 GitHub Release 页面 URL |
| `package_manager_command` | `string` | 受包管理器托管时建议执行的升级命令（非托管时省略） |

### 独立迁移二进制（`xops-migrate`）

从上一版配置（`v0.12.0` – `v0.16.0` 的 `xops_config.yaml`，标注 `schema_version: 2`）升级至 `v0.17.0+` 新版 `version: 2` 配置（`~/.xops/config.yaml`）时，可从 [GitHub Releases](https://github.com/wentf9/xops-cli/releases) 下载（或通过 `make build-migrate` 构建）独立发布的 **`xops-migrate`** 二进制（子命令：`plan`、`apply`、`playbook`、`version`、`help`；计划在两个版本后即 `v0.19.0` 移除）。`v0.12.0` 之前的最早配置须先经旧版升至上一版格式。完整标志、版本演进与安全边界见 [从旧版升级迁移](../guide/migration)。

## 退出码规范

| 退出码 | 含义 |
| --- | --- |
| `0` | 成功退出 |
| `1` | 通用运行期错误、未初始化配置（`not_configured`）、诊断不健康、资产/凭据错误、关闭清理失败、受包管理器托管时的非 `--check` `upgrade`，或批量 `exec` 中有任一节点失败/未启动/未知 |
| `2` | 命令行子命令、标志或参数语法错误（含 `upgrade` 非法 `--version` / `--repo` 语法） |
| `1..254` | 单目标 `ssh` / `exec` 直接透传的远端进程非零退出码 |
| `128 + N` | 远端进程被 POSIX 信号终止（如 `137` = `SIGKILL`、`143` = `SIGTERM`）或人类文本模式下的 `Ctrl-C` 中断（`130` = `SIGINT`；`tunnel` / `mux start` 优雅停机返回 `0`） |
| `255` | SSH 建连/认证失败、主机密钥拦截、安全策略/审批拒绝、远端未启动（`not_started`）、终态未知（`unknown`）或审计后置写失败 |

## 统一 `--json` 错误信封

当 `--json` 开启且命令失败时，`stdout` 始终输出规范单行 JSON：

```json
{
  "approval_context": {
    "capability": "execute",
    "reason": "operation risk meets or exceeds approval threshold",
    "risk": "moderate"
  },
  "error": "detailed sanitized message",
  "error_code": "approval_required",
  "exit_code": 255,
  "ok": false,
  "operation_id": "0123456789abcdef0123456789abcdef",
  "trace_id": "fedcba9876543210fedcba9876543210"
}
```

> `operation_id` 与 `trace_id` 为 32 位小写十六进制字符串（无前缀），当请求进入门控审计链时自动附带并可直接执行 `xops audit inspect <operation_id>`；前置参数错误自动省略。审批拒绝（`error_code: "approval_required"`）附带结构化 `approval_context`。若结果含 `"outcome_kind": "unknown"` 与 `"do_not_retry": true`，切勿盲目重试（详见 `xops help policy`）。

常见 `error_code`：`usage_error`、`not_configured`、`engine_halted`、`approval_required`、`approval_canceled`、`approval_expired`、`approval_rejected`、`authorization_denied`、`scope_escalated`、`not_found`、`already_exists`、`revision_conflict`、`still_referenced`（附带可选 `reference_conflict`）、`import_conflict`、`uncertain_durability`、`outcome_unknown`、`vault_unavailable`、`vault_locked`、`secret_not_found`、`auth_failed`、`host_key_unknown`、`host_key_mismatch`、`host_key_revoked`、`dial_failed`、`remote_anchor_mismatch`、`patch_conflict`、`digest_mismatch`、`symlink_rejected`、`limit_exceeded`、`unsupported`、`canceled`、`timeout`。

> **国际化与机器契约边界**：无论 `--lang` 或 `XOPS_LANG` 取值为何，所有 `--json` 结构字段名、`error_code`、枚举值、`xops doctor --json`（`inventory.findings[].message`、`vault.findings[].message`、`vault_note`）、`xops creds doctor --json`（`findings[].message`）与 `xops config import --json`（`report.warnings[].message`）始终保持规范英文。仅面向人工阅读的 `error` 与 `diagnostic` 文本随当前语种本地化。

## 环境变量

| 变量 | 用途 |
| --- | --- |
| `XOPS_HOME` | 覆盖默认状态目录 `~/.xops`（影响 `config.yaml`、`vault/`、`audit.jsonl`、`run/`、`journals/`、`install-receipt.json`） |
| `XOPS_DNS_SERVERS` | 覆写自定义 DNS 服务器列表（逗号分隔；优先级低于 `--dns-server`、高于 `config.yaml` `dns:`） |
| `XOPS_LANG` | 覆盖默认界面显示语言（`en` \| `zh`，不持久化）；优先级低于 `--lang`、高于 POSIX 区域变量 |
| `LC_ALL` / `LC_MESSAGES` / `LANG` | POSIX 区域语言探测链路（按此序回退，忽略 GNU `LANGUAGE`）；`LC_ALL=C` / `POSIX`（含 `.UTF-8` 后缀）显式解析为 `en` 并阻断低优先级 `LANG` |
| `XOPS_COLOR` | 覆盖默认 ANSI 色彩模式（`auto` \| `always` \| `never`，不持久化，镜像 `XOPS_LANG`）；优先级低于 `--color`（显式 `--color=auto` 可覆盖 `XOPS_COLOR`）、高于 `NO_COLOR`/`FORCE_COLOR`；非法值忽略并回落 `auto` |
| `NO_COLOR` | 遵循 [`no-color.org`](https://no-color.org/) 规范：设为任意非空值时禁用色彩输出（优先级高于 `FORCE_COLOR`/`CLICOLOR_FORCE`，可被显式 `--color=always` 或 `XOPS_COLOR=always` 覆盖） |
| `FORCE_COLOR` | 在非 TTY / CI 场景强制启用色彩（`0`=不强制，`1`=ANSI 16 色，`2`=256 色，`3`=TrueColor，其余非空值至少启用 ANSI 16 色；受 `--json`、`--color=never`、`XOPS_COLOR=never`、`NO_COLOR`、`TERM=dumb` 约束） |
| `CLICOLOR` / `CLICOLOR_FORCE` | `CLICOLOR=0` 禁用色彩（未设有效 `CLICOLOR_FORCE` 时）；`CLICOLOR_FORCE` 设为非空且非 `"0"` 时强制启用色彩（低于 `NO_COLOR` 与 `--color=never`） |
| `TERM` | `TERM=dumb`（忽略大小写）禁用 ANSI 色彩与覆写式动态进度条；含 `256color`/`truecolor`/`24bit`/`direct` 时参与自动档位判定 |
| `COLORTERM` / `WT_SESSION` / `TERM_PROGRAM` | 终端 TrueColor 能力提示（如 `COLORTERM=truecolor`\|`24bit`、Windows Terminal `WT_SESSION`，或 `iTerm.app`/`WezTerm`/`ghostty`/`vscode` 等），供自动探测与 TUI 降采样使用 |
| `HOME` / `USERPROFILE` | 用户主目录（决定默认 `~/.xops` 位置与 `~/` 路径展开） |
| `SSH_AUTH_SOCK` | Unix 下 `ssh-agent` 套接字路径（Windows 自动连接受验 `\\.\pipe\openssh-ssh-agent`） |
| `DISPLAY` / `XAUTHORITY` | 本地 X11 显示地址（支持 Unix / Abstract / macOS XQuartz launchd / TCP）与自定义 `.Xauthority` 文件路径（供 `xops ssh -X/-Y` X11 转发使用） |
| `DBUS_SESSION_BUS_ADDRESS` | Linux `os_keychain`（Secret Service）连接 D-Bus 会话总线地址 |
| `GITHUB_TOKEN` / `GH_TOKEN` | 可选 GitHub API 鉴权令牌，供 `xops upgrade` 与安装脚本提升限额或访问私有 Release（跨主机跳转时自动剥离） |

> **语种探测优先级**：`--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > 系统区域（Windows） > en`（未知非空环境变量或系统区域安全回退为 `en` 并停止穿透；所有 `zh*` 变体归并至简体中文 `zh`）。

> **统一色彩裁决（6 级优先级与流纯净边界）**：
> - **6 级确定性优先级**：`--json` / `xops mcp` / OpenSSH `-G`/`-O`（硬零 ANSI，高于一切） > `--color` > `XOPS_COLOR` > `NO_COLOR` / `TERM=dumb` / `CLICOLOR=0`（无 `CLICOLOR_FORCE`） > `FORCE_COLOR` / `CLICOLOR_FORCE` > 单流独立 TTY 与 Windows ConHost VT（`ENABLE_VIRTUAL_TERMINAL_PROCESSING | ENABLE_PROCESSED_OUTPUT`）自动探测（非 TTY 或不支持 VT 的旧版控制台严格失败关闭为纯文本）。
> - **`stdout` / `stderr` 独立裁决**：两条流各自独立探测并裁决色彩档位（例如 `xops hosts list > out.txt` 时 `stdout` 为零 ANSI 纯文本，而仍连接终端的 `stderr` 诊断与报错保持高亮；反向重定向亦然）。
> - **远端字节流与数据通道纯净性**：远端命令 `stdout`/`stderr`、`xops sftp cat` 远端文件内容、`xops playbook init` 写往 `stdout` 的 YAML 模板以及 `SSH_ASKPASS` 交互路径绝不改写或包裹 ANSI 序列。
