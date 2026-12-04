# SSH, Tunnels, and Multiplexing

XOps v2 mirrors standard OpenSSH `ssh(1)` ergonomics while backing every connection with deterministic native 4-slot 52-option resolution, a structured connection pool, and a supervised ControlMaster daemon (`muxdaemon`).

## 1. Interactive SSH and Single Commands (`xops ssh`)

```bash
# Connect using a managed node ID or alias
xops ssh web-01

# Ad-hoc destination with port, user, identity file, and multi-hop ProxyJump (supports OpenSSH short flags, readable long aliases, and post-target local flags)
xops ssh -p 2222 -l deploy -i ~/.ssh/id_ed25519 192.0.2.10
xops ssh web-01 -vvv
xops ssh --proxy-jump bastion1,bastion2 --port 2222 deploy@192.0.2.10

# Pass OpenSSH -o/--option overrides across all 52 options
xops ssh -o ConnectTimeout=10 --option ServerAliveInterval=30 web-01

# Control PTY allocation (known local flags continue parsing after the target host until the first remote command token or --, after which all tokens pass through untouched)
xops ssh -t web-01 top
xops ssh -tt web-01 htop
xops ssh web-01 -T uname -a

# Non-interactive command with canonical JSON/v2 output (accepted before or after target)
xops ssh web-01 --json uname -a
```

### Supported OpenSSH Flags & Readable Long Aliases

| Flag | Description |
| --- | --- |
| `-p` / `--port <port>`, `-l` / `--user <user>` | Override remote port / login username |
| `-i` / `--identity` / `--identity-file <file>` | Private key path (repeatable; supports `<key>-cert.pub` auto-discovery, `IdentitiesOnly=yes` agent key filtering, and lazy passphrase prompts for unenrolled encrypted keys) |
| `-J` / `--jump` / `--proxy-jump <hops>` | Single or multi-hop jump chain (comma-separated, e.g. `jump1,jump2`) |
| `-o` / `--option <Key=Value>` | OpenSSH option override (repeatable, folded FirstWins into the CLI slot across all 52 options) |
| `-A` / `-a` | Enable / explicitly disable SSH Agent forwarding (or pass `-o ForwardAgent=<path>` for a custom agent socket) |
| `-g` / `-n` / `-c` / `--cipher <ciphers>` | Allow non-loopback forwards (`GatewayPorts=yes`) / redirect stdin from null (`StdinNull=yes`) / override ciphers (`Ciphers`) |
| `-4` / `--ipv4`, `-6` / `--ipv6` | Force IPv4 (`AddressFamily=inet`) or IPv6 (`AddressFamily=inet6`); long aliases reject `=value` |
| `-t` / `-tt` / `-T` | Request PTY / force PTY even without local TTY / disable PTY |
| `-e <char\|none>` | Set or disable the interactive escape prefix (default `~`; supports `~.` terminate, `~^Z` suspend, `~#` active channels, `~?` help, `~~` literal prefix) |
| `-s` | Invoke the remote argument as an SSH subsystem (e.g. `xops ssh -s web-01 sftp`) |
| `-L` / `-R` / `-D` / `-w` | Local, remote (including `-R [bind:]port` reverse dynamic SOCKS5), dynamic SOCKS5 (including `-D /path.sock` Unix sockets), and L3 TUN forwarding (repeatable) |
| `-W <host:port>` | Stdio forwarding (with delayed `%h`/`%p` expansion and half-close; usable directly as `ProxyCommand`) |
| `-M` / `-MM` | Enable ControlMaster (`-M` = `yes`, `-MM` = `ask`) |
| `-S` / `--control-path` / `--socket <ctl_path>` | ControlMaster socket path override (`none` disables; control subcommands use explicit `-S` literally without expanding `~`/`%C`) |
| `-O <ctl_cmd>` | Control an active master: `check` \| `forward` \| `cancel` \| `exit` \| `stop` \| `proxy` \| `conninfo` \| `channels` (`forward`/`cancel` support batch rules) |
| `-N` / `-f` | Do not execute a remote command / cross-process background detach after authentication (supports `xops ssh -f host cmd`, `-N`, and config-level forwards across all 4 OSes) |
| `-G` | Print the resolved 52-option configuration without connecting (supports `xops ssh web-01 -G --json`) |
| `-v` / `--verbose` (`-vv`/`-vvv`), `-q` / `--quiet` | Verbose sanitized diagnostics to `stderr` (`--verbose=false` resets) / quiet mode (`--quiet=false` clears; zero pollution of `stdout` or `--json`) |
| `--tun-mode <mode>` | `-w` tunnel mode: L3 `point_to_point` (default, OpenSSH 4-byte AF framing); L2 `ethernet` returns `unsupported` |
| `--sudo` / `--su` / `--doas` / `--privilege <method>` | Escalate privileges for interactive PTY sessions or single remote commands (supports `--privilege-user`, `--privilege-non-interactive`, `--privilege-prompt-pattern`, `--password-ref`, `--prompt-password`) |
| `--remember [--alias <name>]` | Save a verified ad-hoc target as a managed node after authentication succeeds (preserves matched `adhoc_rules` profile when applicable; CLI-only, zero plaintext passwords, refuses to overwrite existing nodes) |
| `--lang <en\|zh>` | Override display language (accepted before or after the target host, before the remote command or `--`; remote command arguments such as `xops ssh web-01 mytool --lang=fr` pass through untouched; standalone `-h` cannot be combined in short clusters) |

### Interactive Privilege Escalation (`--sudo` / `--su` / `--doas`) & `--remember`

```bash
# Interactive escalated PTY shell (sudo/doas automatically reuse the node's Vault login password when no privilege secret is set; interactive terminals prompt on demand if needed while keeping NOPASSWD zero-prompt)
xops ssh --sudo web-01
xops ssh --sudo --password-ref offline/web01-sudo web-01
xops ssh --doas --privilege-user postgres web-01
xops ssh --su --prompt-password web-01

# Interactive Raw-TTY privileged single command (-t / -tt, -o RequestTTY=yes, or persisted request_tty: yes all support live keyboard input, resize, and ~. escapes)
xops ssh -t --sudo web-01 top
xops ssh -o RequestTTY=yes --sudo web-01 less /var/log/syslog

# Connect to a new host and save it as a managed node after host-key verification and auth succeed
xops ssh --remember --alias web-edge deploy@192.0.2.50
```

- **Zero-Heuristic 128-bit `readyToken` Handshake & Native Raw-TTY Privileged Commands**: Both interactive escalated shells and `xops ssh -t --sudo <target> <cmd>` (as well as privileged single commands with `-tt`, `-o RequestTTY=yes|force`, or persisted `request_tty: yes|force`) run over a native Raw-TTY privileged stream using a tiny bootstrap that emits a cryptographic 128-bit `readyToken` after authentication before launching the login shell or command—delivering full keyboard input, window resize synchronization, and line-start escape sequences (`~.` disconnect, etc.) while eliminating fragile `PS1` guessing or password-echo leaks. Against a native OpenSSH `ControlMaster`, `ControlMaster=auto/autoask` falls back cleanly to a direct connection while explicit `-S`/`ControlMaster=yes` fails closed with `unsupported` (`xops-stream-mux@xops.dev` supports escalated handshakes transparently).
- **Cancellable Terminal Stdin & Clean Pipe/TTY Exit**: Both non-TTY/piped `stdin` forwarding and interactive TTY commands (including `-o RequestTTY=yes` / persisted `request_tty: yes` and commands whose `stdout` is piped) use cancellable terminal stdin so the client exits cleanly as soon as the remote command finishes without hanging.
- **Credential Precedence & Hard-Denial Isolation**: Privilege credentials resolve in order `explicit --password-ref > explicit --prompt-password > node/profile privilege_password_ref > target-hop INV-E2-guarded Vault login password fallback (only for sudo/doas and auto resolved to sudo/doas; never for su)`, trying passwordless first when no secret applies and prompting on demand in interactive TTYs (non-TTY, `BatchMode=yes`, and MCP always fail closed with zero prompts). Policy/permission denials (e.g., not in `sudoers` / `not allowed to execute` → `ErrPermissionDenied`) and missing-TTY denials (e.g., `requiretty` / `a tty is required` → `ErrUnsupported`) are strictly separated from password rejection and fail closed immediately without spurious re-prompting.
- **`--remember` Safety Boundaries**: Strictly CLI-only (physically unavailable in MCP), requires verified host-key trust (`StrictHostKeyChecking!=no`), never persists plaintext passwords, and never silently overwrites an existing managed node.

### 52 OpenSSH Options & Honest Runtime/Platform Boundaries

The native 4-slot solver (`CLI > Node > Fold(Profiles) > Global > Defaults`) folds all **52 OpenSSH options** (including 4-state `ForwardAgent`, `AddressFamily`, `VerifyHostKeyDNS`, `ClearAllForwardings`, `GatewayPorts`, `StreamLocalBindMask`, `StreamLocalBindUnlink`, `EscapeChar`, `ForkAfterAuthentication`, and `LocalCommand`/`PermitLocalCommand`; the 5 legacy `Canonicalize*` directives are replaced by top-level `dns:`, see [Config Schema v2 Reference](../reference/config)). Key runtime and security boundaries:

- **`EscapeChar`**: Interactive PTY sessions actively process line-start escape sequences (`~.` disconnect, `~^Z` suspend when process-group suspension `INV-E1` is safe, `~#` list active channels, `~?` localized help, `~~` literal prefix) serialized with remote output via a single-writer mux. Disable with `-e none` or `EscapeChar none`.
- **`ForkAfterAuthentication` / `-f` & `ControlPersist`**: Cross-process background detachment works uniformly across all 4 platforms via a one-shot `0600` Owner-Only `AF_UNIX` handshake socket under `~/.xops/run/` plus `DetachSelf` (when an offline Vault is locked, detach automatically uses interactive stdin passthrough and reaps cleanly with zero zombies).
- **`LocalCommand` & `ProxyCommand`**: Both use zero-shell execution—quote-aware tokenization and unquoted shell metacharacter rejection run first, followed by single-pass `%` token expansion (`LocalCommand` additionally allows `%T`) before direct `exec`. Wrap pipelines or redirections explicitly in `sh -c '...'`. `LocalCommand` runs post-authentication under `blocked_patterns` enforcement and is disabled in MCP and intermediate hops.
- **`SSH_ASKPASS` / `SSH_ASKPASS_REQUIRE`**: Invoked only for SSH authentication (password, unenrolled encrypted key passphrase) and host-key confirmation (`AllowAskpass=true`). **Vault unlock and guardrail `PromptApproval` physically reject askpass** and require a real controlling TTY. Vault-enrolled encrypted keys strictly enforce `INV-F1` and never fall back to interactive passphrase prompts.
- **TUN Tunnels (`-w`)**: Linux (`/dev/net/tun`) and macOS (`utun`) natively support L3 `point_to_point` with OpenSSH `tun@openssh.com` **4-byte OpenBSD AF frame headers** (including length-prefixed per-packet framing over ControlMaster to eliminate coalescing). **L2 `ethernet` fails closed with `unsupported`**; Windows and FreeBSD return `unsupported`.
- **`StreamLocalBindMask` (Windows)**: Default `"0177"` enforces an Owner-Only DACL + SID check on Windows; configuring any non-owner permission bit (`filePerm & 0o077 != 0`) on Windows fails closed with `unsupported` (`ErrUnsupported`).

## 2. SSH Tunnels and Port Forwarding (`xops tunnel` / `xops forward`)

In addition to `xops ssh -N -L/-R/-D/-w/-W`, XOps v2 provides a dedicated `xops tunnel` (alias `forward`) command that accepts SSH and diagnostic flags (including the 10 long aliases `--port`, `--user`, `--identity`/`--identity-file`, `--jump`/`--proxy-jump`, `--option`, `--cipher`, `--ipv4`, `--ipv6`, `--verbose`, `--quiet`) before or after optional subcommands (`start`/`local`/`remote`/`dynamic`/`tun`/`help`), with structured `--json` readiness summaries and deterministic shutdown cleanup:

```bash
# Local port forward (-L): SSH flags may precede or follow the optional subcommand
xops tunnel local web-01 127.0.0.1:18080:127.0.0.1:80
xops tunnel --port 2222 local web-01 127.0.0.1:18080:127.0.0.1:80

# Remote port forward (-R): remote 127.0.0.1:9000 -> local 127.0.0.1:3000
xops tunnel remote worker-01 127.0.0.1:9000:127.0.0.1:3000

# Reverse dynamic SOCKS5 (-R [bind:]port, targetless; resolves locally and denies loopback/link-local by default against SSRF)
xops ssh -N -R 127.0.0.1:1088 worker-01

# Dynamic SOCKS5 proxy (-D, supports both TCP and local Unix sockets)
xops tunnel dynamic web-01 127.0.0.1:1080
xops tunnel dynamic web-01 /tmp/xops-socks5.sock

# Combine multiple forwards in one session (StreamLocal Unix sockets use OpenSSH path syntax starting with /, ./, ../, or ~/)
xops tunnel start -L 127.0.0.1:5432:127.0.0.1:5432 -L /tmp/app.sock:/run/app.sock -D 127.0.0.1:1080 web-01

# L3 TUN tunnel (-w / tun, OpenSSH 4-byte AF framing)
xops tunnel tun --tun-mode point_to_point gateway-01 0:0
```

### Platform Support

- **TCP `-L`/`-R` (including reverse dynamic SOCKS5)/`-D` and StreamLocal Unix sockets**: Supported natively on Linux, macOS, and Windows.
- **TUN (`-w` / `tunnel tun`)**: L3 `point_to_point` is supported on Linux (`/dev/net/tun`) and macOS (`AF_SYSTEM` `utun`) with appropriate device privileges; L2 `ethernet`, Windows, and FreeBSD fail closed with `unsupported`.
- **Lifecycle**: On `SIGINT`/`SIGTERM`, forwards stop in strict reverse order before closing the underlying SSH session. Reverse dynamic `-R` SOCKS5 denies loopback and link-local destinations by default to prevent SSRF. Bind to `127.0.0.1` by default unless broader network exposure is explicitly required.

## 3. ControlMaster Multiplexing and Daemon (`xops mux`)

XOps v2 supports both cross-platform `xops-stream-mux@xops.dev` and Unix bidirectional native OpenSSH `PROTOCOL.mux` v4 (`SCM_RIGHTS`) interop via `xops ssh -M/-S/-O/-f` or `xops mux` (all `mux` subcommands accept all 11 OpenSSH/diagnostic/control-socket long aliases, including `-S`/`--control-path`/`--socket` and `-f`/`--daemon`):

```bash
# 1. Start a ControlMaster (-f detaches cross-process after auth; use --daemon to run in the foreground under systemd/containers)
xops ssh -M -f -N -S /tmp/xops-mux-web01.sock -o ControlPersist=10m web-01
# When ControlMaster=auto + ControlPersist is configured, regular CLI 'xops ssh' auto-detaches a background master:
xops ssh web-01 uptime

# 2. Check master liveness, connection metadata, and active channels (explicit -S is literal; omit -S if options.control.path is set)
xops mux check -S /tmp/xops-mux-web01.sock web-01 --json
xops mux info -S /tmp/xops-mux-web01.sock web-01 --json
xops mux channels -S /tmp/xops-mux-web01.sock web-01 --json
xops ssh -O check -S /tmp/xops-mux-web01.sock web-01
xops ssh -O conninfo -S /tmp/xops-mux-web01.sock web-01
xops ssh -O channels -S /tmp/xops-mux-web01.sock web-01

# 3. Dynamically add or cancel forwards in batch (with LIFO rollback on failure when ExitOnForwardFailure=yes)
xops mux forward -S /tmp/xops-mux-web01.sock -L 127.0.0.1:18080:127.0.0.1:80 -D 127.0.0.1:1080 web-01
xops mux cancel  -S /tmp/xops-mux-web01.sock -L 127.0.0.1:18080:127.0.0.1:80 -D 127.0.0.1:1080 web-01

# 4. Run stdio proxy through the active master (-O proxy)
xops mux proxy -S /tmp/xops-mux-web01.sock web-01

# 5. Stop accepting new sessions (stop) or terminate immediately (exit)
xops mux stop -S /tmp/xops-mux-web01.sock web-01
xops mux exit -S /tmp/xops-mux-web01.sock web-01
```

### ControlMaster Internals

- **Verified Sockets & Stale Cleanup**: Control sockets are bound through `core/osfs` with owner-only permissions (`0600` and peer-credential verification on Unix; native `AF_UNIX` + Owner-Only DACL on Windows). Stale sockets left by crashed masters are probed and safely cleaned before rebinding.
- **Cross-Process Detach vs. Foreground Supervisor**: `xops ssh -f`, `ForkAfterAuthentication=yes`, and explicit CLI `xops ssh` with `ControlMaster=auto + ControlPersist` spawn an independent detached background process via a one-shot `0600` handshake socket and return to the parent after auth succeeds. Use `xops mux start --daemon` or `xops mux daemon` when you want foreground supervision under systemd or a container runtime.
- **Unix Bidirectional Native `/usr/bin/ssh` `SCM_RIGHTS` Interop**:
  - **Outbound (`xops` → OpenSSH Master)**: `xops` seamlessly reuses a master started by `/usr/bin/ssh -M` for exec, PTY (with `SIGWINCH` resize), `-W` stdio forwarding, SFTP, and `-O check/forward/cancel/exit` (XOps-only `-O conninfo`/`channels` and custom-path `-o ForwardAgent=<path>` fail closed with `unsupported` against a native OpenSSH master).
  - **Inbound (`/usr/bin/ssh` → `xops` Master)**: Under CLI `direct_operator`, `/usr/bin/ssh` can reuse an `xops` master for sessions and `-W` forwarding. Every inbound native session runs inside `gate.WithAuthorized` with post-exit finalized audit, `blocked_patterns`/`NodeOverrides` enforcement, and X11 rejection; `strict_*` and MCP disable inbound native sessions.
- **`ForwardAgent` 5×4 ControlMaster Matrix**: A master with agent forwarding disabled (`-a` / without `-A`) accepts only `-a` passengers and rejects all agent forwarding requests; an unbound default `-A` (`ForwardAgent=yes`) master accepts `-a` or default `ForwardAgent=yes` (rejecting custom agent paths with permission denied); a master bound to a custom agent path accepts `-a` or the exact same custom path. Under `ControlMaster=auto/autoask`, incompatible agent-forwarding requests automatically fall back to a dedicated direct connection via `WithoutLeafControlPolicy()` without fragmenting the pool.
- **Literal `-S` vs. Config Path Templates**: Control commands (`xops mux check/info/channels/forward/cancel/proxy/stop/exit` and `xops ssh -O`) pass an explicit `-S` path verbatim without expanding `~` or `%C`. To use automatic `~` and `%C`/`%h`/`%p`/`%r` token expansion, configure `options.control` (`master`, `path: "~/.xops/mux-%C"`, `persist: "10m"`) in `~/.xops/config.yaml` and omit `-S` on control commands.
- **OpenSSH `-O` Canonical English Control Receipts**: Regardless of `--lang` or `XOPS_LANG`, `xops ssh -O` and `xops mux check/info/channels/forward/cancel/stop/exit` text control receipts (such as `mux check: master running (pid=...)`) stay in OpenSSH-compatible canonical English.

## 4. Host Key Trust (KnownHosts & SSHFP)

- Defaults to `StrictHostKeyChecking=ask` (prompts on interactive terminals; fails closed with `host_key_unknown` in non-interactive mode or when set to `yes`).
- Key mismatches and revoked keys fail closed with `host_key_mismatch` and `host_key_revoked`.
- Local `known_hosts` updates use `ScopedRootFS` with sidecar locks to prevent concurrent corruption.
