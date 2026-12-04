# Tunnels, Port Forwarding, and ControlMaster Multiplexing (XOps v2)

XOps v2 provides dedicated `xops tunnel` (alias `forward`) and `xops mux` commands alongside full OpenSSH-compatible `xops ssh` flags, cross-process `-f`/`ControlPersist` detachment, Unix bidirectional `SCM_RIGHTS` native `/usr/bin/ssh` interop, and the first-class MCP `tunnel` tool.

## SSH Tunnels (`xops tunnel` / `xops forward` & `xops ssh`)

Start foreground tunnels in a managed process/session whose handle you retain while the forward is needed:

```bash
# Local TCP port forward (-L): SSH/diagnostic flags may precede or follow optional subcommands (start/local/remote/dynamic/tun/help)
xops tunnel local --json web-01 127.0.0.1:18080:127.0.0.1:80
xops tunnel --port 2222 local --json web-01 127.0.0.1:18080:127.0.0.1:80

# Remote TCP port forward (-R): remote 127.0.0.1:9000 -> local 127.0.0.1:3000
xops tunnel remote --json worker-01 127.0.0.1:9000:127.0.0.1:3000

# Reverse dynamic SOCKS5 (-R [bind:]port; resolves locally and denies loopback/link-local by default against SSRF)
xops ssh -N -R 127.0.0.1:1088 worker-01

# Dynamic SOCKS5 proxy (-D; supports both TCP and local Unix sockets)
xops tunnel dynamic --json web-01 127.0.0.1:1080
xops tunnel dynamic --json web-01 /tmp/xops-socks5.sock

# Multiple forwards + StreamLocal Unix sockets in one session (use OpenSSH path syntax starting with /, ./, ../, or ~/)
xops tunnel start -L 127.0.0.1:5432:127.0.0.1:5432 -L /tmp/app.sock:/run/app.sock -D 127.0.0.1:1080 --json web-01

# L3 TUN tunnel (-w / tun; Linux /dev/net/tun & macOS utun with OpenSSH 4-byte AF framing; L2 ethernet & Windows/FreeBSD return unsupported)
xops tunnel tun --tun-mode point_to_point gateway-01 0:0

# OpenSSH-style equivalents via xops ssh (-W stdio forwarding usable as ProxyCommand, -G config dump, -v/-vv/-vvv/-q stderr-only diagnostics)
xops ssh -N -L 127.0.0.1:18080:127.0.0.1:80 web-01
xops ssh -W 10.0.0.10:22 bastion
xops ssh -J bastion deploy@10.0.0.10 uname -a
xops ssh -G web-01
```

### Operational Safety Rules for Tunnels

- Default to explicit loopback binds (`127.0.0.1`); expose broader interfaces only when explicitly authorized.
- Remember "local" is the host/container running `xops`. Verify end-to-end application reachability (e.g. HTTP or DB probe), not merely TCP port acceptance.
- Stop temporary tunnels by signaling only the exact owned process (`SIGINT`/`SIGTERM` triggers clean reverse-order teardown) and verify the listener is closed.
- For `xops ssh`, known local flags (`--lang <en|zh>`, `--json`, `-v`/`--verbose`, `-q`/`--quiet`, and all OpenSSH long aliases `--port`, `--user`, `--identity`/`--identity-file`, `--jump`/`--proxy-jump`, `--option`, `--cipher`, `--ipv4`, `--ipv6`, `--control-path`/`--socket`) work before or after `<target>` (e.g. `xops ssh web-01 -vvv`, `xops ssh web-01 --port 2222 -G --json`) until the first remote command token or `--`; unknown `-` flags before the remote command fail closed with exit code `2`, while remote arguments (such as `xops ssh web-01 mytool --lang=fr` or `xops ssh web-01 ls -h`) pass through untouched. Standalone `-h` cannot be combined in short clusters; `-v`/`--verbose` and `-q`/`--quiet` write exclusively to `stderr` and never pollute `--json` `stdout`. `xops tunnel` accepts the 10 OpenSSH/diagnostic long aliases before or after optional subcommands; `xops mux` accepts all 11 long aliases (including `-S`/`--control-path`/`--socket` and `-f`/`--daemon`).
- **52 OpenSSH options & runtime/platform boundaries**: Native 4-slot folding (`CLI > Node > Fold(Profiles) > Global > Defaults`) across all **52** options (including 4-state `ForwardAgent`, `-A/-a/-g/-n/-c/-4/-6/-e/-s/-W/-G/-v/-q`; runtime `-F` and the 5 `Canonicalize*` directives are removed in favor of top-level `dns:`). Interactive PTY supports live `EscapeChar` (`~.`/`~^Z` with `INV-E1`/`~#`/`~?`/`~~`); `LocalCommand` & `ProxyCommand` use zero-shell tokenize-then-expand execution (`LocalCommand` disallowed in MCP/intermediate hops); `SSH_ASKPASS` applies only to SSH auth and host-key confirmation (never Vault unlock or `PromptApproval`); `StreamLocalBindMask` defaults to `"0177"` Owner-Only DACL on Windows and fails closed with `unsupported` (`ErrUnsupported`) if any non-owner bit is set; L2 TUN `ethernet` returns `unsupported`.

## ControlMaster Multiplexing (`xops mux` & `xops ssh -M/-S/-O/-f`)

Reuse an authenticated SSH transport across multiple commands or dynamic forwards (supporting both cross-platform `xops-stream-mux@xops.dev` and Unix bidirectional `SCM_RIGHTS` native `/usr/bin/ssh` interop):

```bash
# Cross-process background detach after authentication (-f works across all 4 OSes, including 'xops ssh -f host cmd' and config-level forwards)
xops ssh -M -f -N -S /tmp/xops-mux-web01.sock -o ControlPersist=10m web-01

# Foreground supervisor for systemd/containers or managed process handles (--daemon stays in foreground)
xops mux start -S /tmp/xops-mux-web01.sock -o ControlPersist=10m --daemon web-01

# Probe liveness, connection metadata, and active channels (explicit -S is literal with no ~/%C expansion; omit -S if options.control.path is configured)
xops mux check    -S /tmp/xops-mux-web01.sock --json web-01
xops mux info     -S /tmp/xops-mux-web01.sock --json web-01
xops mux channels -S /tmp/xops-mux-web01.sock --json web-01
xops ssh -O check    -S /tmp/xops-mux-web01.sock --json web-01
xops ssh -O conninfo -S /tmp/xops-mux-web01.sock --json web-01
xops ssh -O channels -S /tmp/xops-mux-web01.sock --json web-01

# Dynamically add or cancel forwards in batch (with LIFO rollback on failure when ExitOnForwardFailure=yes)
xops mux forward -S /tmp/xops-mux-web01.sock -L 127.0.0.1:18080:127.0.0.1:80 -D 127.0.0.1:1080 --json web-01
xops mux cancel  -S /tmp/xops-mux-web01.sock -L 127.0.0.1:18080:127.0.0.1:80 -D 127.0.0.1:1080 --json web-01

# Stdio proxy over active ControlMaster
xops mux proxy -S /tmp/xops-mux-web01.sock web-01

# Graceful stop (no new sessions) or immediate master exit
xops mux stop -S /tmp/xops-mux-web01.sock --json web-01
xops mux exit -S /tmp/xops-mux-web01.sock --json web-01
```

- **Cross-process detach vs. foreground supervisor**: `xops ssh -f`, `ForkAfterAuthentication=yes`, and CLI `xops ssh` with `ControlMaster=auto + ControlPersist` detach into an independent background daemon via a one-shot `0600` `AF_UNIX` handshake socket (`HandshakeVersion=2`) under `~/.xops/run/` and return cleanly after auth (using interactive stdin passthrough if an offline Vault is locked). `xops mux start --daemon` and `xops mux daemon` remain foreground supervisors until `ControlPersist` expiry, `mux exit`, or `SIGINT`/`SIGTERM`.
- **Unix `SCM_RIGHTS` native `/usr/bin/ssh` interop**: `xops` can reuse a `/usr/bin/ssh -M` master (exec/PTY/`SIGWINCH`/`-W`/SFTP/`-O check|forward|cancel|exit`; native masters reject XOps-only `-O conninfo|channels` and custom-path `ForwardAgent` with `unsupported`), and `/usr/bin/ssh` can reuse a CLI `direct_operator` `xops` master under full `gate.WithAuthorized` audit and `blocked_patterns` enforcement (disabled under `strict_*` and MCP).
- Explicit `-S` on `mux check/info/channels/forward/cancel/proxy/stop/exit`, `xops exec -S`, and `ssh -O` uses the socket path **verbatim** without expanding `~` or `%C`. Either pass a concrete literal socket path (such as `/tmp/xops-mux-web01.sock`) or configure `options.control.path: "~/.xops/mux-%C"` in `config.yaml` and omit `-S`.
- OpenSSH `-O` and `xops mux` text control receipts (`mux check: master running (pid=...)`, `mux <action>: ok`) remain canonical English regardless of `--lang` or `XOPS_LANG`.

## MCP Equivalent (`tunnel` tool — 9 Actions)

In MCP mode (both `stdio` and Streamable HTTP), use the `tunnel` tool with generation-bound `handle` / `handle_token` (tool descriptions, JSON Schemas, `approval_challenge` fields, and error payloads remain invariant canonical English regardless of `--lang` or `XOPS_LANG`):
- **Forwards**: `start_forward` (`direction`: `local` | `remote` | `dynamic` | `tun`, `bind_kind`/`target_kind`: `tcp` | `unix`), `inspect_forward`, `stop_forward`.
- **ControlMaster**: `start_mux`, `inspect_mux`, `stop_mux`, `probe_mux`, `control_mux` (`mux_action`: `check` | `forward` | `cancel` | `exit` | `stop`). Note: `start_mux` expands `~`/`%C`, whereas `probe_mux` and `control_mux` treat explicit `socket_path` verbatim—pass the concrete expanded `socket_path` returned by `start_mux` (or omit `socket_path` when `options.control.path` is configured).
- **Listing, Idempotency & Auto-Reclaim**:
  - `list`: enumerates all active managed forwards and mux sessions (`kind`, `handle_token`, `target`, `bound_addr`, `socket_path`, `request_id`, `created_at`, `expires_at`).
  - `request_id` (`1..128` chars on `start_forward`/`start_mux`): bounded 256-entry idempotency table with `specDigest` drift detection; active handle replays return the same handle, while closed handles fail closed.
  - `ttl_seconds` (`1..86400` on `start_forward`/`start_mux`): managed `conc.Nursery` auto-teardown with audit and event logging, returning `expires_at`.
- **MCP tunnel hardening (mandatory constraints)**:
  - `-L` / `-D` local Unix sockets must reside inside `TransferRoot` or `ArtifactRoot` with forced `StreamLocalBindUnlink=no` and kernel anti-symlink confinement (`osfs.ConfineRoot`).
  - Local TCP binds must use an explicit loopback address (non-loopback binds denied).
  - Targetless `-R` reverse dynamic SOCKS5, `control_mux` (`mux_action=forward`) local Unix forwards, and L2 TUN `ethernet` are denied.
  - `DisallowForwardAgent=true`, `DisallowNativeMux=true`, `AllowAdHocRules=false` (empty `adhoc_rules` via `ForMCPSandbox()`), and `AllowDNSResolve=false` are physically enforced.
- Ephemeral tunnel/mux handles are automatically revoked on `Halted` and cleaned up on MCP server close.
