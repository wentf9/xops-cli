# Config Schema v2 Reference (`~/.xops/config.yaml`)

XOps v2 persists configuration in strict discriminated **YAML vNext (`version: 2`)** at `~/.xops/config.yaml` (override the root state directory via `XOPS_HOME`).

- **Zero v1 Compatibility**: The main `xops` binary accepts only `version: 2`. Missing versions, v1 keys, trailing YAML documents, or unknown fields (`KnownFields(true)`) fail closed. To upgrade from legacy `xops_config.yaml`, use the standalone [`xops-migrate`](../guide/migration) binary.
- **Zero Plaintext Secrets**: Credentials and MCP Bearer tokens are supplied only via `{ store, item }` vault references, verified private files, or environment variables—plaintext password/token keys are forbidden in YAML.
- **Typed Durations**: All duration fields (`timeout`, `approval_ttl`, `unlock_idle_ttl`, `prompt_timeout`, `unlock_timeout`, `header_timeout`, `shutdown_timeout`, `connect_timeout`, `server_alive_interval`) use Go duration strings (e.g. `10s`, `5m`, `1h`).

## 1. Complete Configuration Example

```yaml
version: 2
revision: 1

vault:
  default_store: offline
  remember_prompted: ask          # always | ask | never
  stores:
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: passphrase          # passphrase (default) | key_file
      unlock_idle_ttl: 15m        # auto-lock idle TTL (must be positive)
      prompt_timeout: 2m
      unlock_timeout: 30s
    offline_ci:
      kind: offline_aead
      path: ~/.xops/vault-ci
      unlock: key_file            # headless key-file unlock (HKDF-SHA-256)
      key_file: ~/.xops/vault.key # allowed and required only when unlock: key_file
      read_only: true             # blocks PutAndVerify / Delete
      non_interactive: true
      unlock_idle_ttl: 5m
    os_keychain:
      kind: os_keychain
    corp_helper:
      kind: external_helper
      command: /usr/local/bin/xops-secret-helper
      args: ["--env", "prod"]
      timeout: 15s
      read_only: false

policy:
  cli_default: direct_operator    # direct_operator | strict | strict_operator | strict_agent
  mcp_default: strict_agent
  guardrail:
    approval_threshold: moderate  # safe | moderate | dangerous
    no_elicit_fallback: challenge # deny | challenge
    audit_log: ~/.xops/audit.jsonl
    approval_ttl: 5m              # range (0, 24h]
    protected_paths:
      - "/etc/**"
      - "/root/**"
      - "C:/Windows/**"
    blocked_patterns:             # OS-independent UTF-8 Glob command blacklist (denied across all profiles)
      - "rm -rf /*"
      - "*mkfs.*"
      - "curl* | sh"
    node_overrides:
      "prod-*":
        approval_threshold: safe
        decision_floor: need_approval # allow | need_approval | deny
      "staging-*": moderate

# Top-level global default execution profile (Global slot in 6-level inheritance)
execution:
  launch_dialect: posix           # posix | fish | csh | powershell | cmd | raw
  interpreter: bash               # server | sh | bash | zsh | fish | csh | tcsh | powershell | pwsh | cmd
  login: disabled                 # disabled | login | inherit

# Persistent MCP Server runtime & HTTP Bearer Token auth (CLI flags > config.yaml mcp > defaults)
mcp:
  transport: http                 # stdio | http
  listen: 127.0.0.1:8080
  # public_url: https://mcp.example.com
  transfer_root: ~/.xops/transfers
  artifact_root: ~/.xops/artifacts
  allow_non_loopback: false
  allowed_origins:
    - "http://127.0.0.1:8080"
  allowed_hosts:
    - "127.0.0.1:8080"
  header_timeout: 10s
  shutdown_timeout: 5s
  max_sessions: 64
  max_tracked_handles: 256
  max_auth_concurrency: 64
  max_message_bytes: 4194304
  http_chunk_size: 1048576
  prune_superseded_journals: true
  fail_on_corrupt_journal: false
  auth:
    token_ref:                    # strictly 1-of-3: token_ref | token_file | token_env
      store: offline
      item: mcp-bearer-token
    # token_file: ~/.xops/mcp.token
    # token_env: XOPS_MCP_TOKEN

# Tier-3 XOps Global OpenSSH option layer (full 57 supported OpenSSH options)
options:
  address_family: any             # any | inet | inet6
  connect_timeout: 15s
  server_alive_interval: 30s
  server_alive_count_max: 3
  tcp_keep_alive: true
  strict_host_key_checking: ask   # yes | ask | accept-new | no
  hash_known_hosts: false
  verify_host_key_dns: no         # no | yes | ask
  canonicalize_hostname: no       # no | yes | always
  canonicalize_max_dots: 1        # 0..64
  canonicalize_fallback_local: true
  pubkey_authentication: true
  password_authentication: true
  kbd_interactive_authentication: true
  identities_only: false
  preferred_authentications:
    - publickey
    - keyboard-interactive
    - password
  forward_agent: false            # bool (false|true) or string ("no"|"yes"|"$SSH_AUTH_SOCK"|"/path/to/agent.sock")
  gateway_ports: no               # no | yes | clientspecified
  exit_on_forward_failure: false
  clear_all_forwardings: false
  stream_local_bind_unlink: false
  stream_local_bind_mask: "0177"
  request_tty: auto               # no | yes | force | auto
  escape_char: "~"
  session_type: default           # default | none | subsystem
  stdin_null: false
  fork_after_authentication: false
  set_env:
    - name: XOPS_ENV
      value: production
  control:
    master: auto                  # no | yes | auto | ask | autoask
    path: "~/.xops/mux-%C"
    persist: "10m"

inventory:
  known_stores:
    - offline
    - offline_ci
    - os_keychain
    - corp_helper
  hosts:
    h-bastion:
      address: bastion.example.com
      port: 22
      tags: [infra]
    h-web1:
      address: 192.0.2.10
      port: 22
      aliases: [web1-ip, web1-primary]
      description: "Production web 1"
      tags: [prod, web]
  identities:
    id-agent:
      user: deploy
      auth:
        kind: agent
    id-key:
      user: deploy
      auth:
        kind: private_key
        key_paths: ["~/.ssh/id_ed25519"]
        cert_paths: ["~/.ssh/id_ed25519-cert.pub"]
        passphrase_ref:
          store: offline
          item: deploy-key-pass
        key_fingerprint: "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
    id-pass:
      user: app
      auth:
        kind: password
        password_ref:
          store: offline
          item: app-login-pass
    id-pass-prompt:
      user: operator
      auth:
        kind: password            # omitting password_ref enables lazy interactive TTY prompt
    id-mfa:
      user: ops
      auth:
        kind: composite
        methods:
          - kind: agent
          - kind: keyboard_interactive
            rules:
              - kind: totp
                name: "authenticator-otp"
                prompt_pattern: "(?i)verification code|otp"
                totp_secret_ref:
                  store: offline
                  item: ops-totp
  nodes:
    bastion:
      host: h-bastion
      identity: id-agent
      tags: [infra]
    web-01:
      host: h-web1
      identity: id-key
      aliases: [prod-web-1]
      tags: [prod, web]
      proxy:
        kind: jump
        hops: [bastion]
      execution:
        launch_dialect: posix     # posix | fish | csh | powershell | cmd | raw
        interpreter: bash         # server | sh | bash | zsh | fish | csh | tcsh | powershell | pwsh | cmd
        login: disabled           # disabled | login | inherit
      privilege:
        method: sudo              # none | sudo | su | doas | auto
        non_interactive: false
      privilege_password_ref:
        store: offline
        item: web01-sudo
      description: "Primary web server"
```

## 2. Top-Level Sections

### `vault`

| Field | Type / Values | Description |
| --- | --- | --- |
| `default_store` | `string` | Default store name (must exist in `stores` if `stores` is non-empty) |
| `remember_prompted` | `always` \| `ask` \| `never` | Default policy for remembering interactively entered secrets |
| `stores.<name>.kind` | `offline_aead` \| `os_keychain` \| `external_helper` \| `none` | Vault backend kind (strict per-kind field ownership is validated fail-closed) |
| `stores.<name>.path` | `string` | Directory for `offline_aead` (defaults to `~/.xops/vault`) |
| `stores.<name>.unlock` | `passphrase` \| `key_file` | `offline_aead` only: unlock mode (default `passphrase`; `key_file` uses HKDF-SHA-256 headless unlock) |
| `stores.<name>.key_file` | `string` | Allowed and required only when `unlock: key_file`; must be an Owner-Only 32-byte file and **cannot reside inside MCP `transfer_root`/`artifact_root`** |
| `stores.<name>.read_only` | `bool` | Supported on `offline_aead`/`os_keychain`/`external_helper` (forbidden on `none`); blocks all writes and deletes at router level |
| `stores.<name>.non_interactive` | `bool` | `offline_aead` only: blocks interactive `passphrase` prompts (`key_file` headless unlock is unaffected) |
| `stores.<name>.unlock_idle_ttl` | `Duration` | `offline_aead` only: positive idle TTL to auto-lock and zeroize in-memory AEAD (MCP injects a `5m` default for `key_file` stores if unset) |
| `stores.<name>.prompt_timeout` / `unlock_timeout` | `Duration` | `offline_aead` only: positive timeouts for interactive secret input / unlock operations |
| `stores.<name>.command` / `args` / `timeout` | `string` / `[]string` / `Duration` | `external_helper` only: executable path (required), args, and positive timeout |

> **Security Boundary**: Legacy `cache_ttl` is intentionally omitted in v2 to preserve `SecretBox`'s zero-resident-plaintext invariant.

### `policy`

| Field | Type / Values | Description |
| --- | --- | --- |
| `cli_default` / `mcp_default` | `direct_operator` \| `strict` \| `strict_operator` \| `strict_agent` | Default profiles for CLI and MCP modes |
| `guardrail.approval_threshold` | `safe` \| `moderate` \| `dangerous` | Global approval threshold (default `moderate`; strict 3-state enum) |
| `guardrail.no_elicit_fallback` | `deny` \| `challenge` | Non-interactive fallback policy (default `deny`) |
| `guardrail.audit_log` | `string` | Audit log path (cannot reside directly in bare `$HOME`; use `$XOPS_HOME` or a dedicated private directory) |
| `guardrail.approval_ttl` | `Duration` | Two-step approval envelope TTL (default `5m`, range `(0, 24h]`) |
| `guardrail.protected_paths` | `[]string` | Protected path patterns (defaults: `/etc/**`, `/root/**`, `C:/Windows/**`) |
| `guardrail.blocked_patterns` | `[]string` | OS-independent UTF-8 Glob command blacklist (e.g. `"*.sh"`, `"curl*"`); **matching commands are denied without approval across all profiles (including `direct_operator`)** and folded into the policy digest against approval replay (interactive direct PTY raw keystrokes are not filtered by text Globs) |
| `guardrail.node_overrides` | `map[pattern]NodeOverride` | Wildcard node overrides (scalar threshold shorthand or `{approval_threshold, decision_floor}`) |

### `execution` (Top-Level Global Default Execution Profile)

| Field | Type / Values | Description |
| --- | --- | --- |
| `launch_dialect` | `posix` \| `fish` \| `csh` \| `powershell` \| `cmd` \| `raw` | Remote login shell launch dialect |
| `interpreter` | `server` \| `sh` \| `bash` \| `zsh` \| `fish` \| `csh` \| `tcsh` \| `powershell` \| `pwsh` \| `cmd` | Target script/command interpreter |
| `login` | `disabled` \| `login` \| `inherit` | Login shell mode |

- Follows the deterministic 6-level inheritance chain: **`CLI > Playbook step > Playbook settings > Node > Global > server`**.
- **Boundary**: `csh` and `tcsh` support commands and zero-argument scripts, but scripts with non-empty `args` fail closed with `unsupported` (because `csh -s` lacks POSIX `--` positional argument injection).

### `mcp` (Persistent MCP Server Configuration)

| Field | Type / Values | Description |
| --- | --- | --- |
| `transport` | `stdio` \| `http` | MCP transport mode (aliases `streamable-http` / `streamable_http` accepted) |
| `listen` | `host:port` | HTTP listen address (default `127.0.0.1:8080`) |
| `public_url` | `http://...` \| `https://...` | External public origin (strict scheme + host[:port]; forbids credentials, subpaths, query, fragment, wildcards) |
| `transfer_root` / `artifact_root` | `string` | `ScopedRootFS` sandbox directories for transfers and GUI artifacts |
| `allow_non_loopback` | `bool` | Opt into non-loopback HTTP bind; **fails closed at startup if non-loopback is enabled without a valid Bearer Token** |
| `allowed_origins` / `allowed_hosts` | `[]string` | HTTP Origin / Host allowlists (DNS Rebinding / CSRF guard) |
| `header_timeout` / `shutdown_timeout` | `Duration` | Positive HTTP read-header and graceful shutdown timeouts |
| `max_sessions` / `max_tracked_handles` / `max_auth_concurrency` | `int` | Concurrency caps (`max_auth_concurrency` in `1..4096` prevents SSE auth starvation) |
| `max_message_bytes` / `http_chunk_size` | `int64` | Inbound JSON-RPC size cap (`<= 32 MiB`) and HTTP transfer chunk size (`>= 4 KiB`) |
| `prune_superseded_journals` / `fail_on_corrupt_journal` | `bool` | Startup WAL pruning / fail-closed startup on corrupt WAL |
| `auth.token_ref` | `{ store, item }` | Recommended: load HTTP Bearer Token from Vault (`SecretBox.Equal`) |
| `auth.token_file` | `string` | Load Bearer Token from a handle-verified Owner-Only file (verified via zero-plaintext HMAC-SHA-256 `secret.Verifier`; **forbidden inside `transfer_root`/`artifact_root`**) |
| `auth.token_env` | `string` | Load Bearer Token from an environment variable (verified via `secret.Verifier`) |

- `mcp.auth` enforces strict **1-of-3 mutual exclusion** across `token_ref`, `token_file`, and `token_env` (plaintext `token` is rejected); effective precedence is **`CLI flags > config.yaml mcp > defaults`**.

### `options` (OpenSSH `OptionLayerDTO` — Tier-3 global and Tier-2 per-node, 57 options)

- **Endpoint & transport (8)**: `hostname`, `port`, `user`, `address_family` (`any|inet|inet6`), `connect_timeout`, `server_alive_interval`, `server_alive_count_max`, `tcp_keep_alive`
- **Proxy & mux (5)**: `proxy` (`kind: unset|disabled|jump|command` for `ProxyJump`/`ProxyCommand`), `control` (`master`, `path`, `literal_path`, `persist` for `ControlMaster`/`ControlPath`/`ControlPersist`)
- **Algorithms (4)**: `ciphers`, `macs`, `kex_algorithms`, `host_key_algorithms` (`{ op: exact|append|remove|prepend|unset, tokens: [...] }`)
- **Hostname canonicalization (5)**: `canonicalize_hostname` (`no|yes|always`), `canonical_domains` (`{ state: set|disabled|unset, items: [...] }`), `canonicalize_max_dots` (`0..64`), `canonicalize_fallback_local` (`bool`), `canonicalize_permitted_cnames` (`{ state: set|disabled|unset, items: [...] }`)
- **Auth & host trust (15)**: `identity_files`, `certificate_files` (`{ state: set|disabled|unset, items: [...], terminated?: bool }`), `identity_agent`, `pubkey_authentication`, `password_authentication`, `kbd_interactive_authentication`, `identities_only`, `preferred_authentications`, `batch_mode`, `strict_host_key_checking`, `user_known_hosts_files`, `global_known_hosts_files` (`{ state, items }`), `hash_known_hosts`, `verify_host_key_dns` (`no|yes|ask`), `forward_agent` (`bool | string`: `false`/`true` or custom agent socket path)
- **Forwards & tunnels (10)**: `local_forwards`, `remote_forwards`, `dynamic_forwards`, `gateway_ports` (`no|yes|clientspecified`), `exit_on_forward_failure`, `clear_all_forwardings`, `stream_local_bind_unlink`, `stream_local_bind_mask` (octal e.g. `"0177"`), `tunnel` (`no|point-to-point|ethernet|yes`), `tunnel_device` (e.g. `"any:any"`)
- **Session & terminal (10)**: `request_tty` (`no|yes|force|auto`), `send_env` (`{ clear: [...], added: [...] }`), `set_env` (`[{ name, value }]`), `remote_command`, `escape_char`, `session_type` (`default|none|subsystem`), `stdin_null`, `fork_after_authentication`, `permit_local_command`, `local_command`

> **Honest Platform & Runtime Boundaries**:
> - `local_forwards`, `remote_forwards`, `dynamic_forwards`, `tunnel`, `remote_command`, `local_command`, and `fork_after_authentication` activate only in explicit CLI `ssh`/`tunnel`/`muxdaemon` entrypoints with the required `gate` capability token—never implicitly in MCP, `ProbeShell`, SFTP, or Playbooks.
> - `canonicalize_*` two-pass DNS canonicalization runs only for `openssh_virtual`, `openssh_derived`, and CLI `ad_hoc` targets when DNS resolution is enabled, freezing results into `SealedConnectionPlan`; `managed` nodes and MCP never issue outbound DNS canonicalization.
> - `tunnel: ethernet` (L2 TAP) explicitly fails closed with `ErrUnsupported`; L3 `point-to-point` supports OpenSSH 4-byte AF framing on Linux and macOS.
> - On Windows, non-owner `stream_local_bind_mask` values (granting group/other bits) fail closed with `ErrUnsupported` (default `"0177"` enforces Owner-Only DACL + SID verification).

### `inventory` (Graph Entity Highlights)

- **`inventory.hosts.<id>`**: `address`, `port`, `aliases` (multi-alias string slice checked for global uniqueness), `tags`, `description`.
- **`inventory.identities.<id>.auth`** (Sealed Auth Sum Type):

| `kind` | Variant Fields | Invariants |
| --- | --- | --- |
| `agent` | Optional `agent_spec` | Must not include fields from other auth kinds |
| `password` | Optional `password_ref: {store, item}` | Omitting `password_ref` enables lazy interactive password prompting in interactive TTYs (skipped in composite / fail-closed standalone under non-interactive, `BatchMode`, or MCP); must not include fields from other auth kinds |
| `private_key` | Required non-empty `key_paths`; optional `cert_paths`, paired `passphrase_ref` + `key_fingerprint` | `passphrase_ref` and `key_fingerprint` must appear together or both be omitted (INV-F1) |
| `keyboard_interactive` | Required non-empty `rules` | Rule `kind`: `totp` (`totp_secret_ref`), `secret_ref`, `command` (`command`/`args`/`timeout`), `login_password` |
| `composite` | Required non-empty `methods` | Evaluates ordered sub-methods in sequence |

- **`inventory.nodes.<id>`**: `host`, `identity`, `aliases`, `tags`, `proxy`, `execution`, `options`, `privilege` (`{ method: none|sudo|su|doas|auto, non_interactive?, prompt_pattern? }` — `prompt_pattern` is **allowed only for `su` and `doas`**, max 256-byte RE2 evaluated within a bounded 4 KiB auth-header window; setting `prompt_pattern` on `sudo`/`none`/`auto` fails closed), `privilege_password_ref`, `origin`, `description`.
