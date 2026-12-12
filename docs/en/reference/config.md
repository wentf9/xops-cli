# Config Reference (~/.xops/config.yaml)

Starting with `v0.17.0`, XOps uses a strictly validated **`version: 2`** YAML configuration at `~/.xops/config.yaml` (override the root directory via `XOPS_HOME`). Run `xops init` before first use to create this file and initialize the default vault; operational commands fail closed with `not_configured` until `config.yaml` exists.

- **Strict `version: 2` only**: Missing versions, non-2 versions, trailing YAML documents, or unknown keys fail closed on load (`version: 2` is the config schema version, not the CLI release version). To upgrade from the previous `v0.12.0` – `v0.16.0` `xops_config.yaml` format or earlier `< v0.12.0` configs, see [Upgrading from ≤ v0.16.0](../guide/migration).
- **Zero plaintext secrets**: Credentials and MCP Bearer tokens are supplied only via `{ store, item }` vault references, verified private files, or environment variables—plaintext password or `token` keys are forbidden.
- **Typed durations**: All duration fields (`timeout`, `approval_ttl`, `unlock_idle_ttl`, `connect_timeout`, `server_alive_interval`, etc.) use Go duration strings (e.g. `10s`, `5m`, `1h`).

### Quick Section Jump

[`version` & `revision`](#version-and-revision) · [`vault`](#vault) · [`policy`](#policy) · [`execution`](#execution-top-level-global-default-execution-profile) · [`mcp`](#mcp-persistent-mcp-server-configuration) · [`dns`](#dns-top-level-unified-custom-dns-configuration) · [`adhoc_rules`](#adhoc-rules-top-level-read-only-ad-hoc-auto-routing-rules) · [`options`](#options-global-profile-node-—-56-openssh-options) · [`inventory`](#inventory-graph-entity-highlights)

## 1. Minimal Configuration (~15 lines)

Most day-to-day setups only need ~15 lines (or run `xops init` to generate the baseline file; omitting `vault.stores` automatically mounts `os_keychain` and `offline` at runtime). See [`config.minimal.yaml`](https://github.com/wentf9/xops-cli/blob/master/config.minimal.yaml) for this starter template, and [`config.example.yaml`](https://github.com/wentf9/xops-cli/blob/master/config.example.yaml) or Section 2 below for the full configuration example:

```yaml
version: 2
vault:
  default_store: os_keychain      # desktop OS keychain; use `offline` on headless/container hosts
inventory:
  hosts:
    h-web1:
      address: 192.0.2.10
  identities:
    id-deploy:
      user: deploy
      auth:
        kind: agent
  nodes:
    web-01:
      host: h-web1
      identity: id-deploy
```

## 2. Complete Configuration Example

The full example below covers multi-backend Vault stores, policy guardrails, persistent MCP Server, split DNS, `adhoc_rules`, OpenSSH options, and structured inventory graphs (matching [`config.example.yaml`](https://github.com/wentf9/xops-cli/blob/master/config.example.yaml) in the repository root):

```yaml
version: 2
revision: 1

vault:
  default_store: os_keychain
  remember_prompted: ask          # always | ask | never
  stores:
    os_keychain:
      kind: os_keychain
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: passphrase          # passphrase (default) | key_file
      unlock_idle_ttl: 15m        # auto-lock idle TTL (default 15m; MCP uses process-scoped 0 for passphrase, 5m default for key_file; must be positive)
      prompt_timeout: 2m          # interactive prompt timeout (default 2m)
      unlock_timeout: 30s         # unlock operation timeout (default 30s)
    offline_ci:
      kind: offline_aead
      path: ~/.xops/vault-ci
      unlock: key_file            # headless key-file unlock (HKDF-SHA-256)
      key_file: ~/.xops/vault.key # allowed and required only when unlock: key_file
      read_only: true             # blocks writes and deletes
      non_interactive: true
      unlock_idle_ttl: 5m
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
    audit_log: ~/.xops/audit.jsonl
    audit_command_mode: redacted  # redacted | full | off
    approval_ttl: 5m              # range (0, 24h]
    protected_paths:
      - "/etc/**"
      - "C:/Windows/**"
    blocked_patterns:             # OS-independent UTF-8 Glob command denylist (denied across all profiles)
      - "rm -rf /*"
      - "*mkfs.*"
      - "curl* | sh"
    node_overrides:
      "prod-*":
        approval_threshold: safe
        decision_floor: need_approval # allow | need_approval | deny
      "staging-*": moderate

# Top-level global default execution profile (keep server + inherit globally for cross-OS safety; override per Node/Profile as needed)
execution:
  interpreter: server             # server (built-in default) | sh | bash | zsh | fish | csh | tcsh | powershell | pwsh | cmd
  login: inherit                  # inherit (required for server) | disabled | login
  # launch_dialect: posix         # required when setting an explicit interpreter: posix | fish | csh | powershell | cmd | raw

# Persistent MCP Server runtime & HTTP Bearer Token auth (CLI flags > config.yaml mcp > defaults)
mcp:
  transport: http                 # stdio | http
  listen: 127.0.0.1:8080
  # public_url: https://mcp.example.com
  enabled_tools:                  # default core (6 headless tools, gui off); accepts core | all | tool names
    - core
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

# Top-level unified DNS configuration (precedence: --dns-server > XOPS_DNS_SERVERS > config.yaml dns > system DNS)
dns:
  servers:                        # Supports UDP (default :53), tcp://, tls:// (DoT, optional #sni), https:// (DoH)
    - "10.0.0.53"
    - "tls://1.1.1.1:853#cloudflare-dns.com"
    - "https://dns.corp.internal/dns-query"
  routes:                         # Split-horizon domain suffix routing (longest label-boundary suffix; authoritative fail-closed)
    - domains:
        - "corp.internal"
      servers:
        - "10.10.0.53:53"
  search_domains:                 # Applied only to single-label dial lookups (replaces legacy canonicalize_* options)
    - corp.internal
  timeout: 3s                     # Per-query timeout in [100ms, 30s] (default 3s)
  fallback_to_system: true        # Fallback to system DNS when global servers fail (default true; never for matched routes)
  trust_ad: false                 # Trust DNS AD=1 bit for SSHFP (only over tls:///https:// or loopback IPs)

# Top-level read-only ad-hoc auto-routing rules (CLI leaf-hop ad-hoc targets only; managed nodes immune; disabled in MCP)
adhoc_rules:
  - name: corp-vpc-net
    cidrs:
      - "10.20.0.0/16"
      - "fd00:20::/48"
    domains:
      - "prod.internal"
    profile: prod-bastion

# Top-level Global OpenSSH option layer (all 56 supported options)
options:
  address_family: any             # any | inet | inet6
  connect_timeout: 15s            # Default 15s; set 0s to disable (none is CLI-only)
  server_alive_interval: 30s
  server_alive_count_max: 3
  tcp_keep_alive: true
  strict_host_key_checking: ask   # yes | ask | accept-new | no
  hash_known_hosts: false
  verify_host_key_dns: no         # no | yes | ask
  pubkey_authentication: true
  password_authentication: true
  kbd_interactive_authentication: true
  identities_only: false
  preferred_authentications:
    - publickey
    - keyboard-interactive
    - password
  forward_agent: false            # bool (false|true) or string ("no"|"yes"|"$SSH_AUTH_SOCK"|"/path/to/agent.sock")
  forward_x11: false              # bool; disabled by default (CLI: -X/-Y/-x)
  forward_x11_trusted: false      # bool; default false (enabling elevates risk to dangerous and disables timeout)
  forward_x11_timeout: 20m        # whole-second duration (default 20m, max 596h; set 0s or none to disable)
  # xauth_location: /usr/bin/xauth # optional custom xauth binary path (auto-detected when omitted)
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
  default_identity: id-agent      # Optional fallback identity when neither Node nor its Profiles sets identity
  known_stores:
    - offline
    - offline_ci
    - os_keychain
    - corp_helper
  profiles:                       # Named reusable templates (no nesting)
    base-corp:
      identity: id-agent
      execution:
        launch_dialect: posix
        interpreter: bash
        login: disabled
      options:
        server_alive_interval: 20s
      tags: [corp]
      description: "Corporate baseline defaults"
    prod-bastion:
      proxy:
        kind: jump
        hops: [bastion]
      privilege:
        method: sudo              # none | sudo | su | doas | auto
        non_interactive: false
      privilege_password_ref:
        store: offline
        item: web01-sudo
      tags: [prod]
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
      sync_source:                # Optional read-only sync metadata from offline --sync
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
        origin_file: "/home/ops/.ssh/config.d/prod.conf"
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
        kind: password            # omitting password_ref prompts interactively on connect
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
      identity: id-key            # Optional: resolved via Node > Profiles > default_identity
      profiles: [prod-bastion, base-corp] # Max 8 ordered deduplicated; leftmost wins
      aliases: [prod-web-1]
      tags: [prod, web]
      proxy:
        kind: jump
        hops: [bastion]
      execution:
        launch_dialect: posix
        interpreter: bash
        login: disabled
      privilege:
        method: sudo
        non_interactive: false
      privilege_password_ref:
        store: offline
        item: web01-sudo
      sync_source:
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
        origin_file: "/home/ops/.ssh/config.d/prod.conf"
      description: "Primary web server"
```

## 3. Top-Level Sections

### `version` and `revision`

| Field | Type / Values | Description |
| --- | --- | --- |
| `version` | `2` (required) | Schema version; must be `2` |
| `revision` | `uint64` (optional) | Monotonic config revision counter incremented on each atomic write for optimistic concurrency (`--expected-revision`) |

### `vault`

| Field | Type / Values | Description |
| --- | --- | --- |
| `default_store` | `string` | Default store name (must match a key in `stores` when `stores` is non-empty). When omitted: auto-probes `os_keychain` -> `offline` if `stores` is empty or contains both `os_keychain` and `offline`; selects the sole store when only one custom store is declared; resolves empty if multiple custom stores exist without `os_keychain`/`offline` (pass `--store` or `<store>/<item>` explicitly) |
| `remember_prompted` | `always` \| `ask` \| `never` | Post-auth auto-save policy for unsaved ad-hoc targets and verified credentials (interactive CLI default `ask`; forced `never` in MCP, `strict_agent`, and `BatchMode=yes`; plain non-TTY CLI disables implicit saving while still allowing explicit `--remember`); override per call with `--remember [--alias <name>]` or `--no-remember` |
| `stores.<name>.kind` | `offline_aead` \| `os_keychain` \| `external_helper` \| `none` | Vault backend kind (per-kind field ownership is validated strictly) |
| `stores.<name>.path` | `string` | `offline_aead` only: vault directory (default `~/.xops/vault`) |
| `stores.<name>.unlock` | `passphrase` \| `key_file` | `offline_aead` only: unlock mode (default `passphrase`; `key_file` uses HKDF-SHA-256 headless unlock) |
| `stores.<name>.key_file` | `string` | Allowed and required only when `unlock: key_file`; 32-byte owner-only file, **forbidden inside MCP `transfer_root`/`artifact_root`** |
| `stores.<name>.read_only` | `bool` | Supported on `offline_aead`/`os_keychain`/`external_helper` (forbidden on `none`); blocks all writes and deletes |
| `stores.<name>.non_interactive` | `bool` | `offline_aead` only: disables `passphrase` interactive prompts and local CLI unlock agent caching (does not affect `key_file`) |
| `stores.<name>.unlock_idle_ttl` | `Duration` | `offline_aead` only: positive idle auto-lock TTL (default `15m`, also enforced by the CLI unlock agent; MCP uses process-scoped `0` for startup-unlocked `passphrase` stores and defaults `key_file` stores to `5m`) |
| `stores.<name>.prompt_timeout` / `unlock_timeout` | `Duration` | `offline_aead` only: interactive input timeout (default `2m`) / unlock timeout (default `30s`), must be positive |
| `stores.<name>.command` / `args` / `timeout` | `string` / `[]string` / `Duration` | `external_helper` only: executable path (required), args, and positive timeout (default `15s`) |

> Legacy `cache_ttl` is intentionally omitted in the `version: 2` schema so plaintext secrets are never cached in memory across operations.

### `policy`

| Field | Type / Values | Description |
| --- | --- | --- |
| `cli_default` / `mcp_default` | `direct_operator` \| `strict` \| `strict_operator` \| `strict_agent` | Default profiles for CLI and MCP |
| `guardrail.approval_threshold` | `safe` \| `moderate` \| `dangerous` | Global approval threshold (default `moderate`) |
| `guardrail.audit_log` | `string` | Audit log path (cannot sit directly inside bare `$HOME`; place under `$XOPS_HOME` or a private subdirectory) |
| `guardrail.audit_command_mode` | `redacted` \| `full` \| `off` | Command logging mode (default `redacted`: masks inline secrets and PEM keys up to 4 KiB; `full` keeps raw command while still isolating vault/privilege passwords and env values; `off` keeps only `command_digest`) |
| `guardrail.approval_ttl` | `Duration` | Trusted approval window TTL (default `5m`, range `(0, 24h]`) |
| `guardrail.protected_paths` | `[]string` | Protected path patterns (defaults to `["/etc/**", "C:/Windows/**"]` when omitted; set explicit `[]` to clear defaults) |
| `guardrail.blocked_patterns` | `[]string` | OS-independent raw-string UTF-8 Glob **accident guardrail** (not regex); **denied without approval across all profiles (including `direct_operator`)**. Not a bypass-proof shell sandbox (quoting, encoded payloads, or indirect interpreters can evade matching); real enforcement relies on `strict_agent` human approvals, audit fail-closed halts, and remote OS least privilege |
| `guardrail.node_overrides` | `map[pattern]NodeOverride` | Wildcard node overrides (scalar threshold shorthand or `{approval_threshold, decision_floor}`; strictest match always wins) |

> Legacy `policy.guardrail.no_elicit_fallback` has been removed (retaining it fails startup validation). When no trusted approval channel exists (real TTY or MCP `elicitation/create`), gated calls fail closed unconditionally. Tune `approval_threshold` or `node_overrides` explicitly for trusted dev/lab environments.

### `execution` (Top-Level Global Default Execution Profile)

| Field | Type / Values | Description |
| --- | --- | --- |
| `launch_dialect` | `posix` \| `fish` \| `csh` \| `powershell` \| `cmd` \| `raw` | Remote login shell launch dialect |
| `interpreter` | `server` \| `sh` \| `bash` \| `zsh` \| `fish` \| `csh` \| `tcsh` \| `powershell` \| `pwsh` \| `cmd` | Target script/command interpreter |
| `login` | `disabled` \| `login` \| `inherit` | Login shell mode |

- Follows the **7-level inheritance chain**: `CLI > Playbook step > Playbook settings > Node > Profiles > Global > server`.
- `csh` and `tcsh` support commands and zero-arg scripts; scripts with non-empty `args` fail closed with `unsupported`.

### `mcp` (Persistent MCP Server Configuration)

| Field | Type / Values | Description |
| --- | --- | --- |
| `transport` | `stdio` \| `http` | MCP transport mode (aliases `streamable-http` / `streamable_http` accepted) |
| `listen` | `host:port` | HTTP listen address (default `127.0.0.1:8080`) |
| `public_url` | `http://...` \| `https://...` | External public origin (`scheme://host[:port]` only; forbids subpaths, credentials, queries, fragments, wildcards) |
| `enabled_tools` | `[]string` | Enabled MCP tools/presets (omitting defaults to `core`: 6 headless tools with `gui` off; accepts `core`, `all`, or `nodes`/`terminal_exec`/`terminal_session`/`file`/`transfer`/`tunnel`/`gui`; explicit `[]` or unknown names fail closed) |
| `transfer_root` / `artifact_root` | `string` | Sandbox directories for MCP transfers and artifacts/screenshots (default `$XOPS_HOME/transfers` and `$XOPS_HOME/artifacts`; startup checks forbid `vault.stores.<name>.key_file`, configured **SSH private key files**, and `mcp.auth.token_file` inside these roots) |
| `allow_non_loopback` | `bool` | Opt into non-loopback HTTP bind (**requires** a valid Bearer Token when enabled) |
| `allowed_origins` / `allowed_hosts` | `[]string` | HTTP Origin / Host allowlists |
| `header_timeout` / `shutdown_timeout` | `Duration` | Read-header timeout (default `10s`) and shutdown timeout (default `5s`), must be positive |
| `max_sessions` / `max_tracked_handles` / `max_auth_concurrency` | `int` | Concurrency caps (defaults `64` / `256` / `64`, `max_auth_concurrency` range `1..4096`) |
| `max_message_bytes` / `http_chunk_size` | `int64` | Inbound JSON-RPC cap (default `4 MiB`, range `(0, 32 MiB]`) and HTTP transfer chunk size (default `1 MiB`, range **`[4 KiB, 64 MiB]`**) |
| `prune_superseded_journals` / `fail_on_corrupt_journal` | `bool` | Startup pruning of superseded WAL journals (default `true`) / fail startup on corrupt journal (default `false`) |
| `auth.token_ref` / `token_file` / `token_env` | `{ store, item }` / `string` / `string` | HTTP Bearer Token, strictly **1-of-3 mutually exclusive** (plaintext `token` rejected; `token_file` forbidden inside sandboxes) |

Effective precedence: `CLI flags > config.yaml mcp > defaults`.

### `dns` (Top-Level Unified Custom DNS Configuration)

| Field | Type / Values | Description |
| --- | --- | --- |
| `servers` | `[]string` | Global custom DNS servers queried in order: `IP`, `IP:port`, `udp://` (auto `TC=1` TCP fallback), `tcp://`, `tls://host[:port][#sni]` (DoT), `https://host[:port][/path]` (DoH; rejects redirects and `>65535B` responses) |
| `routes` | `[]object` | Split-horizon rules (`{ domains: [...], servers: [...] }`): longest label-boundary suffix match, **authoritative fail-closed** with no fallback to global or system DNS |
| `search_domains` | `[]string` | Appended in order for single-label dial lookups only (replaces legacy `canonicalize_*` options) |
| `timeout` | `Duration` | Per-query timeout in `[100ms, 30s]` (default `3s`) |
| `fallback_to_system` | `bool` | Fall back to system DNS when no route matches and all `servers` fail (default `true`) |
| `trust_ad` | `bool` | Trust DNS `AD=1` bit for `VerifyHostKeyDNS` SSHFP checks (default `false`; allowed only over TLS transports or loopback IP servers) |

Runtime precedence: `--dns-server > XOPS_DNS_SERVERS > config.yaml dns > system DNS` (runtime overrides clear `routes`).

### `adhoc_rules` (Top-Level Read-Only Ad-Hoc Auto-Routing Rules)

| Field | Type / Values | Description |
| --- | --- | --- |
| `name` | `string` | Unique rule name (max 256 top-level rules) |
| `cidrs` | `[]string` | Literal IP CIDR prefixes (max 64 per rule; at least one of `cidrs` or `domains` required; IPv4/IPv6 strictly isolated, longest prefix wins) |
| `domains` | `[]string` | Label-boundary domain suffixes (max 64 per rule; zero reverse DNS lookups, longest suffix wins) |
| `profile` | `string` | Named profile applied on match (must exist in `inventory.profiles`) |

- Applies only to explicit CLI leaf-hop ad-hoc targets when `-o HostName` is unset; managed nodes and intermediate jump hops are immune, and MCP permanently disables `adhoc_rules` (forbidding `allow_mcp`).
- `strict_agent` and MCP forbid editing referenced profiles; CLI `xops hosts profile delete <id>` (and MCP `nodes` `delete_profile`) refuses to delete referenced profiles.

### `options` (Global / Profile / Node — 56 OpenSSH Options)

> The 5 legacy `canonicalize_*` keys have been removed in favor of top-level `dns:` and fail validation on load.

- **Endpoint & transport (8)**: `hostname`, `port`, `user`, `address_family` (`any|inet|inet6`), `connect_timeout` (default `15s`, paused during interactive prompts; **set `0s` in YAML to disable**—`none` is accepted only on CLI `-o ConnectTimeout=none`), `server_alive_interval` (default `30s`, `0s` disables), `server_alive_count_max` (default `3`), `tcp_keep_alive` (default `true`)
- **Proxy & mux (5)**: `proxy` (`{ kind: unset|disabled|jump|command, hops?, command?, scope?: all|jump_only }` for `ProxyJump`/`ProxyCommand`), `control` (`master`, `path`, `literal_path`, `persist` for `ControlMaster`/`ControlPath`/`ControlPersist`)
- **Algorithms (4)**: `ciphers`, `macs`, `kex_algorithms`, `host_key_algorithms` (`{ op: exact|append|remove|prepend|unset, tokens: [...] }`)
- **Auth & host trust (15)**: `identity_files`, `certificate_files` (`{ state: set|disabled|unset, items: [...], terminated?: bool }`), `identity_agent`, `pubkey_authentication`, `password_authentication`, `kbd_interactive_authentication`, `identities_only`, `preferred_authentications`, `batch_mode`, `strict_host_key_checking`, `user_known_hosts_files`, `global_known_hosts_files` (`{ state, items }`), `hash_known_hosts`, `verify_host_key_dns` (`no|yes|ask`), `forward_agent` (`bool | string`: `false`/`true` or custom agent socket path)
- **Forwards & tunnels (14)**: `forward_x11` (default `false`), `forward_x11_trusted` (default `false`; elevates session risk to `dangerous`), `forward_x11_timeout` (default `20m`, whole-second duration string up to `596h`; set `0s` or `none` to disable), `xauth_location` (optional absolute path, `~/...`, or command name; auto-detected when omitted), `local_forwards`, `remote_forwards`, `dynamic_forwards`, `gateway_ports` (`no|yes|clientspecified`), `exit_on_forward_failure`, `clear_all_forwardings`, `stream_local_bind_unlink`, `stream_local_bind_mask` (e.g. `"0177"`), `tunnel` (`no|point-to-point|ethernet|yes`), `tunnel_device` (e.g. `"any:any"`)
- **Session & terminal (10)**: `request_tty` (`no|yes|force|auto`), `send_env` (`{ clear: [...], added: [...] }`), `set_env` (`[{ name, value }]`), `remote_command`, `escape_char`, `session_type` (`default|none|subsystem`), `stdin_null`, `fork_after_authentication`, `permit_local_command`, `local_command`

> **Scope & Platform Notes**: 4-layer precedence is `CLI > Node options > Profile options > Global options > Built-in defaults`. `nodes.<id>.options` and `profiles.<id>.options` forbid `hostname`/`port`/`user`/`proxy` (51 options allowed at node/profile level). `tunnel: ethernet` and non-owner Windows `stream_local_bind_mask` values return `unsupported`.

### `inventory` (Graph Entity Highlights)

- **`inventory.default_identity`**: Optional global fallback identity ID (must reference an existing identity; protected from deletion while referenced).
- **`inventory.known_stores`**: Optional list of known vault store names merged with `vault.stores` keys when validating all `{store, item}` references.
- **`inventory.profiles.<id>`**: Named reusable templates carrying `identity`, `proxy`, `execution`, `options` (forbids `hostname`/`port`/`user`/`proxy`), `privilege` + `privilege_password_ref` (cannot set `privilege_password_ref` without `privilege` or with `method: none`), `tags`, and `description`. Profiles cannot nest; standalone profile `proxy` hops are also checked for existence and max jump depth.
- **`inventory.hosts.<id>`**: `address`, `port`, `aliases` (multi-alias list), `tags` (merged with node & profile tags), `sync_source`, `description`. Entity keys and aliases forbid bare IPv4/IPv6 or dotted-numeric IPv4 lookalike literals.
- **`sync_source` (on `hosts` / `identities` / `nodes`)**: Read-only sync metadata `{ format, source_key, external_id, origin_file? }` maintained by `xops config import --sync`.
- **`inventory.identities.<id>`**: `user`, `auth`, `tags`, `sync_source`, `description`:

| `auth.kind` | Fields | Rules |
| --- | --- | --- |
| `agent` | Optional `agent_spec` | Must not include fields from other auth kinds |
| `password` | Optional `password_ref: {store, item}` | Omitting prompts lazily in interactive TTYs; must not include other auth fields |
| `private_key` | Required `key_paths`; optional `cert_paths`, paired `passphrase_ref` + `key_fingerprint` | `passphrase_ref` and `key_fingerprint` must appear together or both be omitted |
| `keyboard_interactive` | Required non-empty `rules` | Every rule requires `prompt_pattern` (optional `instruction_pattern`); `kind`: `totp` (`totp_secret_ref`), `secret_ref` (requires `name` and `secret_ref`), `command` (`command`/`args`/`timeout`), `login_password` |
| `composite` | Required non-empty `methods` | Evaluates sub-methods in order |

- **`inventory.nodes.<id>`**:

| Field | Description |
| --- | --- |
| `host` | Required reference to an ID in `inventory.hosts` |
| `identity` | Optional; statically resolved via `Node > Profiles[0..k-1] > default_identity` |
| `profiles` | Ordered deduplicated list of profile IDs (max 8; leftmost wins) |
| `aliases` / `tags` / `description` | Node aliases, tags, and description |
| `proxy` | Node proxy route (persisted `hops` accept node IDs/aliases only, composed with profile proxies) |
| `execution` / `options` | Node execution profile and OpenSSH options (`options` forbids `hostname`/`port`/`user`/`proxy`) |
| `privilege` / `privilege_password_ref` | `{ method: none\|sudo\|su\|doas\|auto, non_interactive?, prompt_pattern? }`; `prompt_pattern` allowed only for `su`/`doas` (`<= 256B` regex); paired atomically with `privilege_password_ref` across `[Node, Profiles]`; CLI execution is strictly opt-in (requires `--priv` or `--sudo`/`--su`/`--doas`) |
| `origin` / `sync_source` | `origin` is `managed` \| `ad_hoc` (`ad_hoc.parent_node` must reference another existing node); `sync_source` is read-only sync metadata |
