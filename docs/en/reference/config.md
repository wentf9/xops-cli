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

# Top-level global default execution profile (Global slot in 7-level inheritance)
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

# Top-level unified DNS configuration (precedence: --dns-server > XOPS_DNS_SERVERS > config.yaml dns > system DNS)
dns:
  servers:                        # Supports UDP (default :53), tcp://, tls:// (DoT, RFC 7858, optional #sni), https:// (DoH, RFC 8484)
    - "10.0.0.53"
    - "tls://1.1.1.1:853#cloudflare-dns.com"
    - "https://dns.corp.internal/dns-query"
  routes:                         # Split-horizon domain suffix routing (longest label-boundary suffix; authoritative fail-closed)
    - domains:
        - "corp.internal"
      servers:
        - "10.10.0.53:53"
  search_domains:                 # Applied only to single-label LookupIP dial queries (replaces the 5 removed canonicalize_* options)
    - corp.internal
  timeout: 3s                     # Per-query timeout in [100ms, 30s] (default 3s)
  fallback_to_system: true        # Fallback to system DNS when global servers fail/NXDOMAIN (default true; never for matched routes)
  trust_ad: false                 # Trust DNS AD=1 bit for SSHFP (transport-gated to tls:///https:// or loopback 127.0.0.0/8, ::1 only)

# Top-level read-only ad-hoc auto-routing rules (CLI leaf-hop OriginAdHoc only; managed nodes immune; MCP physically disabled, allow_mcp forbidden)
adhoc_rules:
  - name: corp-vpc-net
    cidrs:
      - "10.20.0.0/16"
      - "fd00:20::/48"
    domains:
      - "prod.internal"
    profile: prod-bastion

# Top-level Global OpenSSH option layer (Global slot of 4-slot solver; full 52 supported options; 5 canonicalize_* keys removed)
options:
  address_family: any             # any | inet | inet6
  connect_timeout: 15s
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
  default_identity: id-agent      # Optional static fallback identity when neither Node nor its Profiles sets identity
  known_stores:
    - offline
    - offline_ci
    - os_keychain
    - corp_helper
  profiles:                       # Named reusable templates (no nested profiles; acyclic by construction)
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
      sync_source:                # Optional declarative sync metadata from offline --sync (zero runtime disk I/O)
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
      # identity is optional: statically resolved via Node > Profiles[0..k-1] > inventory.default_identity
      identity: id-key
      profiles: [prod-bastion, base-corp] # Ordered deduplicated list (max 8), leftmost wins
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
      sync_source:
        format: openssh
        source_key: "/home/ops/.ssh/config"
        external_id: web-01
        origin_file: "/home/ops/.ssh/config.d/prod.conf"
      description: "Primary web server"
```

## 2. Top-Level Sections

### `vault`

| Field | Type / Values | Description |
| --- | --- | --- |
| `default_store` | `string` | Default store name (must exist in `stores` if `stores` is non-empty) |
| `remember_prompted` | `always` \| `ask` \| `never` | Reserved schema-validated declaration (no implicit secret persistence in the current release; use explicit CLI `--remember` or `xops creds enroll-*`) |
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

- Follows the deterministic **7-level inheritance chain**: **`CLI > Playbook step > Playbook settings > Node > Profiles > Global > server`** (across `Profiles`, the leftmost profile declaring `execution` wins).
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

### `dns` (Top-Level Unified Custom DNS Configuration)

| Field | Type / Values | Description |
| --- | --- | --- |
| `servers` | `[]string` | Global custom DNS servers queried in order: bare `IP`, `IP:port`, `udp://` (automatic `TC=1` TCP fallback), `tcp://`, `tls://host[:port][#sni]` (DoT, TLS 1.2+), and `https://host[:port][/path]` (DoH, RFC 8484; refuses 3xx redirects and `>65535B` responses) |
| `routes` | `[]DNSRouteDTO` | Split-horizon rules (`{ domains: [...], servers: [...] }`): longest label-boundary suffix match (e.g. `corp.internal` matches `web.corp.internal` but not `badcorp.internal`), **authoritative fail-closed** with zero fallback to global `servers` or system DNS |
| `search_domains` | `[]string` | Appended in order for single-label `LookupIP` dial queries only (replaces the 5 removed `canonicalize_*` options; never expands multi-label FQDNs) |
| `timeout` | `Duration` | Per-query timeout in `[100ms, 30s]` (default `3s`) |
| `fallback_to_system` | `bool` | Fall back to system DNS when no route matches and all `servers` fail/NXDOMAIN (default `true`) |
| `trust_ad` | `bool` | Trust DNS `AD=1` bit for `VerifyHostKeyDNS` SSHFP verification (default `false`; transport-gated strictly to TLS transports or loopback IP servers) |

- **Runtime override precedence**: CLI `--dns-server <spec1,spec2>` > env `XOPS_DNS_SERVERS` > `config.yaml` `dns:` > system DNS. Runtime overrides clear `routes` to prevent split-horizon leakage and immediately trigger `INV-E2` credential stripping when the bound endpoint uses a DNS hostname.
- **Unified 3-tier target resolution priority**: **`Local Managed Inventory (Managed) > CLI Leaf-Hop AdHoc Rules (AdHocRule) > Unified DNS (Custom DNS -> System DNS)`**. Actual connections always dial via `DNSResolverPort` with multi-IP/dual-stack failover (plan-time single-IP freezing is forbidden; `xops hosts resolve` performs read-only diagnostic probing only).

### `adhoc_rules` (Top-Level Read-Only Ad-Hoc Auto-Routing Rules)

| Field | Type / Values | Description |
| --- | --- | --- |
| `name` | `string` | Unique rule name (up to 256 rules top-level) |
| `cidrs` | `[]string` | Literal IP CIDR prefixes (up to 64 per rule; at least one of `cidrs` or `domains` required): matches literal IPs only with strict IPv4/IPv6 address-family isolation (never calls `Unmap`; zoned IPv6 returns non-match), longest prefix `Bits()` wins, ties break by declaration order |
| `domains` | `[]string` | Label-boundary domain suffixes (up to 64 per rule): matches the input hostname only with zero implicit reverse DNS lookup, longest suffix wins, ties break by declaration order |
| `profile` | `ProfileID` | Named profile applied on match (must reference an existing entry in `inventory.profiles`) |

- **Mandatory security boundaries**:
  - Applies **only** to explicit CLI leaf-hop `OriginAdHoc` targets when `-o HostName` is unset; **all managed nodes (`OriginManaged`) and intermediate jump hops (`depth > 0`) are 100% immune**.
  - **Physically disabled in MCP** and the schema forbids any `allow_mcp` field; `strict_agent` and MCP deny modifying any `Profile` referenced by `adhoc_rules` (preventing cross-boundary poisoning of human CLI sessions), and `delete-profile` refuses to delete referenced profiles.
  - Matching a `Profile` carrying Vault credentials or `privilege_password_ref` enforces `INV-E2` credential scope binding (any `-o HostName`/`-l`/`-p`/`--dns-server` deviation strips Vault credentials), and an ad-hoc profile without `identity` **never falls back** to `inventory.default_identity`.

### `options` (OpenSSH `OptionLayerDTO` — 4-Slot Solver: Global / Profile / Node, 52 Options)

> **Breaking Schema Change (ADR-021)**: The 5 `canonicalize_*` options (`canonicalize_hostname`, `canonical_domains`, `canonicalize_max_dots`, `canonicalize_fallback_local`, `canonicalize_permitted_cnames`) have been removed and replaced by top-level `dns:`. Config files containing those deprecated keys fail closed under `KnownFields(true)`.

- **Endpoint & transport (8)**: `hostname`, `port`, `user`, `address_family` (`any|inet|inet6`), `connect_timeout`, `server_alive_interval`, `server_alive_count_max`, `tcp_keep_alive`
- **Proxy & mux (5)**: `proxy` (`kind: unset|disabled|jump|command` for `ProxyJump`/`ProxyCommand`), `control` (`master`, `path`, `literal_path`, `persist` for `ControlMaster`/`ControlPath`/`ControlPersist`)
- **Algorithms (4)**: `ciphers`, `macs`, `kex_algorithms`, `host_key_algorithms` (`{ op: exact|append|remove|prepend|unset, tokens: [...] }`)
- **Auth & host trust (15)**: `identity_files`, `certificate_files` (`{ state: set|disabled|unset, items: [...], terminated?: bool }`), `identity_agent`, `pubkey_authentication`, `password_authentication`, `kbd_interactive_authentication`, `identities_only`, `preferred_authentications`, `batch_mode`, `strict_host_key_checking`, `user_known_hosts_files`, `global_known_hosts_files` (`{ state, items }`), `hash_known_hosts`, `verify_host_key_dns` (`no|yes|ask`), `forward_agent` (`bool | string`: `false`/`true` or custom agent socket path)
- **Forwards & tunnels (10)**: `local_forwards`, `remote_forwards`, `dynamic_forwards`, `gateway_ports` (`no|yes|clientspecified`), `exit_on_forward_failure`, `clear_all_forwardings`, `stream_local_bind_unlink`, `stream_local_bind_mask` (octal e.g. `"0177"`), `tunnel` (`no|point-to-point|ethernet|yes`), `tunnel_device` (e.g. `"any:any"`)
- **Session & terminal (10)**: `request_tty` (`no|yes|force|auto`), `send_env` (`{ clear: [...], added: [...] }`), `set_env` (`[{ name, value }]`), `remote_command`, `escape_char`, `session_type` (`default|none|subsystem`), `stdin_null`, `fork_after_authentication`, `permit_local_command`, `local_command`

> **Honest Platform & Runtime Boundaries**:
> - All planes fold all **52 options** through the native **4-slot** solver: **`CLI > Node.Options > Fold(Profiles.Options) > GlobalOptions > Built-in Defaults`**. Both `nodes.<id>.options` and `profiles.<id>.options` forbid `hostname`/`port`/`user`/`proxy` (5 option keys, leaving **47 options** valid at node and profile scope).
> - `local_forwards`, `remote_forwards`, `dynamic_forwards`, `tunnel`, `remote_command`, `local_command`, and `fork_after_authentication` activate only in explicit CLI `ssh`/`tunnel`/`muxdaemon` entrypoints with the required `gate` capability token—never implicitly in MCP, `ProbeShell`, SFTP, or Playbooks.
> - `tunnel: ethernet` (L2 TAP) explicitly fails closed with `ErrUnsupported`; L3 `point-to-point` supports OpenSSH 4-byte AF framing on Linux and macOS.
> - On Windows, non-owner `stream_local_bind_mask` values (granting group/other bits) fail closed with `ErrUnsupported` (default `"0177"` enforces Owner-Only DACL + SID verification).

### `inventory` (Graph Entity Highlights)

- **`inventory.default_identity`**: Optional global fallback `IdentityID` statically resolved when neither a `Node` nor any of its `profiles` specifies `identity` (must reference an existing identity and is protected from deletion while referenced).
- **`inventory.profiles.<id>`**: Named reusable templates carrying optional `identity`, `proxy`, `execution`, `options` (forbids `hostname`/`port`/`user`/`proxy` just like nodes), `privilege` + `privilege_password_ref` (forbids setting `privilege_password_ref` without `privilege` or with `privilege.method: none`; serves as the 6th persisted secret reference location), `tags`, and `description`. **Structurally omits `profiles`** so profile nesting is impossible and acyclic by construction; standalone `Profile.Proxy` hops are also checked for existence and `maxDepth` in Tarjan DAG validation.
- **`inventory.hosts.<id>`**: `address`, `port`, `aliases` (multi-alias string slice checked for global uniqueness and unified asset lookup), `tags` (effective tags combine across `Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags` for `--tags`/`--exclude-tags` and `hosts list --tag`), `sync_source`, `description`. Identifier invariant **`INV-ID1`**: `hosts`/`identities`/`profiles`/`nodes` keys and all `aliases` forbid bare IPv4/IPv6 or dotted numeric IPv4 lookalike literals to prevent stale IP hijacking after endpoint changes.
- **`sync_source` (on `hosts` / `identities` / `nodes`)**: Pure declarative metadata `{ format, source_key, external_id, origin_file? }` (zero runtime disk I/O) maintained by offline `xops config import --sync` (MCP manual entity CRUD rejects forged or rewritten `sync_source` and preserves existing values on updates).
- **`inventory.identities.<id>`**: `user`, `auth` (Sealed Auth Sum Type), `tags`, `sync_source`, `description`:

| `kind` | Variant Fields | Invariants |
| --- | --- | --- |
| `agent` | Optional `agent_spec` | Must not include fields from other auth kinds |
| `password` | Optional `password_ref: {store, item}` | Omitting `password_ref` enables lazy interactive password prompting in interactive TTYs (skipped in composite / fail-closed standalone under non-interactive, `BatchMode`, or MCP); must not include fields from other auth kinds |
| `private_key` | Required non-empty `key_paths`; optional `cert_paths`, paired `passphrase_ref` + `key_fingerprint` | `passphrase_ref` and `key_fingerprint` must appear together or both be omitted (INV-F1) |
| `keyboard_interactive` | Required non-empty `rules` | Rule `kind`: `totp` (`totp_secret_ref`), `secret_ref`, `command` (`command`/`args`/`timeout`), `login_password` |
| `composite` | Required non-empty `methods` | Evaluates ordered sub-methods in sequence |

- **`inventory.nodes.<id>`**: `host`, `identity` (optional—statically resolved via `Node > Profiles[0..k-1] > inventory.default_identity` to an existing identity), `profiles` (ordered deduplicated `ProfileID` list, max **8**, leftmost wins), `aliases`, `tags`, `proxy` (authoritative node proxy route; persisted `hops` accept symbolic `NodeID`/`NodeAlias` only and compose with `Profiles.Proxy` via `ComposeProxyRoute`), `execution`, `options` (strictly forbids `hostname`, `port`, `user`, and `proxy`, which are owned by `host`, `identity`, and `node.proxy`; top-level `options` still accepts all 52 directives), `privilege` (`{ method: none|sudo|su|doas|auto, non_interactive?, prompt_pattern? }` — `prompt_pattern` is **allowed only for `su` and `doas`**, max 256-byte RE2 evaluated within a bounded 4 KiB auth-header window; setting `prompt_pattern` on `sudo`/`none`/`auto` fails closed; paired atomically with `privilege_password_ref` at the first layer declaring `privilege` across `[Node, Profiles[0..k-1]]` so password refs are never mixed across layers), `privilege_password_ref`, `origin` (strictly 2-state: `managed` | `ad_hoc`, where `ad_hoc.parent_node` must reference an existing non-self node; deprecated `openssh_virtual`/`openssh_derived` kinds and fields are removed and fail closed under `KnownFields(true)`), `sync_source`, `description`.
