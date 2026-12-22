# Hosts, Profiles, and Offline Sync

XOps organizes SSH inventory into four entities (**Host**, **Identity**, **Profile**, and **Node**) plus an optional `default_identity`, stored in `~/.xops/config.yaml` (`version: 2`). Writes use optimistic concurrency checks (`--expected-revision`), a sidecar lock file (`config.yaml.lock`), and jump-chain cycle validation to keep configuration consistent.

## 1. Inventory Model and Target Resolution

| Entity | Responsibility | Key Fields |
| --- | --- | --- |
| **Host** | Network endpoint, port, and tags | `address`, `port` (default `22`), `aliases` (multi-alias list), `tags`, `sync_source`, `description` |
| **Identity** | Login user and authentication method | `user`, `auth` (`agent` / `password` / `private_key` / `keyboard_interactive` / `composite`; omitting `password_ref` on `password` prompts on connect), `tags`, `sync_source`, `description` |
| **Profile** | Named reusable template (cannot nest, so profiles are acyclic) | `identity`, `proxy`, `execution`, `options` (excludes `hostname`/`port`/`user`/`proxy`), `privilege` + `privilege_password_ref`, `tags`, `description` |
| **Node** | Connection target binding one Host (up to 8 ordered deduplicated `profiles`) | `host`, `identity` (optional; resolved via `Node > Profiles > default_identity`), `profiles`, `aliases`, `tags`, `proxy`, `execution`, `privilege` + `privilege_password_ref`, `options`, `origin`, `sync_source`, `description` |

One Host can be bound to multiple Nodes with different accounts, while shared jump chains, credentials, privilege policies, and OpenSSH options live in reusable **Profiles**.

### Node Origins and 3-Tier Target Resolution

XOps does not implicitly read `~/.ssh/config` at runtime (`-F`/`--ssh-config` has been removed). Every connection target has one of two origins:

1. **Managed (`managed`)**: Nodes persisted in `~/.xops/config.yaml`, including nodes imported or synced offline via `xops config import`.
2. **Ad-hoc (`ad_hoc`)**: Ephemeral CLI `[user@]host[:port]` destinations that do not match any saved managed node.

All target and hostname lookups follow a **3-tier precedence**:

```text
1. Local Managed Inventory (Node > Profiles[0..k-1] > default_identity > Global config)
   > 2. CLI Leaf-Hop Ad-Hoc Rules (top-level read-only adhoc_rules: CIDR / domain suffix -> Profile)
      > 3. Unified DNS (Custom DNS UDP/TCP/DoT/DoH & split-horizon routes -> System DNS)
```

- **Automatic matching of saved nodes**: Beyond node IDs and aliases, passing `user@host:port` (including `-l`/`-p`, IPv6, or Host aliases) matches a unique saved managed node by exact `(host, port)` and user. Mismatched ports or users never reuse saved credentials; multiple matches fail closed and list candidate IDs.
- **Merged tags and exclusion priority**: Batch selectors (`exec`, `scp`, `playbook`, `hosts probe`, MCP) automatically combine tags from the Node, its Profiles, and its Host. `--exclude-nodes` (including `user@host`) and `--exclude-tags` always win with zero DNS lookups.
- **Dial-time multi-IP failover**: Actual dials resolve DNS dynamically (including `dns.search_domains` and multi-IP/dual-stack fallback); `xops hosts resolve` performs read-only diagnostic probing only.

## 2. Inspect, Resolve, and Validate

The primary command is `xops hosts` (aliases: `host`, `inventory`):

```bash
# List managed nodes, hosts, identities, profiles, or all assets
xops hosts list
xops hosts list --wide
xops hosts list --tag web
xops hosts list --kind hosts
xops hosts list --kind identities
xops hosts list --kind profiles
xops hosts list --kind all --json

# Inspect an entity detail card and current revision (for CAS updates)
xops hosts get web-01
xops hosts host get h-web1 --json
xops hosts identity get id-deploy
xops hosts profile get prod-bastion

# Resolve effective connection plan and provenance
xops hosts resolve web-01
xops hosts resolve --no-dns web-01
xops hosts resolve --dns-server tls://1.1.1.1:853#cloudflare-dns.com web-short
xops hosts resolve --proxy-jump bastion --port 2222 deploy@192.0.2.10 --json

# Probe remote shell/interpreter and optional privilege tools (read-only by default; --save updates metadata)
xops hosts probe web-01
xops hosts probe web-01 web-02 web-03
xops hosts probe --tags web --exclude-nodes web-maint-01 --privilege --save --concurrency 5 --json

# Validate jump chains for cycles and max depth (including standalone Profile proxies)
xops hosts validate-dag

# Find all references to a secret or vault store (identities, node privilege, and profile privilege)
xops hosts check-secret-refs --ref offline/web-pass
xops hosts check-secret-refs --store offline
```

- `hosts list` outputs an aligned table by default (`--wide` adds extra columns). When empty, it shows onboarding hints on a TTY and stays clean on pipes or `--json`. With `--json`, raw `host`/`identity` IDs are preserved while nodes also include resolved `endpoint`/`user`/`auth_kind` and effective `execution`/`privilege`/`tags`.
- `hosts resolve` runs a read-only DNS probe by default; pass `--no-dns` for offline resolution. It supports `--dns-server` and OpenSSH long aliases such as `--proxy-jump` and `--port`.

## 3. Reusable Profiles (`profile`), Default Identity, and `hosts add`

Define a default identity and per-environment profiles first, then add hosts with `hosts add` (supporting `<name> [user@]host[:port]` shorthand):

```bash
# 1. Create an identity and set it as default_identity (unset with: xops hosts default-identity --clear)
xops hosts identity add --id id-deploy --user deploy --auth-kind private_key --key-path ~/.ssh/id_ed25519
xops hosts default-identity id-deploy

# 2. Manage named reusable profiles (profile|profiles: list | get | add|create | update | delete | attach | detach)
# Note: --tag on add/update sets inherited tags for attached nodes; it does NOT auto-match existing nodes
xops hosts profile add --id prod-bastion \
  --jump bastion \
  --dialect posix --interpreter bash --login disabled \
  --privilege sudo --priv-password-ref offline/prod-sudo \
  --tag prod --desc "Production bastion profile"

xops hosts profile list
xops hosts profile get prod-bastion --json

# Partial updates preserve unspecified fields (including options and priv-password-ref)
xops hosts profile update prod-bastion --tag prod,managed --gc-old-secrets
xops hosts profile attach prod-bastion --tag prod --clear-identity --dry-run
xops hosts profile detach prod-bastion --nodes web-01,web-02
xops hosts profile delete --delete-unused-secrets --require-unreferenced prod-bastion

# 3. Quick add (derives Host & Node automatically; --verify tests SSH before saving)
xops hosts add web-01 192.0.2.10 --profile prod-bastion --tag web
xops hosts add web-02 192.0.2.12 --user deploy --tag web
xops hosts add web-03 root@192.0.2.13 --auth-kind password            # interactive TTY enrolls to Vault; non-TTY/--json falls back to password_prompt
xops hosts add --profile prod-bastion --verify deploy@192.0.2.11:2222
```

When `--identity` is omitted in `hosts add`, the node inherits its identity from `--profile` or `default_identity`.

### Batch Profile Attach and Detach (`hosts profile attach|detach`)

`--tag` on `hosts profile add|update` defines **inherited tags** added to attached nodes; it does **not** auto-match existing nodes. To bind or unbind a profile across existing nodes, use `attach` / `detach` (or press uppercase **`P`** in the TUI Hosts view):

```bash
# Attach by effective tag (OR match) or node IDs/aliases; preview safely with --dry-run
xops hosts profile attach prod-bastion --tag prod,web --clear-identity --dry-run
xops hosts profile attach prod-bastion --nodes web-01,web-02 --expected-revision <rev>

# Detach in bulk (checks effective identity remains valid and proxy DAG stays acyclic)
xops hosts profile detach prod-bastion --nodes web-01,web-02
```

- `--clear-identity` (`attach` only): clears each node's direct identity so it inherits the profile's identity. Newly orphaned **secretless** identities are pruned automatically; orphaned identities **holding Vault secrets** are retained with a warning.
- **Identity shadowing warning**: when matched nodes retain a direct identity and the target profile also defines an `identity`, `attach` (including `--dry-run`) warns and lists those node IDs (`shadowed_nodes` in JSON).
- Enforces `MaxNodeProfiles` (8), `ValidateProxyDAG`, and `--expected-revision`.

### Multi-Profile Composition and Paired Privilege Selection

When a node lists `profiles: [p1, p2]` (up to 8 ordered deduplicated IDs, **leftmost wins**), fields merge deterministically:

| Field | Precedence & Rules |
| --- | --- |
| **Identity** | `Node > p1 > p2 > ... > inventory.default_identity` |
| **Proxy (jump / command)** | Merged via `Node > p1 > p2 > ...`; `disabled` suppresses all proxies, `jump_disabled` clears jump hops only |
| **OpenSSH Options** | First explicit setting wins across `Node > p1 > p2 > ... > Global options > Defaults` |
| **Execution (Shell / Interpreter)** | First declared layer across `Node > p1 > p2 > ...` feeds the 7-level chain (`CLI > Playbook step > Playbook settings > Node > Profiles > Global > server`) |
| **Privilege + Password Ref** | **Paired selection**: the first layer declaring `privilege` across `[Node, p1, p2, ...]` supplies both `privilege` and `privilege_password_ref` together; refs are never mixed across layers |
| **Tags** | Union of tags from the Node, all attached Profiles, and the Host |

### Top-Level Read-Only `adhoc_rules` (Automatic Ad-Hoc Routing)

For OpenSSH-style `Host 10.20.*` routing on uncatalogued hosts, configure `adhoc_rules` at the top level of `~/.xops/config.yaml` (see [Config Reference](../reference/config)):

- Applies **only** to explicit CLI leaf-hop ad-hoc targets when `-o HostName` is unset; **all managed nodes and intermediate jump hops are unaffected, and MCP physically disables `adhoc_rules`**.
- CIDRs match literal IPs only (IPv4/IPv6 strictly isolated, longest prefix wins); domains match label-boundary suffixes only (no reverse DNS lookups, longest suffix wins).
- Safety boundary: if a matched profile carries Vault credentials or `privilege_password_ref`, overriding `-o HostName`/`-l`/`-p`/`--dns-server` strips those credentials to prevent sending them to the wrong endpoint, and an ad-hoc profile without `identity` never falls back to `default_identity`.
- Using `xops ssh --remember` on an `adhoc_rules`-matched target automatically records `profiles: [<matched>]` so auth and proxy behavior carry over.

## 4. Hierarchical CRUD, Partial Updates, and Optimistic Concurrency

`xops hosts` provides 4 orthogonal resource groups (`node|nodes`, `host|hosts`, `identity|identities`, `profile|profiles`), each with `list|get|add|update|[rename]|delete`. All `update` commands perform **partial updates** (accepting positional `<id|alias>` or `--id` and keeping untouched fields intact) and accept `--expected-revision <rev>` to prevent concurrent overwrites (returning `revision_conflict` on mismatch).

### Create and Partially Update Assets

```bash
# Host (--alias / --aliases accept comma-separated aliases)
xops hosts host add --id h-web1 --address 192.0.2.10:22 --aliases web1-ep,web1-vip --tag prod,web --desc "Primary web"
xops hosts host update h-web1 --address 192.0.2.11:22 --expected-revision <rev>

# Identity (--auth-kind: agent | password | private_key; default: agent)
xops hosts identity add --id id-agent --user deploy --auth-kind agent
xops hosts identity add --id id-key --user deploy --auth-kind private_key \
  --key-path ~/.ssh/id_ed25519 --cert-path ~/.ssh/id_ed25519-cert.pub
xops hosts identity add --id id-pass --user app --auth-kind password --password-ref offline/app-login
xops hosts identity add --id id-pass-live --user app --auth-kind password --store offline   # interactive masked Vault enroll (or --enroll)
xops hosts identity add --id id-pass-prompt --user app --auth-kind password --prompt-only   # prompt on every connect

# Encrypted keys require paired --passphrase-ref and --key-fingerprint (prefer 'xops creds enroll-key')
xops hosts identity update id-key --passphrase-ref offline/key-pass --key-fingerprint SHA256:... --gc-old-secrets

# Node (--identity is optional when inherited via --profile or default_identity)
xops hosts node add --id web-01 --host h-web1 --profile prod-bastion --profile base-corp \
  --alias prod-web --tag web \
  --dialect posix --interpreter bash --login disabled \
  --privilege auto --priv-password-ref offline/web01-sudo

xops hosts node update web-01 --identity id-key --profiles prod-bastion,base-corp \
  --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --gc-old-secrets

# Inline 3-entity create/update (--verify tests SSH first; inline address update prunes owned orphans)
xops hosts node add --id edge-01 --address 192.0.2.50:22 --user deploy --auth-kind agent --tag edge --verify
xops hosts node update edge-01 --address 192.0.2.55:22 --user deploy --auth-kind agent --gc-old-secrets
```

- **Unified password identity UX (`hosts identity add|update`, `hosts add`, inline `hosts node add|update`)**:
  - When `--auth-kind password` is given without `--password-ref` or `--prompt-only`: on an interactive TTY (without `--json`) or when `--enroll` / `--store <store>` is explicitly passed, XOps prompts with masked input and atomically writes to the vault plus updates inventory (`hosts add` and `hosts node add` work together with `--verify`). On non-TTY or `--json` without `--enroll` / `--store`, it falls back to `password_prompt` for backward compatibility (printing a hint to stderr in non-JSON mode).
  - `--password-ref`, `--prompt-only`, and `--store`/`--enroll` are mutually exclusive; `--prompt-only`, `--enroll`, and `--store` require `--auth-kind password`.
  - Interactive enrollment on `hosts node update` cannot be combined with `--new-id`, `--sync-id`, or `--cascade-refs`; on `hosts identity update` it cannot be combined with `--sync-node-ids`.
- Inline node updates passing `--address` automatically prune exclusively-owned orphan Host/Identity entities and support `--gc-old-secrets` to reclaim unreferenced secrets.

### Remember, Rename, and Delete Assets

```bash
# Save verified targets and credentials across ssh / exec / scp / sftp / tunnel
xops ssh --remember --alias edge-02 deploy@192.0.2.51

# Atomically rename a node and cascade-rewrite downstream jump references (preserving user@ and :port)
xops hosts node rename bastion gw-01 --keep-alias --cascade-refs=true

# Update Host IP/port and sync derived node IDs and downstream jumps atomically
xops hosts host update 10.0.0.1-10039 --address 10.0.0.2:20022 --sync-node-ids

# Delete assets (prunes exclusively-owned orphans and enforces referential integrity)
xops hosts node delete web-01 --delete-unused-secrets
xops hosts identity delete id-key --require-unreferenced
xops hosts host delete h-web1

# Clean up pre-existing unreferenced orphan Host/Identity/Profile entities (protects adhoc_rules profiles)
xops doctor --fix --dry-run --class orphan_prune
xops doctor --fix --yes --class orphan_prune
```

- **Interactive remembering**: `vault.remember_prompted` defaults to `ask` in interactive CLI mode across `ssh`, `exec`, `scp`, `sftp`, and `tunnel`. Override per call with `--remember [--alias <name>]` or `--no-remember`; remembering is always disabled in MCP, `strict_agent`, and `BatchMode`.
- **Updating Host endpoints**: Changing a Host IP/port warns about stale derived node IDs by default; pass `--sync-node-ids` to rewrite derived node IDs and downstream jumps atomically.
- **Referential integrity**: Deleting an entity fails closed if it is still referenced by Nodes, Profiles, `default_identity`, or `adhoc_rules`.

> **Tip**: For password-based identities or encrypted private keys, prefer the interactive [`xops creds enroll-password`](./credentials) and [`xops creds enroll-key`](./credentials) commands, which capture secrets, write to the vault, bind key fingerprints automatically, and update the inventory in one step.

## 5. Offline Config Import and Idempotent Sync (`xops config import`)

XOps includes built-in offline **`openssh`**, **`csv`**, and **`xlsx`** importers with idempotent sync (`.xlsx` is parsed with zero external dependencies using the Go standard library; legacy `.xls` OLE2 files are rejected; to upgrade legacy `xops_config.yaml`, use standalone [`xops-migrate`](./migration)):

```bash
# List available formats and inspect CSV / XLSX / OpenSSH column schemas offline
xops config formats
xops config schema --format csv
xops config schema --format xlsx --json

# OpenSSH offline recursive import & idempotent sync (preview with --plan before writing)
xops config import ~/.ssh/config --follow-includes --sync --plan
xops config import ~/.ssh/config --follow-includes --sync

# Sync and prune vanished same-source managed assets (protects Vault-backed and manual entities)
xops config import ~/.ssh/config --follow-includes --sync --prune --plan
xops config import ~/.ssh/config --follow-includes --sync --prune

# Explicit format, sync scope key, and symlink policy (default --symlink-policy is reject)
xops config import --format openssh ~/.ssh/config --follow-includes --sync \
  --sync-source corp-ssh-config --symlink-policy follow_operator_source

# Import from CSV / XLSX (format auto-detected when omitted)
xops config import ./hosts.csv --plan
xops config import ./inventory.xlsx --sheet Servers --profile prod-pw --ignore-unknown-columns --plan
xops config import ./hosts.csv --column-map server_ip=host --default-user deploy --auth-kind password_prompt
cat ./hosts.csv | xops config import --format csv --stdin --dry-run --json

# Local CLI batch password enrollment into vault (without this flag, password columns are still rejected)
xops config import ./hosts.xlsx --enroll-passwords --store offline --plan
xops config import ./hosts.xlsx --enroll-passwords --store offline --sync
```

`--stdin` and file path arguments are mutually exclusive; `--follow-includes` requires a local file.

### OpenSSH Import and Sync Rules (`--format openssh`)

- **Offline parsing and recursive `Include`**: Single-file by default. In the CLI, passing a local file (positional `<file>` or `--file <path>`) with `--follow-includes` expands `Include` directives offline with glob, cycle, depth, and size guards. Legacy `Canonicalize*`, `Match canonical`, and `Match exec` directives emit non-fatal warnings. `--follow-includes` is forbidden in MCP.
- **Symlink policy (`--symlink-policy`)**: Defaults to `reject` (rejects symlinks on root and included files); pass `follow_operator_source` only when you trust symlinked local sources.
- **Idempotent `--sync` and two-phase `--prune` safety**:
  - Imported assets become standard `managed` nodes tagged with `sync_source` metadata. Moving a `Host` between included files keeps its sync identity stable without creating duplicates.
  - `--sync` updates only same-source managed assets and **always preserves manually edited `tags`, `aliases`, `profiles`, `execution`, `privilege`, `privilege_password_ref`, `description`, and manually rebound `identity` references**. Manual entities and shared records report conflicts instead of being overwritten.
  - `--prune` (requires `--sync`) prunes vanished `Nodes` first and then orphaned `Hosts`/`Identities`. **Any entity referencing a Vault secret reports an `entity_has_vault_secrets` conflict and is never silently deleted**; empty sources always fail closed.

### CSV and XLSX Import, Sync, and Batch Enrollment Rules (`--format csv|xlsx`)

- **Encoding, header detection, and workbook limits**:
  - **CSV**: auto-detects and transcodes `UTF-8`, `UTF-8-BOM`, `UTF-16`, and `GB18030` (GBK); automatically skips `#` comments, blank lines, and preamble title rows.
  - **XLSX**: pure-stdlib `.xlsx` parser (explicitly rejects legacy `.xls` OLE2 files); select sheets with `--sheet <name|1-based-index>` (defaults to sheet 1 and warns when multiple non-empty sheets exist). Limits: `max_zip_entries: 256`, `max_entry_bytes: 32 MiB`, `max_total_bytes: 64 MiB`, `max_rows: 10000`, `max_columns: 128`.
- **Headerless 4-column format**: `alias,host,port,user` (defaults to `agent` auth).
- **Header-driven tables** (case-insensitive bilingual headers, any column order; multi-value delimiters: `;` for `key_path`/`cert_path`/`aliases`, `;` or `,` for `tags`/`profiles`):
  - **Required column**: `host` (aliases: `address`/`hostname`/`addr`/`ip`/`ip_address`/`host_ip`/`endpoint`; ZH: `地址`/`主机地址`/`ip地址`/`服务器地址`/`内网ip`/`公网ip`; supports `host:port`).
  - **Optional columns**:
    - `name` (`alias`/`id`/`node`/`node_id`/`server`; ZH: `名称`/`节点`/`节点名`/`主机名`/`别名`/`服务器名`) — deterministically derived from `host` with a warning when omitted in headered mode.
    - `user` (`username`/`login`/`login_user`/`account`; ZH: `用户`/`用户名`/`账号`/`登录用户`) — optional when supplied via `identity`, `profiles`, `--identity`, `--profile`, `--default-user`, or `default_identity` (supports single-column `host` tables).
    - `port` (`ssh_port`; ZH: `端口`/`端口号`; default `22`)
    - `auth_kind` (`auth`/`auth_type`; ZH: `认证方式`/`认证类型`): `agent` | `password_prompt` | `private_key` | `password` (`password` requires `password_ref`, or a password cell under `--enroll-passwords`; the two are mutually exclusive)
    - `identity` (`identity_id`; ZH: `身份`/`身份id`): reuse existing identity ID (exclusive with explicit row auth columns)
    - `profiles` (`profile`/`template`/`templates`; ZH: `模板`/`复用模板`): up to 8 profile IDs
    - `password_ref` (`secret_ref`; ZH: `密码引用`/`凭据引用`): Vault `<store>/<item>` ref (never plaintext)
    - `key_path` (`key_paths`/`identity_file`; ZH: `私钥`/`私钥路径`), `cert_path` (`cert_paths`/`certificate_file`; ZH: `证书`/`证书路径`), `proxy_jump` (`jump`/`bastion`; ZH: `跳板机`/`跳板`), `aliases` (ZH: `附加别名`), `tags` (`tag`; ZH: `标签`/`分组`), `description` (`desc`/`remark`/`remarks`/`note`/`notes`/`comment`; ZH: `描述`/`备注`/`说明`)
- **Import flags and profile/identity decoupling**:
  - `--sheet <name|index>`: pick an XLSX worksheet.
  - `--ignore-unknown-columns`: skip unknown non-secret columns with a warning (secret columns always fail).
  - `--column-map <src=dst>`: repeatable header remapping (e.g. `server_ip=host`); always-forbidden secret columns can never be used as source or target; without `--enroll-passwords`, controlled password columns are also rejected; with `--enroll-passwords`, controlled password columns cannot be remapped to non-password columns (only kept/mapped to `password`).
  - `--profile <id,...>` (repeatable, max 8), `--identity <id>`, `--auth-kind <agent|password_prompt|private_key>`, `--default-user <user>`: when rows omit per-row auth/identity overrides, mounting a `--profile` that carries an `identity` inherits it directly instead of creating a shadowing `ident-<node>(agent)`.
- **Sync and default zero-plaintext guard**:
  - Supports `--sync [--prune]` and `--sync-source` (table sync updates native `tags`/`aliases`/`description` columns, and also updates `profiles` when non-empty in the source table).
  - **Default refusal**: without `--enroll-passwords`, any controlled password column (`password`/`passwd`/`pass`; ZH: `密码`/`口令`/`登录密码`) or always-forbidden secret column (`passphrase`/`secret`/`token`/`private_key`/`key_content`/`totp_secret`/`sudo_password`/`privilege_password`; ZH: `私钥内容`) fails closed immediately.
- **Local CLI batch password enrollment (`--enroll-passwords [--store <store>]`)**:
  - **CLI `csv`/`xlsx` only**: rejects `openssh` and `--follow-includes`; `--store` requires `--enroll-passwords`; **physically disabled in MCP and `--policy strict_agent`**.
  - **Strict scope and zero plaintext persistence**: allows only controlled password columns (always-forbidden columns remain rejected even with `--enroll-passwords` or `--ignore-unknown-columns`); mixed tables (rows with and without passwords) are supported; `config.yaml`, audit parameters, and logs contain zero plaintext (only `<store>/<item>` refs).
  - **Read-only preview (`--plan` / `--dry-run`)**: zero vault unlocks and zero vault writes; reports `passwords_to_enroll`.
  - **Idempotent `--sync` reuse and rotation**: on the same `--store`, unchanged passwords compare in constant time and reuse existing refs (`reused_passwords`), while changed passwords rotate and recycle old items; across different `--store`s, new entries are written to the target store and old refs are recycled after commit (matching renamed synced identities via `SyncSource`). `uncertain_durability` never deletes secrets or auto-retries.
  - **Cleanup reminder**: after a live file apply with `enrolled_passwords > 0`, XOps warns on `stderr` to securely delete the local plaintext spreadsheet.

```csv
name,host,port,user,profiles,auth_kind,tags,description
bastion,bastion.example.com,22,deploy,,agent,infra,Jump bastion
web-01,192.0.2.10,22,,prod-pw,,prod;web,Web server 1
web-02,192.0.2.11,2222,ops,,password_prompt,prod;web,Web server 2
```

## 6. Precedence for All 56 OpenSSH Options

Across `ssh`, `exec`, `scp`, `sftp`, `tunnel`, `mux`, and `hosts resolve`, all **56 OpenSSH options** resolve via a unified **4-layer precedence** (first explicit value wins; see [Config Reference](../reference/config) for every option):

```text
1. CLI flags (-p/--port, -l/--user, -i/--identity/--identity-file, -J/--jump/--proxy-jump, -o/--option, -c/--cipher, -4/--ipv4, -6/--ipv6, -S/--control-path/--socket, -M, -A, -a, -X, -Y, -x, -g, -n, -e, -s, -W)
   > 2. Managed node options (inventory.nodes.<id>.options; empty for ad_hoc)
      > 3. Profile options (ordered Node profiles; matched adhoc_rules profile for CLI leaf-hop ad_hoc; empty in MCP)
         > 4. Global options (top-level options in config.yaml)
            > Built-in secure defaults (ControlMaster=no, StrictHostKeyChecking=ask, ForwardAgent=no, ForwardX11=no, PermitLocalCommand=no)
```

- Short hostname expansion and split-horizon DNS live under top-level **`dns:`** (`servers`, `routes`, `search_domains`) or `--dns-server` / `XOPS_DNS_SERVERS` instead of OpenSSH `Canonicalize*`.
- XOps never reads `~/.ssh/config` at runtime; keep external configs in sync via `xops config import ~/.ssh/config --follow-includes --sync`.

## Related Documentation

- [Config Reference](../reference/config)
- [Credential Routing and Vault](./credentials)
- [SSH, Tunnels, and Multiplexing](./ssh)
- [Command Execution](./exec)
