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

# 2. Manage named reusable profiles (profile|profiles: list | get | add|create | update | delete)
xops hosts profile add --id prod-bastion \
  --jump bastion \
  --dialect posix --interpreter bash --login disabled \
  --privilege sudo --priv-password-ref offline/prod-sudo \
  --tag prod --desc "Production bastion profile"

xops hosts profile list
xops hosts profile get prod-bastion --json

# Partial updates preserve unspecified fields (including options and priv-password-ref)
xops hosts profile update prod-bastion --tag prod,managed --gc-old-secrets
xops hosts profile delete --delete-unused-secrets --require-unreferenced prod-bastion

# 3. Quick add (derives Host & Node automatically; --verify tests SSH before saving)
xops hosts add web-01 192.0.2.10 --profile prod-bastion --tag web
xops hosts add web-02 192.0.2.12 --user deploy --tag web
xops hosts add --profile prod-bastion --verify deploy@192.0.2.11:2222
```

When `--identity` is omitted in `hosts add`, the node inherits its identity from `--profile` or `default_identity`.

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
xops hosts identity add --id id-pass-prompt --user app --auth-kind password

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

- Omitting `--password-ref` creates an interactive password identity that prompts only when connecting.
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

XOps includes built-in offline **`openssh`** and **`csv`** importers with idempotent sync (to upgrade legacy `xops_config.yaml`, use standalone [`xops-migrate`](./migration)):

```bash
# List available formats and inspect CSV / OpenSSH column schemas offline
xops config formats
xops config schema --format csv
xops config schema --format csv --json

# OpenSSH offline recursive import & idempotent sync (preview with --plan before writing)
xops config import ~/.ssh/config --follow-includes --sync --plan
xops config import ~/.ssh/config --follow-includes --sync

# Sync and prune vanished same-source managed assets (protects Vault-backed and manual entities)
xops config import ~/.ssh/config --follow-includes --sync --prune --plan
xops config import ~/.ssh/config --follow-includes --sync --prune

# Explicit format, sync scope key, and symlink policy (default --symlink-policy is reject)
xops config import --format openssh ~/.ssh/config --follow-includes --sync \
  --sync-source corp-ssh-config --symlink-policy follow_operator_source

# Import from CSV file or stdin (format auto-detected when omitted)
xops config import ./hosts.csv --plan
cat ./hosts.csv | xops config import --format csv --stdin --dry-run --json
```

`--stdin` and file path arguments are mutually exclusive; `--follow-includes` requires a local file.

### OpenSSH Import and Sync Rules (`--format openssh`)

- **Offline parsing and recursive `Include`**: Single-file by default. In the CLI, passing a local file (positional `<file>` or `--file <path>`) with `--follow-includes` expands `Include` directives offline with glob, cycle, depth, and size guards. Legacy `Canonicalize*`, `Match canonical`, and `Match exec` directives emit non-fatal warnings. `--follow-includes` is forbidden in MCP.
- **Symlink policy (`--symlink-policy`)**: Defaults to `reject` (rejects symlinks on root and included files); pass `follow_operator_source` only when you trust symlinked local sources.
- **Idempotent `--sync` and two-phase `--prune` safety**:
  - Imported assets become standard `managed` nodes tagged with `sync_source` metadata. Moving a `Host` between included files keeps its sync identity stable without creating duplicates.
  - `--sync` updates only same-source managed assets and **always preserves manually edited `tags`, `aliases`, `profiles`, `execution`, `privilege`, `privilege_password_ref`, `description`, and manually rebound `identity` references**. Manual entities and shared records report conflicts instead of being overwritten.
  - `--prune` (requires `--sync`) prunes vanished `Nodes` first and then orphaned `Hosts`/`Identities`. **Any entity referencing a Vault secret reports an `entity_has_vault_secrets` conflict and is never silently deleted**; empty sources always fail closed.

### CSV Import and Sync Rules (`--format csv`)

- **Headerless 4-column format**: `alias,address,port,user` (defaults to `agent` auth).
- **Header-driven CSV** (case-insensitive headers, `#` comments, `;`-delimited multi-value cells):
  - Required columns: `name`/`alias`/`id`/`node`/`node_id`, `host`/`address`/`hostname`, `user`/`username`
  - Optional columns: `port` (default `22`), `key_path`/`key_paths`/`identity_file`, `cert_path`/`cert_paths`/`certificate_file`, `proxy_jump`/`jump`, `aliases`, `tags`, `description`/`desc`
- Also supports `--sync [--prune]` and `--sync-source` (CSV sync keeps native `tags`/`aliases`/`description` columns updated).
- **Zero-Plaintext Guard**: Any header named `password`, `passwd`, `pass`, `passphrase`, `secret`, `token`, `private_key`, `key_content`, `totp_secret`, `sudo_password`, or `privilege_password` fails closed immediately.

```csv
name,address,port,user,key_path,proxy_jump,tags,description
bastion,bastion.example.com,22,deploy,~/.ssh/id_ed25519,,infra,Jump bastion
web-01,192.0.2.10,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 1
web-02,192.0.2.11,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 2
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
