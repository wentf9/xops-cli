# Hosts, Profiles, and Offline Sync

XOps v2 models SSH infrastructure as an immutable, strongly-typed inventory graph (**Host / Identity / Profile / Node** plus optional `default_identity`) persisted in `~/.xops/config.yaml` (`version: 2`) with optimistic CAS (`--expected-revision`), sidecar locking (`config.yaml.lock`), and Tarjan jump-DAG cycle validation.

## 1. Inventory Graph Model & Two-State Node Origins

| Entity | Responsibility | Key Fields |
| --- | --- | --- |
| **Host** | Network endpoint and tags | `address`, `port` (default `22`), `aliases` (multi-alias list), `tags`, `sync_source`, `description` |
| **Identity** | Login user and closed-sum authentication method | `user`, `auth` (`agent` / `password` (optional `password_ref`; omitted prompts lazily on connect) / `private_key` / `keyboard_interactive` / `composite`), `tags`, `sync_source`, `description` |
| **Profile** | Named reusable template (no nesting, acyclic by construction) | `identity`, `proxy`, `execution`, `options` (forbids `hostname`/`port`/`user`/`proxy`), `privilege` + `privilege_password_ref`, `tags`, `description` |
| **Node** | Connection target binding one Host (optional `identity`, up to 8 ordered deduplicated `profiles`) | `host`, `identity` (optional, statically resolved via `Node > Profiles > default_identity`), `profiles`, `aliases`, `tags`, `proxy`, `execution`, `privilege` + `privilege_password_ref`, `options`, `origin`, `sync_source`, `description` |

Decoupling these entities with named **Profiles** and `inventory.default_identity` allows one server address (Host) to serve multiple roles while letting fleets share jump chains, auth, privilege escalation, and OpenSSH option layers without duplication.

### Two-State Node Origins (`NodeOrigin`) & 3-Tier Unified Resolution

With ADR-021, XOps v2 removes runtime `~/.ssh/config` dynamic virtual node parsing and `-F`/`--ssh-config`, converging `NodeOrigin` to two states:

1. `managed`: Standard nodes persisted in `~/.xops/config.yaml` (including nodes imported/synced offline via `xops config import --format openssh`).
2. `ad_hoc`: Ephemeral CLI `[user@]host[:port]` destinations that do not match any saved managed node.

> **Unified 3-Tier Target & DNS Resolution Layer**: All target and domain lookups converge under strict 3-tier precedence: **`Local Managed Inventory (Managed: Node > Profiles[0..k-1] > DefaultIdentity > Global) > CLI Leaf-Hop AdHoc Rules (AdHocRule: top-level read-only adhoc_rules CIDR/domain -> Profile) > Unified DNS (Custom DNS UDP/TCP/DoT/DoH & split-horizon routes -> System DNS)`**.
> - Beyond node IDs and aliases, connecting via `user@host:port` (including `-l`/`-p`, canonical IPv6/DNS forms, or `Host` IDs/aliases) automatically resolves to a uniquely matching saved managed node by exact `(host, port)` and user. Mismatched ports or users never reuse credentials (`INV-E2`), and multiple matches fail closed listing all candidate node IDs.
> - Batch selectors (`exec`, `scp`, `playbook`, `hosts probe`, MCP) evaluate **`Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags`** with zero-DNS `--exclude-nodes`/`--exclude-tags` (including `user@host` exclusions via `EffectiveNodeIdentity`) always taking highest priority, and CRUD commands (`get`, `update-host`, `update-node`, `rename-node`, `delete-node`, `delete-host`, `add-node --host`) uniformly accept aliases.
> - Actual dials always resolve via `DNSResolverPort` with multi-IP/dual-stack failover and `dns.search_domains` expansion (plan-time single-IP freezing is forbidden; `xops hosts resolve` performs read-only diagnostic probing only).

## 2. Inspect, Resolve, and Validate

The primary command is `xops hosts` (aliases: `host`, `inventory`):

```bash
# List nodes (default), hosts, identities, reusable profiles, or the full graph snapshot
xops hosts list
xops hosts list --tag web
xops hosts list --kind hosts
xops hosts list --kind identities
xops hosts list --kind profiles
xops hosts list --kind all --json

# Inspect an individual entity and current CAS revision
xops hosts get web-01
xops hosts get --kind host h-web1 --json
xops hosts get --kind identity id-deploy
xops hosts get --kind profile prod-bastion

# Resolve effective connection plan & 3-tier trace (read-only DNS probe enabled by default; pass --no-dns for offline mode or --dns-server to override DNS; supports all 8 OpenSSH long aliases)
xops hosts resolve web-01
xops hosts resolve --no-dns web-01
xops hosts resolve --dns-server tls://1.1.1.1:853#cloudflare-dns.com web-short
xops hosts resolve --proxy-jump bastion --port 2222 deploy@192.0.2.10 --json

# Actively probe remote shell/interpreter and optional privilege method (read-only by default; supports all 8 OpenSSH long aliases; --save CAS-updates managed nodes while preserving paired atomic Profile privilege semantics)
xops hosts probe web-01
xops hosts probe --tags web --exclude-nodes web-maint-01 --privilege --save --concurrency 5 --json

# Run Tarjan strongly-connected-components DAG validation across all jump routes (including standalone Profile.Proxy)
xops hosts validate-dag

# Find all 6 asset locations referencing a secret or vault store (including Profile.PrivilegePasswordRef)
xops hosts check-secret-refs --ref offline/web-pass
xops hosts check-secret-refs --store offline
```

## 3. Reusable Profiles, Default Identity & `quick-add`

Define a default identity and reusable per-environment profiles first, then onboard new hosts in a single command with `quick-add`:

```bash
# 1. Create a standard identity and configure it as the static fallback default_identity (use --clear to unset)
xops hosts create-identity --id id-deploy --user deploy --auth-kind private_key --key-path ~/.ssh/id_ed25519
xops hosts set-default-identity id-deploy
# To unset: xops hosts set-default-identity --clear

# 2. Manage named reusable profiles (list | get | add|create | update | delete)
xops hosts profiles add --id prod-bastion \
  --jump bastion \
  --dialect posix --interpreter bash --login disabled \
  --privilege sudo --priv-password-ref offline/prod-sudo \
  --tag prod --desc "Production bastion profile"

xops hosts profiles list
xops hosts profiles get prod-bastion --json

# Profile updates merge explicitly specified fields losslessly, preserving untouched fields (including options & priv-password-ref)
xops hosts profiles update --id prod-bastion --tag prod,managed --gc-old-secrets
xops hosts profiles delete --delete-unused-secrets --require-unreferenced prod-bastion

# 3. One-line low-friction onboarding (derives Host & Node automatically; omits --identity when inherited from --profile or default_identity; add --verify to probe before committing)
xops hosts quick-add --id web-01 --profile prod-bastion --tag web 192.0.2.10
xops hosts quick-add --profile prod-bastion --verify deploy@192.0.2.11:2222
```

### Multi-Profile Composition & Atomic Privilege Semantics

When a node binds `profiles: [p1, p2]` (up to 8 ordered deduplicated IDs, leftmost wins), composition is strictly deterministic:

- **Identity**: `Node > p1 > p2 > ... > inventory.default_identity` (statically guaranteed to resolve to a valid existing identity).
- **Proxy**: `ComposeProxyRoute(Node.Proxy, p1.Proxy, p2.Proxy, ...)` (`disabled` suppresses all proxy routes; `jump_disabled` clears jump hops only).
- **Options**: `FoldOptionLayers(Node.Options, p1.Options, p2.Options, ...)`.
- **Execution**: First declared `execution` across `Node > p1 > p2 > ...` feeds the 7-level inheritance chain (`CLI > Playbook step > Playbook settings > Node > Profiles > Global > server`).
- **Privilege + PrivilegePasswordRef (paired atomic selection)**: The first layer declaring `privilege` across `[Node, p1, p2, ...]` supplies both `(privilege, privilege_password_ref)` atomically—password refs are never mixed across layers.
- **Tags**: `Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags`.

### Top-Level Read-Only `adhoc_rules` (Automatic Ad-Hoc Routing)

For OpenSSH-style `Host 10.20.*` plug-and-play routing on uncatalogued hosts, configure read-only `adhoc_rules` at the top level of `~/.xops/config.yaml` (see [Config Schema v2 Reference](../reference/config)):

- Applies **only** to explicit CLI leaf-hop `ad_hoc` targets when `-o HostName` is unset; **all managed nodes and intermediate jump hops are 100% immune, and MCP physically disables `adhoc_rules`**.
- CIDRs match literal IPs only (strict IPv4/IPv6 AF isolation, longest prefix wins); domains match label-boundary suffixes only (zero implicit reverse DNS lookup, longest suffix wins).
- Matching a profile carrying Vault credentials or `privilege_password_ref` enforces `INV-E2`: any `-o HostName`/`-l`/`-p`/`--dns-server` deviation strips credentials, and an ad-hoc profile without `identity` never falls back to `default_identity`.
- Using `xops ssh --remember` on an `adhoc_rules`-matched target preserves `profiles: [<matched>]` automatically to retain inherited auth and proxy behavior.

## 4. Full Declarative CRUD with Optimistic CAS

All write commands accept `--expected-revision <rev>` for optimistic concurrency control (if `config.yaml` changed concurrently or was edited externally, the commit fails closed with `revision_conflict`):

```bash
# Create and update a Host (--alias / --aliases accept comma-separated aliases)
xops hosts create-host --id h-web1 --address 192.0.2.10:22 --aliases web1-ep,web1-vip --tag prod,web --desc "Primary web"
xops hosts update-host --id h-web1 --address 192.0.2.11:22 --expected-revision <rev>

# Create and update an Identity (--auth-kind: agent | password | private_key)
xops hosts create-identity --id id-agent --user deploy --auth-kind agent
xops hosts create-identity --id id-key --user deploy --auth-kind private_key \
  --key-path ~/.ssh/id_ed25519 --cert-path ~/.ssh/id_ed25519-cert.pub
xops hosts create-identity --id id-pass --user app --auth-kind password --password-ref offline/app-login
# Omitting --password-ref creates a lazy interactive password identity (prompts only when connecting)
xops hosts create-identity --id id-pass-prompt --user app --auth-kind password

# Encrypted keys require paired --passphrase-ref and --key-fingerprint (or use 'xops creds enroll-key')
xops hosts update-identity --id id-key --user deploy --auth-kind private_key \
  --key-path ~/.ssh/id_ed25519 --passphrase-ref offline/key-pass --key-fingerprint SHA256:... --gc-old-secrets

# Create and update a Node (--identity is optional when inherited via --profile/--profiles or default_identity)
xops hosts create-node --id web-01 --host h-web1 --profile prod-bastion --profile base-corp \
  --alias prod-web --tag web \
  --dialect posix --interpreter bash --login disabled \
  --privilege auto --priv-password-ref offline/web01-sudo

# Create a 3-entity bundle and verify connectivity before committing via CAS (add-node aliases create-node)
xops hosts add-node --id edge-01 --address 192.0.2.50:22 --user deploy --auth-kind agent --tag edge --verify

# Or remember a verified target directly during ssh / scp / sftp (CLI-only, zero plaintext passwords; omitting --alias allocates location-independent node-<8hex>)
xops ssh --remember --alias edge-02 deploy@192.0.2.51

# Atomically rename a node and cascade-rewrite downstream Node.Proxy, Profile.Proxy (preserving user@ and :port), and OriginAdHoc.ParentNode
xops hosts rename-node bastion gw-01 --keep-alias --cascade-refs=true

# Updating a Host IP/port emits StaleNodeIDWarning by default; pass --sync-node-ids to atomically sync derived NodeIDs and cascade jumps
xops hosts update-host --id 10.0.0.1-10039 --address 10.0.0.2:20022 --sync-node-ids

xops hosts update-node --id web-01 --host h-web1 --identity id-key --profiles prod-bastion,base-corp \
  --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --cascade-refs --gc-old-secrets

# Delete assets (referential integrity checks Nodes, Profiles, DefaultIdentity, and AdHocRules automatically)
xops hosts delete-node web-01 --delete-unused-secrets
xops hosts delete-identity id-key --require-unreferenced
xops hosts delete-host h-web1
```

> **Tip**: For password-based identities or encrypted private keys, prefer the interactive [`xops creds enroll-password`](./credentials) and [`xops creds enroll-key`](./credentials) commands, which atomically prompt for secrets, write to the vault, compute/verify fingerprints, and commit the graph in one saga.

## 5. Offline Config Import & Declarative Idempotent Sync (`xops config import`)

XOps v2 imports and syncs external inventory definitions offline through `ports.FormatImporter` and `ports.FileFormatImporter` (100% zero v1 compatibility code; to upgrade legacy `xops_config.yaml`, use standalone [`xops-migrate`](./migration)), shipping built-in **`openssh`** and **`csv`** importers:

```bash
# List registered formats
xops config formats

# OpenSSH offline recursive import & idempotent sync: expand Include files and preview changes before writing
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --plan
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync

# Sync and two-phase safe prune vanished same-source managed assets (protects Vault-backed and manual entities)
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --prune --plan
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --prune

# Explicit canonical sync scope key and symlink policy (default --symlink-policy is reject)
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync \
  --sync-source corp-ssh-config --symlink-policy follow_operator_source

# Import from stdin or run in dry-run mode (--stdin and --file are mutually exclusive; --follow-includes requires local --file)
cat ./hosts.csv | xops config import --format csv --stdin --dry-run --json
```

### OpenSSH Offline Importer & Sync Rules (`--format openssh`)

- **Offline parsing & recursive `Include`**: Stream mode parses a single payload; passing `--file <path> --follow-includes` in CLI expands `Include` directives offline (with glob, cycle, depth, and size guards plus cross-file diagnostic aggregation; legacy `Canonicalize*`, `Match canonical`, and `Match exec` emit non-fatal diagnostics; `--follow-includes` is CLI local-file only and physically forbidden in MCP).
- **Request-scoped symlink policy (`--symlink-policy`)**: Defaults strictly to `reject` (rejecting symlinks on root and included files); pass `follow_operator_source` only when explicitly trusting operator-managed symlinked sources.
- **Idempotent `--sync` & two-phase `--prune` safety**:
  - Imported assets produce standard `managed` nodes carrying pure metadata `sync_source` (`format`, `source_key`, `external_id`, `origin_file`). Moving a `Host` between included files preserves `source_key` and updates cleanly without duplication; bare-IP remapped `ssh-<8hex>` nodes stay reconciled by `(format, source_key, external_id)` even after renames.
  - `--sync` updates only same-source managed entities and **unconditionally preserves manually maintained `tags`, `aliases`, `profiles`, `execution`, `privilege`, `privilege_password_ref`, `description`, and manually rebound `identity` references**. Manual entities and same-source `Host`/`Identity` records shared by manual nodes report `Conflict` instead of being clobbered.
  - `--prune` (requires `--sync`) runs in two phases: first pruning vanished `Nodes` (checking jump and active-enrollment guards), then pruning orphaned `Hosts`/`Identities` on the post-prune graph (protecting `Profiles` and `default_identity`). **Any entity carrying a Vault `SecretRef` reports `Conflict` (`entity_has_vault_secrets`) and is never silently deleted**; empty sources always fail closed.

### CSV Importer & Sync Rules (`--format csv`)

- Supports **headerless 4-column rows**: `alias,address,port,user` (defaults to `agent` authentication).
- Supports **header-driven CSV** (case-insensitive headers, `#` comments, `;`-delimited multi-value cells):
  - Required columns: `name`/`alias`/`id`/`node`/`node_id`, `host`/`address`/`hostname`, `user`/`username`
  - Optional columns: `port` (default `22`), `key_path`/`key_paths`/`identity_file`, `cert_path`/`cert_paths`/`certificate_file`, `proxy_jump`/`jump`, `aliases`, `tags`, `description`/`desc`
- Also supports `--sync [--prune]` and `--sync-source` (CSV sync defaults to `sync_native_metadata` to keep native `tags`/`aliases`/`description` columns updated).
- **Zero-Plaintext Enforcement**: Any header containing `password`, `passwd`, `pass`, `passphrase`, `secret`, `token`, `private_key`, `key_content`, `totp_secret`, `sudo_password`, or `privilege_password` fails closed immediately.

```csv
name,address,port,user,key_path,proxy_jump,tags,description
bastion,bastion.example.com,22,deploy,~/.ssh/id_ed25519,,infra,Jump bastion
web-01,192.0.2.10,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 1
web-02,192.0.2.11,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 2
```

## 6. Native 4-Slot 52-Option OpenSSH Precedence

Across `ssh`, `exec`, `scp`, `sftp`, `tunnel`, `mux`, and `hosts resolve`, XOps v2 solves all **52 OpenSSH options** through a single pure monoid solver across 4 native slots (FirstWins semantics, including 4-state `ForwardAgent`; see [Config Schema v2 Reference](../reference/config) for the full option list and semantics):

```text
Slot 1: CLI flags (-p/--port, -l/--user, -i/--identity/--identity-file, -J/--jump/--proxy-jump, -o/--option, -c/--cipher, -4/--ipv4, -6/--ipv6, -S/--control-path/--socket, -M, -A, -a, -g, -n, -e, -s, -W)
   > Slot 2: Managed node options (inventory.nodes.<id>.options; always empty for ad_hoc)
      > Slot 3: Profile options (Fold(Node.Profiles.Options) for managed; MatchedRule.Profile.Options for CLI leaf-hop ad_hoc; always empty in MCP)
         > Slot 4: XOps global options (top-level options in config.yaml)
            > Built-in secure defaults (ControlMaster=no, StrictHostKeyChecking=ask, ForwardAgent=no, PermitLocalCommand=no)
```

- Short hostname expansion and split-horizon DNS are configured once in top-level **`dns:`** (`servers`, `routes`, `search_domains`) or via `--dns-server` / `XOPS_DNS_SERVERS` instead of OpenSSH `Canonicalize*` two-pass rewrites.
- XOps v2 does not read `~/.ssh/config` at runtime (`-F`/`--ssh-config` has been removed); keep external `~/.ssh/config` inventories in sync using the offline `xops config import --format openssh --file ~/.ssh/config --follow-includes --sync` workflow above.
