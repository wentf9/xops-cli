# Hosts, Inventory, and Imports

XOps v2 models SSH infrastructure as an immutable, strongly-typed 3-entity graph (**Host / Identity / Node**) persisted in `~/.xops/config.yaml` (`version: 2`) with optimistic CAS (`--expected-revision`), sidecar locking (`config.yaml.lock`), and Tarjan jump-DAG cycle validation.

## 1. Three-Entity Inventory Graph

| Entity | Responsibility | Key Fields |
| --- | --- | --- |
| **Host** | Network endpoint and tags | `address`, `port` (default `22`), `aliases` (multi-alias list), `tags`, `description` |
| **Identity** | Login user and closed-sum authentication method | `user`, `auth` (`agent` / `password` (optional `password_ref`; omitted prompts lazily on connect) / `private_key` / `keyboard_interactive` / `composite`), `tags`, `description` |
| **Node** | Connection target binding one Host and one Identity | `host`, `identity`, `aliases`, `tags`, `proxy` (`jump` / `command` / `disabled`), `execution`, `privilege` (`method`/`non_interactive`/`prompt_pattern`), `options`, `privilege_password_ref`, `origin` |

Decoupling these entities allows one server address (Host) to serve multiple accounts (such as `deploy` and `audit`) with isolated credentials, privilege settings, and OpenSSH option layers.

### Node Origins (`NodeOrigin`)

XOps v2 distinguishes 4 node origins to govern how Tier-4 OpenSSH config options are folded:

1. `managed`: Native XOps-managed nodes persisted in `config.yaml`.
2. `openssh_virtual`: Read-only virtual hosts resolved directly from `~/.ssh/config` at runtime.
3. `openssh_derived`: Persistent nodes imported via `xops config import --format openssh`.
4. `ad_hoc`: Ephemeral CLI `[user@]host[:port]` destinations that do not match any saved managed node or `~/.ssh/config` virtual host.

> **Unified 4-Tier Target & DNS Resolution Layer**: All target and domain lookups converge under strict precedence: **`Local Managed Inventory (Managed) > OpenSSH Config (OpenSSH, including literal/wildcard/Match/conditional Include) > Custom DNS (UDP/TCP/DoT/DoH and split-horizon routes) > System DNS`**. Beyond node IDs and aliases, connecting via `user@host:port` (including `-l`/`-p`, canonical IPv6/DNS forms, or `Host` IDs/aliases) automatically resolves to a uniquely matching saved managed node by exact `(host, port)` and user. Mismatched ports or users never reuse credentials (`INV-E2`), and multiple matches fail closed listing all candidate node IDs. Batch selectors (`exec`, `scp`, `playbook`, `hosts probe`, MCP) evaluate `Node.Tags ∪ Host.Tags` with zero-DNS `--exclude-nodes`/`--exclude-tags` always taking highest priority, and CRUD commands (`get`, `update-host`, `update-node`, `rename-node`, `delete-node`, `delete-host`, `add-node --host`) uniformly accept aliases.

## 2. Inspect, Resolve, and Validate

The primary command is `xops hosts` (aliases: `host`, `inventory`):

```bash
# List nodes (default), hosts, identities, or the full graph snapshot
xops hosts list
xops hosts list --tag web
xops hosts list --kind hosts
xops hosts list --kind identities
xops hosts list --kind all --json

# Inspect an individual entity and current CAS revision
xops hosts get web-01
xops hosts get --kind host h-web1 --json
xops hosts get --kind identity id-deploy

# Resolve effective connection plan & 4-tier trace (DNS resolution & read-only address probe enabled by default; pass --no-dns for offline mode or --dns-server to override DNS)
xops hosts resolve web-01
xops hosts resolve --no-dns web-01
xops hosts resolve --dns-server tls://1.1.1.1:853#cloudflare-dns.com web-short
xops hosts resolve -J bastion -p 2222 deploy@192.0.2.10 --json

# Actively probe remote shell/interpreter and optional privilege method (read-only by default; --save CAS-updates managed nodes)
xops hosts probe web-01
xops hosts probe --tags web --exclude-nodes web-maint-01 --privilege --save --concurrency 5 --json

# Run Tarjan strongly-connected-components DAG validation across all jump routes
xops hosts validate-dag

# Find all asset locations referencing a secret or vault store
xops hosts check-secret-refs --ref offline/web-pass
xops hosts check-secret-refs --store offline
```

## 3. Declarative CRUD with Optimistic CAS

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

# Create and update a Node (--jump / --proxy-command, --dialect / --interpreter / --login, --privilege*, --priv-password-ref)
xops hosts create-node --id web-01 --host h-web1 --identity id-key \
  --alias prod-web --tag prod,web --jump bastion \
  --dialect posix --interpreter bash --login disabled \
  --privilege auto --priv-password-ref offline/web01-sudo

# Create a 3-entity bundle and verify connectivity before committing via CAS (add-node aliases create-node)
xops hosts add-node --id edge-01 --address 192.0.2.50:22 --user deploy --auth-kind agent --tag edge --verify

# Or remember a verified target directly during ssh / scp / sftp (CLI-only, zero plaintext passwords; omitting --alias allocates location-independent node-<8hex>)
xops ssh --remember --alias edge-02 deploy@192.0.2.51

# Atomically rename a node and cascade-rewrite downstream ProxyJump (preserving user@ and :port) and OriginAdHoc.ParentNode
xops hosts rename-node bastion gw-01 --keep-alias --cascade-refs=true

# Updating a Host IP/port emits StaleNodeIDWarning by default; pass --sync-node-ids to atomically sync derived NodeIDs and cascade jumps
xops hosts update-host --id 10.0.0.1-10039 --address 10.0.0.2:20022 --sync-node-ids

xops hosts update-node --id web-01 --host h-web1 --identity id-key \
  --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --cascade-refs --gc-old-secrets

# Delete assets (referential integrity is enforced automatically)
xops hosts delete-node web-01 --delete-unused-secrets
xops hosts delete-identity id-key --require-unreferenced
xops hosts delete-host h-web1
```

> **Tip**: For password-based identities or encrypted private keys, prefer the interactive [`xops creds enroll-password`](./credentials) and [`xops creds enroll-key`](./credentials) commands, which atomically prompt for secrets, write to the vault, compute/verify fingerprints, and commit the graph in one saga.

## 4. Unified Config Import (`xops config import`)

XOps v2 imports external inventory definitions through `ports.FormatImporter` (100% zero v1 compatibility code; to upgrade legacy `xops_config.yaml`, use standalone [`xops-migrate`](./migration)), shipping built-in **`openssh`** and **`csv`** importers:

```bash
# List registered formats
xops config formats

# OpenSSH import: preview plan and warnings before writing
xops config import --format openssh --file ~/.ssh/config --plan
xops config import --format openssh --file ~/.ssh/config

# Import from stdin or run in dry-run mode
cat ./hosts.csv | xops config import --format csv --stdin --dry-run --json
```

### OpenSSH Importer (`--format openssh`)

- Pure in-memory stream parsing with zero remote SSH connections and zero disk traversal for `Include` directives (any `Include` emits a structured `ImportWarning`).
- Produces `openssh_derived` nodes preserving `ProxyJump` / `ProxyCommand` and OpenSSH `options` layers; wildcard patterns or non-literal key templates produce warnings instead of silent drops.

### CSV Importer (`--format csv`)

- Supports **headerless 4-column rows**: `alias,address,port,user` (defaults to `agent` authentication).
- Supports **header-driven CSV** (case-insensitive headers, `#` comments, `;`-delimited multi-value cells):
  - Required columns: `name`/`alias`/`id`/`node`/`node_id`, `host`/`address`/`hostname`, `user`/`username`
  - Optional columns: `port` (default `22`), `key_path`/`key_paths`/`identity_file`, `cert_path`/`cert_paths`/`certificate_file`, `proxy_jump`/`jump`, `aliases`, `tags`, `description`/`desc`
- **Zero-Plaintext Enforcement**: Any header containing `password`, `passwd`, `pass`, `passphrase`, `secret`, `token`, `private_key`, `key_content`, `totp_secret`, `sudo_password`, or `privilege_password` fails closed immediately.

```csv
name,address,port,user,key_path,proxy_jump,tags,description
bastion,bastion.example.com,22,deploy,~/.ssh/id_ed25519,,infra,Jump bastion
web-01,192.0.2.10,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 1
web-02,192.0.2.11,22,deploy,~/.ssh/id_ed25519,bastion,prod;web,Web server 2
```

## 5. 4-Layer OpenSSH Option Precedence

Across `ssh`, `exec`, `scp`, `sftp`, `tunnel`, `mux`, and `hosts resolve`, XOps v2 solves all **57 OpenSSH options** through a single pure monoid solver (FirstWins semantics, including the 5 `Canonicalize*` directives and 4-state `ForwardAgent`; see [Config Schema v2 Reference](../reference/config) for the full option list and semantics):

```text
Tier-1: CLI flags (-p / -l / -i / -J / -o / -M / -S / -A / -a / -g / -n / -c / -4 / -6 / -e / -s / -W)
   > Tier-2: Managed node options (inventory.nodes.<id>.options)
      > Tier-3: XOps global options (top-level options in config.yaml)
         > Tier-4: OpenSSH config (~/.ssh/config or -F <file>)
            > Built-in secure defaults (ControlMaster=no, StrictHostKeyChecking=ask, ForwardAgent=no, PermitLocalCommand=no)
```

### Three-State Origin Tier-4 Filtering (INV-D2)

- **`openssh_virtual`, `openssh_derived`, and explicit CLI `ad_hoc`**: Inherit the full Tier-4 (`~/.ssh/config`) option layer. When DNS resolution is enabled (`xops ssh` or `xops hosts resolve`), two-pass `CanonicalizeHostname` and `Match canonical`/`!canonical` execute and freeze the canonical endpoint into `SealedConnectionPlan` to prevent approval drift.
- **`managed` and MCP `ad_hoc`**: Under `INV-D2`, inherit only **multiplexing and transport options** from Tier-4 (`OptionClassMux ∪ OptionClassTransport`: `ControlMaster`/`ControlPath`/`ControlPersist`, timeouts, keepalives, crypto algorithms). Managed nodes resolve hostnames at dial time via the unified DNS layer (`Custom DNS -> System DNS`, including `dns.search_domains`), and run two-pass `CanonicalizeHostname` only when explicitly enabled on Tier-2 (`node.options.canonicalize_hostname`; Tier-3/Tier-4 clamped). MCP physically blocks outbound DNS canonicalization and implicit upgrading of bare hosts to `openssh_virtual`.
- Pass `-F none` (or `--ssh-config none`) to disable Tier-4 OpenSSH config loading entirely.
