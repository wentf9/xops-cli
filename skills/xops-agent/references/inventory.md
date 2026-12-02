# Inventory, Imports, and Vault (XOps v2)

XOps v2 models inventory as a 3-entity graph (**Host**, **Identity**, **Node**) stored in strict `version: 2` YAML at `~/.xops/config.yaml` (override root directory with `XOPS_HOME`).

## Inspect, Resolve, and Diagnose

```bash
xops hosts list --json
xops hosts list --tag web --json
xops hosts list --kind hosts --json        # nodes (default) | hosts | identities | all
xops hosts get web-01 --json               # --kind node (default) | host | identity
xops hosts resolve web-01 --json               # resolves 4-layer 57-option OpenSSH policy + hop count + PlanDigest
xops hosts resolve --resolve-dns web-short --json # enables two-pass DNS CanonicalizeHostname resolution
xops hosts probe web-01 --json                 # active shell/interpreter probe (read-only by default; --privilege, --save)
xops hosts probe --tags web --exclude-nodes web-maint-01 --privilege --save --concurrency 5 --json
xops hosts validate-dag --json             # Tarjan jump-DAG cycle check
xops hosts check-secret-refs --store offline --json
xops doctor --json                         # combined strictly read-only inventory + vault health check
xops doctor --check-vault --check-keys --json
xops doctor --fix --dry-run --json         # preview 4-class safe whitelist repairs (zero writes)
xops doctor --fix --yes --class permissions,audit_reconcile,vault_prune,key_fingerprint --json
```

All `hosts` queries support aliases `host` and `inventory`, plus `--lang <en|zh>` (before or after the subcommand, before `--`). Listing and resolving do not open remote SSH connections (`hosts probe` connects to probe remote shells and only writes back when `--save` is passed). Diagnostic fields in `xops doctor --json` (`inventory.findings[].message`, `vault.findings[].message`, `vault_note`), `xops creds doctor --json` (top-level `findings[].message`), and `xops config import --json` (`report.warnings[].message`) always remain canonical English regardless of `--lang` or `XOPS_LANG`.

- **Default read-only `doctor` vs `--fix`**: Without `--fix`, `xops doctor` never writes to disk. `--fix` requires `--dry-run` or `--yes` and is strictly bounded to 4 deterministic safe whitelist classes (`permissions`, `audit_reconcile`, `vault_prune`, `key_fingerprint`).
- **Legacy coexistence finding**: `xops doctor` probes for legacy `xops_config.yaml` via read-only filename `Lstat` and reports `legacy_config_detected` until the old file is archived or removed.

## Declarative CAS CRUD (`xops hosts`)

Always pass `--expected-revision <rev>` from a prior `list`/`get` when avoiding concurrent overwrite races (`revision_conflict` on mismatch):

```bash
# Host (--alias / --aliases accept comma-separated multi-alias lists -> Host.aliases)
xops hosts create-host --id h-web1 --address 192.0.2.10:22 --aliases web1-ep,web1-vip --tag prod,web --json
xops hosts update-host --id h-web1 --address 192.0.2.11:22 [--sync-node-ids] --expected-revision <rev> --json
xops hosts delete-host h-web1 --expected-revision <rev> --json

# Identity (--auth-kind: agent | password | private_key)
xops hosts create-identity --id id-agent --user deploy --auth-kind agent --json
xops hosts create-identity --id id-key --user deploy --auth-kind private_key \
  --key-path ~/.ssh/id_ed25519 --cert-path ~/.ssh/id_ed25519-cert.pub --json
xops hosts create-identity --id id-pass --user app --auth-kind password --password-ref offline/app-pass --json
# Omitting --password-ref creates a lazy interactive password identity (prompts on connect)
xops hosts create-identity --id id-pass-prompt --user app --auth-kind password --json
xops hosts update-identity --id id-key --user deploy --auth-kind private_key \
  --key-path ~/.ssh/id_ed25519 --passphrase-ref offline/kp --key-fingerprint SHA256:... --gc-old-secrets --json
xops hosts delete-identity id-key --delete-unused-secrets --require-unreferenced --json

# Node (supports Node.execution incl. fish/csh/tcsh, persisted Node.privilege, inline 3-entity bundle & --verify)
xops hosts create-node --id web-01 --host h-web1 --identity id-key \
  --alias prod-web --tag prod,web --jump bastion \
  --dialect posix --interpreter bash --login disabled \
  --privilege auto --priv-password-ref offline/web01-sudo --json
xops hosts add-node --id edge-01 --address 192.0.2.50:22 --user deploy --auth-kind agent --verify --json
xops hosts update-node --id web-01 [--new-id web-02 | --sync-id] [--keep-alias] [--cascade-refs] --host h-web1 --identity id-key \
  --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --gc-old-secrets --json
xops hosts rename-node bastion gw-01 [--keep-alias] [--cascade-refs=true|false] [--strict-policy-drift] --expected-revision <rev> --json
xops hosts delete-node web-01 --delete-unused-secrets --json
```

- **Identifier & Schema SSOT (`INV-ID1` / `INV-E2`)**: Bare IP literals (`10.0.0.1`, `::1`, `127.1`) are forbidden as `HostID`/`IdentityID`/`NodeID`/`Alias`; `nodes.<id>.options` forbids redundant `hostname`/`port`/`user`/`proxy` (configure `host`, `identity`, `node.proxy`). CLI `--remember` without `--alias` allocates location-independent `node-<8hex>`. Under `strict_agent` (MCP), `rename_node` and `sync_derived_node_ids` fail closed (`ErrScopeEscalated`) if renaming weakens `policy.guardrail.node_overrides` protection; CLI reports `policy_drift_warnings`. `hosts get`, `hosts probe`, `exec`, `playbook`, and batch `scp` all resolve `Node.Aliases` consistently.
- CLI-only `--remember [--alias <name>]` on `ssh`/`scp`/`sftp` saves a verified ad-hoc/OpenSSH target as a managed node after auth succeeds (zero plaintext password, refuses overwriting existing nodes, physically unavailable in MCP).

- `Node.privilege` flags: `--privilege <none|sudo|su|doas|auto>`, `--privilege-non-interactive`, and `--privilege-prompt-pattern <re2>` (RE2 `<= 256B`, allowed **only** for `su`/`doas`; rejected on `sudo`/`none`/`auto`).
- Encrypted private keys require **paired** `--passphrase-ref` and `--key-fingerprint` (INV-F1). Prefer `xops creds enroll-key` so XOps verifies decryption and computes the fingerprint automatically.
- Deletions enforce referential integrity and fail closed with `still_referenced` (including `reference_conflict` details in JSON) if another entity still depends on the target.

## Unified Config Import (`xops config import`)

XOps v2 supports `openssh` and `csv` importers (zero v1 config reading):

```bash
xops config formats --json

# Preview conflicts, DAG validity, and warnings without writing
xops config import --format openssh --file ~/.ssh/config --plan --json
xops config import --format openssh --file ~/.ssh/config --json

# Dry-run or apply CSV import (headerless: alias,address,port,user; or header-driven)
xops config import --format csv --file ./hosts.csv --dry-run --json
cat ./hosts.csv | xops config import --format csv --stdin --json
```

- **OpenSSH**: Pure in-memory parse; does not open remote connections or follow `Include` files on disk (emits structured `ImportWarning`s); produces `openssh_derived` nodes.
- **CSV**: Allowed headers: `name`/`alias`/`id`/`node`/`node_id`, `host`/`address`/`hostname`, `port`, `user`/`username`, `key_path`/`key_paths`/`identity_file`, `cert_path`/`cert_paths`/`certificate_file`, `proxy_jump`/`jump`, `aliases`, `tags`, `description`/`desc` (`;` separates multi-value cells). **Any plaintext secret column** (`password`, `passwd`, `pass`, `passphrase`, `secret`, `token`, `private_key`, `key_content`, `totp_secret`, `sudo_password`, `privilege_password`) fails closed immediately.

## Four-Layer OpenSSH Option Precedence (57 Options)

`Tier-1 (CLI flags)` > `Tier-2 (Node options)` > `Tier-3 (config.yaml top-level options)` > `Tier-4 (~/.ssh/config or -F <file>)` > built-in defaults, folding all **57 supported OpenSSH options** (including the 5 `Canonicalize*` directives and 4-state `ForwardAgent`).
- **Managed node matching**: Target resolution checks node ID / alias first, then falls back to exact `(CanonicalHost, Port)` (`INV-E2`) or `Host` ID/alias plus optional user (`user@` / `-l` / `-p`). A unique match resolves as the saved managed node (reusing its Vault auth, `ProxyJump`, options, privilege, and tags); multiple matches fail closed with `invalid_params` (`ErrAmbiguousTarget`) listing all candidate node IDs; mismatched user or port falls back to `openssh_virtual`/`ad_hoc` without leaking credentials.
- **3-state `INV-D2` filtering**: `openssh_virtual`, `openssh_derived`, and explicit CLI `ad_hoc` (`AllowFullAdHocTier4=true`) inherit full Tier-4 options (with two-pass DNS `CanonicalizeHostname` when DNS resolution is enabled, such as `xops ssh` or `xops hosts resolve --resolve-dns`). `managed` nodes and MCP `ad_hoc` (`AllowFullAdHocTier4=false`, `AllowDNSResolve=false`, blocking bare-host upgrade to `openssh_virtual`) inherit only transport & mux options from Tier-4. Pass `-F none` to disable Tier-4.

## Vault Lifecycle & Zero-Plaintext Rules (`xops creds` / `xops vault`)

Supported `vault.stores.<name>.kind` backends: `offline_aead` (XChaCha20-Poly1305 AEAD; supports `path`, `unlock: passphrase` [Argon2id] and headless `unlock: key_file` [HKDF-SHA-256 + 32B `0600`/Owner-Only `key_file`], plus `unlock_idle_ttl`, `prompt_timeout`, `unlock_timeout`, `read_only`, and exclusive `non_interactive`), `os_keychain` (`read_only` only), `external_helper` (`command`, `args`, `timeout`, `read_only`), and `none` (no extra fields).

```bash
xops creds status [--store <name>] --json  # includes multi-store store_statuses & unlock_mode
xops creds inspect [--store <name>] --json # read-only metadata, KDF params, DEK generation & leftover counts
xops creds doctor --json                   # add --skip-probe to inspect metadata without probing secrets
xops creds refs offline/web-pass --json
xops creds delete offline/unused --json
xops creds gc offline/cand1 offline/cand2 --json
xops creds clone --store offline --dest ./vault-backup [--overwrite] --json
xops creds restore --store offline --src ./vault-backup [--force] --json
xops creds prune --store offline [--dry-run] --json
```

Lifecycle, enrollment, and offline vault maintenance commands (`init`/`unlock`/`lock`/`rewrap`/`reencrypt` support `--store <name>`; `key_file` stores initialize/unlock headlessly, whereas `passphrase` and interactive enrollment commands require an interactive TTY; production Argon2id unlock runs in an isolated `--kdf-helper` child process):

```bash
xops creds init [--store <name>]
xops creds unlock [--store <name>]
xops creds lock [--store <name>]
xops creds rewrap [--store <name>] [--mode passphrase|key_file] [--key-file <path>] [--kdf-time N --kdf-memory KiB --kdf-threads N]
xops creds reencrypt [--store <name>] [--dry-run] [--expected-generation N]
xops creds enroll-password --id id-app --user app --store offline
xops creds enroll-key --id id-key --user deploy --key-path ~/.ssh/id_ed25519 --store offline
xops creds enroll-totp id-app --store offline [--issuer <s> --account <s> --algorithm SHA1|SHA256|SHA512 --digits 6 --period 30]
xops creds enroll-challenge id-app --rule-kind secret_ref|command|login_password|totp --pattern <regex> [--secret-ref <s/i>] [--command <path>]
xops creds set-node-privilege --node web-01 --store offline
xops creds rotate offline/old-item --store offline
```

- **Process-scoped offline unlock**: `offline_aead` keeps the unwrapped DEK only in process memory (until `unlock_idle_ttl`, `lock`, or process exit). Unattended batch jobs and read-only MCP servers can use **`offline_aead` (`unlock: key_file`, with `key_file` outside MCP sandboxes; MCP injects a `5m` default `unlock_idle_ttl` and forces `read_only: true`)**, `os_keychain`, `external_helper`, or `ssh-agent`.
- **Uncertain durability rule**: If `enroll-*`, `set-node-privilege`, or `rotate` returns `"uncertain_durability": true` (`do_not_retry: true`), **do not retry and do not delete credentials**; inspect disk state with `xops creds doctor --json` and `xops hosts list --json` first.

## Standalone v1 Migration (`xops-migrate`, Read-Only First)

XOps ships a separate binary `xops-migrate` for upgrading legacy Schema v2 (`schema_version: 2`, `xops_config.yaml`) assets and playbooks without modifying legacy files:

```bash
# 1. Read-only migration plan (zero writes; reports blocking & lossy findings)
xops-migrate plan --json
xops-migrate plan --source ~/.xops/xops_config.yaml --target-dir ~/.xops --json

# 2. Preview legacy playbook conversion to v2 YAML on stdout (summary on stderr)
xops-migrate playbook --config ~/.xops/xops_config.yaml ./legacy-deploy.yaml

# 3. Apply ONLY after explicit human confirmation of findings & target flags
#    (--rehome-legacy-stores <store> and --keep-helpers-as-v2 are composable for pass+helper configs)
xops-migrate apply --non-interactive --yes --json

# 4. Post-migration verification (default --scope all covers inventory + all configured vault stores)
xops doctor --check-vault --json
```

- **Agent guardrail**: Never auto-pass `--allow-lossy`, `--overwrite`, or `--yes` before showing `xops-migrate plan --json` findings to the human operator and receiving explicit approval. Prefer migrating into a fresh `--target-dir` (or backing up existing v2 state) over `--overwrite`: while `--overwrite` stashes existing `config.yaml`, `known_hosts`, and isolated offline `vault/` + `vault.key` for failure rollback, OS keychain writes, in-place vaults sharing `--target-dir`, and hard process crashes cannot be rolled back automatically. Legacy Schema v1 (`secret.key`/`xops_passwords.json`) is rejected fail-closed (`legacy_schema_v1_unsupported`). With ADR-019 (57/57 OpenSSH options), all 5 `canonicalize_*` options and custom-path `ForwardAgent` migrate losslessly, leaving **6 residual incompatibility classes** handled via TTY wizard or explicit flags.

## MCP Equivalent (`nodes` tool)

In MCP mode, use `nodes` with `action`: `list_hosts`, `get_host`, `create_host`, `update_host`, `delete_host`, `list_identities`, `get_identity`, `create_identity`, `update_identity`, `delete_identity`, `list_nodes`, `get_node`, `create_node`, `update_node`, `delete_node`, `resolve`, `validate_dag`, `doctor`, `list_import_formats`, `plan_import`, `apply_import` (import uses inline `content` or `bundle`, never host file paths). Tool descriptions, schemas, and responses remain invariant canonical English regardless of `--lang` or `XOPS_LANG`.
