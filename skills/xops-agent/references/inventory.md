# Inventory, Profiles, Offline Sync, and Vault (XOps v2)

XOps v2 models inventory as an immutable strongly-typed graph (**Host**, **Identity**, **Profile**, **Node**, plus optional `inventory.default_identity`) stored in strict `version: 2` YAML at `~/.xops/config.yaml` (override root directory with `XOPS_HOME`), alongside top-level unified `dns:` and read-only CLI-only `adhoc_rules`.

## Inspect, Resolve, and Diagnose

```bash
xops hosts list --json
xops hosts list --tag web --json
xops hosts list --kind profiles --json          # nodes (default) | hosts | identities | profiles | all
xops hosts get web-01 --json                    # --kind node (default) | host | identity | profile
xops hosts get --kind profile prod-bastion --json
xops hosts resolve web-01 --json                # 3-tier resolution + 4-slot 52-option OpenSSH policy + hop count + PlanDigest
xops hosts resolve --no-dns web-01 --json       # offline config-only resolution
xops hosts resolve --dns-server tls://1.1.1.1:853#cloudflare-dns.com web-short --json
xops hosts probe web-01 --json                  # active shell/interpreter probe (read-only by default; --privilege, --save preserves paired Profile privilege)
xops hosts probe --tags web --exclude-nodes web-maint-01 --privilege --save --concurrency 5 --json
xops hosts validate-dag --json                  # Tarjan jump-DAG cycle check (including standalone Profile.Proxy)
xops hosts check-secret-refs --store offline --json # checks all 6 secret ref locations incl. Profile.PrivilegePasswordRef
xops doctor --json                              # combined strictly read-only inventory + vault health check
xops doctor --check-vault --check-keys --json
xops doctor --fix --dry-run --json              # preview 4-class safe whitelist repairs (zero writes)
xops doctor --fix --yes --class permissions,audit_reconcile,vault_prune,key_fingerprint --json
```

All `hosts` queries support aliases `host` and `inventory`, `--` option termination, standalone `-h`, and `--lang <en|zh>` (before or after the subcommand, before `--`). `hosts resolve` and `hosts probe` accept all 8 OpenSSH short/long flags (`-p`/`--port`, `-l`/`--user`, `-i`/`--identity`/`--identity-file`, `-J`/`--jump`/`--proxy-jump`, `-c`/`--cipher`, `-4`/`--ipv4`, `-6`/`--ipv6`, `-o`/`--option`). Listing and resolving do not open remote SSH connections (`hosts probe` connects to probe remote shells and only writes back when `--save` is passed). Diagnostic fields in `xops doctor --json` (`inventory.findings[].message`, `vault.findings[].message`, `vault_note`), `xops creds doctor --json` (top-level `findings[].message`), and `xops config import --json` (`report.warnings[].message`) always remain canonical English regardless of `--lang` or `XOPS_LANG`.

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

# Reusable Profiles (non-nested, acyclic; max 8 ordered deduplicated profiles per node, leftmost wins) & Default Identity
xops hosts set-default-identity id-agent --expected-revision <rev> --json
xops hosts set-default-identity --clear --expected-revision <rev> --json
xops hosts profiles list [--tag <tag>] --json
xops hosts profiles get prod-bastion --json
xops hosts profiles add --id prod-bastion --identity id-agent --jump bastion \
  --dialect posix --interpreter bash --login disabled \
  --privilege sudo --priv-password-ref offline/prod-sudo --tag prod --json
xops hosts profiles update --id prod-bastion --tag prod,managed --gc-old-secrets --json
xops hosts profiles delete prod-bastion --delete-unused-secrets --require-unreferenced --json

# Low-friction quick-add (inherits identity from --profile or default_identity when omitted; optional --verify)
xops hosts quick-add --id web-01 --profile prod-bastion --tag web 192.0.2.10 --json
xops hosts quick-add --profile prod-bastion --verify deploy@192.0.2.11:2222 --json

# Node (--identity is optional when inherited from --profile/--profiles or default_identity; supports inline 3-entity bundle & --verify)
xops hosts create-node --id web-01 --host h-web1 --profile prod-bastion --profile base-corp \
  --alias prod-web --tag web \
  --dialect posix --interpreter bash --login disabled \
  --privilege auto --priv-password-ref offline/web01-sudo --json
xops hosts add-node --id edge-01 --address 192.0.2.50:22 --user deploy --auth-kind agent --verify --json
xops hosts update-node --id web-01 [--new-id web-02 | --sync-id] [--keep-alias] [--cascade-refs] --host h-web1 [--identity id-key] [--profiles prod-bastion,base-corp] \
  --privilege su --privilege-prompt-pattern '(?i)password[:：]?' --gc-old-secrets --json
xops hosts rename-node bastion gw-01 [--keep-alias] [--cascade-refs=true|false] [--strict-policy-drift] --expected-revision <rev> --json
xops hosts delete-node web-01 --delete-unused-secrets --json
```

- **Identifier, Profile & Schema SSOT (`INV-ID1` / `INV-E2` / `R-M1`)**: Bare IP literals (`10.0.0.1`, `::1`, `127.1`) are forbidden as `HostID`/`IdentityID`/`ProfileID`/`NodeID`/`Alias`; both `nodes.<id>.options` and `profiles.<id>.options` forbid redundant `hostname`/`port`/`user`/`proxy` (leaving 47 options valid at node/profile scope). `(Privilege, PrivilegePasswordRef)` is selected atomically as a pair from the first layer declaring `privilege` across `[Node, Profiles[0..k-1]]`, and `hosts probe --privilege --save` fails closed instead of silently severing an inherited profile password ref. `rename-node` cascades both `Node.Proxy` and `Profile.Proxy`; under `strict_agent` (MCP), `rename_node` and `sync_derived_node_ids` fail closed (`ErrScopeEscalated`) if renaming weakens `policy.guardrail.node_overrides`. `hosts get`, `hosts probe`, `exec`, `playbook`, and batch `scp` all resolve `Node.Aliases` and `Node.Tags ∪ Union(Profiles[i].Tags) ∪ Host.Tags` consistently.
- CLI-only `--remember [--alias <name>]` on `ssh`/`scp`/`sftp` saves a verified ad-hoc target as a managed node after auth succeeds (when matched via `adhoc_rules`, preserves `profiles: [<matched>]` without implicitly falling back to `default_identity`; zero plaintext password, refuses overwriting existing nodes, physically unavailable in MCP).

- `Node.privilege` flags: `--privilege <none|sudo|su|doas|auto>`, `--privilege-non-interactive`, and `--privilege-prompt-pattern <re2>` (RE2 `<= 256B`, allowed **only** for `su`/`doas`; rejected on `sudo`/`none`/`auto`).
- Encrypted private keys require **paired** `--passphrase-ref` and `--key-fingerprint` (INV-F1). Prefer `xops creds enroll-key` so XOps verifies decryption and computes the fingerprint automatically.
- Deletions enforce referential integrity and fail closed with `still_referenced` (including `reference_conflict` details in JSON) if another entity still depends on the target.

## Offline Config Import & Idempotent Sync (`xops config import`)

XOps v2 supports `openssh` and `csv` importers via `FormatImporter` / `FileFormatImporter` (zero v1 config reading):

```bash
xops config formats --json

# Offline OpenSSH recursive import & idempotent sync (--follow-includes requires local --file, CLI only)
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --plan --json
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --json

# Sync + two-phase safe prune vanished same-source managed assets (protects Vault-backed entities; empty source fails closed)
xops config import --format openssh --file ~/.ssh/config --follow-includes --sync --prune --sync-source corp-ssh --symlink-policy reject --plan --json

# Dry-run or apply CSV import (--stdin is mutually exclusive with --file; supports --sync [--prune])
xops config import --format csv --file ./hosts.csv --dry-run --json
cat ./hosts.csv | xops config import --format csv --stdin --json
```

- **OpenSSH**: Offline parse (no remote connections); `--follow-includes` expands `Include` files recursively on local `--file` with cross-file diagnostic aggregation (legacy `Canonicalize*`, `Match canonical`, `Match exec` emit non-fatal warnings). Produces standard `managed` nodes stamped with read-only `sync_source` (`format`, `source_key`, `external_id`, `origin_file`). `--symlink-policy` defaults strictly to `reject` (pass `follow_operator_source` only for explicitly trusted symlinked sources). `--sync` preserves manual `tags`/`aliases`/`profiles`/`execution`/`privilege`/`description` and manually rebound `identity`; `--prune` runs two-phase pruning and marks any entity carrying a Vault `SecretRef` as `Conflict` (`entity_has_vault_secrets`).
- **CSV**: Allowed headers: `name`/`alias`/`id`/`node`/`node_id`, `host`/`address`/`hostname`, `port`, `user`/`username`, `key_path`/`key_paths`/`identity_file`, `cert_path`/`cert_paths`/`certificate_file`, `proxy_jump`/`jump`, `aliases`, `tags`, `description`/`desc` (`;` separates multi-value cells). **Any plaintext secret column** (`password`, `passwd`, `pass`, `passphrase`, `secret`, `token`, `private_key`, `key_content`, `totp_secret`, `sudo_password`, `privilege_password`) fails closed immediately.

## Native 4-Slot 52-Option Precedence & 3-Tier Resolution

`Slot 1 (CLI flags)` > `Slot 2 (Node options)` > `Slot 3 (Fold(Node.Profiles.Options), or MatchedAdHocRule.Profile.Options on CLI leaf-hop ad_hoc)` > `Slot 4 (config.yaml top-level options)` > built-in defaults, folding all **52 supported OpenSSH options** (including 4-state `ForwardAgent`; runtime `~/.ssh/config`, `-F`/`--ssh-config`, `openssh_virtual`/`openssh_derived`, and the 5 `Canonicalize*` directives have been removed in favor of `profiles`, `adhoc_rules`, and top-level `dns:`).
- **3-tier target resolution**: **`Managed > CLI Leaf-Hop AdHocRule > Unified DNS (Custom DNS -> System DNS)`**. Target resolution checks node ID / alias first, then falls back to exact `(CanonicalHost, Port)` (`INV-E2`) or `Host` ID/alias plus optional user (`user@` / `-l` / `-p`). A unique match resolves as the saved managed node (reusing its effective `Identity`, `Profiles`, `ProxyJump`, options, privilege, and tags); multiple matches fail closed with `invalid_params` (`ErrAmbiguousTarget`); mismatched user or port falls back to `ad_hoc` without leaking credentials.
- **`adhoc_rules` & `INV-E2` safety**: Top-level read-only `adhoc_rules` match literal IPs (CIDR, strict AF isolation) or domain suffixes (label boundary, zero reverse DNS) **only** for explicit CLI leaf-hop `ad_hoc` targets when `-o HostName` is unset. Any `-o HostName`/`-l`/`-p`/`--dns-server` deviation strips Vault credentials (`INV-E2`), and unmatched profile identities never fall back to `default_identity`. Managed nodes and intermediate hops are immune; MCP physically disables `adhoc_rules`.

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

- **Agent guardrail**: Never auto-pass `--allow-lossy`, `--overwrite`, or `--yes` before showing `xops-migrate plan --json` findings to the human operator and receiving explicit approval. `xops-migrate` aligns its isolated parser with `xops` on `--` option termination (including two-stage `--lang`/`--json` pre-scan after root `--`), standalone `-h` enforcement, strict `true/1/yes`|`false/0/no` booleans, attached `-i<path>`/`-o<path>` on `playbook`, and fail-closed rejection of empty/whitespace inputs. Prefer migrating into a fresh `--target-dir` (or backing up existing v2 state) over `--overwrite`: while `--overwrite` stashes existing `config.yaml`, `known_hosts`, and isolated offline `vault/` + `vault.key` for failure rollback, OS keychain writes, in-place vaults sharing `--target-dir`, and hard process crashes cannot be rolled back automatically. Legacy Schema v1 (`secret.key`/`xops_passwords.json`) is rejected fail-closed (`legacy_schema_v1_unsupported`). All **52** v2 OpenSSH options (including custom-path `ForwardAgent`) migrate losslessly, while the 5 retired `canonicalize_*` directives downgrade to non-blocking `IncompatIgnoredField` warnings (guiding migration to `dns.search_domains`), leaving **6 residual incompatibility classes** handled via TTY wizard or explicit flags.

## MCP Equivalent (`nodes` tool — 29 Actions)

In MCP mode (backed by `InventoryService.ForMCPSandbox()`), use `nodes` with `action`:
- **Hosts / Identities / Nodes**: `list_hosts`, `get_host`, `create_host`, `update_host`, `delete_host`, `list_identities`, `get_identity`, `create_identity`, `update_identity`, `delete_identity`, `set_default_identity` (`identity_id` or `clear`), `list_nodes`, `get_node`, `create_node`, `update_node`, `rename_node`, `delete_node`.
- **Profiles**: `list_profiles`, `get_profile`, `create_profile`, `update_profile`, `upsert_profile`, `delete_profile`.
- **Inspect & Sandboxed Import/Sync**: `resolve`, `validate_dag`, `doctor`, `list_import_formats`, `plan_import`, `apply_import` (uses inline `content` or `bundle`, supports `sync_mode`: `add_only` | `upsert`, `sync_source` [required for `upsert`], and `merge_policy`: `preserve_manual` | `sync_native_metadata`).
- **MCP Physical Prohibitions (ADR-021)**:
  - `sync_source` is **read-only** on manual CRUD (`create/update host/identity/node` reject writable `sync_source` and preserve existing values on update).
  - `file_path`, `follow_includes=true`, `sync_mode=prune`, and non-`SymlinkReject` policies are **physically denied** (zero `OperatorReadFS`, `FileFormatImporter` stripped).
  - Top-level `adhoc_rules` are permanently disabled (`AllowAdHocRules=false`), and `strict_agent`/MCP **deny modifying or deleting any `Profile` referenced by `adhoc_rules`** (blocking cross-boundary poisoning of human CLI sessions).
  - Tool descriptions, schemas, and responses remain invariant canonical English regardless of `--lang` or `XOPS_LANG`.
