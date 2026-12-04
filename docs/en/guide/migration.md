# Migrating from Legacy (v1) to XOps v2

The main XOps v2 binary (`xops`) enforces a strict zero-legacy-compatibility architecture and never reads or parses legacy `xops_config.yaml`. To help existing users upgrade safely, atomically, and reproducibly to XOps v2 (`~/.xops/config.yaml`, `version: 2`), XOps ships a standalone second binary, **`xops-migrate`** (ADR-018), covering legacy config files, offline encrypted vaults, three-platform OS keychains, and legacy playbooks.

> **Legacy Coexistence Probing**: When `~/.xops/config.yaml` does not exist yet but a legacy `xops_config.yaml` is present under `XOPS_HOME` or `XOPS_CONFIG_DIR`, the `xops` binary performs a filename-only read-only `Lstat` check (never opening the file, parsing bytes, or creating `.lock` files) to print a bilingual migration hint on `stderr` for human commands and report `legacy_config_detected` in `xops doctor`. Even after `config.yaml` exists alongside the legacy file, `xops doctor` continues reporting `legacy_config_detected` until you archive or remove the old file.

## 1. Prerequisites and Legacy Schema v1 Rejection

- **Legacy Schema v2 (`schema_version: 2`) only**: `xops-migrate` directly migrates legacy Schema v2 configurations (where secrets are already stored as `{ store_id, item_id }` references).
- **Fail-Closed Rejection of Legacy Schema v1 & Inline Plaintext Secrets**: If the config omits `schema_version`, sets `schema_version < 2` (such as `schema_version: 1`), or if legacy Schema v1 artifacts (`secret.key` or `xops_passwords.json`) are detected in the source directory, `xops-migrate` fails closed with `legacy_schema_v1_unsupported`—upgrade to legacy Schema v2 using the older `xops` release (`xops credential migrate`) before running `xops-migrate`. If a `schema_version: 2` document contains inline plaintext secret fields, `xops-migrate` likewise fails closed with `invalid_legacy_config`.
- **Obtaining `xops-migrate`**: Download the platform binary alongside `xops` from [GitHub Releases](https://github.com/wentf9/xops-cli/releases), or build from source with `make build` / `go build -o bin/xops-migrate ./cmd/xops-migrate`.

## 2. Quick Migration Workflow

### Step 1: Read-Only Plan Preview (Zero Disk Writes)

```bash
# Auto-discover xops_config.yaml via XOPS_CONFIG_PATH -> XOPS_CONFIG_DIR -> XOPS_HOME/~/.xops
xops-migrate plan

# Or pass explicit source and target v2 state directory (add --json for canonical JSON/v2 output)
xops-migrate plan --source ~/.xops/xops_config.yaml --target-dir ~/.xops --json
```

`xops-migrate plan` is 100% read-only (zero disk writes, zero `.lock` files) and reports host/identity/node/secret counts, blocking issues (`blocking`), warnings (`warning`), deterministic identifier remappings, and detected legacy environment variables.

### Step 2: Execute Two-Phase Atomic Migration (`apply`)

**Interactive Terminal (Recommended — Built-in TTY Wizard)**:

```bash
# Review and approve residual incompatibilities step by step, then run two-phase atomic apply + dry-load self-check
xops-migrate apply

# Optional: copy legacy known_hosts read-only if absent in the target directory
xops-migrate apply --copy-known-hosts
```

**Non-Interactive / CI Mode**:

```bash
# Explicitly opt into migration policies, skip final confirmation, and emit canonical JSON/v2 report
xops-migrate apply \
  --source /path/to/legacy/xops_config.yaml \
  --target-dir ~/.xops \
  --allow-lossy \
  --rehome-legacy-stores offline \
  --keep-helpers-as-v2 \
  --copy-known-hosts \
  --non-interactive \
  --yes \
  --json
```

> **Combining `--rehome-legacy-stores` and `--keep-helpers-as-v2`**: When a legacy configuration defines both `type: pass` and `type: helper` stores, you can pass **both flags together**—`helper` stores are preserved as v2 `external_helper` declarations (without migrating their secrets in Phase 1), while `pass` secrets are rehomed into the target `<store>`.

### Step 3: Convert Legacy Playbooks (Optional)

```bash
# 1. Default (--output omitted or -o -): validates the converted v2 AST, writes v2 Playbook YAML to stdout, and prints human summary/warnings to stderr
xops-migrate playbook --config ~/.xops/xops_config.yaml ./legacy-deploy.yaml

# 2. Write atomically to a v2 Playbook file (--config accepts either legacy xops_config.yaml or migrated v2 config.yaml)
xops-migrate playbook \
  --config ~/.xops/config.yaml \
  -o ./deploy.v2.yaml \
  ./legacy-deploy.yaml

# 3. Validate the converted Playbook v2 offline
xops playbook validate ./deploy.v2.yaml
```

## 3. Complete `xops-migrate` CLI Reference

### Global Flags

| Flag | Description |
| --- | --- |
| `--lang <zh\|en>` | Override display language (same precedence as `xops`: `--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS Locale > en`; last-wins before/after subcommands and after root `--`) |
| `--json[=bool]` | Emit canonical deterministic JSON/v2 output on `stdout` (boolean values accept only `true\|1\|yes` or `false\|0\|no`) |
| `-h` / `--help` | Show root or subcommand help (pure in-memory, zero disk touch; standalone `-h` cannot be combined in short clusters, `--help` rejects `=value`) |
| `-V` / `--version` | Print `xops-migrate` version, commit, build time, and Go toolchain metadata (disabled as shortcut after root `--`; pure in-memory, zero disk touch) |

### Subcommands and Flags

| Subcommand | Flag | Description |
| --- | --- | --- |
| `plan` | `--source <path>` / `--config <path>` | Path to legacy `xops_config.yaml` (mutually exclusive if given distinct paths) |
| | `--source-dir <dir>` | Directory containing legacy `xops_config.yaml` |
| | `--target-dir <dir>` | Target v2 state directory (defaults to `XOPS_HOME` or `~/.xops`) |
| | `--allow-lossy` | Permit security tightening, deterministic ASCII ID remapping, and stripping unresolvable `passphrase_ref` while keeping `key_path` (**does not auto-approve `pass`/`helper` stores**) |
| | `--rehome-legacy-stores <store>` | Rehome secrets from legacy `pass` / `helper` (v1) stores into the named v2 store (synthesizes a passphrase-unlocked `offline_aead` target store if the valid name is not yet declared) |
| | `--keep-helpers-as-v2` | Convert legacy `helper` (v1) store declarations to v2 `external_helper` (composable with `--rehome-legacy-stores`) |
| | `--include-expired` | Include expired legacy offline vault (and legacy helper v1) entries instead of skipping them |
| | `--non-interactive` | Disable TTY prompts and fail closed on any unresolved blocking incompatibility |
| `apply` | Inherits all `plan` flags, plus: | |
| | `--overwrite` | Allow overwriting an existing v2 `config.yaml`, offline vault directory, or `vault.key` in target dir (stashes existing files and isolated offline vault/key for rollback on failure; OS keychain writes, in-place vaults sharing target dir, or hard crashes cannot auto-rollback — back up or use `--target-dir` first) |
| | `--copy-known-hosts` | Copy regular legacy `known_hosts` read-only (`0600`, rejecting symlinks) into target dir if absent; no-op when source and target dirs match |
| | `-y` / `--yes` | Skip final confirmation prompt in interactive TTY mode |
| `playbook` | `<legacy_playbook.yaml>` / `-i` / `--input <path>` | Legacy playbook YAML path (positional argument or `-i`/`--input`) |
| | `-o` / `--output <path>` | Output path for converted v2 playbook YAML; **omitting it or passing `-`** verifies the v2 AST and writes v2 YAML to `stdout` with human summary/warnings on `stderr` (never creates a file named `-`); with `--json` and no output path, writes only the canonical JSON report to `stdout` with zero disk writes |
| | `--config <path>` / `--source <path>` | Legacy `xops_config.yaml` or v2 `config.yaml` used to expand `targets.hosts` into v2 `target.nodes` and carry over ID/tag remaps |
| | `--allow-lossy` / `--expand-vars` | Pre-expand unambiguous static <code v-pre>{{ .VarName }}</code> occurrences from `vars` in non-`StepTemplate` fields (functions, pipes, or undefined vars remain blocking) |
| | `--overwrite` | Allow overwriting an existing output file |
| | `--non-interactive` | Disable TTY prompts and fail closed on template/sudo incompatibilities |
| `version` | `[--json] [--lang <zh\|en>]` | Print build version metadata (pure in-memory, zero disk touch) |
| `help` | `[plan\|apply\|playbook\|version]` | Show help for a specific subcommand |

- **CLI Parsing Alignment (ADR-022)**: While preserving strict ADR-018 compile-time isolation, `xops-migrate` aligns with `xops` on `--` option termination (root-level `--` ends root flags and `-h`/`-V` shortcuts while running two-stage `--lang`/`--json` pre-scanning over subcommand args), standalone `-h` enforcement (clusters like `-hy`/`-hi` fail closed with exit code `2`), `true/1/yes`|`false/0/no` boolean grammar, attached short values on `playbook` (`-i<path>`/`-o<path>`), fail-closed rejection of empty/whitespace inputs, and trailing `-h`/`--help` short-circuiting ahead of positional count checks.
- **Exit Codes**: `0` success, `1` general/blocked/canceled/apply/dry-load failure, `2` CLI usage error.
- **JSON `error_code` Values**: `legacy_schema_v1_unsupported`, `unsupported_schema_version`, `invalid_legacy_config`, `invalid_legacy_playbook`, `migration_blocked`, `migration_canceled`, `target_exists`, `phase1_failed`, `phase2_failed`, `dry_load_failed`, `usage_error`, `not_found`, `migration_error`.

## 4. TTY Interactive Wizard vs. Non-Interactive/CI Fail-Closed (6 Residual Incompatibilities)

XOps v2 never weakens security invariants for backward compatibility. Current v2 natively supports all **52** OpenSSH options (including custom-path `ForwardAgent`, migrated **losslessly**); the 5 legacy `canonicalize_*` options have been retired by ADR-021 in favor of top-level `dns:` (`dns.search_domains`) and are downgraded to non-blocking `IncompatIgnoredField` warnings during migration (never blocking legacy upgrades). The **6** residual incompatibility classes are handled deterministically across interactive TTY and non-interactive/CI modes:

| # | Residual Incompatibility | Interactive TTY Wizard | Non-Interactive / CI Mode |
| :---: | --- | --- | --- |
| 1 | `guardrail.disabled: true` or `no_elicit_fallback: allow\|downgrade` | Displays tightening details (guardrail enabled / tightened to `challenge`) and asks confirmation | Fails closed by default; `--allow-lossy` accepts tightening |
| 2 | Legacy `type: pass` and `type: helper` (v1 protocol) stores | Presents numbered choices to rehome into a target v2 store, keep `helper` as v2 `external_helper`, or cancel | Fails closed by default (`--allow-lossy` does not approve); pass `--rehome-legacy-stores <store>` and/or `--keep-helpers-as-v2` |
| 3 | Encrypted private key with `passphrase_ref` missing `key_fingerprint` (INV-F1) | Automatically derives fingerprint from `<key_path>.pub` first, then via in-memory decryption in `legacyvault`; only if both fail prompts for `SHA256:...`, `strip` (drop `passphrase_ref`), or `abort` | Fails closed if automatic derivation fails; `--allow-lossy` strips `passphrase_ref` (retaining `key_path`) with a warning |
| 4 | Legacy identifiers or `secret.Ref` outside strict v2 ASCII charset (hosts/identities/nodes/aliases/tags/stores/items/rules) | Displays the full old-to-new remapping table and updates all graph references after confirmation | Fails closed by default; `--allow-lossy` enables deterministic remapping |
| 5 | Legacy playbook <code v-pre>{{</code> templates outside `StepTemplate` source files, `sudo: true` on `copy`/`template`, or `targets.hosts` without `--config` / unmatched hosts | When only static <code v-pre>{{ .VarName }}</code> occurrences exist, shows exact step locations and offers pre-expansion; `copy`/`template` `sudo: true` and unresolved `targets.hosts` **always hard-block** to avoid emitting broken playbooks | Fails closed by default with exact step diagnostics; pass `--allow-lossy` / `--expand-vars` for static <code v-pre>{{ .VarName }}</code> and `--config` for `targets.hosts` |
| 6 | 5 legacy `canonicalize_*` options (guiding migration to top-level `dns.search_domains`), `cache_ttl`, legacy `mcp` internal fields, legacy `guardrail.audit_log`, and unknown legacy fields | Summarized as non-blocking warnings and omitted | Omitted with structured `warning` findings (`cache_ttl` is dropped to preserve zero-resident-plaintext security) |

## 5. Security, Read-Only, and Rollback Invariants

1. **Zero Mutation of Legacy Assets & Zero `.lock` Files**:
   - `xops-migrate` never modifies or deletes legacy `xops_config.yaml`, `credentials/`, `credentials.key`, or legacy OS keychain items.
   - Legacy offline vaults (`~/.xops/credentials`) are decoded via a lock-free verified snapshot reader (`CURRENT`/`XOPSCURR` → `MetaHash` → `vault.meta`/`XOPSMETA` → `XOPSMANF` → `items/<sha256(itemID)>.enc`), **never creating `.lock` sidecar files** in the legacy directory.
   - Relative `key_path` and `mcp.token_file` paths are anchored to canonical absolute paths relative to the source directory during cross-directory migrations. Expired legacy offline vault entries are skipped by default and recorded in the report (pass `--include-expired` to migrate them).
2. **Independent Fresh 32-Byte `~/.xops/vault.key`**:
   - When migrating a `key-file` legacy offline store to v2 `offline_aead` (`unlock: key_file`), `xops-migrate` generates a **brand-new independent 32-byte CSPRNG `~/.xops/vault.key`** (`0600` / Owner-Only DACL) and never reuses legacy `credentials.key`.
3. **Plan-Time & Pre-Write Validation + Two-Phase Atomic Write + Phase 3 Dry-Load Self-Check & Automatic Rollback**:
   - **Plan-time & Phase 0 pre-flight checks**: Both `plan` and pre-write `apply` run engine-equivalent v2 round-trip validation—full inventory graph topology, ProxyJump DAG (including full-token remapping of legacy default `user@host:port` node IDs and blocking dangling/ambiguous hops or cycles), 52 OpenSSH options, guardrail Globs, MCP `transfer_root`/`artifact_root` sandbox exclusion, and existing private-key Lstat/permission checks. **Any failure aborts with zero disk writes and never leaves a corrupt `config.yaml`.**
   - **Phase 1 (Credential Migration & Verification)**: Initializes target v2 vaults and writes each secret via `PutAndVerify` constant-time read-back verification. Under `--overwrite`, existing isolated offline `vault/` directories and `vault.key` files are atomically stashed aside via same-root `Rename` (zero secret bytes read into memory). **Any failure aborts immediately, zeroes handles, and rolls back newly created artifacts and stashed backups without writing `config.yaml`.**
   - **Phase 2 (Atomic Config Commit)**: When `--copy-known-hosts` is enabled, validates both source and target `known_hosts` (rejecting symlinks) before writing; under `--overwrite`, snapshots pre-existing `config.yaml` and `known_hosts` before atomically writing (`0600`).
   - **Phase 3 (Engine-Grade Dry-Load Self-Check & Rollback)**: Re-reads `config.yaml` from disk and verifies inventory graph/DAG/alias uniqueness, 52 options, guardrail Globs, MCP sandbox exclusion, concrete private-key permissions, and secret readability (cold-start `vault.key` verification for `key_file` stores; `--keep-helpers-as-v2` helpers skip live subprocess probing and emit an explicit diagnostic). Stashed backups are deleted only after Phase 1–3 and vault handle cleanup all succeed. **On any failure, pre-existing `config.yaml`, `known_hosts`, and stashed isolated offline `vault/` + `vault.key` are restored automatically (fresh migrations clean up newly created artifacts so you can fix the issue and re-run without `--overwrite`)**; if rollback itself hits a filesystem error, `xops-migrate` reports it explicitly via `migrate.apply.rollback_failed`.

> **Warning (`--overwrite` Scope and Rollback Limits)**:
> Running `apply --overwrite` against a target directory that already holds v2 state prints an explicit warning on `stderr` and stashes existing `config.yaml`, `known_hosts`, and isolated offline `vault/` + `vault.key` for automatic rollback on failure. However, the following **cannot be rolled back automatically**:
> - Entries already written to an OS keychain (Linux Secret Service / Windows Credential Manager) during Phase 1;
> - Offline vaults whose `path` resolves to the target directory (`--target-dir`) itself (cannot be directory-renamed and must be cleared in place);
> - Hard process termination (`SIGKILL`) or power loss mid-apply (in which case `.xops-migrate-bak-*` backups may remain in the target directory for manual recovery).
>
> **Best Practice**: If your target directory already holds a live v2 configuration and vault, back it up first or migrate into a fresh directory via `--target-dir <new_dir>` and verify with `xops doctor --check-vault` before switching over.
4. **Legacy Audit Log Kept Isolated in Place**:
   - Legacy `guardrail.audit_log` stays untouched at its original path and is **not carried into v2 `config.yaml` or mixed into v2 `~/.xops/audit.jsonl`**, keeping the v2 audit hash chain clean and independent.
5. **Environment Variable Migration to `XOPS_HOME`**:
   - XOps v2 consolidates legacy `XOPS_CONFIG_DIR`, `XOPS_CONFIG_PATH`, `XOPS_CREDENTIAL_DIR`, `XOPS_KEY_PATH`, and `XOPS_JOURNAL_DIR` into **`XOPS_HOME`**. `xops-migrate` detects active legacy env vars and prints explicit migration notices.

## 6. Three-Platform OS Keychain Behavior & macOS CDHash Guidance

| Platform | Legacy Key Slot | XOps v2 Key Slot | Migration Behavior & Rollback Safety |
| --- | --- | --- | --- |
| **Linux** (Secret Service / D-Bus) | Attributes `xops-store`, `xops-item` | Attributes `application=xops`, `xops_store`, `xops_item` | Reads legacy entry over `osfs.DialUnixVerified` D-Bus, writes new entry with constant-time read-back verification, and **preserves the legacy entry** |
| **Windows** (Credential Manager) | `TargetName` `xops:<store>/<item>` | `TargetName` `xops:<store>:<item>` | Reads legacy `CREDENTIALW`, writes new `TargetName` with constant-time read-back verification, and **preserves the legacy entry** |
| **macOS** (Keychain) | `service="xops:"+store`, `account=item` | `service="xops:"+store`, `account=item` (**same slot**) | When `(store, item)` is already v2-valid, performs **read-only existence verification and never overwrites in place**; only copies to a new slot (keeping the old one) if ASCII remapping changed the name |

### Troubleshooting macOS Keychain `-25293` / `-25308` (CDHash / Code-Signature ACL)

On macOS, XOps v2 calls `SecKeychainSetUserInteractionAllowed(0)` so background and non-interactive commands never hang waiting on macOS GUI dialogs. If legacy Keychain entries have an ACL bound to the older `xops` binary's code signature (CDHash), verification or v2 reads may fail with:

- `OSStatus -25293` (`errSecAuthFailed`)
- `OSStatus -25308` (`errSecInteractionNotAllowed`)

**Resolution (choose either option)**:

1. Open **Keychain Access** on macOS → locate the `xops:<store>` entries → open **Access Control** → add the new `xops` and `xops-migrate` binaries to the allowed applications list and save, then re-run `xops-migrate apply`;
2. To avoid binary-signature ACL friction altogether (for example in CI or self-compiled setups), migrate credentials into a v2 `offline_aead` store (supporting headless `unlock: key_file`).

## 7. Post-Migration Verification

After `xops-migrate apply` completes, verify your v2 setup:

```bash
# 1. Switch environment variables from legacy XOPS_CONFIG_DIR* to XOPS_HOME if using a custom dir
export XOPS_HOME=~/.xops

# 2. Run read-only diagnostics across all configured stores (default --scope all; add --check-keys to verify private-key fingerprints)
xops doctor --check-vault
xops doctor --check-vault --check-keys

# 3. Verify inventory nodes, jump DAG, and resolved connection plans
xops hosts list
xops hosts validate-dag
xops hosts resolve <node_id>
```

Once connections, playbooks, and credentials are verified in v2, archive and move legacy `xops_config.yaml`, `credentials/`, and `credentials.key` out of `~/.xops/` to clear the `legacy_config_detected` warning from `xops doctor`.

## Related Documentation

- [Config Schema v2 Reference](../reference/config)
- [Credential Routing and Vault](./credentials)
- [Offline Encrypted Vault (`offline_aead`)](./offline-store)
- [Troubleshooting](../troubleshooting/)
