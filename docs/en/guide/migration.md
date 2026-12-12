# Upgrading from ≤ v0.16.0 (Migration Guide)

Starting with **`v0.17.0`**, `xops` uses the `version: 2` configuration format (`~/.xops/config.yaml`) and does not read `xops_config.yaml` from `v0.16.0` or earlier directly. To provide a safe, rollback-capable upgrade path, XOps ships a standalone **`xops-migrate`** binary that migrates previous-format configs, offline encrypted vaults, OS keychains on Linux, macOS, and Windows, and legacy playbooks.

> **Sunset Lifecycle Notice (Frozen / Maintenance-Only)**:
> `xops-migrate` is a one-time upgrade bridge from the previous configuration format (`v0.12.0` – `v0.16.0`) to **`v0.17.0+`** and is **frozen in maintenance-only mode starting in `v0.17.0`**: no new features will be added, and only blocking upgrade bugs will be fixed. It stays in the `v0.17.x` and `v0.18.x` release cycles and is planned for removal from the repository and future release packages in **`v0.19.0`**. Historical static archives containing `xops-migrate` will remain downloadable on [GitHub Releases](https://github.com/wentf9/xops-cli/releases) for deferred migrations.

> **Legacy Coexistence Hint**: When `~/.xops/config.yaml` does not exist yet while a legacy `xops_config.yaml` is present under `XOPS_HOME` or `XOPS_CONFIG_DIR`, `xops` blocks operational commands with `not_configured`. It performs only a read-only filename check (never opening the file or creating lock files) and prompts you to run `xops init` or migrate via `xops-migrate`. Once `config.yaml` exists, `xops doctor` continues reporting `legacy_config_detected` until you archive or remove the old file.

## 1. Configuration Version History and Prerequisites

XOps has gone through three configuration generations (full changelogs and upgrade notes for every release are available on [GitHub Releases](https://github.com/wentf9/xops-cli/releases)):

| XOps Release Version | Config File & Format Marker | Role & Upgrade Path |
| --- | --- | --- |
| **Before `v0.12.0`** (`v0.1.0` – `v0.11.0`) | `xops_config.yaml` (omits `schema_version` or uses `schema_version: 1`, alongside `secret.key` / `xops_passwords.json` and inline secrets) | **Earliest configuration format**: Not accepted directly by `xops-migrate`; upgrade to the `v0.12.0` – `v0.16.0` format first (recommended: `v0.16.0`), then migrate to `v0.17.0+`. |
| **`v0.12.0` – `v0.16.0`** | `xops_config.yaml` (`schema_version: 2`, credentials stored as `{ store_id, item_id }` references) | **Previous configuration format**: Introduced multi-backend credential references and the offline encrypted vault (`v0.12.0` – `v0.13.0` kept a two-release compatibility window; from `v0.14.0` onward normal commands require `schema_version: 2`). **Supported directly by `xops-migrate` for migrating to `v0.17.0+`.** |
| **`v0.17.0` and later** | `~/.xops/config.yaml` (`version: 2`, state directory unified under `XOPS_HOME`) | **Current configuration format**: Strictly validated `version: 2` schema (note: `version: 2` is the config schema version, not the CLI release version). |

- **Direct migration input**: Previous-format `xops_config.yaml` files from **`v0.12.0` – `v0.16.0`** using `schema_version: 2` (with `{ store_id, item_id }` credential references).
- **Pre-`v0.12.0` configs and inline secrets are rejected**:
  - If a legacy config predates `v0.12.0` (`schema_version` is missing or `< 2`, such as `schema_version: 1`), or if `secret.key` or `xops_passwords.json` still exists in the source directory, `xops-migrate` fails closed with `legacy_schema_v1_unsupported`. Download a `v0.12.0` – `v0.16.0` release (recommended: `v0.16.0`) from [GitHub Releases](https://github.com/wentf9/xops-cli/releases), run `xops credential migrate --to <store>` to upgrade to `schema_version: 2`, verify connections, run `xops credential finalize-migration` to remove old artifacts, and then run `xops-migrate`.
  - Any `schema_version: 2` config containing inline plaintext secrets fails closed with `invalid_legacy_config`.
- **Obtaining `xops-migrate`**: Download the static platform archive from [GitHub Releases](https://github.com/wentf9/xops-cli/releases), or build it explicitly from source with `make build-migrate`.

## 2. Migration Workflow

### Step 1: Preview the Migration Plan (Read-Only)

```bash
# Auto-discover legacy xops_config.yaml via XOPS_CONFIG_PATH -> XOPS_CONFIG_DIR -> XOPS_HOME/~/.xops
xops-migrate plan

# Pass explicit source and target state directory (add --json for structured output)
xops-migrate plan --source ~/.xops/xops_config.yaml --target-dir ~/.xops --json
```

`xops-migrate plan` is strictly read-only (zero writes, zero lock files). It reports host/identity/node/credential counts, blocking items (`blocking`), warnings (`warning`), identifier remappings, and legacy environment variables to remove.

### Step 2: Run Atomic Migration (`apply`)

**Interactive terminal (recommended, built-in wizard)**:

```bash
# Confirm residual incompatibilities step by step, then commit atomically and verify
xops-migrate apply

# Optional: copy legacy known_hosts read-only if absent in the target directory
xops-migrate apply --copy-known-hosts
```

**Non-interactive / CI mode**:

```bash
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

> **Combining `--rehome-legacy-stores` and `--keep-helpers-as-v2`**: When a legacy config defines both `type: pass` and `type: helper` stores, pass **both flags together**. Legacy `helper` stores convert to `external_helper` declarations (without migrating their secrets), while `pass` secrets are rehomed into `<store>`.

### Step 3: Convert Legacy Playbooks (Optional)

```bash
# Omit --output or pass -o -: validate and print converted Playbook YAML to stdout (summary/warnings to stderr)
xops-migrate playbook --config ~/.xops/xops_config.yaml ./legacy-deploy.yaml

# Write atomically to a converted Playbook file (--config accepts legacy xops_config.yaml or migrated config.yaml)
xops-migrate playbook \
  --config ~/.xops/config.yaml \
  -o ./deploy.v2.yaml \
  ./legacy-deploy.yaml

# Validate the converted Playbook offline
xops playbook validate ./deploy.v2.yaml
```

## 3. `xops-migrate` CLI Reference

### Global Flags

| Flag | Description |
| --- | --- |
| `--lang <zh\|en>` | Override display language using the same precedence as `xops`: `--lang > XOPS_LANG > LC_ALL > LC_MESSAGES > LANG > OS Locale > en` |
| `--color <auto\|always\|never>` | Control ANSI color output using the same 6-level precedence as `xops`: `--json` > `--color` > `XOPS_COLOR` > `NO_COLOR`/`TERM=dumb`/`CLICOLOR=0` > `FORCE_COLOR`/`CLICOLOR_FORCE` > per-stream TTY & Windows VT auto-detection. `--json` and `playbook` YAML written to `stdout` when omitting `-o` or passing `-o -` stay strictly ANSI-free; summary and warnings on `stderr` resolve independently |
| `--json[=bool]` | Emit structured JSON on `stdout` (boolean accepts `true\|1\|yes` or `false\|0\|no`) |
| `-h` / `--help` | Show root or subcommand help (no disk I/O; standalone `-h` cannot be combined in short flag clusters) |
| `-V` / `--version` | Print `xops-migrate` version and build metadata (standalone root flag only, no disk I/O) |

### Subcommands and Flags

| Subcommand | Flag | Description |
| --- | --- | --- |
| `plan` | `--source <path>` / `--config <path>` | Path to legacy `xops_config.yaml` (mutually exclusive if given different paths) |
| | `--source-dir <dir>` | Directory containing legacy `xops_config.yaml` |
| | `--target-dir <dir>` | Target state directory (defaults to `XOPS_HOME` or `~/.xops`) |
| | `--allow-lossy` | Allow security tightening, deterministic ASCII ID remapping, and stripping unresolvable `passphrase_ref` while keeping `key_path` (**does not auto-approve `pass`/`helper` stores**) |
| | `--rehome-legacy-stores <store>` | Rehome secrets from legacy `pass` / `helper` (v1 protocol) stores into the named target store (creates a passphrase-unlocked `offline_aead` store if not yet declared) |
| | `--keep-helpers-as-v2` | Convert legacy `helper` (v1 protocol) declarations to `external_helper` (composable with `--rehome-legacy-stores`) |
| | `--include-expired` | Include expired legacy offline vault (and legacy helper v1) entries instead of skipping them |
| | `--non-interactive` | Disable interactive prompts and fail closed on unresolved blocking items |
| `apply` | Inherits all `plan` flags, plus: | |
| | `--overwrite` | Allow overwriting an existing `version: 2` `config.yaml`, offline vault directory, or `vault.key` (see Section 5 for rollback limits) |
| | `--copy-known-hosts` | Copy regular legacy `known_hosts` read-only (`0600`, rejecting symlinks) if absent in target dir |
| | `-y` / `--yes` | Skip final confirmation prompt in interactive TTY mode |
| `playbook` | `<legacy_playbook.yaml>` / `-i` / `--input <path>` | Legacy playbook YAML path (positional argument or `-i`/`--input`) |
| | `-o` / `--output <path>` | Output path for converted Playbook YAML; omitting it or passing `-` validates and writes YAML to `stdout` (summary/warnings on `stderr`); with `--json` and no output path, prints only the JSON report with zero disk writes |
| | `--config <path>` / `--source <path>` | Legacy `xops_config.yaml` or new `config.yaml` used to expand `targets.hosts` into `target.nodes` and carry over ID/tag remaps |
| | `--allow-lossy` / `--expand-vars` | Pre-expand unambiguous static <code v-pre>{{ .VarName }}</code> references from `vars` in non-`template` steps (functions, pipes, or undefined vars remain blocking) |
| | `--overwrite` | Allow overwriting an existing output file |
| | `--non-interactive` | Disable prompts and fail closed on incompatible templates or privilege settings |
| `version` | `[--json] [--lang <zh\|en>] [--color <auto\|always\|never>]` | Print build version metadata (no disk I/O) |
| `help` | `[plan\|apply\|playbook\|version\|help]` | Show help for a specific subcommand |

- **Exit Codes**: `0` success, `1` runtime/blocked/canceled/apply/validation failure, `2` CLI usage error.
- **JSON `error_code` Values**: Migration-specific codes include `legacy_schema_v1_unsupported`, `unsupported_schema_version`, `invalid_legacy_config`, `invalid_legacy_playbook`, `migration_blocked`, `migration_canceled`, `target_exists`, `phase1_failed`, `phase2_failed`, `dry_load_failed`, `usage_error`, and `migration_error`; shared underlying errors also surface standard codes (`not_found`, `authorization_denied`, `symlink_rejected`, `corrupt_data`, `limit_exceeded`, `canceled`, `timeout`).

## 4. Handling the 6 Residual Incompatibilities

Current XOps natively supports all **56** OpenSSH options (all 52 mappable legacy options, including custom-path `ForwardAgent`, migrate as-is). The 5 legacy `canonicalize_*` options are replaced by top-level `dns.search_domains` and emit non-blocking warnings. The **6** residual incompatibility classes are handled as follows:

| # | Residual Incompatibility | Interactive TTY Wizard | Non-Interactive / CI Mode |
| :---: | --- | --- | --- |
| 1 | `guardrail.disabled: true` or `no_elicit_fallback: allow\|downgrade\|challenge` (legacy `deny` or unset is cleanly omitted) | Shows security tightening details (guardrails enabled / fallback removed in favor of fail-closed denial) and asks confirmation | Fails closed by default; pass `--allow-lossy` to approve |
| 2 | Legacy `type: pass` and `type: helper` (v1 protocol) stores | Interactive menu to rehome into a target store, keep `helper` as `external_helper`, or cancel | Fails closed by default (`--allow-lossy` does not approve); pass `--rehome-legacy-stores <store>` and/or `--keep-helpers-as-v2` |
| 3 | Encrypted private key with `passphrase_ref` missing `key_fingerprint` | Auto-derives fingerprint from `<key_path>.pub` first, then via in-memory decryption of the legacy key; prompts for `SHA256:...`, `strip` (drop `passphrase_ref`), or `abort` only if both fail | Fails closed if auto-derivation fails; `--allow-lossy` strips `passphrase_ref` (retaining `key_path`) with a warning |
| 4 | Legacy names or secret refs outside strict `version: 2` ASCII charset (hosts/identities/nodes/aliases/tags/stores/items/rules) | Shows old-to-new remapping table and updates all graph references after confirmation | Fails closed by default; `--allow-lossy` enables deterministic remapping |
| 5 | Legacy playbook <code v-pre>{{</code> templates outside `template` source files, `sudo: true` on `copy`/`template`, or `targets.hosts` without `--config` / with unmatched hosts | Offers pre-expansion for pure static <code v-pre>{{ .VarName }}</code>; `copy`/`template` `sudo: true` and unresolved `targets.hosts` **always hard-block** | Fails closed with exact step diagnostics; pass `--allow-lossy` / `--expand-vars` for static variables and `--config` for `targets.hosts` |
| 6 | 5 legacy `canonicalize_*` options (use `dns.search_domains`), `cache_ttl`, legacy `mcp` internal fields, legacy `guardrail.audit_log`, and unknown fields | Summarized as non-blocking warnings and omitted | Omitted with `warning` entries (`cache_ttl` is dropped to avoid plaintext caching) |

## 5. Read-Only Protection, Atomic Rollback, and Safety Guarantees

1. **Legacy assets are never modified or deleted**:
   - `xops-migrate` never alters legacy `xops_config.yaml`, `credentials/`, `credentials.key`, legacy OS keychain entries, or legacy audit logs, and never creates `.lock` files in the legacy directory.
   - Relative `key_path` and `mcp.token_file` paths are converted to absolute paths during cross-directory migrations. Expired legacy offline vault entries are skipped by default (pass `--include-expired` to include them).
2. **Fresh independent 32-byte `~/.xops/vault.key`**:
   - When migrating an `unlock: key-file` legacy offline store to `offline_aead` (`unlock: key_file`), `xops-migrate` generates a new independent 32-byte random `~/.xops/vault.key` (owner-only permissions) instead of reusing legacy `credentials.key`.
3. **Pre-write validation + automatic rollback on failure**:
   - Before writing anything, both `plan` and `apply` validate the entire resulting `version: 2` config (jump-chain cycles, all 56 options, guardrail patterns, MCP sandbox exclusion, and private-key permissions).
   - Migration runs in ordered phases: write and read-back verify secrets → atomically write `config.yaml` (`0600`) → reload and self-check the newly written config and vaults from disk. Any failure automatically restores stashed backups (or cleans up newly created files so you can re-run without `--overwrite`).
4. **Environment variables consolidated into `XOPS_HOME`**:
   - Legacy `XOPS_CONFIG_DIR`, `XOPS_CONFIG_PATH`, `XOPS_CREDENTIAL_DIR`, `XOPS_KEY_PATH`, and `XOPS_JOURNAL_DIR` are consolidated into **`XOPS_HOME`**. Migration reports flag active legacy variables to clean up.

> **Warning (`--overwrite` Rollback Limits)**:
> When running `apply --overwrite` against an existing target directory, `xops-migrate` stashes pre-existing `config.yaml`, `known_hosts`, and isolated offline `vault/` + `vault.key` for rollback on failure. However, the following **cannot be rolled back automatically**:
> - Entries already written to an OS keychain (Linux Secret Service / Windows Credential Manager);
> - Offline vaults whose `path` equals `--target-dir` itself (cannot be directory-stashed);
> - Hard process kill (`SIGKILL`) or power loss mid-apply (look for `.xops-migrate-bak-*` backups in the target directory for manual recovery).
>
> **Recommendation**: Back up existing production directories first, or migrate into a fresh `--target-dir <new_dir>` and verify with `xops doctor --check-vault` before switching.

## 6. OS Keychain Differences and macOS Authorization

| Platform | Legacy Key Slot | New Key Slot | Migration Behavior |
| --- | --- | --- | --- |
| **Linux** (Secret Service / D-Bus) | Attributes `xops-store`, `xops-item` | Attributes `application=xops`, `xops_store`, `xops_item` | Reads legacy entry, writes new entry with read-back verification, **preserves legacy entry** |
| **Windows** (Credential Manager) | `TargetName` `xops:<store>/<item>` | `TargetName` `xops:<store>:<item>` | Reads legacy entry, writes new `TargetName` with read-back verification, **preserves legacy entry** |
| **macOS** (Keychain) | `service="xops:"+store`, `account=item` | `service="xops:"+store`, `account=item` (**same slot**) | When already valid and unremapped, performs **read-only existence check without overwriting**; only copies to a new slot (keeping the old one) if ASCII remapping changed the name |

### Troubleshooting macOS Keychain `-25293` / `-25308`

On macOS, XOps disables Keychain GUI prompts so background or automated commands do not hang. If legacy Keychain items are ACL-locked to the older `xops` binary signature, reads or verification may fail with `OSStatus -25293` (`errSecAuthFailed`) or `OSStatus -25308` (`errSecInteractionNotAllowed`).

**Resolution (choose either option)**:

1. Open **Keychain Access** on macOS → find the `xops:<store>` items → open **Access Control** → add the new `xops` and `xops-migrate` binaries to the allowed list, save, and re-run `xops-migrate apply`;
2. To avoid binary-signature ACL prompts (for example in CI or self-built setups), migrate secrets into an `offline_aead` store (which supports headless `unlock: key_file`).

## 7. Post-Migration Verification and Legacy Cleanup

```bash
# 1. Switch from legacy XOPS_CONFIG_DIR* env vars to XOPS_HOME if using a custom dir
export XOPS_HOME=~/.xops

# 2. Run read-only diagnostics and verify all vault secret references exist
xops doctor --check-vault

# If your offline vault is unlocked or uses key_file, also verify local private-key fingerprints
xops doctor --check-vault --check-keys

# 3. Verify inventory nodes, jump chains, and resolved connection plans
xops hosts list
xops hosts validate-dag
xops hosts resolve <node_id>
```

Once verified, archive and move legacy `xops_config.yaml`, `credentials/`, and `credentials.key` out of `~/.xops/` to clear the `legacy_config_detected` warning from `xops doctor`.

### Remove Legacy Agent Skill (`xops-agent`)

Starting in **`v0.17.0`**, XOps has removed the bundled `skills/xops-agent/` files (`SKILL.md` and `references/`). Live contracts are now served directly by the built-in MCP JSON Schemas and CLI `--help`.

If you previously installed the legacy `xops-agent` skill on `v0.16.0` or earlier, remove it after upgrading (the old skill still documents removed legacy commands, flags, and `xops_config.yaml`, and leaving it installed can mislead AI assistants into running invalid commands):

- **Installed via `npx skills`**: Run `npx skills remove xops-agent` (or remove `xops-agent` using your skill manager);
- **Installed manually**: Delete the previously copied `xops-agent/` directory (`SKILL.md` and `references/`) from your AI client's user-level or project-level skills directory (such as Claude Code, Codex, Cursor, or Antigravity).

See [AI Integration and Safety Overview](./agent-skill) for current AI integration workflows.

## Related Documentation

- [AI Integration and Safety Overview](./agent-skill)
- [Config Reference](../reference/config)
- [Credential Routing and Vault](./credentials)
- [Offline Encrypted Vault (AEAD)](./offline-store)
- [Troubleshooting](../troubleshooting/)
