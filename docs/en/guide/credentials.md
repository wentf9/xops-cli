# Credential Routing and Vault

XOps does not allow plaintext passwords or secrets in `~/.xops/config.yaml`, import files, or CLI flags. Config and import files store only `<store>/<item>` secret references. Actual secrets live in encrypted vault backends and are zeroed from memory immediately after use.

## Vault Backends

Declare named stores under `vault.stores` in `~/.xops/config.yaml` and set `vault.default_store`. Before first use, run `xops init` (alias for `xops config init`) to create `config.yaml` and initialize the default vault. Operational commands fail closed with `not_configured` until initialized.

```bash
# Auto-detect the backend (os_keychain on desktops; offline on headless hosts)
xops init

# Explicitly initialize the offline AEAD vault (shows passphrase vs. key_file trade-offs interactively)
xops init --store offline

# Non-interactive / CI / headless setup with key_file unlock
xops init --store offline --unlock key_file
```

When there is no desktop environment, no D-Bus session, the OS keychain is locked, or the host runs FreeBSD, `xops init` falls back to `offline` and prompts you to choose an unlock mode.

| `kind` | Implementation | Suitable For |
| --- | --- | --- |
| `os_keychain` | Native platform keychain (pure Go, zero CGO):<br>- **Windows**: Windows Credential Manager<br>- **macOS**: `Security.framework` Keychain<br>- **Linux**: FreeDesktop Secret Service (D-Bus)<br>- Other OSes (such as FreeBSD): returns `unsupported` | Desktop default: avoids repeated master passphrase prompts |
| `offline_aead` | Built-in offline encrypted vault (Argon2id or key file + XChaCha20-Poly1305 AEAD, with local same-user unlock agent and MCP startup unlock; see [Offline Encrypted Vault](./offline-store)) | Headless servers, containers, portable offline workstations, CI, and MCP |
| `external_helper` | `stdin`/`stdout` JSON v2 subprocess protocol (`pass`, 1Password CLI, Bitwarden, or internal KMS wrappers) | Shared team secret managers and KMS integration |
| `none` | Explicitly disabled slot; all reads and writes return `unsupported` | Pure `ssh-agent` or zero-stored-secret environments |

### Multi-Backend Config Example (`~/.xops/config.yaml`)

```yaml
version: 2
vault:
  default_store: os_keychain
  remember_prompted: ask # always | ask | never
  stores:
    os_keychain:
      kind: os_keychain
      read_only: false
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: passphrase       # passphrase (default) | key_file (32-byte key file)
      # key_file: ~/.xops/vault.key # required for key_file; owner-only, outside MCP sandboxes
      read_only: false         # blocks writes, rotations, and deletes (forced true in MCP)
      non_interactive: false   # disables passphrase prompts and local unlock agent
      unlock_idle_ttl: 15m     # idle auto-lock TTL (default 15m; MCP: 0 for passphrase, 5m default for key_file)
      prompt_timeout: 2m       # interactive prompt timeout (default 2m)
      unlock_timeout: 30s      # unlock operation timeout (default 30s)
    corp_kms:
      kind: external_helper
      command: /usr/local/bin/xops-kms-helper
      args: ["--profile", "prod"]
      timeout: 15s
      read_only: false
    disabled_slot:
      kind: none
```

Fields are strictly scoped to their backend kind:

- `path`, `unlock`, `key_file`, `non_interactive`, `unlock_idle_ttl`, `prompt_timeout`, and `unlock_timeout` apply only to `offline_aead`.
- `command`, `args`, and `timeout` apply only to `external_helper`.
- `read_only` is not allowed on `none`.

To migrate vaults or OS keychains from `v0.16.0` or earlier to `v0.17.0+`, see [Upgrading from ≤ v0.16.0](./migration).

## `xops creds` Commands

The primary command is `xops creds` (aliases: `cred`, `vault`). All subcommands support `--json` and `--policy`:

- Use `xops init` for first-time setup of `config.yaml` and the default store.
- Use `xops creds init --store <custom>` only to initialize an extra custom `offline_aead` store declared in an already-initialized `config.yaml` (or an offline slot added alongside `os_keychain`).
- When `default_store` is `os_keychain` (desktop default), offline lifecycle commands (`status`, `init`, `unlock`, `lock`) require `--store <name>`.
- To inspect statuses across all configured stores at once, run `xops creds doctor --json` or `xops doctor --check-vault --json`.

```bash
# Check a single offline vault's lifecycle state (returns state, unlock_mode, etc.)
xops creds status --store offline --json

# Initialize an extra offline store declared in config.yaml (key_file runs headlessly)
xops creds init --store corp_offline

# Manually unlock (caches DEK in local unlock agent) or lock (zeroes memory and evicts cache)
xops creds unlock --store offline
xops creds lock --store offline

# Read-only health checks (--json reports per-store store_statuses; --skip-probe checks metadata only)
xops creds doctor
xops creds doctor --skip-probe --json
xops doctor --check-vault --json

# List all inventory references to a secret (login password, key passphrase, node/profile privilege, TOTP, challenge)
xops creds refs offline/web01-pass

# Delete an unreferenced secret (returns still_referenced if still in use)
xops creds delete offline/unused-item
xops creds rm offline/unused-item

# Batch garbage-collect candidate refs (retains referenced entries; reports deleted / retained / missing)
xops creds gc offline/cand-1 offline/cand-2 --json
```

### Local Unlock Agent and On-Demand Auto-Unlock

These behaviors apply to CLI `offline_aead` stores with `unlock: passphrase` and `non_interactive: false`:

- **Same-user local unlock agent (`~/.xops/run/va.sock`)**: Unlocking via `xops init`, `xops creds unlock`, or an on-demand prompt caches the DEK in memory inside a separate per-user daemon verified by same-user peer credentials (never written to disk). Normal CLI exit zeroes only the CLI process's memory while preserving the agent cache, so subsequent CLI commands reuse the session until `unlock_idle_ttl` (default `15m`) expires.
- **Interactive CLI on-demand unlock**: Across `ssh`, `exec`, `scp`, `sftp`, `tunnel`, `mux start`, `playbook run`, `hosts probe`, and `creds enroll-*`/`rotate`/`migrate`/`delete`/`gc`, if a referenced `passphrase` offline store is locked, interactive CLI commands prompt serially for the master passphrase before dialing, dispatching concurrent workers, or collecting new secrets, and populate the local agent cache.
- **Non-interactive fail-closed**: Under MCP, `--policy strict_agent`, `--json`, `BatchMode=yes`, `non_interactive: true` stores, TUI Alt-Screen (press `Ctrl+U` inside TUI), and read-only `doctor`, XOps never prompts and fails closed with `vault_locked`.
- **Immediate lock and eviction**: Running `xops creds lock [--store <store>]` immediately zeroes local process memory and evicts the DEK from the local unlock agent; the agent exits automatically once empty. `restore`, `reencrypt`, and `rewrap` (when switching to `key_file`) also evict stale cached DEKs immediately.
- **MCP isolation**: Persistent `xops mcp` never connects to the CLI unlock agent. Instead, it supports startup-only, process-scoped read-only unlock. See [Offline Encrypted Vault](./offline-store) and [MCP Server and HTTP Streaming](./mcp-http).

### Interactive Enrollment and Atomic Rotation

XOps never accepts plaintext secrets in CLI flags. Enrollment and rotation capture secrets interactively and verify writes atomically:

```bash
# Enroll a login password to create, upgrade in place, or replace an identity (uses default_store by default)
xops creds enroll-password --id id-app --user app --desc "App login" --tag prod
xops creds enroll-password --id existing-agent-id                       # secretless identity upgrades in place without --replace, preserving metadata
xops creds enroll-password --id id-app --ref os_keychain/app-login --replace  # secret-bearing identity still requires --replace to recycle old refs
xops creds enroll-password --node web-01 --store offline               # node shortcut (in-place if exclusive; forks id-<node> & rebinds if shared/inherited)

# Enroll an encrypted private key passphrase (verifies decryption locally and binds key_fingerprint)
xops creds enroll-key --id id-deploy --user deploy --key-path ~/.ssh/id_ed25519
xops creds enroll-key --id id-deploy --user deploy \
  --key-path ~/.ssh/id_ed25519 --cert-path ~/.ssh/id_ed25519-cert.pub \
  --fingerprint SHA256:... --store offline --replace

# Bind a sudo/su/doas privilege secret ref to a node (uses default_store by default)
xops creds set-node-privilege --node web-01

# Enroll RFC 6238 TOTP on an existing identity (hidden prompt -> canonical otpauth:// URI)
xops creds enroll-totp id-app --issuer Corp --account app@prod --algorithm SHA1 --digits 6 --period 30

# Attach a keyboard-interactive challenge rule (secret_ref | command | login_password | totp)
xops creds enroll-challenge id-app --rule-kind secret_ref --pattern '(?i)passcode:' --secret-ref offline/app-otp --name otp-rule
xops creds enroll-challenge id-app --rule-kind command --pattern '(?i)hardware token:' --command /usr/local/bin/yubi-otp --timeout 10s

# Atomically rotate a secret (write & verify new -> rewrite all 6 reference locations -> delete old)
xops creds rotate offline/old-pass --store offline
xops creds rotate offline/old-pass --new-ref os_keychain/new-pass --expected-revision <rev>
```

`rotate` updates all 6 inventory reference locations (login password, key passphrase, node privilege, profile privilege, TOTP, and challenge rules).

- **`enroll-password` in-place upgrade, metadata preservation, and `--node` shortcut**:
  - **Secretless upgrade without `--replace`**: if `--id` already exists without any Vault secret reference (e.g., `agent` or `password_prompt`), it upgrades in place without `--replace`; identities already holding Vault secrets still require `--replace` to recycle old refs.
  - **Metadata preservation**: on upgrade or `--replace`, omitted `--user`, `--desc`, `--tag`, and `sync_source` are preserved (`--user` remains required for brand-new identities).
  - **`--node <id|alias>` (exclusive with `--id`)**: upgrades an exclusive identity in place, or forks a dedicated `id-<node>` identity and atomically rebinds the node when its current identity is shared or inherited from a profile/`default_identity`.
  - **Other enrollment paths**: on an interactive TTY you can also run `xops hosts identity add --auth-kind password` or `xops hosts add --auth-kind password` (see [Hosts, Profiles, and Offline Sync](./hosts)), choose `password` inside the [TUI Workbench](./tui) node form, or batch-enroll CSV/XLSX password columns via CLI `xops config import --enroll-passwords`.

- **Auto-remember (`vault.remember_prompted`)**: After successful interactive authentication or privilege escalation in `ssh`, `exec`, `scp`, `sftp`, or `tunnel`, XOps saves unsaved targets and verified credentials according to `vault.remember_prompted` (`always | ask | never`). Interactive CLI defaults to `ask`; MCP, `strict_agent`, and `BatchMode` force `never`. Failed credentials and OTP/TOTP codes are never saved. Override per call with `--remember [--alias]` or `--no-remember`; declining or hitting a vault write error never interrupts a live session.
- **Offline vault maintenance and `pass`**: For `offline_aead`, maintenance commands (`inspect`, `rewrap`, `reencrypt`, `clone`, `restore`, `prune`) are covered in [Offline Encrypted Vault](./offline-store). XOps does not include a built-in `pass` backend; integrate `pass` through `external_helper` below.

### Cross-Store Batch Migration (`xops creds migrate`)

Move inventory-referenced secrets between two configured stores without re-typing plaintext passwords (for example, `offline` to `os_keychain` or an `external_helper` store). This command is not exposed over MCP.

```bash
# Preview the migration plan (no vault unlocks, no secret reads, no config writes)
xops creds migrate --from offline --to os_keychain --dry-run
xops creds migrate --from offline --to os_keychain --dry-run --json

# Migrate to OS keychain, delete unreferenced source items after commit, and switch default_store
xops creds migrate --from offline --to os_keychain --delete-source --set-default

# Migrate back to offline or another configured store (with optional revision guard)
xops creds migrate --from os_keychain --to offline --expected-revision <rev> --json
```

Key safety guarantees:

- **Store validation and unlock order**: `--from` and `--to` must be distinct configured stores; positional arguments are rejected. When secrets need migration, managed offline stores unlock source first, then target (`key_file` unlocks headlessly; locked `passphrase` stores fail closed in non-interactive runs with zero writes).
- **Readback verification and single atomic commit**: Covers all 6 inventory reference locations (login password, key passphrase, node privilege, profile privilege, TOTP, and challenge rules, including composite auth). Each secret written to the target store is immediately read back and verified in constant time before `~/.xops/config.yaml` is committed in a single atomic write.
- **Post-commit cleanup and default switch**: `--delete-source` runs only after config commit succeeds and retains any source item that is still referenced or held by an active staging lease (recorded in `source_retained`, exit code `0`). `--set-default` updates `vault.default_store` and rejects `kind: none`.

## Failure Recovery and Uncertain Durability (`uncertain_durability`)

Enrollment, rotation, and cross-store migration span both vault storage and `config.yaml`:

- **Confirmed not applied**: If a failure occurs before config commit takes effect, newly staged target secrets are cleaned up automatically (`compensated: true`), leaving existing config and secrets intact.
- **Uncertain durability (`uncertain_durability: true`, `do_not_retry: true`)**: For example, when file rename succeeds but directory sync reports an error. XOps does not retry, does not delete old or new secrets, and skips `--set-default`. Inspect `~/.xops/config.yaml` and run `xops creds doctor` before manual cleanup.

## External Credential Helper Protocol (`external_helper`)

With `kind: external_helper`, XOps exchanges strict JSON v2 messages with your helper executable over `stdin`/`stdout`. Secrets are sent only via `stdin`, never in CLI arguments or environment variables. Default timeout is **15s** and max response size is **64 KiB**.

**Requests (XOps → helper `stdin`)**:

```json
{"protocol_version":2,"non_interactive":true,"action":"get","store":"corp_kms","item":"web-pass"}
```

```json
{"protocol_version":2,"non_interactive":true,"action":"store","store":"corp_kms","item":"web-pass","secret_b64":"<base64>"}
```

```json
{"protocol_version":2,"non_interactive":true,"action":"erase","store":"corp_kms","item":"web-pass"}
```

**Responses (helper `stdout` → XOps; unknown JSON keys are rejected)**:

- `get` success: `{"secret_b64":"<base64>"}`
- `store` / `erase` success: `{"code":"ok"}` (or exit code `0` with empty stdout)
- Controlled error codes: `not_found` (alias `not-found`), `locked`, `denied` (aliases `permission_denied`, `permission-denied`), `unavailable`, `invalid`, `unsupported`.
- An optional `message` field is ignored. XOps never echoes raw helper diagnostic text or `stderr`, preventing accidental secret reflection.
- Every `store` call is immediately followed by a `get` readback and constant-time equality check.

## Related Documentation

- [Offline Encrypted Vault (AEAD)](./offline-store)
- [Hosts, Profiles, and Offline Sync](./hosts)
- [Config Reference](../reference/config)
- [Troubleshooting](../troubleshooting/)
