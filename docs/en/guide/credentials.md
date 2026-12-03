# Credential Routing and Vault

XOps v2 enforces **zero plaintext secrets in config files and CLI flags**. `~/.xops/config.yaml` and import bundles store only `<store>/<item>` secret references (`SecretRef`). Actual secret bytes are routed through a multi-backend `RouterVault` and consumed exclusively inside single-goroutine scoped `SecretBox` closures that `clear()` buffers on exit.

## 1. Four Supported Vault Backends

Declare one or more named stores under `vault.stores` in `~/.xops/config.yaml` and select `vault.default_store`. If `vault.stores` is omitted, XOps automatically wires default `offline` (`offline_aead`) and `os_keychain` stores with `offline` as the default backend.

| `kind` | Implementation | Best For |
| --- | --- | --- |
| `offline_aead` | Built-in offline encrypted dirfd vault (Argon2id + XChaCha20-Poly1305 AEAD; see [Offline Encrypted Vault](./offline-store)) | Zero external dependencies on headless servers, containers, and air-gapped hosts |
| `os_keychain` | Native platform keychain (`CGO_ENABLED=0` pure Go):<br>- **Windows**: Windows Credential Manager (`CREDENTIALW`)<br>- **macOS**: `Security.framework` Keychain (`purego`)<br>- **Linux**: FreeDesktop Secret Service over D-Bus (`godbus`, DH AES-128-CBC with `plain` fallback)<br>- Other OSes (e.g. FreeBSD): returns `unsupported` | Desktop workstations needing seamless unlock across interactive and unattended runs |
| `external_helper` | Stdin/stdout JSON v2 subprocess protocol for external secret managers (`pass`, 1Password CLI, Bitwarden, corporate KMS wrappers) | Team-shared secret managers and enterprise KMS integration |
| `none` | Explicitly disabled slot; every read/write fails closed with `unsupported` | Pure `ssh-agent` or zero-stored-secret compliance environments |

### Multi-Backend Config Example (`~/.xops/config.yaml`)

```yaml
version: 2
vault:
  default_store: offline
  remember_prompted: ask # always | ask | never
  stores:
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: passphrase       # passphrase (default) | key_file (headless 32-byte key file)
      # key_file: ~/.xops/vault.key # required for key_file; 0600/Owner-Only, outside MCP sandboxes
      read_only: false         # blocks all writes/rotations/deletes (forced true in MCP mode)
      non_interactive: false   # fails closed instead of prompting for passphrases
      unlock_idle_ttl: 15m     # auto-lock idle duration (MCP injects 5m default for key_file)
      prompt_timeout: 2m       # interactive prompt timeout
      unlock_timeout: 30s      # unlock operation timeout
    keychain:
      kind: os_keychain
      read_only: false
    corp_kms:
      kind: external_helper
      command: /usr/local/bin/xops-kms-helper
      args: ["--profile", "prod"]
      timeout: 15s
      read_only: false
    disabled_slot:
      kind: none
```

> Field ownership is enforced strictly per backend kind during YAML decode (for instance, `path`/`unlock`/`key_file`/`non_interactive`/`unlock_idle_ttl`/`prompt_timeout`/`unlock_timeout` belong exclusively to `offline_aead`, `command`/`args`/`timeout` belong exclusively to `external_helper`, and `read_only` applies to `offline_aead`/`os_keychain`/`external_helper` but is rejected on `none`). To migrate legacy offline vaults or OS keychain entries from v1, see [Migrating from v1 to v2](./migration).

## 2. `xops creds` / `xops vault` Lifecycle Commands

Primary command: `xops creds` (aliases: `cred`, `vault`). All subcommands support `--json` and `--policy`; `status`, `init`, `unlock`, and `lock` accept optional **`--store <name>`** to target a specific configured store:

```bash
# Inspect vault lifecycle state (including per-store store_statuses and unlock_mode)
xops creds status --json
xops creds status --store offline --json

# Initialize, unlock, and lock a target offline vault (key_file mode runs headlessly)
xops creds init --store offline
xops creds unlock --store offline
xops creds lock --store offline

# Read-only health check across all inventory references (--skip-probe checks metadata only)
xops creds doctor
xops creds doctor --skip-probe --json
# Full inventory + vault read-only check across all configured stores (offline_aead, os_keychain, external_helper):
xops doctor --check-vault --json

# Find every inventory location referencing a secret (all 6 persisted locations: password, passphrase, node & profile privilege, TOTP, challenge)
xops creds refs offline/web01-pass

# Delete an unreferenced secret (refuses with still_referenced if still in use)
xops creds delete offline/unused-item

# Safe garbage collection for candidate refs (retains referenced entries; reports deleted/retained/missing)
xops creds gc offline/cand-1 offline/cand-2 --json
```

### Interactive Enrollment and Atomic Rotation (Zero Plaintext Flags)

XOps v2 never accepts plaintext passwords on the command line. Enrollment and rotation run interactively through `VaultSagaFSM`:

```bash
# 1. Enroll a login password and atomically create/replace a password Identity
xops creds enroll-password --id id-app --user app --store offline --desc "App login" --tag prod
# Or target an explicit ref and replace an existing identity:
xops creds enroll-password --id id-app --user app --ref offline/app-login --replace

# 2. Enroll an encrypted private key passphrase: verifies decryption and binds key_fingerprint (INV-F1)
xops creds enroll-key --id id-deploy --user deploy --key-path ~/.ssh/id_ed25519 --store offline
# Optional certificate path and expected fingerprint verification:
xops creds enroll-key --id id-deploy --user deploy \
  --key-path ~/.ssh/id_ed25519 --cert-path ~/.ssh/id_ed25519-cert.pub \
  --fingerprint SHA256:... --store offline --replace

# 3. Bind a sudo/su/doas privilege secret to a node
xops creds set-node-privilege --node web-01 --store offline

# 4. Enroll RFC 6238 TOTP on an identity (hidden interactive prompt -> canonical otpauth:// URI; zero plaintext CLI args)
xops creds enroll-totp id-app --store offline --issuer Corp --account app@prod --algorithm SHA1 --digits 6 --period 30

# 5. Attach a keyboard-interactive challenge rule (secret_ref | command | login_password | totp)
xops creds enroll-challenge id-app --rule-kind secret_ref --pattern '(?i)passcode:' --secret-ref offline/app-otp --name otp-rule
xops creds enroll-challenge id-app --rule-kind command --pattern '(?i)hardware token:' --command /usr/local/bin/yubi-otp --timeout 10s

# 6. Atomically rotate a secret across all 6 persisted reference locations in the inventory graph (including node & profile privilege)
xops creds rotate offline/old-pass --store offline
xops creds rotate offline/old-pass --new-ref keychain/new-pass --expected-revision <rev>
```

> **Offline Vault Maintenance**: For `offline_aead` stores, XOps v2 also provides `creds inspect`, `creds rewrap` (passphrase change or `passphrase <-> key_file` switch with CAS `config.yaml` sync), `creds reencrypt` (DEK generation rotation), `creds clone`, `creds restore`, and `creds prune` — see [Offline Encrypted Vault](./offline-store). Built-in `pass` backend support is permanently excluded; integrate `pass` through `external_helper` below.

## 3. VaultSagaFSM and `UncertainDurability` Safety Rules

Credential enrollment and rotation span multiple durable stores (vault write + readback verification, CAS commit to `config.yaml`, then old-secret cleanup). `VaultSagaFSM` classifies failure states strictly:

- **Confirmed not applied (`NotApplied`)**: Automatically compensates by deleting the newly created unreferenced secret (`compensated: true`).
- **Applied with uncertain durability (`Applied && !Durable` → `uncertain_durability: true`, `do_not_retry: true`)**: For example, when rename succeeded but directory sync returned an error. XOps **neither retries nor deletes old or new credentials** and instructs you to inspect disk state and run `xops creds doctor`.

## 4. External Credential Helper Protocol (`external_helper`)

With `kind: external_helper`, XOps communicates with the helper over `stdin`/`stdout` using strict JSON v2 frames (plaintext travels only via `stdin` pipe, never argv or env, bounded by response-size and timeout limits):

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

**Responses (helper `stdout` → XOps; unknown JSON members are rejected)**:

- `get` success: `{"secret_b64":"<base64>"}`
- `store` / `erase` success: `{"code":"ok"}` (or exit 0 with empty stdout)
- Controlled error codes: `not_found`, `locked`, `denied`, `unavailable`, `invalid`. XOps maps only controlled codes and **never echoes arbitrary helper stderr/diagnostics** to prevent secret reflection.
- Every `store` is immediately followed by a `get` readback verified with constant-time `SecretBox.Equal`.
