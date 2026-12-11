# Offline Encrypted Vault (`offline_aead`)

XOps's built-in offline encrypted vault (`kind: offline_aead`) is designed for headless Linux servers, containers, FreeBSD, portable workstations, and strict audit environments. It uses a versioned **v2 on-disk format (`format_version: 2`)**, performing atomic I/O inside a confined directory with sidecar file locks.

## Cryptographic Architecture and Unlock Modes

### Key Encryption Key (KEK) Unlock Modes

- **`unlock: passphrase` (default)**: Uses **Argon2id** (production defaults: `time = 3`, `memory = 64 MiB`, `threads = 1`, 16-byte random salt, 32-byte KEK). The production binary runs Argon2id inside a self-reexec **`--kdf-helper`** subprocess so large KDF working memory does not linger on the main process heap. Interactive CLI sessions reuse unlocked DEKs through a same-user local unlock agent, and persistent MCP supports startup-only read-only unlock.
- **`unlock: key_file` (headless key-file mode)**: Verifies that a 32-byte key file (e.g., `~/.xops/vault.key`) is a regular non-symlink file with owner-only permissions (Unix `0600`, Windows current-user ACL) and derives a 32-byte KEK with **HKDF-SHA-256** (32-byte salt, metadata `kdf: "hkdf-sha256"`). This supports unattended scripts and read-only MCP servers. Key files are forbidden inside MCP sandboxes (`transfer_root` / `artifact_root`).

### Envelope and Per-Item Encryption

- **DEK wrapping**: Initialization generates a random 32-byte Data Encryption Key (DEK), wraps it under the KEK using **XChaCha20-Poly1305 AEAD** (24-byte random nonce + AAD `xops-vault-v2:dek`), and stores it in `vault.meta.json`.
- **Per-item AEAD and readback check**: Each secret uses a fresh 24-byte random nonce and domain-separated AAD to prevent cross-item or cross-generation ciphertext swapping:
  - Initial generation (`generation == 0`): `xops-vault-v2:item:<store>/<item>`
  - After `reencrypt` (`generation >= 1`): `xops-vault-v2:item:gen-<N>:<store>/<item>`

  Every write is immediately read back from disk, decrypted, and verified in constant time, rolling back on mismatch.

## Directory Layout

Default location: `~/.xops/vault/` (configurable via `vault.stores.<name>.path`). Directory mode is `0700` and file mode is `0600` (Windows: current-user ACL only):

```text
~/.xops/
├── vault.key                   # Optional: 32-byte owner-only key file for unlock: key_file (outside MCP sandboxes)
├── run/
│   └── va.sock                 # Runtime: CLI passphrase same-user local unlock agent socket (auto-removed on lock/idle; unused by MCP)
└── vault/
    ├── vault.meta.json         # Metadata: format_version, kdf, kdf_time, kdf_memory_kib, kdf_threads, salt_b64, wrap_nonce_b64, wrapped_dek_b64, stores, generation, dek_key_id
    ├── vault.meta.json.lock    # Sidecar lock (Windows-safe)
    └── items/                  # generation == 0 items dir (switches to items-gen-<N>/ after reencrypt)
        ├── <sha256>.enc        # Encrypted item JSON: format_version, ref, nonce_b64, ciphertext_b64
        └── <sha256>.enc.lock   # Reusable per-item sidecar lock
```

Item filenames use `hex(SHA-256(store + "\x00" + item)) + ".enc"` to avoid case-insensitive collisions on Windows NTFS and macOS APFS as well as path-length limits. Payloads and AEAD AAD remain bound to the exact case-sensitive `store/item` reference.

## Configuration, Initialization, and Daily Use

### Config Example (`~/.xops/config.yaml`)

```yaml
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: key_file          # passphrase (default) | key_file
      key_file: ~/.xops/vault.key
      unlock_idle_ttl: 10m      # idle auto-lock TTL (default 15m; MCP: 0 for passphrase, 5m default for key_file)
      read_only: false
      non_interactive: false
      prompt_timeout: 2m        # interactive prompt timeout (default 2m)
      unlock_timeout: 30s       # unlock timeout (default 30s)
```

**Preparing `key_file` mode**:

- **First-time default offline vault**: Run `xops init --store offline --unlock key_file` (or choose `[2] key_file` interactively in `xops init`). XOps generates the owner-only 32-byte `~/.xops/vault.key`, initializes the vault, and writes `config.yaml` in one step.
- **Adding an extra custom `key_file` store to an existing `config.yaml`**: Pre-generate the key file before running `xops creds init --store <custom>` (Linux/macOS example):

  ```bash
  umask 077 && head -c 32 /dev/urandom > ~/.xops/custom-vault.key && chmod 600 ~/.xops/custom-vault.key
  ```

- **Switching an existing `passphrase` vault to `key_file`**: Run `xops creds rewrap --mode key_file` directly without creating the target key file beforehand. `rewrap` generates a new key file and fails if the target path already exists.

### Initialization and Lifecycle Commands

- Use `xops init` (or `xops init --store offline`) for first-time setup of `config.yaml` and the default offline store; no separate `creds init` step is needed.
- Use `xops creds init --store <custom>` only for additional custom offline stores declared in an already-initialized `config.yaml`.
- On desktops where `vault.default_store` is `os_keychain`, offline lifecycle commands (`status`, `init`, `unlock`, `lock`) require `--store <name>`.

```bash
# Initial setup for config.yaml and default offline vault (interactive mode choice, or pass --unlock key_file)
xops init --store offline

# Initialize an extra offline store declared in config.yaml (passphrase prompts; key_file reads key file headlessly)
xops creds init --store corp_offline

# Check a single store's state (JSON state is lowercase: uninitialized | locked | unlocked; locked key_file shows standby auto-unlock in human view)
xops creds status --store offline --json

# Manually unlock (caches session in local unlock agent) or lock (zeroes local memory and evicts agent cache)
xops creds unlock --store offline
xops creds lock --store offline

# Run read-only health checks (--json reports per-store store_statuses across all configured stores)
xops creds doctor
xops doctor --check-vault --json
```

### Unlock Session Model

Decrypted DEKs stay in memory only and are never written unencrypted to disk. Lifecycle and isolation rules differ by runtime mode:

#### 1. Same-User Local Unlock Agent (CLI `passphrase` Mode Only, `~/.xops/run/va.sock`)

- Enabled only in CLI mode for `offline_aead` stores with `unlock: passphrase` and `non_interactive: false`. MCP, `non_interactive: true` stores, and `key_file` stores never connect to the agent.
- Runs as a detached per-user daemon listening on an owner-only `AF_UNIX` socket (`<XOPS_HOME>/run/va.sock`). Every connection verifies same-UID/SID peer credentials, uses binary framing, writes nothing to disk, and enables process memory hardening (`PR_SET_DUMPABLE=0` on Linux, `RLIMIT_CORE=0` on Unix to disable core dumps).
- Normal CLI process exit clears only that command's own memory (`Close()`) and keeps the agent session cache intact, letting subsequent CLI commands reuse the unlocked vault until `unlock_idle_ttl` (default `15m`) expires. Once all entries expire or are evicted, the agent wipes memory and exits automatically.
- Running `xops creds lock [--store <store>]` immediately zeroes local memory and evicts the DEK from the agent. `restore`, `reencrypt`, and `rewrap` (when switching to `key_file`) also evict stale cached DEKs immediately.

#### 2. Interactive CLI On-Demand Auto-Unlock

- Across interactive CLI commands (`ssh`, `exec`, `scp`, `sftp`, `tunnel`, `mux start`, `playbook run`, `hosts probe`, and `creds enroll-*`/`rotate`/`migrate`/`delete`/`gc`), when a referenced `passphrase` offline store is locked, XOps prompts serially for the master passphrase before dialing, dispatching concurrent workers, or collecting secrets, then caches the session in the local agent.
- When an active reusable `ControlMaster` connection is hit, XOps skips login-credential pre-unlock while still unlocking explicit privilege password refs when needed.
- Under MCP, `--policy strict_agent`, `--json`, `BatchMode=yes`, `non_interactive: true` stores, TUI Alt-Screen (press `Ctrl+U` inside TUI), and read-only `doctor`, XOps never prompts and fails closed with `vault_locked`.

#### 3. Persistent MCP Startup-Only Unlock (No CLI Agent Dependency)

- Persistent `xops mcp` never connects to or spawns the CLI unlock agent (`SessionCache = nil`). It stays `ReadOnly = true`, `NonInteractive = true`, with zero runtime TTY access.
- During startup bootstrap (strictly before binding listeners and before loading `--token-ref`), `xops mcp` supports one-shot, process-scoped read-only unlock for locked `passphrase` offline vaults via:
  - Interactive TTY prompt under `--transport http` (or explicit `--unlock-vault`)
  - `--unlock-passphrase-stdin` (HTTP only)
  - `--unlock-passphrase-env <VAR>` (HTTP and `stdio`)
  - `--unlock-store <store>` (target store to unlock)
- Startup-unlocked `passphrase` vaults in MCP run with process-lifetime `UnlockIdleTTL = 0` (staying unlocked until MCP exits and zeroed on exit, avoiding silent re-lock after 15 minutes idle). MCP `key_file` stores retain their default `5m` idle auto-lock TTL and re-unlock headlessly on demand. See [MCP Server and HTTP Streaming](./mcp-http).

## Maintenance Commands (`inspect` / `rewrap` / `reencrypt` / `clone` / `restore` / `prune`)

All maintenance commands accept `--store <name>` and `--json`. Write maintenance commands take an exclusive lock; read-only `inspect` and `--dry-run` take a shared lock and make no disk writes:

```bash
# Inspect metadata, KDF params, active DEK generation, item counts, and leftover files (read-only)
xops creds inspect --store offline --json

# Change passphrase, tune Argon2id params, or switch passphrase <-> key_file (automatically syncs config.yaml)
xops creds rewrap --store offline
xops creds rewrap --store offline --mode passphrase --kdf-time 4 --kdf-memory 131072 --kdf-threads 2
xops creds rewrap --store offline --mode key_file --key-file ~/.xops/vault.key

# Rotate the DEK and atomically re-encrypt all items (upgrades generation 0 vaults to generation 1+)
xops creds reencrypt --store offline --dry-run
xops creds reencrypt --store offline --expected-generation 0

# Atomic backup clone and verified restore
xops creds clone --store offline --dest ./vault-backup --overwrite
xops creds restore --store offline --src ./vault-backup --force

# Clean leftover temp/superseded files from interrupted maintenance (preserves active .lock; IEC units in human output, integer bytes in --json)
xops creds prune --store offline --dry-run
xops creds prune --store offline
```

**`rewrap` and migration notes**:

- `--mode key_file --key-file <path>` generates a new 32-byte random key file. If `<path>` already exists on disk, `rewrap` fails with `already_exists` to prevent overwriting an existing key; always pass a new path.
- When overriding Argon2id parameters, all three flags must be provided together: `--kdf-time` (`1..64`), `--kdf-memory` (in **KiB**, range `64..1048576`, e.g. `131072` = 128 MiB), and `--kdf-threads` (`1..16`).
- To migrate secrets between `offline_aead` and `os_keychain` (or another configured store) without re-typing passwords, use `xops creds migrate --from <src> --to <dst>`. See [Credential Routing and Vault](./credentials).

### Maintenance and Recovery Rules

- **Forward compatibility from `generation == 0`**: Earlier v2 vaults upgrade to `generation == 1` (storing items under `items-gen-1/`) via `xops creds reencrypt`, with crash recovery and `prune` cleanup for old generations.
- **Never re-initialize over existing items**: Deleting `vault.meta.json` and re-running `xops creds init` generates a new random DEK that cannot decrypt existing ciphertexts.
- **Lost passphrases are unrecoverable**: `offline_aead` has no backdoor. If the master passphrase is lost, rotate credentials on target hosts and re-enroll them.

## Security Boundaries

- **Guarantees**: Plaintext secrets are never written to YAML configs, audit logs, structured events, CLI errors, playbook digests, or stdout. XOps-owned sensitive buffers (derived keys, KDF frames, temporary secret slices) are explicitly zeroed on scope exit. Reserved Go 1.27 `GOEXPERIMENT=runtimesecret` register/stack-clearing hooks are **experimental opt-in only and are not enabled in default source builds or official release binaries**.
- **Limits**: Same-host privileged process memory dumps and internal buffers inside upstream third-party libraries (such as `golang.org/x/crypto/ssh`) fall outside in-process zeroization guarantees. Combine the vault with OS user isolation, full-disk encryption, and least-privilege access.

## Related Documentation

- [Credential Routing and Vault](./credentials)
- [Upgrading from ≤ v0.16.0](./migration)
- [Config Reference](../reference/config)
- [Troubleshooting](../troubleshooting/)
