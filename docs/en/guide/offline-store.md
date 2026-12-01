# Offline Encrypted Vault (`offline_aead`)

XOps v2's built-in offline encrypted vault (`kind: offline_aead`) is designed for headless servers, containers, portable workstations, and strict security environments. It uses a clean-room **v2 on-disk format (`format_version: 2`)** backed 100% by `*os.Root` sandboxing and sidecar file locking.

## 1. Cryptographic Design & Dual Unlock Modes

`offline_aead` supports two KEK unlock modes:

- **`unlock: passphrase` (default)**: **Argon2id** (production defaults: `time = 3`, `memory = 64 MiB`, `threads = 1`, 16-byte CSPRNG salt, 32-byte KEK). The production binary automatically isolates Argon2id derivation in a cross-platform self-reexec **`--kdf-helper`** child process (dispatched before `i18n.LoadCatalog()` with zero `XOPS_HOME` touch and zero Linux cgroup dependency) to keep large KDF working memory off the main process heap.
- **`unlock: key_file` (headless key-file mode)**: Loads a 32-byte key file (e.g. `~/.xops/vault.key`) through `core/osfs.ReadVerifiedPrivateFile` (enforcing `0600` on Unix and a protected Owner-Only DACL on Windows), derives the 32-byte KEK via **HKDF-SHA-256** (`kdf: "hkdf-sha256"` in metadata), and unwraps the DEK headlessly for unattended batch runs and read-only MCP servers. `key_file` is strictly forbidden inside MCP `transfer_root`/`artifact_root` sandboxes.
- **Envelope Encryption (DEK Wrapping)**: Generates a random 32-byte Data Encryption Key (DEK) on initialization, wrapped under the KEK using **XChaCha20-Poly1305 AEAD** (24-byte random nonce + domain-separated AAD `xops-vault-v2:dek`) and stored in `vault.meta.json`.
- **Per-Item AEAD Encryption**: Each secret gets a fresh 24-byte nonce encrypted under the DEK with XChaCha20-Poly1305 and domain-separated AAD `xops-vault-v2:item:<store>/<item>`, preventing ciphertext substitution across refs.
- **Constant-Time Readback Verification (`PutAndVerify`)**: Every write is immediately re-read from disk, decrypted, and compared against the borrowed `SecretBox` using constant-time `crypto/subtle` equality; any mismatch rolls back the previous ciphertext or deletes the failed file.

## 2. Directory Layout and Cross-Platform Portability

Default path: `~/.xops/vault/` (configurable per store via `vault.stores.<name>.path`, directory mode `0700`, file mode `0600`, protected Owner-Only DACL on Windows):

```text
~/.xops/
├── vault.key                   # Optional: 32-byte Owner-Only key file for unlock: key_file (outside MCP sandboxes)
└── vault/
    ├── vault.meta.json         # Metadata: format_version=2, KDF (argon2id or hkdf-sha256), salt, wrapped_dek, stores
    ├── vault.meta.json.lock    # Sidecar lock (Windows-safe; data files are never locked before Rename)
    └── items/
        ├── <sha256>.enc        # Encrypted item JSON: format_version=2, ref, nonce_b64, ciphertext_b64
        └── <sha256>.enc.lock   # Reusable per-item sidecar lock (preserved on Delete for Unix flock safety)
```

> Filenames use `hex(SHA-256(store + "\x00" + item)) + ".enc"` to eliminate case-insensitive collisions on Windows NTFS / macOS APFS and prevent path-length issues, while the wire payload and AEAD AAD remain strictly bound to the exact case-sensitive `store/item` reference.

## 3. Initialization, Status, and Daily Use

Configure per-store unlock mode, idle auto-lock, read-only enforcement, and timeouts in `~/.xops/config.yaml`:

```yaml
vault:
  default_store: offline
  stores:
    offline:
      kind: offline_aead
      path: ~/.xops/vault
      unlock: key_file          # passphrase (default) | key_file
      key_file: ~/.xops/vault.key
      unlock_idle_ttl: 10m      # idle auto-lock TTL (MCP injects 5m default for key_file)
      read_only: false
      non_interactive: false
      prompt_timeout: 2m
      unlock_timeout: 30s
```

```bash
# 1. Initialize the offline vault (passphrase mode prompts; key_file mode initializes headlessly; fails if already initialized)
xops creds init
xops creds init --store offline

# 2. Check lifecycle state (Uninitialized / Locked / Unlocked, including per-store unlock_mode)
xops creds status
xops creds status --store offline --json

# 3. Unlock or lock (supports --store <name>)
xops creds unlock --store offline
xops creds lock --store offline

# 4. Run read-only diagnostics
xops creds doctor
xops doctor --check-vault --json
```

> **Process-Scoped Unlock & MCP Read-Only Boundary**: The decrypted DEK exists only in process memory and is **never written unencrypted to disk**.
> - Long-lived hosts (such as TUI or embedded engines) keep the vault unlocked until `unlock_idle_ttl` expires, `lock` is called, or the process exits.
> - For unattended short-lived CLI batch runs or MCP servers, you can use **`offline_aead` with `unlock: key_file`** (MCP forces `read_only: true` on all stores and injects a default `5m` `unlock_idle_ttl` for `key_file` stores when unset), or use **`os_keychain`**, **`external_helper`**, or **`ssh-agent`** for SSH keys.

## 4. Full Lifecycle Maintenance (`inspect` / `rewrap` / `reencrypt` / `clone` / `restore` / `prune`)

XOps v2 ships a full suite of maintenance commands for `offline_aead` stores (all support `--store <name>` and `--json`; write operations enforce `CapMutate` / `RiskDangerous` gating and cross-process `LockExclusive` while normal `PutAndVerify`/`Delete` hold `LockShared`):

```bash
# 1. Inspect metadata, KDF params, active DEK generation, item counts, and stale leftovers (read-only)
xops creds inspect --store offline --json

# 2. Change passphrase, tune Argon2id params, or switch passphrase <-> key_file (CAS-syncs config.yaml)
xops creds rewrap --store offline
xops creds rewrap --store offline --mode passphrase --kdf-time 4 --kdf-memory 131072 --kdf-threads 2
xops creds rewrap --store offline --mode key_file --key-file ~/.xops/vault.key

# 3. Rotate the DEK and atomically re-encrypt all items (upgrades generation == 0 vaults seamlessly to gen 1)
xops creds reencrypt --store offline --dry-run
xops creds reencrypt --store offline --expected-generation 0

# 4. Atomic backup clone and verified restore (sandboxed via ScopedRootFS)
xops creds clone --store offline --dest ./vault-backup --overwrite
xops creds restore --store offline --src ./vault-backup --force

# 5. Clean leftover temp/superseded files from interrupted maintenance (strictly preserves active .lock files)
xops creds prune --store offline --dry-run
xops creds prune --store offline
```

### Maintenance & Recovery Rules

- **`generation == 0` Forward Compatibility**: Earlier v2 offline vaults (defaulting to `generation == 0`) upgrade cleanly to `generation == 1` via `xops creds reencrypt`, with crash recovery and `prune` support.
- **Never re-initialize over existing items**: Deleting `vault.meta.json` and re-running `xops creds init` generates a brand-new DEK that cannot decrypt existing `items/*.enc` files.
- **Lost passphrases are unrecoverable**: There is no backdoor; rotate credentials on target hosts and re-enroll if the master passphrase is lost.

## 5. Honest Security Boundary

- **Guaranteed**: Secret plaintext never leaks into YAML config, audit logs, events, CLI errors, playbook digests, or stdout. XOps-owned buffers (`SecretBox`, derived keys, KDF frames) are explicitly zeroized via `clear()` on scope exit (with `goexperiment.runtimesecret` hooks isolated in `core/domain/secret`).
- **Explicit Limits**: Memory inspection by a privileged attacker on the same host and internal buffers inside upstream third-party libraries (such as `golang.org/x/crypto/ssh`) are outside in-process zeroization guarantees; combine with OS user isolation, disk encryption, and least-privilege access.
