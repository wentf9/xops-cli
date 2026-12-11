# Troubleshooting

This guide covers common operational issues in XOps across configuration, vaults, guardrails, audit halts, MCP sandboxing, SFTP/SCP transfers, and ControlMaster multiplexing.

### Quick Error Index

| Error / Symptom | Jump To |
| --- | --- |
| `not_configured` / `unsupported schema version` / unknown YAML key / `legacy_config_detected` | [1. Missing Config, Rejected Config, or Legacy Config Detected](#_1-missing-config-not-configured-configuration-rejected-or-legacy-config-detected) |
| `startup-configured MCP key allowlist` / MCP key permission, symlink, or passphrase error | [2. Private-Key Auth Fails Under MCP](#_2-private-key-auth-fails-under-mcp) |
| `vault_locked` / `uninitialized` / MCP passphrase unlock / macOS `OSStatus -25293` / `-25308` | [3. Vault Locked, Uninitialized, MCP Startup Unlock, or OS Keychain Issues](#_3-vault-locked-uninitialized-mcp-startup-unlock-or-os-keychain-issues) |
| `outcome_unknown` / `do_not_retry: true` / `uncertain_durability` | [4. Uncertain Outcome or Uncertain Durability](#_4-outcome-unknown-do-not-retry-true-or-uncertain-durability) |
| `engine_halted` / `gate_halted` / `SECURITY GATE HALTED` | [5. `strict_agent` Triggers Circuit Break](#_5-strict-agent-triggers-engine-halted-security-gate-halted) |
| `host_key_unknown` / `host_key_mismatch` / `host_key_revoked` | [6. Host Key Verification Failures](#_6-host-key-verification-failures-host-key-unknown-host-key-mismatch-host-key-revoked) |
| `symlink_rejected` / `already_exists` / `remote_anchor_mismatch` / `patch_conflict` | [7. SFTP / SCP Symlink, Overwrite, Anchor, or Recovery Issues](#_7-sftp-scp-symlink-rejection-overwrite-protection-anchor-mismatch-or-transfer-recovery) |
| Stale ControlMaster socket / `mux daemon` exit / `unsupported` | [8. ControlMaster Socket Issues or Daemon Exit](#_8-controlmaster-socket-issues-or-daemon-exit) |
| `-32002 elicitation_unsupported` / `400 invalid_header` / `403 session_mismatch` / sandbox exclusion | [9. MCP Elicitation, HTTP Auth, Stream, or Sandbox Errors](#_9-mcp-elicitation-unsupported-http-auth-conflicts-transfer-stream-errors-or-sandbox-exclusion) |
| Persisted `privilege` not applied / missing `doas`/`sudo` (`not_found`) | [10. Privilege Escalation Not Applied or Missing Binary](#_10-privilege-escalation-not-auto-applied-or-missing-doas-sudo-not-found) |

## 1. Missing Config (`not_configured`), Configuration Rejected, or `legacy_config_detected`

- **Symptom**: Commands exit `1` with `error_code: "not_configured"` (missing `~/.xops/config.yaml`), or report unsupported schema version, unknown YAML fields, trailing documents, unsafe permissions, or `legacy_config_detected` in `xops doctor`.
- **Fix**:
  1. **Missing `~/.xops/config.yaml` (`not_configured`)**:
     - XOps no longer auto-bootstraps `config.yaml` on first write; only `init`, `config init`/`formats`/`schema`, `help`, `version`, `upgrade`, and `--help` run without `config.yaml`.
     - For a fresh setup, run **`xops init`** (or `xops init --store offline --unlock key_file` in non-interactive/CI environments) to create `config.yaml` and initialize the default vault.
     - If a legacy `xops_config.yaml` is also detected, run **`xops-migrate plan`** and **`xops-migrate apply`** instead for a lossless upgrade.
  2. **Legacy config or `legacy_config_detected`**:
     - XOps `v0.17.0+` reads `~/.xops/config.yaml` (override with `XOPS_HOME`) using strict `version: 2` validation and never loads legacy `<= v0.16.0` `xops_config.yaml` files (neither `< v0.12.0` nor `v0.12.0` – `v0.16.0`) or plaintext password keys.
     - Once migrated and verified, archive or remove the old `xops_config.yaml` to clear `legacy_config_detected`; see [Upgrading from ≤ v0.16.0](../guide/migration).
  3. **Fix fields or re-import**: Check field names against [Config Reference](../reference/config) (legacy `policy.guardrail.no_elicit_fallback` was removed—delete it and configure `approval_threshold` or `node_overrides` explicitly), or re-import clean inventory via `xops config import ~/.ssh/config` or `xops config import ./hosts.csv`.
  4. **Tighten permissions and run safe fixes**:
     - Ensure `~/.xops` has owner-only permissions (`0700` on Unix, current-user ACL on Windows) and never place `policy.guardrail.audit_log` directly in bare `$HOME`.
     - Preview fixes with `xops doctor --fix --dry-run`, then apply with `xops doctor --fix --yes --class permissions,audit_reconcile,vault_prune,key_fingerprint` (add `--class orphan_prune` explicitly if you also want to clean unreferenced orphan assets).

## 2. Private-Key Auth Fails Under MCP

- **Symptom**: A node connects fine with `xops ssh` using a local private key, but fails under `xops mcp serve` with:
  - Not in the startup allowlist (`startup-configured MCP key allowlist`);
  - Symlink key rejected (`symlink_policy_denied`) or wide permissions (`permission denied` / `execution_error`);
  - Encrypted key missing passphrase (`private key requires passphrase...` / `execution_error`).
- **Cause**: MCP mode forbids arbitrary host file reads and host TTY prompts, loading private keys strictly through a startup-frozen read-only allowlist derived from `config.yaml` with regular-file, non-symlink, and owner-only permission checks.
- **Fix**:
  1. **Restart MCP after adding keys**: Private-key paths added to `config.yaml` after startup (including via MCP `nodes`) are rejected until `xops mcp serve` is restarted.
  2. **Fix permissions and symlinks**: Make sure the private key is a regular non-symlink file with owner-only permissions (`chmod 600 ~/.ssh/id_ed25519` on Unix; current-user ACL on Windows) and sits outside `--transfer-root` / `--artifact-root`.
  3. **Passphrase-protected keys** (choose one):
     - **Enroll in Vault**: Run **`xops creds enroll-key --id <id> --user <u> --key-path <path> --replace`** via CLI to store `passphrase_ref` and `key_fingerprint` in a vault MCP can read (`os_keychain`, an `unlock: key_file` offline store, or a `passphrase` offline store unlocked at MCP startup).
     - **Use `ssh-agent`**: Preload the key into **`ssh-agent`** (`ssh-add` with `SSH_AUTH_SOCK` on Unix, or the `ssh-agent` service on Windows).

## 3. Vault Locked, Uninitialized, MCP Startup Unlock, or OS Keychain Issues

- **Diagnose**:

  ```bash
  xops creds status --store offline --json   # Inspect a specific offline vault
  xops doctor --check-vault --json           # Inspect all configured vault stores (store_statuses)
  xops doctor --json
  ```

- **Offline Vault (`offline_aead`)**:
  - `uninitialized`: For first-time setup of `config.yaml` and the default offline store, run **`xops init`** (or `xops init --store offline`). For an extra custom offline store declared in an already-initialized `config.yaml`, run `xops creds init --store <custom>` (**never delete `vault.meta.json` and re-init over existing ciphertext files**).
  - **`locked` (CLI)**:
    - **Interactive CLI**: `ssh`, `exec`, `scp`, `sftp`, `tunnel`, `mux start`, `playbook run`, `hosts probe`, and `creds` automatically prompt to unlock locked `passphrase` offline stores and cache the DEK in the local same-user unlock agent (`~/.xops/run/va.sock`) for `unlock_idle_ttl` (default `15m`). You can also pre-unlock with **`xops creds unlock [--store <store>]`** and evict immediately with `xops creds lock`.
    - **Non-interactive & read-only contexts**: `--json`, `BatchMode=yes`, `--policy strict_agent`, `non_interactive: true` stores, TUI Alt-Screen (press `Ctrl+U` inside the TUI), and read-only `doctor` fail closed with `vault_locked`.
    - **Resolution**: Pre-unlock via `xops creds unlock` (for CLI `passphrase` stores with `non_interactive: false`), switch to headless `unlock: key_file` via `xops creds rewrap --store offline --mode key_file --key-file ~/.xops/vault.key` (specify a path that does not yet exist), or use `os_keychain`, `external_helper`, or `ssh-agent`.
  - **MCP `passphrase` startup-unlock issues**:
    - Persistent `xops mcp` **never connects to the CLI unlock agent (`run/va.sock`)** and never prompts at runtime. If started headlessly without an unlock channel while a `passphrase` store is locked, MCP prints a non-blocking warning on `stderr` and vault-backed operations later fail with `vault_locked`.
    - Supported startup unlock channels:
      - `--transport http` (interactive TTY): auto-prompts on `stderr`/TTY (pass `--unlock-vault` to require it);
      - `--transport http` (headless pipe): pass `--unlock-passphrase-stdin` (HTTP only; rejected on `stdio` with exit code `2`);
      - Both `http` and `stdio`: pass `--unlock-passphrase-env <VAR>`;
      - `--transport stdio` (with controlling `/dev/tty`): pass `--unlock-vault` to prompt on `/dev/tty` without touching JSON-RPC `stdin`/`stdout`.
    - When multiple locked `passphrase` stores exist and you use a single-secret source (`--unlock-passphrase-stdin` or `--unlock-passphrase-env`), specify `--unlock-store <store>` explicitly. Unknown, non-`passphrase`, or uninitialized store names, empty stdin/env, or wrong passphrases fail fast before binding listeners.
    - Startup-unlocked MCP `passphrase` stores remain unlocked for the entire MCP process lifetime (`UnlockIdleTTL = 0`) and wipe on exit; for completely unattended headless MCP, switch to `unlock: key_file` (`5m` default idle auto-lock TTL).
  - Maintenance & cleanup: Run `xops creds inspect --store offline` to check KDF params and DEK generation; clean leftover temp files with `xops creds prune --store offline --dry-run` / `xops creds prune --store offline` or `xops doctor --fix --yes --class vault_prune --store offline`.
- **Linux `os_keychain`**: Requires an active D-Bus user session (`DBUS_SESSION_BUS_ADDRESS`) and a running Secret Service daemon (GNOME Keyring / KWallet). In headless SSH/container environments, use `offline_aead` or `external_helper`.
- **macOS `os_keychain` (`OSStatus -25293` / `-25308`)**: After upgrading binaries, macOS Keychain code-signature ACLs may block silent reads with `OSStatus -25293` (`errSecAuthFailed`) or `-25308` (`errSecInteractionNotAllowed`). Add the new binary to the entry's Access Control list in Keychain Access, or migrate secrets to `offline_aead` (see [Upgrading from ≤ v0.16.0](../guide/migration)).

## 4. `outcome_unknown` (`do_not_retry: true`) or `uncertain_durability`

- **Symptom**: Execution exits `255` with `outcome_unknown` / `do_not_retry: true`, or a `xops creds` enroll/rotate/migrate operation returns `uncertain_durability: true`.
- **Rule (Never Blindly Retry)**:
  1. **Remote `outcome_unknown`**: The command may have taken effect before the channel dropped. Verify actual remote state with read-only checks (`xops sftp stat`, read-only `xops exec`) and `xops audit tail` before deciding whether to re-run.
  2. **Vault `uncertain_durability`**: Never retry or delete old/new credentials automatically. Run `xops creds doctor` and `xops hosts list` to verify what persisted on disk, then clean up safely with `xops creds gc`.

## 5. `strict_agent` Triggers `engine_halted` (`SECURITY GATE HALTED`)

- **Symptom**: MCP endpoints return HTTP `503` (`code: "gate_halted"`), or CLI/TUI reports `engine_halted`.
- **Cause**: Under `strict_agent`, a post-write failure to `audit.jsonl` (full disk, bad permissions, or broken directory) irreversibly halts the engine and revokes all active managed handles.
- **Fix**:
  1. Check free disk space and permissions on `~/.xops/` and `audit.jsonl`.
  2. Run `xops audit reconcile --json` to clear stale crash locks and check recent entries with `xops audit tail --limit 20`.
  3. Restart the MCP server / process once storage is healthy again.

## 6. Host Key Verification Failures (`host_key_unknown` / `host_key_mismatch` / `host_key_revoked`)

- Under non-interactive batch, Playbook, or MCP runs, default `StrictHostKeyChecking=ask` fails closed on unknown host keys (`host_key_unknown`). Verify the fingerprint once via interactive `xops ssh <target>` to store it in `known_hosts`.
- On `host_key_mismatch` or `host_key_revoked`, verify whether the server was legitimately rebuilt before updating `known_hosts`; never blindly disable verification.

## 7. SFTP / SCP Symlink Rejection, Overwrite Protection, Anchor Mismatch, or Transfer Recovery

- **`symlink_rejected`**: Uploads and downloads default to strict `--symlink-policy reject` (human `stderr` prints allowed options). Supported policies by direction:
  - `skip`: supported for both uploads and downloads (single & recursive), skipping symlinks safely and reporting the count;
  - `follow`: **downloads only**, protected by 40-hop limit, cycle/containment checks, and regular-file-only local writes (in interactive shell: `get -L` or `set symlink-policy follow`);
  - `contained_relative`: **downloads only**, preserving relative symlinks that stay strictly inside the destination root;
  - `follow_operator_source`: **single-file uploads** and local file inputs only (in interactive shell: `put -L`). MCP sandboxes lock this to `reject`.
- **Non-interactive overwrite fails with `already_exists`**:
  - `scp`, `sftp`, and the interactive shell prompt before overwriting in interactive TTYs (`[y/N]` for a single file, `[y/n/a/s/q]` for multi-file or recursive transfers).
  - Non-TTY runs, `--json`, `BatchMode=yes`, batch uploads, and MCP fail closed instead.
  - Pass `-f`/`--force` (or `-n`/`--no-clobber`, mutually exclusive) in CLI scripts/batches, or pass `overwrite: true` (or `expected_anchor` on `file` / upload streaming `transfer`) in MCP.
- **`remote_anchor_mismatch` / `patch_conflict`**: The remote file changed concurrently or was replaced with a symlink during `sftp patch` or atomic write; re-read the file and re-apply your edit.
- **Interrupted Transfers**: Run `xops sftp recover --json` to inspect transfer journals. Resume healthy pending transfers with `scp --resume` or MCP `transfer` `resume`; verify remote digests manually before touching any `uncertain_commit` entry.

## 8. ControlMaster Socket Issues or Daemon Exit

- Probe an existing socket with `xops mux check -S <socket> <target>`; starting a new master with `xops mux start` automatically probes and cleans up stale sockets left by crashed masters.
- If headless foreground `xops mux daemon` exits immediately, verify that neither `ControlMaster=ask/autoask` nor interactive prompts are required. Headless foreground daemon mode requires `ControlMaster=yes` and non-interactive authentication; when interactive auth or Vault unlock is needed before detaching, use `xops ssh -f` or `xops mux start -f`.
- If startup fails with `unsupported`, verify you have not set group/other permission bits in `StreamLocalBindMask` on Windows (only `"0177"` is supported) or requested L2 TUN `ethernet` mode (only L3 `point_to_point` is supported).

## 9. MCP Elicitation Unsupported, HTTP Auth Conflicts, Transfer Stream Errors, or Sandbox Exclusion

- **`-32002 elicitation_unsupported`**:
  - Verify your MCP client negotiates **`2025-06-18`** or **`2025-11-25`** and declares Form Elicitation in `initialize` (`capabilities.elicitation: {}` or `{"form": {}}`).
  - Over Streamable HTTP, ensure `POST /mcp` explicitly sends **`Accept: application/json, text/event-stream`** (`*/*` and `q=0` do not count).
  - In trusted dev/lab setups needing unprompted `moderate`-risk execution, set `policy.guardrail.approval_threshold: dangerous` or target-scoped `node_overrides` in `config.yaml`.
- **HTTP `/transfers/{id}/stream` returns `400 invalid_header` or `403 session_mismatch`**: The deprecated `X-Xops-Approval` header was removed—remove it and approve `start(upload)`/`resume` once via `/mcp` first; ensure the stream request sends the exact `Mcp-Session-Id` that created the transfer.
- **Non-loopback startup failure**: Running `--transport http --allow-non-loopback` requires exactly one Bearer token source (`--token-ref`, `--token-file`, or `--token-env`, or YAML `mcp.auth.*`); specifying multiple sources fails closed.
- **Sandbox exclusion error**: `vault.stores.<name>.key_file`, `mcp.auth.token_file`, and **configured SSH private key files** must not reside inside `transfer_root` or `artifact_root`. Keep them in a private directory such as `~/.xops/` or `~/.ssh/` with owner-only permissions.

## 10. Privilege Escalation Not Auto-Applied or Missing `doas`/`sudo` (`not_found`)

- **Persisted `privilege` not applied automatically**: All XOps CLI commands (`ssh`, `exec`, `scp`, `sftp`, `playbook run`) enforce **strict opt-in escalation** and never inherit node `privilege` implicitly. Pass **`--priv`** to apply the node or profile's configured privilege (falling back to `auto` if unset or `none`), or pass `--sudo`/`--su`/`--doas`/`--privilege <method>` explicitly.
- **Missing remote binary returns `not_found`**: When `doas`/`sudo`/`su` is not installed on the target host (exit `127`), XOps reports `not_found` (`not_started`) with sanitized diagnostics rather than misreporting `auth_failed`. Install the binary or switch to `--priv` / `--privilege auto`.
