# Troubleshooting

This guide covers the most common operational errors in XOps v2 across configuration, vaults, guardrails, audit circuit breaking, MCP sandboxing, SFTP/SCP transfers, and ControlMaster multiplexing.

## 1. Configuration Rejected (`version: 2`, Unknown Fields, or Permissions) or `legacy_config_detected`

- **Symptom**: Errors mentioning unsupported schema version, unknown YAML fields, trailing documents, unsafe directory permissions, or `legacy_config_detected` in `xops doctor`.
- **Cause & Fix**:
  1. XOps v2 reads `~/.xops/config.yaml` (override with `XOPS_HOME`) using strict **`version: 2`** and `KnownFields(true)`. Legacy v1 `xops_config.yaml` and plaintext password keys are never supported. If upgrading from v1, use the standalone **`xops-migrate`** binary (`xops-migrate plan` then `apply`) and archive/remove the legacy `xops_config.yaml` once verified to clear `legacy_config_detected`; see [Migrating from v1 to v2](../guide/migration).
  2. Validate field names against the [Config Schema v2 Reference](../reference/config), or rebuild inventory via `xops config import --format openssh|csv`.
  3. Ensure `~/.xops` has owner-only permissions (`0700` on Unix, protected Owner-Only DACL on Windows), and never place `policy.guardrail.audit_log` directly in the bare `$HOME` directory. Preview safe fixes with `xops doctor --fix --dry-run`, then apply deterministically with `xops doctor --fix --yes --class permissions,audit_reconcile,vault_prune,key_fingerprint`.

## 2. `AuthPrivateKey` Fails with `ErrSignerUnavailable` Under MCP

- **Symptom**: A node connects normally with `xops ssh` using a local private key file, but fails under `xops mcp serve` with `ErrSignerUnavailable`.
- **Cause**: MCP mode physically sets **`OperatorReadFS == nil`** to prevent reading arbitrary host files (including `~/.ssh/id_ed25519`).
- **Fix**:
  1. Load your private key into **`ssh-agent`** (`ssh-add ~/.ssh/id_ed25519` on Unix with `SSH_AUTH_SOCK` exported to the MCP process; on Windows, start the `ssh-agent` service so `\\.\pipe\openssh-ssh-agent` is active and run `ssh-add`).
  2. Configure the node's Identity as `kind: agent` (or include `agent` in a `composite` auth chain).

## 3. Vault Locked, Uninitialized, Multi-Store Doctor, or OS Keychain Issues

- **Diagnose**:

  ```bash
  xops creds status --json
  xops doctor --check-vault --json
  xops doctor --json
  ```

- **Offline Vault (`offline_aead`)**:
  - `Uninitialized`: Run `xops creds init [--store <name>]` (**never delete `vault.meta.json` and re-init over existing `items/*.enc` files**).
  - `Locked`: Offline vault unlock lives only in process memory; for unattended batch runs or read-only MCP servers, configure `unlock: key_file` (with a 32-byte `0600` / Owner-Only DACL `vault.key` stored outside MCP sandboxes, or switch online via `xops creds rewrap --mode key_file --key-file ~/.xops/vault.key`), or use `os_keychain`, `external_helper`, or `ssh-agent`.
  - Maintenance & cleanup: Run `xops creds inspect` to check KDF parameters and DEK generation (`generation == 0` vaults upgrade cleanly to `generation 1` via `xops creds reencrypt`); clean interrupted temp leftovers safely with `xops creds prune --dry-run` / `xops creds prune` or `xops doctor --fix --yes --class vault_prune`.
- **Linux `os_keychain`**: Requires an active D-Bus user session (`DBUS_SESSION_BUS_ADDRESS`) and a running Secret Service daemon (GNOME Keyring / KWallet). In headless SSH/container environments, switch to `offline_aead` or `external_helper`.
- **macOS `os_keychain` (`-25293` / `-25308`)**: After upgrading binaries, macOS Keychain code-signature (CDHash) ACLs may block silent reads of existing items with `OSStatus -25293` (`errSecAuthFailed`) or `-25308` (`errSecInteractionNotAllowed`). Authorize the new binary via "Always Allow" in an interactive desktop session, update item ACLs in Keychain Access, or migrate secrets to `offline_aead` (see [Migrating from v1 to v2](../guide/migration)).

## 4. `outcome_unknown` (`do_not_retry: true`) or `uncertain_durability`

- **Symptom**: Execution exits `255` with `OutcomeUnknown` / `do_not_retry: true`, or a `xops creds` saga returns `uncertain_durability: true`.
- **Rule (Never Blindly Retry)**:
  1. **Remote `OutcomeUnknown`**: The command may already have taken effect before the channel dropped. Verify remote state with read-only checks (`xops sftp stat`, read-only `xops exec`) and `xops audit tail` before deciding whether to re-run.
  2. **Vault `UncertainDurability` (`Applied && !Durable`)**: Do not retry or delete old/new credentials automatically. Run `xops creds doctor` and `xops hosts list` to verify what persisted on disk, then clean up safely with `xops creds gc`.

## 5. `strict_agent` Triggers `engine_halted` (`SECURITY GATE HALTED`)

- **Symptom**: MCP endpoints return HTTP `503` (`code: "gate_halted"`), or CLI/TUI reports `engine_halted`.
- **Cause**: Under `strict_agent`, a post-write failure to `audit.jsonl` (disk full, permission change, or corrupted directory) irreversibly halts the Engine and revokes all active managed handles.
- **Fix**:
  1. Check free disk space and permissions on `~/.xops/` and `audit.jsonl`.
  2. Run `xops audit reconcile --json` to reconcile stale locks and inspect recent events via `xops audit tail --limit 20`.
  3. Restart the MCP server / Engine process once underlying storage health is restored.

## 6. Host Key Verification Failures (`host_key_unknown` / `host_key_mismatch` / `host_key_revoked`)

- Under non-interactive batch, Playbook, or MCP runs, default `StrictHostKeyChecking=ask` fails closed on unknown host keys (`host_key_unknown`). Verify the fingerprint once via interactive `xops ssh <target>` to record it in `known_hosts`.
- On `host_key_mismatch` or `host_key_revoked`, verify whether the server was legitimately rebuilt before updating `known_hosts`; never disable host-key checks blindly.

## 7. SFTP / SCP Symlink Rejection, Anchor Mismatch, or Transfer Recovery

- **`symlink_rejected`**: Downloads and recursive uploads (`scp -r`) reject escaping symlinks by default; only single-file uploads may opt into `--symlink-policy follow_operator_source`, while downloads allow only `reject` or `contained_relative`.
- **`remote_anchor_mismatch` / `patch_conflict`**: The remote file's type or `(dev, ino)` changed during `sftp patch` or atomic write; re-read the file and re-apply your edit cleanly.
- **Interrupted Transfers**: Run `xops sftp recover --json` to inspect dual-generation WAL journals. Resume healthy pending transfers with `scp --resume` or MCP `transfer` `resume`; inspect remote digests manually before touching any `TransferUncertainCommit` entry.

## 8. ControlMaster Socket Issues or Daemon Exit

- Probe an existing control socket with `xops mux check -S <socket> <target>`; starting a new master via `xops mux start` automatically probes and cleans stale sockets left by crashed masters.
- If foreground `xops mux daemon` exits immediately, verify that neither `ControlMaster=ask/autoask` nor interactive prompts are required—headless foreground daemon mode fails closed rather than hanging. When you need interactive authentication/Vault unlock before detaching into the background, use `xops ssh -f` (which automatically uses interactive detach when an offline Vault is locked).
- If `xops ssh` fails before dial with `unsupported`, verify you have not set a non-owner permission bit in `StreamLocalBindMask` on Windows (Windows supports only default `"0177"` Owner-Only DACL) or requested L2 TUN `ethernet` mode (only L3 `point_to_point` is supported).

## 9. MCP HTTP Non-Loopback Failure, Bearer Token Conflict, or Sandbox Exclusion

- **Non-loopback startup failure**: Running `--transport http --allow-non-loopback` requires exactly one Bearer token source (`--token-ref`, `--token-file`, or `--token-env`, or YAML `mcp.auth.*`); specifying multiple sources fails closed immediately.
- **Sandbox exclusion error**: Neither `vault.*.key_file` nor `mcp.auth.token_file` may reside inside `transfer_root` or `artifact_root`. Keep key and token files in a private directory such as `~/.xops/` with `0600` / Owner-Only DACL permissions.
