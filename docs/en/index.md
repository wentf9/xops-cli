---
layout: home
hero:
  name: XOps CLI v2
  text: One binary for remote operations and guardrailed AI automation
  tagline: OpenSSH-compatible CLI, resumable SFTP/SCP, Bubble Tea v2 terminal workbench, AEAD encrypted vault, declarative Playbook v2, and a 7-tool sandboxed MCP server.
  image:
    src: /logo.svg
    alt: XOps CLI
  actions:
    - theme: brand
      text: Quick start
      link: /en/guide/getting-started
    - theme: alt
      text: Migrate from v1
      link: /en/guide/migration
    - theme: alt
      text: CLI reference
      link: /en/reference/
    - theme: alt
      text: Config schema v2
      link: /en/reference/config
features:
  - title: OpenSSH Interop, Unified Privilege & Mux
    details: Native 4-slot 52-option OpenSSH resolution (4-state ForwardAgent), unified DNS & reusable Profiles/AdHocRules, unified ssh/scp/sftp/batch exec privilege escalation, cross-process -f/ControlPersist detach, Unix SCM_RIGHTS native ssh interop, and -L/-R/-D/-W/StreamLocal/L3 TUN tunnels.
  - title: Zero-Plaintext Vault & Full Lifecycle Maintenance
    details: Built-in offline AEAD vault (Argon2id/key_file unlock, --kdf-helper subprocess isolation, inspect/rewrap/reencrypt/clone/restore/prune), enroll-totp/enroll-challenge, native OS keychains, and external JSON v2 helpers.
  - title: Batch Runs, Pure-Go Workbenches & Playbook v2
    details: Batch concurrent exec (--shell/stdin scripts), batch & zero-temp remote-to-remote relay scp, pure-Go sftpshell line editor, full Bubble Tea v2 TUI (3-entity CRUD, batch tags, Vault unlock/lock, Docker logs), and Playbook v2.
  - title: Guardrails, Safe Repair & 7-Tool Sandboxed MCP
    details: Capability gating, blocked_patterns, O(1) crash-lock audit reconciliation, doctor --fix 4-class safe whitelist repairs, and 7 MCP tools with output spill, single-lease stat trees, sandboxed upload/download, and TTL idempotent tunnels.
---

This documentation targets **XOps v2** (YAML schema `version: 2`, Go 1.27+); existing v1 users can upgrade cleanly with the standalone [`xops-migrate`](/en/guide/migration) binary. Always consult `xops <command> --help` for the exact flags of your installed binary.
