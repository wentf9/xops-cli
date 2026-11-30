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
  - title: OpenSSH Compatibility & Multiplexing
    details: Deterministic 4-layer 57-option OpenSSH resolution (with Canonicalize* DNS and 4-state ForwardAgent), Tarjan jump-DAG validation, cross-process -f/ControlPersist detach, Unix bidirectional SCM_RIGHTS native ssh interop, and -L/-R/-D/-W/StreamLocal/L3 TUN tunnels.
  - title: Zero-Plaintext Encrypted Vault
    details: Built-in offline AEAD vault (Argon2id passphrase + HKDF-SHA-256 headless key_file unlock), native Windows/macOS/Linux keychains, and external JSON v2 helpers with zero plaintext config fields.
  - title: Batch Runs & Playbook v2
    details: Concurrent multi-node exec, 6-level launch profiles (including fish/csh/tcsh), persisted node privilege, atomic SFTP, resumable SCP, and Playbook v2 with top-level settings, safe retries, and idempotent ensure.
  - title: Guardrails, Audit & Sandboxed MCP
    details: Capability-gated authorization, blocked_patterns Glob denylist, O(1) crash-lock audit reconciliation, strict_agent circuit breaking, and 7 MCP tools over stdio & Bearer-authenticated Streamable HTTP.
---

This documentation targets **XOps v2** (YAML schema `version: 2`, Go 1.27+); existing v1 users can upgrade cleanly with the standalone [`xops-migrate`](/en/guide/migration) binary. Always consult `xops <command> --help` for the exact flags of your installed binary.
