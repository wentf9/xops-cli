---
layout: home
hero:
  name: XOps CLI
  text: Single-binary, agentless SSH operations CLI and sandboxed MCP server
  tagline: OpenSSH-compatible CLI with concurrent execution, resumable SFTP/SCP, terminal workbench, zero-plaintext vault, declarative Playbooks, and a sandboxed MCP server.
  image:
    src: /logo.svg
    alt: XOps CLI
  actions:
    - theme: brand
      text: Quick start
      link: /en/guide/getting-started
    - theme: alt
      text: CLI reference
      link: /en/reference/
    - theme: alt
      text: MCP setup
      link: /en/guide/mcp-http
    - theme: alt
      text: Upgrade guide
      link: /en/guide/migration
features:
  - title: OpenSSH Compatibility, Tunnels & Multiplexing
    details: Supports familiar OpenSSH flags, readable long aliases, all 56 options (including X11 forwarding), and custom DNS; includes local/remote/SOCKS5/Unix/TUN tunnels, background ControlMaster multiplexing, and native /usr/bin/ssh interop. Privilege escalation is always explicit.
  - title: Zero-Plaintext Multi-Backend Vault
    details: Plaintext passwords are disallowed in configs and CLI flags. Uses the native OS keychain on desktops, falls back to the built-in offline AEAD vault (passphrase or key-file unlock) on headless hosts, and supports external credential helpers.
  - title: Fleet Execution, Transfers, Playbooks & TUI
    details: Concurrent execution across Linux, macOS, and Windows PowerShell, parallel resumable SCP, an interactive SFTP shell with single-shot atomic commands, declarative Playbooks, and a live TUI for metrics and Docker logs.
  - title: Guardrails, Audit Logs & Sandboxed MCP
    details: Tiered policy profiles, command denylists, local audit logs, and whitelisted doctor repairs. Ships 7 MCP tools (6 headless core tools enabled by default, gui opt-in) over stdio and Streamable HTTP with sandbox confinement and human approvals.
---

This documentation targets **XOps CLI `v0.17.0+`** (config `version: 2`, Go 1.27+). Users upgrading from `v0.16.0` or earlier should see [Upgrading from ≤ v0.16.0](/en/guide/migration) (`v0.12.0` – `v0.16.0` configs migrate directly with `xops-migrate`; older `< v0.12.0` configs must upgrade to the previous format first). Release notes are on [GitHub Releases](https://github.com/wentf9/xops-cli/releases). Run `xops <command> --help` for the exact flags of your installed binary.
