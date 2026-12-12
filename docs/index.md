---
layout: home
hero:
  name: XOps CLI
  text: 单二进制、零远端依赖的 SSH 运维工具与沙箱 MCP 服务端
  tagline: 兼容 OpenSSH 参数与复用，内置批量执行、断点续传 SFTP/SCP、终端工作台、零明文凭据库、Playbook 与受控 MCP 服务端。
  image:
    src: /logo.svg
    alt: XOps CLI
  actions:
    - theme: brand
      text: 快速开始
      link: /guide/getting-started
    - theme: alt
      text: CLI 命令参考
      link: /reference/
    - theme: alt
      text: MCP 接入指南
      link: /guide/mcp-http
    - theme: alt
      text: 从旧版升级
      link: /guide/migration
features:
  - title: OpenSSH 兼容、隧道与复用
    details: 支持常用 OpenSSH 短参数、可读长别名、56 项选项（含 X11 转发）与自定义 DNS；提供本地/远端/SOCKS5/Unix/TUN 隧道、后台 ControlMaster 复用和原生 /usr/bin/ssh 互操作；提权始终显式开启，不隐式触发。
  - title: 零明文多后端凭据库
    details: 配置文件与命令行禁止明文密码；桌面默认使用系统原生钥匙串，无头服务器回退内置离线 AEAD 加密库（支持口令或密钥文件解锁），也可对接外部凭据助手。
  - title: 批量执行、文件传输、Playbook 与 TUI
    details: 支持跨平台并发执行（含 Windows PowerShell）、并行断点续传 SCP、交互式 SFTP Shell 与单步原子文件命令、声明式 Playbook，以及实时监控和 Docker 日志终端工作台。
  - title: 安全护栏、审计日志与沙箱 MCP
    details: 提供分级策略、命令黑名单、本地审计日志与白名单修复；内置 7 个 MCP 工具（默认启用 6 个无头核心工具，gui 按需开启），支持 stdio 与 Streamable HTTP、目录沙箱和人工审批。
---

本文档面向 **XOps CLI `v0.17.0+`**（配置文件 `version: 2`，需 Go 1.27+）。`v0.16.0` 及更早版本用户请参阅 [从旧版升级迁移](/guide/migration)（`v0.12.0` – `v0.16.0` 可用独立工具 `xops-migrate` 直接升级，更早版本需先升至上一版格式）；各版本变更见 [GitHub Releases](https://github.com/wentf9/xops-cli/releases)。当前已安装二进制的精确参数请以 `xops <command> --help` 为准。
