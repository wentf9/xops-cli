---
layout: home
hero:
  name: XOps CLI v2
  text: 一个二进制，统筹远程运维与安全 AI 自动化
  tagline: OpenSSH 兼容 CLI、并行 SFTP/SCP、Bubble Tea v2 终端工作台、AEAD 加密凭据库、声明式 Playbook v2 与 7 工具沙箱 MCP 服务端。
  image:
    src: /logo.svg
    alt: XOps CLI
  actions:
    - theme: brand
      text: 快速开始
      link: /guide/getting-started
    - theme: alt
      text: 从旧版升级至 v2
      link: /guide/migration
    - theme: alt
      text: CLI 命令参考
      link: /reference/
    - theme: alt
      text: 配置 Schema v2
      link: /reference/config
features:
  - title: OpenSSH 兼容与多路复用
    details: 支持四层 57 项 OpenSSH 选项求解（含 Canonicalize* 两轮 DNS 与 4 态 ForwardAgent）、跳板 DAG 校验、跨进程 -f/ControlPersist 守护、Unix 双向 SCM_RIGHTS 原生 ssh 互操作与 -L/-R/-D/-W/StreamLocal/L3 TUN 转发。
  - title: 零明文加密凭据路由
    details: 内置离线 AEAD 加密库（支持 Argon2id 口令与 HKDF-SHA-256 无头 key_file 双解锁）、三平台原生钥匙串与外部 JSON v2 凭据助手，全链路零明文配置。
  - title: 批量并发与 Playbook v2
    details: 多节点并发执行、6 级启动配置（含 fish/csh/tcsh）、节点持久化提权、单步/交互式 SFTP 与可续传 SCP，以及带顶层 settings、安全重试与幂等 ensure 的声明式 Playbook v2。
  - title: 强护栏、审计与沙箱 MCP
    details: 能力门控 + blocked_patterns 黑名单 + O(1) 进程锁审计对账 + strict_agent 熔断；7 大判别式 MCP 工具支持 stdio 与内置 Bearer Token 鉴权的 Streamable HTTP 10 GiB 流式传输。
---

本站面向 **XOps v2**（YAML Schema `version: 2`，Go 1.27+）维护；旧版用户可通过独立二进制 [`xops-migrate`](/guide/migration) 零损升级。已安装二进制支持的精确选项请以 `xops <command> --help` 为准。
