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
  - title: OpenSSH 互操作、统一提权与多路复用
    details: 原生 4 槽 52 项 OpenSSH 选项求解（含 4 态 ForwardAgent）、统一 DNS 分流与 Profiles/AdHocRules、交互式 ssh/scp/sftp/批量 exec 提权、跨进程 -f/ControlPersist 守护、Unix 双向 SCM_RIGHTS 原生 ssh 互操作与 -L/-R/-D/-W/StreamLocal/L3 TUN 转发。
  - title: 零明文加密凭据库与全生命周期运维
    details: 内置离线 AEAD 加密库（Argon2id/key_file 双解锁、--kdf-helper 子进程隔离与 inspect/rewrap/reencrypt/clone/restore/prune 全运维）、enroll-totp/enroll-challenge、三平台原生钥匙串与外部 JSON v2 凭据助手。
  - title: 批量并发、纯 Go 交互工作台与 Playbook v2
    details: 批量并发 exec（含 --shell/stdin 脚本）、批量与双远端流式直转 scp、纯 Go sftpshell 行编辑器、全功能 Bubble Tea v2 TUI（3 实体 CRUD、多选标签、Vault 加解锁、Docker 容器日志）与声明式 Playbook v2。
  - title: 强护栏、安全修复与 7 工具沙箱 MCP
    details: 能力门控 + blocked_patterns + O(1) 崩溃审计对账 + doctor --fix 4 类确定性安全白名单修复；7 大判别式 MCP 工具支持输出折叠/单租约目录树/沙箱批量传输/TTL 幂等隧道与 Streamable HTTP 10 GiB 流式端点。
---

本站面向 **XOps v2**（YAML Schema `version: 2`，Go 1.27+）维护；旧版用户可通过独立二进制 [`xops-migrate`](/guide/migration) 零损升级。已安装二进制支持的精确选项请以 `xops <command> --help` 为准。
