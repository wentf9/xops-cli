# AI 集成与安全边界概览

XOps 为 AI 助手提供两种自描述的接入方式。所有工具契约由运行时 JSON Schema、CLI `--help` 和失败关闭安全门控直接强制，无需维护易过期的离线提示词文件。

> **旧版 Agent Skill（`xops-agent`）已移除：升级后请删除已安装的 Skill 文件**
>
> 自 **`v0.17.0`** 起，XOps 已移除仓库内置的 `skills/xops-agent/` 文件（`SKILL.md` 与 `references/`）。如果你曾在 `v0.16.0` 及更早版本中通过 `npx skills add https://github.com/wentf9/xops-cli --skill xops-agent` 安装过旧版 Skill，或手工将 `skills/xops-agent/` 复制到 AI 客户端（Claude Code、Codex、Cursor、Antigravity 等）的全局或项目技能目录，升级后请卸载或彻底删除这些旧文件（例如执行 `npx skills remove xops-agent`，并删除手工复制的 `xops-agent/` 目录），避免过时的命令说明误导 AI 助手。更多升级清理步骤见 [从旧版升级迁移](./migration)。

1. **内置 MCP 服务端（`xops mcp serve`）**：适用于 Claude Desktop、Cursor、Codex、Antigravity 等原生 MCP 客户端。通过 `tools/list` 暴露工具的 JSON Schema：服务端共提供 7 个工具，默认启用 6 个无头核心工具（`core`），`gui` 通过 `--tools` 或 `mcp.enabled_tools` 按需启用。默认运行在 `strict_agent` 策略档与本地目录沙箱下。
2. **自描述 CLI（`xops <command> --help` + `--json` + `--policy`）**：适用于具备终端能力的 AI 助手。通过零触盘的 `--help` 查询实时参数，并解析结构化 JSON 输出（`ok`、`exit_code`、`error_code`、`do_not_retry`、`reference_conflict`）。

## 1. 快速接入示例

### 方式 A：接入 MCP 客户端（`stdio`）

```json
{
  "mcpServers": {
    "xops": {
      "command": "xops",
      "args": ["mcp", "serve", "--transfer-root", "/path/to/xops-transfers"]
    }
  }
}
```

> 更多客户端配置（含 Codex TOML 与 Streamable HTTP 模式）详见 [MCP 服务与 HTTP 流式传输](./mcp-http)。

### 方式 B：终端类 AI 助手直接调用 CLI

```bash
# 查看可用命令与策略边界（不写磁盘）
xops exec --help
xops help policy

# 在 strict_agent + --json 下执行只读查询
xops hosts list --policy strict_agent --json
xops sftp stat --policy strict_agent --json web-01 /etc/hostname
```

> 在 `--policy strict_agent --json` 下，只读查询直接返回 JSON 结果；涉及远端命令执行或文件写入的操作因无法打开终端审批，会失败关闭并返回 `error_code: "approval_required"`（退出码 `255`）。

## 2. MCP 服务与直接 CLI 对比

| 维度 | 内置 MCP 服务端（`xops mcp`） | 直接调用 CLI（`xops --json`） |
| --- | --- | --- |
| 契约发现 | 原生 MCP `tools/list` JSON Schema（共 7 个工具，默认启用 6 个 `core` 无头工具，`gui` 通过 `--tools` / `mcp.enabled_tools` 按需开启） | `xops <command> --help`（零磁盘读写） |
| 默认安全策略档 | `strict_agent`（风险审批 + `audit.jsonl` 终态写失败即不可逆熔断） | 默认 `direct_operator`；自动化可显式传 `--policy strict_agent` 或 `--policy strict_operator` |
| 本地文件沙箱 | 禁止任意读取宿主机文件；常规本地读写仅限 `--transfer-root` 与 `--artifact-root`；强校验 `key_file`、已配置 SSH 私钥与 `token_file` 均位于沙箱外 | 继承当前用户 CLI 文件权限（下载与递归上传仍受本地沙箱与软链策略约束） |
| 人工审批通道 | 不访问宿主机终端；高危审批仅经受信任 MCP `elicitation/create` 双向通道交由人类确认，客户端不支持时直接拒绝 | `--policy strict_operator` / `strict_agent` 审批需要真实控制终端 TTY，非 TTY 或开启 `--json` 时直接拒绝 |
| 私钥与凭据 | 启动前已在 `config.yaml` 中配置的私钥进入**启动期冻结的只读白名单**，校验仅属主可读与非软链后读取无密私钥、Vault 绑定加密私钥与证书；未绑定口令的加密私钥可配合 `ssh-agent`；全部 Vault 强制 `read_only: true` 且不连接 CLI 解锁代理，支持 `offline_aead`（`key_file` 默认 `5m` 空闲自动锁，或启动期一次性 `passphrase` 只读解锁且进程级 `UnlockIdleTTL=0`）、`os_keychain` 与 `external_helper`；HTTP 支持内置 Bearer Token（含从口令库读取 `--token-ref`） | 可直接读取本地私钥文件，或使用 `ssh-agent` / Vault |
| 持久化长会话 | 托管 PTY（`terminal_session`）、10 GiB 可断点续传流式传输（`transfer`）、隧道/复用（`tunnel`）与按需启用的 GUI（`gui`） | 单次 `exec`/`scp`/`sftp`/`playbook` 及独立进程运行的 `tunnel`/`mux` |
| 审计日志 | 同步写入 `~/.xops/audit.jsonl`，支持启动期崩溃对账 | 同源安全门控同步写入 `~/.xops/audit.jsonl` |

## 3. AI 自动化核心安全契约

以下规则由 XOps 运行时直接强制执行：

1. **稳定的规范英文机器契约**：使用 `--json` 解析确定性字段（`error_code`、`do_not_retry`、`reference_conflict`）。无论界面语言（`--lang` / `XOPS_LANG`）如何设置，`--json` 字段名、`error_code`、`doctor --json` 与 `config import --json` 诊断字段，以及全部 7 个 MCP 工具定义、`elicitation/create` 审批提示与 JSON-RPC 响应恒为**规范英文**。
2. **显式策略档、零自签审批与防误操作护栏**：
   - 高风险或无人值守场景应使用 `--policy strict_agent` 或 `--policy strict_operator`。审批只信任真实终端 TTY（CLI）或服务端发起的 `elicitation/create`（MCP），不存在任何模型可自签的审批参数。
   - `policy.guardrail.blocked_patterns` 是基于原始命令字符串的 UTF-8 Glob **防误操作护栏**（全策略档命中即拒绝且不可审批），并非不可绕过的 Shell 语义沙箱（引号拼接、脚本编码或子进程间接执行均可绕过纯文本匹配）。实际安全边界由 `strict_agent` 人工审批、审计熔断与远端 OS 最小权限共同保证。
3. **显式提权与显式覆写**：CLI 不会隐式继承节点的 `privilege` 配置，必须显式传入 `--priv`、`--sudo`、`--su` 或 `--doas`。非交互 CLI（`--json`、非 TTY、批量执行）与 MCP 默认拒绝覆盖已有文件（返回 `already_exists`），须显式传入 `-f`/`--force`、`overwrite: true` 或乐观锁 `expected_anchor`。
4. **严禁盲目重试不确定结果**：遇到 `outcome_unknown`（`do_not_retry: true`）或 Vault `uncertain_durability` 时，先通过只读查询与 `xops audit tail --json`、`xops creds doctor --json` 核验实际状态，不要盲目重放写操作或删除凭据。
5. **响应熔断停机并先预览后修改**：收到 `engine_halted` 时立即停止后续操作，检查审计日志磁盘空间与权限并执行 `xops audit reconcile --json`。执行配置修复或版本迁移前，先运行 `xops doctor --fix --dry-run --json` 或 `xops-migrate plan --json` 预览变更。

## 相关文档

- [MCP 服务与 HTTP 流式传输](./mcp-http)
- [MCP 隧道与多路复用工具](./mcp-tunnels)
- [MCP 协议参考](../reference/mcp)
- [CLI 命令参考](../reference/)
