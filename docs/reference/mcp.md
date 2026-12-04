# MCP 7 工具协议参考

XOps v2 MCP 运行时优先协商协议版本 **`2025-03-26`**（兼容 **`2024-11-05`**），所有工具 Schema 均开启 `"additionalProperties": false`，返回同时包含文本块与规范 JSON `structuredContent`，且全部工具支持统一的 `risk` 声明与两步审批回执 `approval`。

> **安全边界提示**：MCP 模式经 `InventoryService.ForMCPSandbox()` 物理强制 `OperatorReadFS == nil`（仅暴露基于 `os.Root` 的 `ScopedRootFS`）、`AllowAdHocRules=false`（顶层 `adhoc_rules` 物理不可用）并剥离 `FileFormatImporter`，所有 Vault 后端运行期强制包装为 `read_only=true`（`key_file` 离线库未设 `unlock_idle_ttl` 时默认注入 `5m` 有界自动锁库 TTL，且 `key_file`/`token_file` 严禁落于 `transfer_root`/`artifact_root` 沙箱内），默认启用 `strict_agent` 熔断档。私钥认证请通过 **`ssh-agent`** 提供（详见 [MCP 服务指南](../guide/mcp-http)）。

## 1. 7 大判别式工具一览

| 工具名 | 职责 | 支持的 `action` 枚举 |
| --- | --- | --- |
| `nodes` | 资产查询、Profile/Host/Identity/Node CAS CRUD、默认身份管理、Tarjan DAG 校验、只读诊断、目标解析与沙箱流式导入/同步（29 动作） | `list_hosts`, `get_host`, `create_host`, `update_host`, `delete_host`, `list_identities`, `get_identity`, `create_identity`, `update_identity`, `delete_identity`, `set_default_identity`, `list_profiles`, `get_profile`, `create_profile`, `update_profile`, `upsert_profile`, `delete_profile`, `list_nodes`, `get_node`, `create_node`, `update_node`, `rename_node`, `delete_node`, `resolve`, `validate_dag`, `doctor`, `list_import_formats`, `plan_import`, `apply_import` |
| `terminal_exec` | 单次执行、提权执行、两阶段 Shell 探测、并发批量执行与 Playbook v2 运行 | `exec`, `exec_privileged`, `probe_shell`, `batch_exec`, `run_playbook` |
| `terminal_session` | 跨请求持久 PTY 受管会话生命周期管理 | `open`, `read`, `write`, `resize`, `signal`, `inspect`, `close` |
| `file` | 远端 SFTP 原子读写、FSTAT 锚定补丁、重命名与目录变更（0 `OperatorReadFS`） | `read`, `write`, `patch`, `stat`, `rename`, `list`, `mkdir`, `remove`, `removedir` |
| `transfer` | 最高 10 GiB 可恢复流式传输控制面（与 HTTP `/transfers/{id}/stream` 绑定）及一次性沙箱 `upload`/`download`（10 动作） | `start`, `chunk`, `pull`, `commit`, `abort`, `resume`, `recover`, `inspect`, `upload`, `download` |
| `tunnel` | SSH 端口转发（`-L`/`-R`/`-D`/StreamLocal/TUN）、ControlMaster 复用管理与活跃隧道列表（9 动作） | `start_forward`, `inspect_forward`, `stop_forward`, `start_mux`, `inspect_mux`, `stop_mux`, `probe_mux`, `control_mux`, `list` |
| `gui` | POSIX 强校验远端 GUI 动作、纯 Go 防炸弹截图压缩与受管 X11/VNC 隧道（0 `OperatorReadFS`） | `exec`, `open_session`, `inspect_session`, `close_session` |

## 2. 各工具核心参数摘要

### `nodes`

- 标识、默认身份与实体载荷：`id`、`identity_id` / `clear`（供 `set_default_identity` 互斥二选一）、`old_id` / `new_id` / `keep_old_id_as_alias` / `cascade_refs`（供 `rename_node`）、`sync_derived_node_ids`、`target`、`host`、`identity`、`profile`、`node`、`expected_revision`
- 清理与诊断：`gc_unreferenced_old_secrets`、`delete_unused_secrets`、`require_secrets_unreferenced`、`check_vault_secrets`、`check_private_keys`
- 沙箱流式导入与同步：`format`（`openssh` / `csv`）、`source_name`、`content`（内联文本，绝不读取宿主机文件）、`bundle`、`sync_mode`（`add_only` 默认 \| `upsert`，`upsert` 必填 `sync_source`）、`sync_source`、`merge_policy`（`preserve_manual` \| `sync_native_metadata`）、`dry_run`
- **MCP 沙箱物理禁区（ADR-021）**：
  - `sync_source` 在手工资产 CRUD（`create/update host/identity/node`）中为**只读元数据**（传入即拒，更新时自动保留既有 `sync_source`）；
  - 物理拒载 `file_path`、`follow_includes=true` 与 `sync_mode=prune`（且不接受非 `SymlinkReject` 策略）；
  - 顶层 `adhoc_rules` 在 MCP 下恒禁用，且 `strict_agent`/MCP 禁止修改或删除被 `adhoc_rules` 引用的 `Profile`（阻断跨界投毒人类 CLI）。

### `terminal_exec`

- 目标与选择：`target`、`targets`、`selector`、`exclude_nodes`、`exclude_tags`
- 命令与控制：`command`、`work_dir`、`env`、`stdin`、`timeout`、`max_output_bytes`、`pty`、`term`（透传受管节点 `Node.execution`、`Profiles.execution` 与顶层 `execution:` 7 级执行继承链）
- 输出折叠与双轨落盘（ADR-020）：`max_inline_bytes`（`1024..262144`，默认 `16384`）、`spill_mode`（`local_artifact`（默认，经 `ScopedRootFS` 写 `--artifact-root` 下 `exec-<artifact_id>.log` `0600`；未配置 `--artifact-root` 自动降级 `truncate_only`）\| `remote_cache`（在同一 `gate`+`lease` 单次审批作用域内写 `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log` `0600`）\| `truncate_only`）；超限时返回头尾折叠预览、`folded`、`total_bytes`、`total_lines`、`artifact_id`、`artifact_path`，后置落盘失败降级为非致命 `spill_error` 保留原始 `ExecutionOutcome`
- 提权：`privilege_method`（`sudo` \| `su` \| `doas` \| `auto`；省略时自动继承目标节点持久化 `Node.privilege` 含 `method=auto`/`non_interactive`/`prompt_pattern`）、`target_user`、`non_interactive`、`password_ref`（省略时继承节点 `privilege_password_ref`；MCP 边界恒强制 `PrivilegePromptDeny` 零交互弹窗并经 `strict_agent` `RiskDangerous` 门控审批）
- 批处理与 Playbook：`concurrency`、`fail_fast`、`playbook`（Playbook v2 JSON 对象，支持 `settings`、步骤 `privilege` 与安全重试 `retries`/`retry_delay`）、`extra_vars`、`paths`、`recursive_paths`

### `terminal_session`

- 会话参数：`target`、`handle` / `handle_token`、`term`、`cols`（1..65535）、`rows`（1..65535）、`max_buffer_bytes`
- 交互操作：`max_bytes`、`wait`、`data` / `data_b64`、`signal`

### `file`

- 路径与内容：`target`（必填）、`path`、`old_path`、`new_path`、`content` / `content_b64`
- 行号读取（`action: "read"`，ADR-020）：`start_line`（`>= 1`）、`end_line`（`>= start_line`）、`line_numbers`（`bool`），返回 `total_lines`、`returned_start_line`、`returned_end_line`、`truncated`
- 单租约目录树（`action: "stat"`，ADR-020）：`tree_depth`（`0..2`，默认 `0` 仅返回单节点 `stat`）、`max_entries`（`1..500`，默认 `100`）、`ignore_patterns`（默认忽略 `.git`/`node_modules`/`__pycache__`/`.venv`/`dist`/`target`），单次 SFTP 会话完成扫描并只记一次审计
- 原子补丁与锚定（`action: "patch"`）：`edits`（`[{ old_text, new_text, replace_all?, fuzzy_indent? }]`；开启 `fuzzy_indent` 时若存在多处歧义严格 fail-closed 拒绝）、`expected_anchor`、`expected_digest`；对 `.json` 文件在纯内存校验合法性并可选返回非致命 `lint_warning`
- 权限与控制：`perm`（1..511）、`no_clobber`、`create_parents`、`follow_symlinks`、`max_bytes`

### `transfer`

- 流式 WAL 控制面（8 动作：`start`/`chunk`/`pull`/`commit`/`abort`/`resume`/`recover`/`inspect`）：`target`、`direction`（`upload` \| `download`）、`transfer_id`、`handle` / `handle_token`、`remote_path`、`local_dest`（`--transfer-root` 内相对路径）、`total_bytes`、`expected_digest`、`offset`、`data_b64`、`max_chunk_bytes`、`no_clobber`、`preserve_times`、`perm`、`expected_anchor`、`reason`、`start_next_gen`、`prune_superseded`、`all`
- 一次性沙箱传输（ADR-020 新增 2 动作：`upload` \| `download`）：`target`、`local_path`（必须位于 `--transfer-root` 沙箱内，强制 `SymlinkReject`，未配置 `--transfer-root` 失败关闭）、`remote_path`、`recursive`、`expand_into_dir`、`preserve_mode`、`preserve_times`、`resume`、`no_clobber`、`max_files`（`1..10000`）、`max_bytes`（`1..2147483648`）、`perm`、`expected_digest`

### `tunnel`

- 转发与列表（9 动作，新增 `list`）：`target`、`handle` / `handle_token`、`direction`（`local` \| `remote` \| `dynamic` \| `tun`）、`bind_kind` / `target_kind`（`tcp` \| `unix`）、`bind_addr`、`target_addr`、`tun_mode`（`point_to_point`；`ethernet` 返回 `unsupported`）、`tun_local_unit`、`tun_remote_unit`
- 幂等与自动回收（ADR-020，适用于 `start_forward` / `start_mux`）：`request_id`（`1..128` 字符，有界 256 条幂等表，校验 `specDigest` 防参数漂移；活跃句柄重放返回同一句柄，已关闭句柄返回错误）、`ttl_seconds`（`1..86400`，托管 `conc.Nursery` 到期自动停止并记录审计与事件，返回 `expires_at`）；`action: "list"` 返回全部活跃隧道的 `tunnels` 清单（含 `kind`/`handle_token`/`target`/`bound_addr`/`socket_path`/`request_id`/`created_at`/`expires_at`）
- 多路复用参数：`socket_path`、`control_master`、`control_persist`、`mux_action`（`check` \| `forward` \| `cancel` \| `exit` \| `stop`）
- **MCP 物理隔离与加固约束（ADR-019 / ADR-021）**：
  - `DisallowForwardAgent=true`（禁用 Agent 转发）、`DisallowNativeMux=true`（禁用外部 `/usr/bin/ssh` 入站 `SCM_RIGHTS` 会话）、`AllowAdHocRules=false`（经 `InventoryService.ForMCPSandbox()` 物理清空 `adhoc_rules` 并剥离 `FileFormatImporter`）与 `AllowDNSResolve=false`（只读 `resolve` 不触发外发 DNS 探测）；
  - 物理拒绝 `-R` 反向动态 SOCKS5、非回环本地 TCP 监听（仅允许显式回环地址）与 `control_mux`（`mux_action=forward`）本地 Unix 转发；
  - `-L` / `-D` 本地 Unix 套接字严格限制在 `TransferRoot`/`ArtifactRoot` 沙箱目录内，强制 `StreamLocalBindUnlink=no` 并施加 `ScopedRootFS` 预检 + 内核级防软链约束（`osfs.ConfineRoot`）。

### `gui`

- 动作参数：`target`、`handle` / `handle_token`、`gui_action`（`screenshot` \| `click` \| `double_click` \| `right_click` \| `move` \| `drag` \| `scroll` \| `type` \| `key`）、`display`、`wayland_display`
- 归一化坐标与输入：`x`/`y`/`start_x`/`start_y`/`end_x`/`end_y`（`0..1000`）、`clicks`（`1..100`）、`direction`（`up` \| `down` \| `left` \| `right`）、`text`、`key`、`include_shot`、`artifact_file`（写入 `--artifact-root` 沙箱）、`timeout`
- 隧道会话：`session_kind`（`x11` \| `vnc`）、`display_num`（`0..99`）、`use_unix_socket`、`allow_non_loopback_bind`、`local_bind_host`、`local_bind_port`

## 3. 统一审批回执与脱敏错误载荷

### 两步审批提交对象（所有 7 个工具共享 `approval` 字段）

```json
{
  "verdict": "allow",
  "envelope_digest": "sha256:...",
  "envelope": { "...可选原始审批信封..." },
  "comment": "Operator approved for maintenance window"
}
```

### 统一工具错误载荷（`ToolErrorPayload`）

```json
{
  "code": "approval_required",
  "message": "sanitized human-readable message",
  "retryable": false,
  "uncertain": false,
  "halted": false,
  "approval_challenge": {
    "envelope": {},
    "envelope_digest": "sha256:...",
    "escalated": false,
    "reason": "...",
    "instructions": "..."
  }
}
```

- 当 `uncertain: true` 时严禁自动重试。
- 当 `halted: true` 时表示引擎已触发不可逆熔断（`gate_halted`），需停止操作并排查本地审计存储后再重启服务。
