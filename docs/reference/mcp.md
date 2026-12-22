# MCP 协议参考

XOps MCP 运行时优先协商协议版本 **`2025-11-25`**，同时兼容 **`2025-06-18`**、**`2025-03-26`** 与 **`2024-11-05`**，支持 `RequestParams._meta` / `Result._meta`、扩展 `clientInfo`、双向 `notifications/cancelled`，以及 `2025-06-18` / `2025-11-25` 服务端反向 `elicitation/create` 人工审批。Streamable HTTP 会校验可选 `MCP-Protocol-Version` 头并对不支持的版本返回 HTTP `400`；触发审批的 `POST /mcp` 请求必须显式携带 `Accept: application/json, text/event-stream`。

所有工具 Schema 均启用 `"additionalProperties": false`，返回同时包含可读文本块与规范 JSON `structuredContent`，支持单调抬升的 `risk` 声明，且**不含 `approval` 入参**（传入 `"approval"` 返回 `-32602 invalid_params`）。所有工具描述、Schema、审批摘要与错误码始终保持**规范英文**（不受 `--lang` / `XOPS_LANG` 影响）。

> **安全边界**：
> - **沙箱与本地 I/O**：禁止任意读取宿主机文件与运行期打开宿主机 TTY；常规本地 I/O 限于 `--transfer-root` / `--artifact-root` 沙箱，软链策略锁定为 `reject`。
> - **策略与导入限制**：默认启用 `strict_agent`；禁用 `adhoc_rules`、强制 `vault.remember_prompted: never`，并禁用文件导入参数 `file_path`、`follow_includes` 与 `prune`。
> - **只读凭据库与启动期解锁**：全部 Vault 强制只读（`read_only: true`），且绝不连接 CLI 本地解锁代理（`SessionCache = nil`）。离线库支持无头 `key_file`（默认 `5m` 空闲自动锁 TTL）与**启动期一次性 `passphrase` 只读解锁**（HTTP 交互 TTY / `--unlock-vault` / `--unlock-passphrase-stdin` / `--unlock-passphrase-env <VAR>` / `--unlock-store <store>`；进程级 `UnlockIdleTTL = 0`，先于 `--token-ref` 加载）。
> - **私钥白名单与目录隔离**：`key_file`、已配置私钥与 `token_file` 均禁止位于沙箱目录内。启动前配置在 `config.yaml` 中的私钥通过启动期冻结白名单只读加载（新增密钥需重启 MCP）；未绑定 Vault 口令的加密私钥可配合 `ssh-agent`。详见 [MCP 服务与 HTTP 流式传输](../guide/mcp-http)。

## 1. 内置工具

> **默认工具集与按需裁剪**：`xops mcp` 默认启用 **`core` 预设**（6 个无头核心工具，`gui` 默认关闭以降低无头/SSH 运维场景的上下文 Token 开销）。可通过 `--tools` 或 `config.yaml` 中的 `mcp.enabled_tools` 开启 `gui`（如 `--tools all`、`--tools core,gui`）或裁剪最小子集（如 `--tools nodes,terminal_exec,file`），优先级为 `CLI --tools > config.yaml mcp.enabled_tools > core`。未启用的工具不会出现在 `tools/list` 中，直接 `tools/call` 调用会失败关闭（`-32602` `tool_disabled`）。

| 工具名 | 职责 | 支持的 `action` 枚举 |
| --- | --- | --- |
| `nodes` | 资产查询、Host/Identity/Profile/Node 增删改查、默认身份、跳板环路检查、只读诊断、目标解析与沙箱内联导入/同步（29 动作） | `list_hosts`, `get_host`, `create_host`, `update_host`, `delete_host`, `list_identities`, `get_identity`, `create_identity`, `update_identity`, `delete_identity`, `set_default_identity`, `list_profiles`, `get_profile`, `create_profile`, `update_profile`, `upsert_profile`, `delete_profile`, `list_nodes`, `get_node`, `create_node`, `update_node`, `rename_node`, `delete_node`, `resolve`, `validate_dag`, `doctor`, `list_import_formats`, `plan_import`, `apply_import` |
| `terminal_exec` | 跨平台命令执行、提权执行、Shell 探测、并发批量执行与本地折叠产物只读回读（5 动作） | `exec`, `exec_privileged`, `probe_shell`, `batch_exec`, `read_artifact` |
| `terminal_session` | 跨请求持久 PTY 受管会话生命周期管理（支持列表、写后即读、静默合并、超时轮询与 ANSI 剥离）（8 动作） | `open`, `read`, `write`, `resize`, `signal`, `inspect`, `close`, `list` |
| `file` | 远端 SFTP 原子读写（含 Linux `/proc`/`/sys` 读取与 Windows 正斜杠路径）、锚定补丁、目录树与变更（9 动作） | `read`, `write`, `patch`, `stat`, `rename`, `list`, `mkdir`, `remove`, `removedir` |
| `transfer` | 最高 10 GiB 可恢复流式传输控制面（配合 HTTP `/transfers/{id}/stream`）与一次性沙箱 `upload`/`download`（10 动作） | `start`, `chunk`, `pull`, `commit`, `abort`, `resume`, `recover`, `inspect`, `upload`, `download` |
| `tunnel` | SSH 端口/StreamLocal/TUN 转发、ControlMaster 复用与活跃隧道列表（9 动作） | `start_forward`, `inspect_forward`, `stop_forward`, `start_mux`, `inspect_mux`, `stop_mux`, `probe_mux`, `control_mux`, `list` |
| `gui` *（默认关闭，按需启用）* | 远端 POSIX GUI 操作（`exec` 仅 POSIX）、截图与跨平台受管 X11/VNC 隧道会话（5 动作；需 `--tools all`、`--tools core,gui` 或 `mcp.enabled_tools` 开启） | `exec`, `open_session`, `list_sessions`, `inspect_session`, `close_session` |

### 基本 `tools/call` 请求与响应示例

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "nodes",
    "arguments": {
      "action": "list_nodes",
      "tag": "web",
      "include_resolved": true
    }
  }
}
```

成功响应同时包含可读 `content` 与机器可读 `structuredContent`（失败时 `isError: true` 且 `structuredContent` 为下文的 `ToolErrorPayload`）：

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "result": {
    "content": [{ "type": "text", "text": "..." }],
    "structuredContent": {
      "revision": "v2-1-...",
      "nodes": [{ "id": "web-01", "endpoint": "192.0.2.10:22", "user": "deploy" }]
    },
    "isError": false
  }
}
```

## 2. 各工具参数与行为摘要

### `nodes`

- **实体管理与重命名**：`id`、`identity_id` / `clear`（供 `set_default_identity` 互斥二选一）、`old_id` / `new_id` / `keep_old_id_as_alias`（供 `rename_node`）、`cascade_refs`（`rename_node` 默认 `true`，`update_node` 移除别名级联默认 `false`）、`sync_derived_node_ids`、`target`、`host`、`identity`、`profile`、`node`、`expected_revision`、`scope_summary`（可选人工审批/审计范围说明）。
- **变更时的凭据引用清理**：`gc_unreferenced_old_secrets`（适用于 `update_identity`/`update_node`/`update_profile`/`upsert_profile`）、`delete_unused_secrets` 与 `require_secrets_unreferenced`（适用于 `delete_identity`/`delete_node`/`delete_profile`）。
- **节点过滤（`action: "list_nodes"`）**：可选 `tag`（精确匹配有效标签）、`query`（对 `id`/`aliases`/`host`/`endpoint`/`description` 大小写不敏感子串过滤）、`include_resolved`（默认 `false`；设为 `true` 时附加只读 `endpoint` 与 `user`，不暴露任何凭据或引用）。
- **目标解析（`action: "resolve"`）**：在 `node_id`/`origin_kind`/`plan_digest`/`hop_count`/`endpoints`/`trace` 基础上，附加末跳只读摘要 `user`、`auth_kind`、`execution` 与 `privilege`（不暴露凭据，且不触发外发 DNS 探测）。
- **只读健康诊断（`action: "doctor"`）**：仅接受 `check_vault_secrets` 与 `check_private_keys`。MCP 沙箱下 `check_private_keys: true` 会发出 `key_signer_unavailable` 警告但不会使 `healthy` 变 `false`；仅在显式传 `check_vault_secrets: true` 且凭据库锁定时输出 `vault_locked` 跳过警告。
- **沙箱内联导入与同步**：`format`（`openssh` \| `csv`；`list_import_formats` 亦返回已注册的 `xlsx`，而内联文本 `content` 面向 `openssh`/`csv`）、`source_name`、`content`（内联文本，不读本地文件）、`bundle`、`sync_mode`（`add_only` 默认 \| `upsert`，`upsert` 必填 `sync_source`）、`sync_source`、`merge_policy`（`preserve_manual` \| `sync_native_metadata`）、`dry_run`。
- **MCP 限制**：手工 CRUD 中 `sync_source` 只读（更新时自动保留）；禁止 `file_path`、`follow_includes`、`sync_mode=prune`、修改/删除被 `adhoc_rules` 引用的 Profile，以及 `--enroll-passwords` / 明文密码列批量录入。

### `terminal_exec`

- **目标与执行**：`target`、`targets`、`selector`、`exclude_nodes`、`exclude_tags`、`command`、`work_dir`、`env`、`stdin`、`timeout`、`max_output_bytes`、`pty`、`term`。`work_dir` 与 `env` 在 Linux、BSD 与 Windows 均原生生效（`raw` 方言不支持 `work_dir`/`env`）；严格策略档下 `work_dir` 会做词法与远端规范化校验。
- **跨平台编码、输出折叠与产物落盘**：
  - 自动优先按 UTF-8 透传；中文 Windows `cmd.exe` 等非 UTF-8 文本按 GB18030 无损转为 UTF-8 并标注 `stdout_encoding`/`stderr_encoding: "gb18030"`；其余二进制降级为 `\uFFFD` 并标注 `stdout_lossy`/`stderr_lossy: true`。
  - 单机 `exec`/`exec_privileged` 支持 `max_inline_bytes`（`1024..262144`，默认 `16384`）与 `spill_mode`：
    - `local_artifact`（默认）：将完整输出写入 `--artifact-root/exec-<artifact_id>.log`（`0600`，磁盘读写上限 **`16 MiB`**；未设 `--artifact-root` 降级 `truncate_only`）；
    - `remote_cache`：在同一次审批与会话租约内写入远端 `<$HOME>/.cache/xops-mcp/exec-<artifact_id>.log`（`0600`）；
    - `truncate_only`：仅返回头尾折叠预览。
  - 超限时返回头尾预览、`folded`、`total_bytes`、`total_lines`、`artifact_id`、`artifact_path`（落盘失败降级为非致命 `spill_error`）。
- **只读翻阅本地折叠产物（`action: "read_artifact"`）**：无需 `target`，从 `--artifact-root` 沙箱分页读取 `exec-<artifact_id>.log`。参数：`artifact_id`（必填，`^[A-Za-z0-9_-]{1,64}$`）、`start_line`（`>= 1`）、`end_line`（`>= start_line`）、`line_numbers`、`max_bytes`（`1..8 MiB`，默认 `1 MiB`；磁盘文件大小上限固定 `16 MiB`）。
- **提权规则（`exec_privileged` vs `batch_exec`）**：
  - `exec_privileged`（单目标）：`privilege_method`（`sudo` \| `su` \| `doas` \| `auto`，省略时继承目标节点 `privilege`）、`target_user`、`non_interactive`、`password_ref`（省略时继承节点 `privilege_password_ref`，对 `sudo`/`doas` 可复用登录密码，永不复用 `su`）、可选 `paths`/`recursive_paths`；MCP 零交互弹窗并按高危审批。
  - `batch_exec`（并发批量）：默认**非提权**（省略 `privilege_method` 时不继承节点 `privilege`；未传 `privilege_method` 时传 `target_user`/`password_ref`/`non_interactive` 返回 `invalid_params`）。
- **批量输出预算（`batch_exec`）**：支持 `concurrency`、`fail_fast`、`max_inline_bytes`（单节点默认 `4096`，全批总预算 `256 KiB` 公平分配）；部分失败（`batch_failed`）或含不确定终态（`uncertain_outcome`）置 `isError: true` 且保留完整逐节点 `results`。

### `terminal_session`

- **会话生命周期（8 动作）**：`open`/`read`/`write`/`resize`/`signal`/`inspect`/`close`/`list`；参数含 `target`、`handle`/`handle_token`、`term`、`cols`（`1..65535`）、`rows`（`1..65535`）、`max_buffer_bytes`。`list` 返回全部活跃 PTY 句柄并自动清理失效句柄。
- **读写与输出控制**：`max_bytes`、`wait`、`wait_ms`（`1..30000` 毫秒）、`idle_ms`、`strip_ansi`、`include_b64`、`data`/`data_b64`、`signal`。
  - `idle_ms`（`0..5000` 毫秒，需配合 `wait_ms`）：收到首批输出后的合并窗口；在 `write(wait_ms)` 上默认 `min(100, wait_ms)`，在 `read` 上默认 `0`，传 `0` 禁用。
  - `strip_ansi`：剥离 `data` 中的 ANSI/ConPTY 控制序列，不修改 `data_b64`。
  - `read` 传 `wait_ms` 超时无输出时返回**非错**响应（`timed_out: true`）；`write` 传 `wait_ms` 单次往返写后即读。
  - **Windows ConPTY 提示**：提交命令行须发送回车符 **`\r`**（而非裸 `\n`）。
  - **精简编码**：当输出为合法 UTF-8（`is_utf8: true`）且未传 `include_b64: true` 时自动省略 `data_b64` 节省 Token；非 UTF-8 或传 `include_b64: true` 时返回精确原始字节 `data_b64`。

### `file`

- **跨平台路径与伪文件**：`target`（必填）、`path`、`old_path`、`new_path`、`content`/`content_b64`。
  - **Windows 路径**：统一使用正斜杠（`C:/...` 或 `/C:/...`）；包含反斜杠 `\`、UNC/设备前缀、盘符相对路径或 NTFS ADS 时返回 `invalid_params` 并附正斜杠提示。
  - **Linux `/proc/*` 与 `/sys/*`**：`read` 支持只读读取；`patch` 仅限常规文件，对虚拟伪文件返回 `anchor_mismatch`。
- **行切片读取（`action: "read"`）**：`start_line`（`>= 1`）、`end_line`（`>= start_line`）、`line_numbers`、`max_bytes`、`include_b64`（`is_utf8: true` 时默认省略 `content_b64`，传 `true` 返回原始字节 Base64）。返回 `total_lines`、`returned_start_line`、`returned_end_line`、`truncated`。
- **单会话目录树与可读权限**：`stat` 支持 `tree_depth`（`0..2`，默认 `0`）、`max_entries`（`1..500`，默认 `100`）、`ignore_patterns`（默认忽略 `.git`/`node_modules`/`__pycache__`/`.venv`/`dist`/`target`）。全部返回文件元数据的动作（`read`/`write`/`patch`/`stat`/`list`）均保留数值 `mode` 并附加可读 `mode_octal`（如 `"0644"`）与 `mode_str`（如 `"-rw-r--r--"`）。
- **原子补丁（`action: "patch"`）**：`edits`（`[{ old_text, new_text, replace_all?, fuzzy_indent? }]`，`fuzzy_indent` 遇多处歧义拒绝）、`expected_anchor`、`expected_digest`；对 `.json` 文件附带非致命语法检查 `lint_warning`。
- **权限与覆盖控制**：`perm`（`1..511`）与 `perm_octal`（`"001"`..`"777"` / `"0001"`..`"0777"`）在 `write`/`mkdir` 上互斥；**`write`/`rename` 默认拒绝覆盖已有目标**（返回 `already_exists`），须显式传 `overwrite: true`（与 `no_clobber` 互斥）或 CAS `expected_anchor`；另支持 `create_parents`、`follow_symlinks`。

### `transfer`

- **流式 WAL 控制面（8 动作：`start`/`chunk`/`pull`/`commit`/`abort`/`resume`/`recover`/`inspect`）**：
  - 参数：`target`、`direction`（`upload` \| `download`）、`transfer_id`、`handle`/`handle_token`、`remote_path`、`local_dest` / `local_path`（下载时二选一，相对 `--transfer-root`）、`total_bytes`、`expected_digest`、`offset`、`data_b64`、`max_chunk_bytes`（`1..64 MiB`）、`overwrite`（默认 `false`，与 `no_clobber` 互斥）、`no_clobber`、`preserve_times`、`perm` / `perm_octal`（互斥，用于 `start`/`resume`）、`expected_anchor`（**仅限上传方向 `start(direction="upload")` 与上传 `resume`**）、`reason`、`start_next_gen`、`prune_superseded`、`all`、`active_only`（用于 `recover(all: true)` 过滤掉终态日志并返回 `omitted_terminal_count`）。
  - **`target` 必填与反推规则**：`start`、`resume`、单条 `recover`、`upload`、`download` **均须显式提供 `target`**；仅活跃句柄绑定动作（**`chunk`/`pull`/`commit`/`abort`/`inspect`**）可在省略 `target` 时从活跃句柄自动反推（若同时传入 `{target, transfer_id, handle_token, handle}` 且存在冲突则返回 `invalid_params`；查询非活跃持久化日志的 `inspect` 仍须显式传 `target`）。
  - `start`/`resume` 仅在 Streamable HTTP 启用时返回 `http_stream_path`（`stdio` 模式下自动省略）；`start(direction="download")` 与 `pull` 落盘至 `--transfer-root`，不返回内联 Base64。
- **一次性沙箱传输（2 动作：`upload` \| `download`）**：`target`（必填）、`local_path` / `local_dest`（位于 `--transfer-root` 内，锁定禁止符号链接）、`remote_path`、`recursive`、`expand_into_dir`（**MCP 默认 `false`**，区别于 CLI `xops scp` 的 `true`）、`preserve_mode`、`preserve_times`、`resume`、`overwrite`（默认 `false`，不接受 `expected_anchor`，与 `no_clobber` 互斥）、`no_clobber`、`max_files`（`1..10000`，默认 `1000`）、`max_bytes`（`1..2 GiB`，默认 `256 MiB`）、`perm`/`perm_octal`（上传）、`expected_digest`。

### `tunnel`

- **转发与复用（9 动作）**：`target`、`handle`/`handle_token`、`direction`（`local` \| `remote` \| `dynamic` \| `tun`）、`bind_kind`/`target_kind`（`tcp` \| `unix`）、`bind_addr`、`target_addr`、`tun_mode`（仅 `point_to_point`；`ethernet` 返 `invalid_params`）、`tun_local_unit`、`tun_remote_unit`、`socket_path`、`control_master`（推荐 `"yes"`/`"auto"`）、`control_persist`、`mux_action`（`check` \| `conninfo` \| `channels` \| `forward` \| `cancel` \| `exit` \| `stop`；拒绝 `proxy`）。
- **幂等与 TTL**：`start_forward` / `start_mux` 支持 `request_id`（`1..128` 字符，256 条幂等表防参数漂移）与 `ttl_seconds`（`1..86400`，到期自动回收并返回 `expires_at`）；`list` 返回全部活跃隧道清单。安全约束详见 [MCP 隧道与多路复用工具](../guide/mcp-tunnels)。

### `gui`

- **按需启用**：默认关闭（不在 `core` 预设中）；需通过 `--tools all`、`--tools core,gui` 或 `config.yaml` 的 `mcp.enabled_tools` 显式开启，未开启时调用返回 `-32602`（`tool_disabled`）。
- **平台范围**：`action: "exec"` **仅支持 POSIX 远端主机**（X11/Wayland 经 `xdotool`/`ydotool`，非 POSIX 目标返 `invalid_params`）；`open_session`、`list_sessions`、`inspect_session`、`close_session` 跨平台通用（`use_unix_socket` 仅限 X11）。
- **`exec` 参数**：`target`、`gui_action`（`screenshot` \| `click` \| `double_click` \| `right_click` \| `move` \| `drag` \| `scroll` \| `type` \| `key`）、`display`、`wayland_display`、`x`/`y`/`start_x`/`start_y`/`end_x`/`end_y`（`0..1000`）、`clicks`（`1..100`）、`direction`（`up` \| `down` \| `left` \| `right`）、`text`、`key`、`include_shot`、`artifact_file`（写入 `--artifact-root`，回退 `--transfer-root`）、`timeout`。
- **会话与 TTL**：`handle`/`handle_token`、`session_kind`（`x11` \| `vnc`）、`display_num`（`0..99`）、`use_unix_socket`、`allow_non_loopback_bind`、`local_bind_host`、`local_bind_port`、`ttl_seconds`（`1..86400`）、`request_id`（`1..128`）；`list_sessions` 返回按 `handle_token` 排序的活跃会话列表。

## 3. 双向 Elicitation 审批协议与语义错误码

### 服务端反向 `elicitation/create`（Form 模式）

命中审批阈值时，服务端向已协商 MCP `2025-06-18` 或 `2025-11-25` Form Elicitation 的客户端发送反向审批请求（`2025-11-25` 含 `"mode": "form"`，`2025-06-18` 省略 `"mode"`）：

```json
{
  "jsonrpc": "2.0",
  "id": "xops-elicit-<32-hex>",
  "method": "elicitation/create",
  "params": {
    "mode": "form",
    "message": "<canonical-english-sanitized-envelope-summary>",
    "requestedSchema": {
      "type": "object",
      "properties": {
        "confirm": {
          "type": "boolean",
          "title": "Approve operation",
          "description": "Check to authorize this exact operation scope.",
          "default": false
        },
        "comment": {
          "type": "string",
          "title": "Audit comment (optional)",
          "description": "Optional operator note recorded in audit.jsonl (max 256 chars).",
          "maxLength": 256
        }
      },
      "required": ["confirm"]
    }
  }
}
```

人类确认后客户端回传响应（HTTP 模式经同 `Mcp-Session-Id` 的并行 `POST /mcp` 提交并收 `202 Accepted`）：

```json
{
  "jsonrpc": "2.0",
  "id": "xops-elicit-<32-hex>",
  "result": {
    "action": "accept",
    "content": {
      "confirm": true,
      "comment": "Operator approved for maintenance window"
    }
  }
}
```

> 仅 `action == "accept"` 且 `content.confirm == true`（无未知字段、`comment <= 256 B`）才放行；调用方可选 `"risk"`（`safe` \| `moderate` \| `dangerous`）**只能抬升风险级别，不能低于动作基础风险**。

### 工具错误载荷（`ToolErrorPayload`）

```json
{
  "code": "elicitation_unsupported",
  "message": "sanitized human-readable message",
  "retryable": false
}
```

> 可选布尔字段 `"uncertain": true`（仅 `-32004`）与 `"halted": true`（仅 `-32001`）仅在值为 `true` 时输出，为 `false` 时自动省略。

### 语义错误码与 JSON-RPC 映射

| `code` | JSON-RPC 错误码 | 含义与处理指引 |
| --- | --- | --- |
| `gate_halted` / `audit_post_write_error` | `-32001` | 附 `"halted": true`；`strict_agent` 触发不可逆熔断，停止操作并修复本地审计存储后重启服务 |
| `elicitation_unsupported` | `-32002` | 需要审批但客户端不支持 Form Elicitation 或 HTTP `POST /mcp` 缺少 `Accept: application/json, text/event-stream`；安全拒绝（开发/测试环境可按需调整 `approval_threshold` 或 `node_overrides`） |
| `approval_rejected` / `approval_canceled` / `approval_expired` / `scope_escalated` / `approval_queue_full` / `authorization_denied` | `-32003` | 操作员拒绝、取消弹窗、审批超时、二次复检作用域升级、审批队列满（默认 `8`），或护栏/黑名单/跨会话访问拒绝（另有 `symlink_policy_denied`、`sandbox_policy_denied`） |
| `uncertain_outcome` / `transfer_uncertain_commit` | `-32004` | 附 `"uncertain": true`, `"retryable": false`；结果未知，**严禁自动重试**，先执行只读核查与审计核对 |
| `already_exists` | `-32005` | 目标已存在（需显式传 `overwrite: true`，或在 `file` `write`/`rename` 及上传流式 `transfer` `start`/`resume` 上提供 `expected_anchor`） |
| `handle_not_found` | `-32005` | 受管句柄不存在、已关闭或已过期 |
| `sandbox_unconfigured` | `-32005` | 未配置所需的本地沙箱根目录（`--transfer-root` / `--artifact-root`） |
| `anchor_mismatch` | `-32005` | 远端文件锚点变化，或尝试对 `/proc/*`/`/sys/*` 执行 `file patch` |
| `not_found` | `-32005` | 托管资产、远端文件或持久化传输日志不存在 |
| `invalid_state` | `-32005` | PTY 已关闭、`ControlMaster` 未启用、非法状态转换或损坏 WAL（另有 `patch_conflict`、`digest_mismatch`） |
| `server_busy` | `-32006` | `"retryable": true`；并发槽或 HTTP 会话全忙，可安全退避重试 |
| *（预留）* URL Elicitation | `-32042` | 预留用于未来外置 URL 模式审批扩展 |
| `invalid_request` / `message_too_large` / `unknown_elicitation_response` | `-32600` | 畸形报文、禁用 JSON-RPC 批数组、未初始化或重复 `initialize`、单报文超上限（HTTP 返 `413`）、或未知/过期审批响应 ID（HTTP 返 `400`） |
| `invalid_params` / `tool_not_found` / `tool_disabled` | `-32602` | 参数违反 Schema/范围/互斥约束（含传入 `"approval"`）、Windows 路径含 `\`、`gui(exec)` 非 POSIX、句柄绑定冲突、未知工具名或调用未启用工具（如默认关闭的 `gui`；另有 `invalid_chunk_offset`、`transfer_size_exceeded`、`no_targets`） |
| `batch_failed` | `-32603` | `batch_exec` 部分节点失败（置 `isError: true` 并保留完整逐节点 `results`） |
| `method_not_found` / `parse_error` / `execution_error` / `internal_error` | `-32601` / `-32700` / `-32603` | 未知 JSON-RPC 方法 / 非法 JSON 语法 / 底层执行或内部错误 |

## 相关参考

- [MCP 服务与 HTTP 流式传输](../guide/mcp-http)
- [MCP 隧道与多路复用工具](../guide/mcp-tunnels)
- [配置参考](./config)
