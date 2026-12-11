package toolschemas

const File = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["action", "target"],
  "properties": {
    "action": {
      "type": "string",
      "description": "SFTP op",
      "enum": ["read", "write", "patch", "stat", "rename", "list", "mkdir", "remove", "removedir"]
    },
    "target": {"type": "string", "description": "Node ID/alias"},
    "path": {"type": "string", "description": "Remote path (/... or C:/...)"},
    "old_path": {"type": "string", "description": "Old path (rename)"},
    "new_path": {"type": "string", "description": "New path (rename)"},
    "content": {"type": "string", "description": "UTF-8 write (excl content_b64)"},
    "content_b64": {"type": "string", "description": "Base64 write (excl content)"},
    "edits": {
      "type": "array",
      "description": "Atomic FSTAT patch edits",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["old_text", "new_text"],
        "properties": {
          "old_text": {"type": "string", "description": "Match text"},
          "new_text": {"type": "string", "description": "New text"},
          "replace_all": {"type": "boolean", "description": "Replace all"},
          "fuzzy_indent": {"type": "boolean", "description": "Ignore indent diff"}
        }
      }
    },
    "perm": {"type": "integer", "minimum": 1, "maximum": 511, "description": "Decimal mode (excl perm_octal)"},
    "perm_octal": {
      "type": "string",
      "pattern": "^0?([1-7][0-7]{2}|0[1-7][0-7]|00[1-7])$",
      "description": "Octal mode 001..0777 (excl perm)"
    },
    "overwrite": {"type": "boolean", "description": "Allow overwrite (def rejects unless expected_anchor; excl no_clobber)"},
    "no_clobber": {"type": "boolean", "description": "Reject overwrite (excl overwrite/expected_anchor)"},
    "create_parents": {"type": "boolean", "description": "Mkdir parents"},
    "follow_symlinks": {"type": "boolean", "description": "Follow symlinks"},
    "max_bytes": {"type": "integer", "minimum": 1, "description": "Max bytes (read/patch)"},
    "start_line": {"type": "integer", "minimum": 1, "description": "1-based start"},
    "end_line": {"type": "integer", "minimum": 1, "description": "1-based end"},
    "line_numbers": {"type": "boolean", "description": "Line numbers"},
    "include_b64": {"type": "boolean", "description": "Force content_b64 (read)"},
    "tree_depth": {"type": "integer", "minimum": 0, "maximum": 2, "description": "Tree depth"},
    "max_entries": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Max tree entries"},
    "ignore_patterns": {"type": "array", "items": {"type": "string"}, "description": "Tree ignore globs"},
    ` + sharedExpectedAnchorFrag + `,
    "expected_digest": {"type": "string", "description": "Pre-patch SHA-256 hex"},
    ` + sharedRiskSchemaFrag + `
  }
}`

const Transfer = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["action"],
  "properties": {
    "action": {
      "type": "string",
      "description": "Op; download/pull stage under --transfer-root (use file read inline)",
      "enum": ["start", "chunk", "pull", "commit", "abort", "resume", "recover", "inspect", "upload", "download"]
    },
    "target": {"type": "string", "description": "Node ID/alias"},
    "direction": {
      "type": "string",
      "enum": ["upload", "download"],
      "description": "Start dir; download needs local_dest under --transfer-root via pull (file read inline)"
    },
    "transfer_id": {"type": "string", "description": "Transfer ID"},
    ` + sharedHandleFrag + `,
    "handle_token": {"type": "string", "description": "Handle token"},
    "remote_path": {"type": "string", "description": "Remote path (/... or C:/...)"},
    "local_dest": {"type": "string", "description": "Rel path under --transfer-root"},
    "local_path": {"type": "string", "description": "Alias local_dest"},
    "recursive": {"type": "boolean", "description": "Recursive dir"},
    "expand_into_dir": {"type": "boolean", "description": "If dir on upload, nest the source basename under remote_path"},
    "preserve_mode": {"type": "boolean", "description": "Preserve mode"},
    "resume": {"type": "boolean", "description": "Resume one-shot"},
    "max_files": {"type": "integer", "minimum": 1, "maximum": 10000, "description": "Max files (def 1000)"},
    "max_bytes": {"type": "integer", "minimum": 1, "maximum": 2147483648, "description": "Max bytes (def 256MiB)"},
    "total_bytes": {"type": "integer", "minimum": 0, "maximum": 10737418240, "description": "Total bytes"},
    "expected_digest": {"type": "string", "description": "SHA-256 hex"},
    "offset": {"type": "integer", "minimum": 0, "description": "Chunk offset"},
    "data_b64": {"type": "string", "description": "Base64 chunk"},
    "max_chunk_bytes": {"type": "integer", "minimum": 1, "maximum": 67108864, "description": "Max bytes/pull"},
    "reason": {"type": "string", "description": "Abort reason"},
    "start_next_gen": {"type": "boolean", "description": "Next gen (resume)"},
    "prune_superseded": {"type": "boolean", "description": "Prune old journals (moderate)"},
    "all": {"type": "boolean", "description": "Recover all targets"},
    "active_only": {
      "type": "boolean",
      "description": "Active/errored only on recover(all=true) (default false; omitted_terminal_count)"
    },
    "overwrite": {
      "type": "boolean",
      "description": "Overwrite (expected_anchor: start(direction=upload)/resume only; start(direction=download), upload, and download require overwrite=true; excl no_clobber)"
    },
    "no_clobber": {
      "type": "boolean",
      "description": "No overwrite (excl overwrite, start(direction=upload)/resume expected_anchor)"
    },
    "preserve_times": {"type": "boolean", "description": "Preserve mtime"},
    "perm": {"type": "integer", "minimum": 1, "maximum": 511, "description": "Decimal mode (excl perm_octal)"},
    "perm_octal": {
      "type": "string",
      "pattern": "^0?([1-7][0-7]{2}|0[1-7][0-7]|00[1-7])$",
      "description": "Octal mode 001..0777 (excl perm)"
    },
    ` + sharedExpectedAnchorFrag + `,
    ` + sharedRiskSchemaFrag + `
  }
}`

const Tunnel = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["action"],
  "properties": {
    "action": {
      "type": "string",
      "description": "Forward/mux/list op",
      "enum": [
        "start_forward", "inspect_forward", "stop_forward",
        "start_mux", "inspect_mux", "stop_mux", "probe_mux", "control_mux", "list"
      ]
    },
    "target": {"type": "string", "description": "Node ID/alias"},
    "request_id": {"type": "string", "minLength": 1, "maxLength": 128, "description": "Idempotency key"},
    "ttl_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "description": "Expiry seconds"},
    ` + sharedHandleFrag + `,
    "handle_token": {"type": "string", "description": "Handle token"},
    "direction": {"type": "string", "enum": ["local", "remote", "dynamic", "tun"], "description": "local(-L)/remote(-R)/dynamic(-D)/tun"},
    "bind_kind": {"type": "string", "enum": ["tcp", "unix"], "description": "Bind (def tcp)"},
    "bind_addr": {"type": "string", "description": "Bind addr"},
    "target_kind": {"type": "string", "enum": ["tcp", "unix"], "description": "Target (def tcp)"},
    "target_addr": {"type": "string", "description": "Dest addr"},
    "tun_mode": {"type": "string", "enum": ["point_to_point", "ethernet"], "description": "TUN mode (ethernet unsupported)"},
    "tun_local_unit": {"type": "integer", "minimum": 0, "maximum": 4096, "description": "Local TUN unit"},
    "tun_remote_unit": {"type": "integer", "minimum": 0, "maximum": 4096, "description": "Remote TUN unit"},
    "socket_path": {"type": "string", "description": "ControlPath socket"},
    "control_master": {"type": "string", "description": "ControlMaster (yes/auto/ask/autoask/no)"},
    "control_persist": {"type": "string", "description": "ControlPersist (no/yes/dur)"},
    "mux_action": {
      "type": "string",
      "enum": ["check", "conninfo", "channels", "forward", "cancel", "exit", "stop"],
      "description": "Mux cmd (proxy rejected)"
    },
    ` + sharedRiskSchemaFrag + `
  }
}`

const GUI = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["action"],
  "properties": {
    "action": {
      "type": "string",
      "description": "exec (POSIX) or X11/VNC session",
      "enum": ["exec", "open_session", "inspect_session", "close_session", "list_sessions"]
    },
    "target": {"type": "string", "description": "Node ID/alias"},
    ` + sharedHandleFrag + `,
    "handle_token": {"type": "string", "description": "Handle token"},
    "gui_action": {
      "type": "string",
      "description": "POSIX GUI op (exec)",
      "enum": ["screenshot", "click", "double_click", "right_click", "move", "drag", "scroll", "type", "key"]
    },
    "display": {"type": "string", "description": "X11 DISPLAY"},
    "wayland_display": {"type": "string", "description": "WAYLAND_DISPLAY"},
    "x": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Norm X"},
    "y": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Norm Y"},
    "start_x": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Drag start X"},
    "start_y": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Drag start Y"},
    "end_x": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Drag end X"},
    "end_y": {"type": "integer", "minimum": 0, "maximum": 1000, "description": "Drag end Y"},
    "clicks": {"type": "integer", "minimum": 1, "maximum": 100, "description": "Scroll ticks"},
    "direction": {"type": "string", "enum": ["up", "down", "left", "right"], "description": "Scroll dir"},
    "text": {"type": "string", "description": "Type text"},
    "key": {"type": "string", "description": "Key/chord (e.g. ctrl+c)"},
    "include_shot": {"type": "boolean", "description": "Attach screenshot"},
    "artifact_file": {"type": "string", "description": "Screenshot file (--artifact-root/--transfer-root)"},
    "timeout": {"type": "string", "description": "Timeout (exec)"},
    "session_kind": {"type": "string", "enum": ["x11", "vnc"], "description": "Protocol (open_session)"},
    "display_num": {"type": "integer", "minimum": 0, "maximum": 99, "description": "Display (VNC 5900+N, X11 6000+N)"},
    "use_unix_socket": {"type": "boolean", "description": "Remote X11 unix socket"},
    "allow_non_loopback_bind": {"type": "boolean", "description": "Allow non-loopback bind"},
    "local_bind_host": {"type": "string", "description": "Bind host (def 127.0.0.1)"},
    "local_bind_port": {"type": "integer", "minimum": 0, "maximum": 65535, "description": "Bind port (0=ephemeral)"},
    "ttl_seconds": {"type": "integer", "minimum": 1, "maximum": 86400, "description": "Expiry 1..86400s (open_session)"},
    "request_id": {"type": "string", "minLength": 1, "maxLength": 128, "description": "Session idempotency key (open_session)"},
    ` + sharedRiskSchemaFrag + `
  }
}`
