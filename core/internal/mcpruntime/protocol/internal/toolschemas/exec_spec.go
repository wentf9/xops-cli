package toolschemas

const TerminalExec = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["action"],
  "properties": {
    "action": {
      "type": "string",
      "description": "Op (batch_exec does not inherit node privilege)",
      "enum": ["exec", "exec_privileged", "probe_shell", "batch_exec", "read_artifact"]
    },
    "target": {"type": "string", "description": "Node ID/alias"},
    "targets": {"type": "array", "items": {"type": "string"}, "description": "Node IDs/aliases"},
    "selector": ` + sharedTargetSelectorObj + `,
    "exclude_nodes": {"type": "array", "items": {"type": "string"}, "description": "Exclude nodes"},
    "exclude_tags": {"type": "array", "items": {"type": "string"}, "description": "Exclude tags"},
    "command": {"type": "string", "description": "Command"},
    "work_dir": {"type": "string", "description": "Cwd (/... or C:/...)"},
    "env": {"type": "object", "additionalProperties": {"type": "string"}, "description": "Env map"},
    "stdin": {"type": "string", "description": "Stdin (not batch_exec)"},
    "timeout": {"type": "string", "description": "Timeout (e.g. 30s)"},
    "max_output_bytes": {"type": "integer", "minimum": 1, "description": "Stream cap"},
    "max_inline_bytes": {"type": "integer", "minimum": 1024, "maximum": 262144, "description": "Inline cap (def 16384)"},
    "spill_mode": {
      "type": "string",
      "enum": ["local_artifact", "remote_cache", "truncate_only"],
      "description": "Overflow (def local_artifact -> read_artifact)"
    },
    "artifact_id": {
      "type": "string",
      "minLength": 1,
      "maxLength": 64,
      "pattern": "^[A-Za-z0-9_-]{1,64}$",
      "description": "Artifact ID"
    },
    "start_line": {"type": "integer", "minimum": 1, "description": "1-based start line"},
    "end_line": {"type": "integer", "minimum": 1, "description": "1-based end line"},
    "line_numbers": {"type": "boolean", "description": "Line numbers"},
    "max_bytes": {"type": "integer", "minimum": 1, "maximum": 8388608, "description": "Read cap (def 1MiB)"},
    "pty": {"type": "boolean", "description": "Allocate PTY"},
    "term": {"type": "string", "description": "TERM (pty=true)"},
    "privilege_method": {
      "type": "string",
      "enum": ["sudo", "su", "doas", "auto"],
      "description": "Escalation (opt-in batch_exec)"
    },
    "target_user": {"type": "string", "description": "Escalation user"},
    "non_interactive": {"type": "boolean", "description": "No password prompts"},
    "password_ref": {"type": "string", "description": "Vault ref <store>/<item>"},
    "paths": {"type": "array", "items": {"type": "string"}, "description": "Guardrail paths (exec_privileged)"},
    "recursive_paths": {"type": "array", "items": {"type": "string"}, "description": "Guardrail dirs (exec_privileged)"},
    "concurrency": {"type": "integer", "minimum": 1, "maximum": 64, "description": "Max concurrent"},
    "fail_fast": {"type": "boolean", "description": "Stop on first error"},
    ` + sharedRiskSchemaFrag + `
  }
}`

const TerminalSession = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["action"],
  "properties": {
    "action": {
      "type": "string",
      "description": "PTY op (list)",
      "enum": ["open", "read", "write", "resize", "signal", "inspect", "close", "list"]
    },
    "target": {"type": "string", "description": "Node ID/alias (open)"},
    ` + sharedHandleFrag + `,
    "handle_token": {"type": "string", "description": "Handle token"},
    "term": {"type": "string", "description": "TERM (open)"},
    "cols": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Cols"},
    "rows": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Rows"},
    "max_buffer_bytes": {"type": "integer", "minimum": 1, "maximum": 16777216, "description": "Ring buffer (def 1MiB)"},
    "max_bytes": {"type": "integer", "minimum": 1, "description": "Max drain (read/write)"},
    "wait": {"type": "boolean", "description": "Block read (prefer wait_ms)"},
    "wait_ms": {"type": "integer", "minimum": 1, "maximum": 30000, "description": "Wait ms (read/write)"},
    "idle_ms": {
      "type": "integer",
      "minimum": 0,
      "maximum": 5000,
      "description": "Settle 0..5000ms w/ wait_ms (write def min(100, wait_ms), 0=off; read 0)"
    },
    "strip_ansi": {"type": "boolean", "description": "Strip ANSI (read/write; data_b64 raw)"},
    "include_b64": {"type": "boolean", "description": "Force data_b64 if UTF-8 (read/write)"},
    "data": {"type": "string", "description": "UTF-8 write (excl data_b64; ConPTY needs \\r or \"DQ==\")"},
    "data_b64": {"type": "string", "description": "Base64 write (excl data)"},
    "signal": {"type": "string", "description": "POSIX signal"},
    ` + sharedRiskSchemaFrag + `
  }
}`
