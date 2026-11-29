package usecase

// lookupS3T3 返回 ADR-019 Phase S3-T3（automation / mcpruntime / engine）新增消息键的规范英文兜底模板。
func lookupS3T3(id string) string {
	switch id {
	case "uc.auto.forward_agent_disallowed":
		return "agent forwarding is disallowed for automation execution"
	case "mcp.tools.tunnel_reverse_dynamic_forbidden":
		return "reverse dynamic SOCKS5 forwarding is forbidden in MCP runtime"
	case "mcp.tools.tunnel_unix_root_missing":
		return "local Unix socket forwarding in MCP requires a configured sandbox root directory"
	case "mcp.tools.tunnel_unix_outside_root":
		return "local Unix socket bind path must stay within the configured MCP sandbox directory"
	case "mcp.tools.feature_forbidden":
		return "feature {feature} is forbidden in MCP runtime"
	case "engine.native_mux_denied":
		return "inbound native OpenSSH mux request denied by engine policy"
	default:
		return ""
	}
}

func keysS3T3() []string {
	return []string{
		"engine.native_mux_denied",
		"mcp.tools.feature_forbidden",
		"mcp.tools.tunnel_reverse_dynamic_forbidden",
		"mcp.tools.tunnel_unix_outside_root",
		"mcp.tools.tunnel_unix_root_missing",
		"uc.auto.forward_agent_disallowed",
	}
}
