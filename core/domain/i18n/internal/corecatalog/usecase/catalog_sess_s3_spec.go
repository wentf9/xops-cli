package usecase

// lookupSessionS3 返回 ADR-019 Phase S3-T2 会话用例新增消息键的规范英文兜底模板。
func lookupSessionS3(id string) string {
	switch id {
	case "uc.session.escape_disconnected":
		return "session terminated by escape sequence"
	case "uc.session.forward_agent_disallowed":
		return "agent forwarding is disallowed by policy"
	case "uc.session.forward_agent_no_identity":
		return "cannot enable agent forwarding when IdentityAgent is disabled"
	case "uc.session.local_command_exec_not_abs":
		return "local command executable must resolve to an absolute path"
	case "uc.session.local_command_blocked":
		return "expanded local command matched blocked pattern"
	case "uc.session.local_command_invalid_tunnel_dev":
		return "invalid tunnel device name for local command expansion"
	case "uc.session.stdio_target_invalid":
		return "invalid stdio forward target: {target}"
	case "uc.session.subsystem_invalid":
		return "invalid SSH subsystem name: {subsystem}"
	default:
		return ""
	}
}

func keysSessionS3() []string {
	return []string{
		"uc.session.escape_disconnected",
		"uc.session.forward_agent_disallowed",
		"uc.session.forward_agent_no_identity",
		"uc.session.local_command_blocked",
		"uc.session.local_command_exec_not_abs",
		"uc.session.local_command_invalid_tunnel_dev",
		"uc.session.stdio_target_invalid",
		"uc.session.subsystem_invalid",
	}
}
