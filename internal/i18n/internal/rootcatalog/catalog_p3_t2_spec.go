package rootcatalog

// 本文件收录 ADR-020 Phase P3-T2 新增的 CLI 错误兜底模板、错误键与纯展示键清单。
func lookupP3T2(id string) string {
	switch id {
	case "cli.err.exec.shell_conflict_cmd":
		return "--shell cannot be combined with positional command arguments"
	case "cli.err.exec.script_empty":
		return "script input is empty"
	case "cli.err.exec.script_no_pty":
		return "script mode does not support PTY allocation (-t/-tt)"
	case "cli.err.scp.ifile_forbidden":
		return "-I/--ifile is permanently unsupported in XOps v2; use --nodes, --tags, or --all instead"
	case "cli.err.scp.batch_remote_conflict":
		return "batch scp selectors (--all/--nodes/--tags) require <local_src> <remote_dest> without a host: prefix"
	case "cli.err.scp.relay_flag_conflict":
		return "{flag} is only supported for remote-to-remote scp relay transfers"
	case "cli.err.scp.sftp_server_requires_priv":
		return "--sftp-server requires an active privilege mode (--sudo/--doas/--privilege)"
	case "cli.err.ssh.privilege_conflict":
		return "privilege options cannot be combined with {flag}"
	default:
		return ""
	}
}

func errorKeysP3T2() []string {
	return []string{
		"cli.err.exec.shell_conflict_cmd",
		"cli.err.exec.script_empty",
		"cli.err.exec.script_no_pty",
		"cli.err.scp.ifile_forbidden",
		"cli.err.scp.batch_remote_conflict",
		"cli.err.scp.relay_flag_conflict",
		"cli.err.scp.sftp_server_requires_priv",
		"cli.err.ssh.privilege_conflict",
	}
}

func displayKeysP3T2() []string {
	return []string{
		"cli.exec.batch_prompt_seq_note",
		"cli.scp.batch_summary",
		"cli.scp.batch_node_ok",
		"cli.scp.batch_node_fail",
		"cli.scp.relayed",
	}
}
