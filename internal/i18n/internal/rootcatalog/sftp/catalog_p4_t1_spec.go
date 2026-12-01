// Package sftp 提供 ADR-020 Phase P4-T1 交互式 SFTP Shell 新增消息键的零依赖纯查表叶包。
package sftp

import "slices"

// Lookup 按纯字符串键返回 P4-T1 SFTP Shell 新增错误与提示消息对应的规范英文兜底模板；
// 未注册键、纯展示类键或空串一律返回空串。
func Lookup(id string) string {
	switch id {
	case "sftpshell.err.paste_too_large":
		return "bracketed paste exceeds maximum length ({max} bytes)"
	case "sftpshell.err.glob_limit_exceeded":
		return "glob pattern {pattern} matched more than {max} entries"
	case "sftpshell.err.glob_no_match":
		return "glob pattern {pattern} matched no entries"
	case "sftpshell.err.glob_invalid_pattern":
		return "invalid glob pattern {pattern}"
	case "sftpshell.err.extended_unsupported":
		return "command {cmd} requires ExtendedShellClient support"
	case "sftpshell.err.overwrite_aborted":
		return "overwrite of {path} canceled"
	case "sftpshell.err.overwrite_non_interactive":
		return "destination {path} already exists; use -f to overwrite in non-interactive mode"
	case "sftpshell.err.local_exec_empty":
		return "local command cannot be empty"
	case "sftpshell.err.remote_exec_empty":
		return "remote command cannot be empty"
	case "sftpshell.err.remote_exec_not_started":
		return "remote command did not start ({phase}: {code})"
	case "sftpshell.err.remote_exec_exit_code":
		return "remote command exited with status {code}"
	case "sftpshell.err.remote_exec_signal":
		return "remote command terminated by signal {signal}"
	case "sftpshell.err.local_exec_exit_code":
		return "local command exited with status {code}"
	case "sftpshell.err.local_exec_signal":
		return "local command terminated by signal {signal}"
	default:
		return ""
	}
}

// ErrorKeys 返回 P4-T1 SFTP Shell 新增错误键集合（按字典序升序且每次返回独立切片副本）。
func ErrorKeys() []string {
	return sortAndCompactCopy(errorKeysP4T1())
}

// AllKeys 返回 P4-T1 SFTP Shell 新增全部消息键集合（含错误键与纯展示键，按字典序升序且每次返回独立切片副本）。
func AllKeys() []string {
	return sortAndCompactCopy(errorKeysP4T1(), displayKeysP4T1())
}

func errorKeysP4T1() []string {
	return []string{
		"sftpshell.err.extended_unsupported",
		"sftpshell.err.glob_invalid_pattern",
		"sftpshell.err.glob_limit_exceeded",
		"sftpshell.err.glob_no_match",
		"sftpshell.err.local_exec_empty",
		"sftpshell.err.local_exec_exit_code",
		"sftpshell.err.local_exec_signal",
		"sftpshell.err.overwrite_aborted",
		"sftpshell.err.overwrite_non_interactive",
		"sftpshell.err.paste_too_large",
		"sftpshell.err.remote_exec_empty",
		"sftpshell.err.remote_exec_exit_code",
		"sftpshell.err.remote_exec_not_started",
		"sftpshell.err.remote_exec_signal",
	}
}

func displayKeysP4T1() []string {
	return []string{
		"sftpshell.help.cp",
		"sftpshell.help.exec",
		"sftpshell.help.glob",
		"sftpshell.help.ll",
		"sftpshell.help.local_exec",
		"sftpshell.help.local_ops",
		"sftpshell.help.shell",
		"sftpshell.msg.history_load_warn",
		"sftpshell.msg.history_save_warn",
		"sftpshell.output.copied",
		"sftpshell.output.local_copied",
		"sftpshell.output.local_mkdir",
		"sftpshell.output.local_moved",
		"sftpshell.output.local_removed",
		"sftpshell.prompt.confirm_overwrite",
	}
}

func sortAndCompactCopy(groups ...[]string) []string {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	out := make([]string, 0, total)
	for _, g := range groups {
		out = append(out, g...)
	}
	slices.Sort(out)
	return slices.Clip(slices.Compact(out))
}
