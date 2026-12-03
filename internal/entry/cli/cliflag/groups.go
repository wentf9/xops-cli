package cliflag

import "slices"

// ConcatFlags 按给定顺序拼接多组 FlagDef 并返回独立切片副本，便于命令规格声明零样板组合。
func ConcatFlags(groups ...[]FlagDef) []FlagDef {
	total := 0
	for _, g := range groups {
		total += len(g)
	}
	out := make([]FlagDef, 0, total)
	for _, g := range groups {
		out = append(out, g...)
	}
	return out
}

// CommonFlagDefs 返回所有常规命令共享的 5 项跨命令通用标志（--json/--policy/--lang/--dns-server/--help）。
func CommonFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "json", Long: "json", Kind: FlagBool},
		{ID: "policy", Long: "policy", Kind: FlagValue},
		{ID: "lang", Long: "lang", Kind: FlagValue},
		{ID: "dns-server", Long: "dns-server", Kind: FlagValue},
		{ID: "help", Long: "help", Kind: FlagBool, NoValueEq: true},
	}
}

// HelpOnlyCommonFlagDefs 返回零引擎初始化入口（help / version）专用的 3 项通用标志（--json/--lang/--help）。
func HelpOnlyCommonFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "json", Long: "json", Kind: FlagBool},
		{ID: "lang", Long: "lang", Kind: FlagValue},
		{ID: "help", Long: "help", Kind: FlagBool, NoValueEq: true},
	}
}

// CommonSSHFlagDefs 返回全部 9 个远程命令共享的 8 项 OpenSSH 通用标志及可读长别名（ADR-022 §6.1）。
// portShorts 为空时默认注册 `-p`；scp 传入 `'P'`，sftp 传入 `'P', 'p'`。
func CommonSSHFlagDefs(portShorts ...byte) []FlagDef {
	ports := []byte{'p'}
	if len(portShorts) > 0 {
		ports = slices.Clone(portShorts)
	}
	return []FlagDef{
		{ID: "port", Long: "port", Shorts: ports, Kind: FlagValue},
		{ID: "user", Long: "user", Shorts: []byte{'l'}, Kind: FlagValue},
		{ID: "identity", Long: "identity", Aliases: []string{"identity-file"}, Shorts: []byte{'i'}, Kind: FlagValue},
		{ID: "jump", Long: "jump", Aliases: []string{"proxy-jump"}, Shorts: []byte{'J'}, Kind: FlagValue},
		{ID: "option", Long: "option", Shorts: []byte{'o'}, Kind: FlagValue},
		{ID: "cipher", Long: "cipher", Shorts: []byte{'c'}, Kind: FlagValue},
		{ID: "ipv4", Long: "ipv4", Shorts: []byte{'4'}, Kind: FlagBool, NoValueEq: true},
		{ID: "ipv6", Long: "ipv6", Shorts: []byte{'6'}, Kind: FlagBool, NoValueEq: true},
	}
}

// DiagFlagDefs 返回远程命令诊断分级与静默标志（-v/--verbose 与 -q/--quiet）。
func DiagFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "verbose", Long: "verbose", Shorts: []byte{'v'}, Kind: FlagCount},
		{ID: "quiet", Long: "quiet", Shorts: []byte{'q'}, Kind: FlagBool},
	}
}

// ControlSocketFlagDefs 返回多路复用控制套接字标志（-S / --control-path / --socket）。
func ControlSocketFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "control-path", Long: "control-path", Aliases: []string{"socket"}, Shorts: []byte{'S'}, Kind: FlagValue},
	}
}

// PrivilegeFlagDefs 返回 ssh/exec/scp/sftp 共享的统一提权标志组（ADR-020）；
// allowSFTPServer 为 true 时额外包含 `--sftp-server`（供 scp / sftp 使用）。
func PrivilegeFlagDefs(allowSFTPServer bool) []FlagDef {
	flags := []FlagDef{
		{ID: "sudo", Long: "sudo", Kind: FlagBool},
		{ID: "su", Long: "su", Kind: FlagBool},
		{ID: "doas", Long: "doas", Kind: FlagBool},
		{ID: "privilege", Long: "privilege", Kind: FlagValue},
		{ID: "privilege-non-interactive", Long: "privilege-non-interactive", Aliases: []string{"non-interactive"}, Kind: FlagBool},
		{ID: "privilege-prompt-pattern", Long: "privilege-prompt-pattern", Kind: FlagValue},
		{ID: "privilege-user", Long: "privilege-user", Aliases: []string{"sudo-user"}, Kind: FlagValue},
		{ID: "privilege-password-ref", Long: "privilege-password-ref", Aliases: []string{"password-ref"}, Kind: FlagValue},
		{ID: "prompt-password", Long: "prompt-password", Kind: FlagBool},
		{ID: "privilege-timeout", Long: "privilege-timeout", Kind: FlagValue},
	}
	if allowSFTPServer {
		flags = append(flags, FlagDef{ID: "sftp-server", Long: "sftp-server", Kind: FlagValue})
	}
	return flags
}

// PlaybookPrivilegeFlagDefs 返回 playbook 专属的 6 项窄提权标志子集（严格对齐 R-M4 与 playbook_parse.go）。
func PlaybookPrivilegeFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "privilege", Long: "privilege", Kind: FlagValue},
		{ID: "privilege-non-interactive", Long: "privilege-non-interactive", Kind: FlagBool},
		{ID: "privilege-prompt-pattern", Long: "privilege-prompt-pattern", Kind: FlagValue},
		{ID: "privilege-user", Long: "privilege-user", Kind: FlagValue},
		{ID: "privilege-password-ref", Long: "privilege-password-ref", Kind: FlagValue},
		{ID: "prompt-privilege-password", Long: "prompt-privilege-password", Kind: FlagBool},
	}
}

// RememberFlagDefs 返回首连记忆建档标志组（--remember 与 --alias）。
func RememberFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "remember", Long: "remember", Kind: FlagBool},
		{ID: "alias", Long: "alias", Kind: FlagValue},
	}
}

// SelectorFlagDefs 返回批量目标选择器标志组（含包含型与排除型 FlagRole 语义角色）：
// includeTargets 为 true 时包含 `--target`/`--targets`（供 exec / scp）；为 false 时仅返回 5 项（供 hosts probe）。
func SelectorFlagDefs(includeTargets bool) []FlagDef {
	flags := []FlagDef{
		{ID: "all", Long: "all", Kind: FlagBool, Role: FlagRoleInclusionSelector},
		{ID: "nodes", Long: "nodes", Kind: FlagValue, Role: FlagRoleInclusionSelector},
		{ID: "tags", Long: "tags", Kind: FlagValue, Role: FlagRoleInclusionSelector},
	}
	if includeTargets {
		flags = append(flags, FlagDef{
			ID:      "target",
			Long:    "target",
			Aliases: []string{"targets"},
			Kind:    FlagValue,
			Role:    FlagRoleInclusionSelector,
		})
	}
	flags = append(flags,
		FlagDef{ID: "exclude-nodes", Long: "exclude-nodes", Kind: FlagValue, Role: FlagRoleExclusionSelector},
		FlagDef{ID: "exclude-tags", Long: "exclude-tags", Kind: FlagValue, Role: FlagRoleExclusionSelector},
	)
	return flags
}
