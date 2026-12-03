package clispec

import "github.com/wentf9/xops-cli/internal/entry/cli/cliflag"

// SSH 返回 `xops ssh` 静态命令规格：
// 采用 StopAfterTargetBeforeCommand 支持目标主机之后继续解析已知本地标志，
// 集成 11 项 OpenSSH 可读长别名（含 --ipv4/--ipv6 NoValueEq）、控制套接字、统一提权与首连记忆标志组。
func SSH() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "ssh",
		StopPolicy:  cliflag.StopAfterTargetBeforeCommand,
		AllowCommon: true,
		Flags: cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs(),
			cliflag.DiagFlagDefs(),
			cliflag.ControlSocketFlagDefs(),
			cliflag.PrivilegeFlagDefs(false),
			cliflag.RememberFlagDefs(),
			sshForwardFlagDefs(),
			[]cliflag.FlagDef{
				{ID: "tty", Shorts: []byte{'t'}, Kind: cliflag.FlagCount},
				{ID: "no-tty", Shorts: []byte{'T'}, Kind: cliflag.FlagBool},
				{ID: "no-command", Shorts: []byte{'N'}, Kind: cliflag.FlagBool},
				{ID: "background", Shorts: []byte{'f'}, Kind: cliflag.FlagBool},
				{ID: "dump-config", Shorts: []byte{'G'}, Kind: cliflag.FlagBool},
				{ID: "control-master", Shorts: []byte{'M'}, Kind: cliflag.FlagCount},
				{ID: "forward-agent", Shorts: []byte{'A'}, Kind: cliflag.FlagBool},
				{ID: "no-forward-agent", Shorts: []byte{'a'}, Kind: cliflag.FlagBool},
				{ID: "gateway-ports", Shorts: []byte{'g'}, Kind: cliflag.FlagBool},
				{ID: "stdin-null", Shorts: []byte{'n'}, Kind: cliflag.FlagBool},
				{ID: "subsystem", Shorts: []byte{'s'}, Kind: cliflag.FlagBool},
				{ID: "escape-char", Shorts: []byte{'e'}, Kind: cliflag.FlagValue},
				{ID: "mux-control", Shorts: []byte{'O'}, Kind: cliflag.FlagValue},
				{ID: "stdio-forward", Shorts: []byte{'W'}, Kind: cliflag.FlagValue},
			},
		),
	}
}

// Exec 返回 `xops exec` 静态命令规格：
// 采用 StopExecAware 协同识别包含/排除批量选择器、位置目标、`--shell` 脚本模式（含 `--symlink-policy`）与远端命令边界。
func Exec() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "exec",
		StopPolicy:  cliflag.StopExecAware,
		AllowCommon: true,
		Flags: cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs(),
			cliflag.DiagFlagDefs(),
			cliflag.ControlSocketFlagDefs(),
			cliflag.SelectorFlagDefs(true),
			cliflag.PrivilegeFlagDefs(false),
			[]cliflag.FlagDef{
				{ID: "tty", Shorts: []byte{'t'}, Kind: cliflag.FlagCount},
				{ID: "no-tty", Shorts: []byte{'T'}, Kind: cliflag.FlagBool},
				boolFlag("fail-fast"),
				boolFlag("stream"),
				valFlag("concurrency"),
				valFlag("max-output-bytes"),
				valFlag("out-dir"),
				valFlag("timeout"),
				{ID: "shell", Long: "shell", Kind: cliflag.FlagValue, Role: cliflag.FlagRoleScriptMode},
				valFlag("symlink-policy"),
				valFlag("dialect"),
				valFlag("interpreter"),
				valFlag("login"),
				valFlag("workdir"),
				valFlag("env"),
			},
		),
	}
}

// Tunnel 返回 `xops tunnel`（别名 `forward`）静态命令规格：
// 启用 OptionalSubcommand（含内置 `help` 动作词，R-M1），使前置 SSH/诊断标志后可无缝匹配可选二级子命令。
func Tunnel() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:               "tunnel",
		Aliases:            []string{"forward"},
		StopPolicy:         cliflag.StopAtDash,
		AllowCommon:        true,
		OptionalSubcommand: true,
		Flags: cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs(),
			cliflag.DiagFlagDefs(),
			sshForwardFlagDefs(),
		),
		Subcommands: []cliflag.CommandSpec{
			{Name: "start", StopPolicy: cliflag.StopAtDash},
			{Name: "local", StopPolicy: cliflag.StopAtDash},
			{Name: "remote", StopPolicy: cliflag.StopAtDash},
			{Name: "dynamic", StopPolicy: cliflag.StopAtDash},
			{Name: "tun", StopPolicy: cliflag.StopAtDash},
			{Name: "help", StopPolicy: cliflag.StopAtDash, DisableHelpShort: true},
		},
	}
}

// Mux 返回 `xops mux` 二级命令族静态规格：
// 父节点显式设 AllowCommon: true（R-M10），下辖全部 12 个动作词（10 规范名含 status/conninfo 别名），
// 统一集成 11 项 OpenSSH 长别名、`-f`/`--daemon` 合一及转发/握手标志。
func Mux() cliflag.CommandSpec {
	flags := muxLeafFlagDefs()
	return parentCmd("mux", nil,
		leafCmd("start", nil, flags...),
		leafCmd("check", []string{"status"}, flags...),
		leafCmd("info", []string{"conninfo"}, flags...),
		leafCmd("channels", nil, flags...),
		leafCmd("forward", nil, flags...),
		leafCmd("cancel", nil, flags...),
		leafCmd("exit", nil, flags...),
		leafCmd("stop", nil, flags...),
		leafCmd("proxy", nil, flags...),
		leafCmd("daemon", nil, flags...),
	)
}

// MuxSubcommand 按规范名或别名查找 `xops mux` 的二级子命令静态规格。
func MuxSubcommand(sub string) (cliflag.CommandSpec, bool) {
	return cliflag.FindSubcommand(Mux(), sub)
}

func sshForwardFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		{ID: "local-forward", Shorts: []byte{'L'}, Kind: cliflag.FlagValue},
		{ID: "remote-forward", Shorts: []byte{'R'}, Kind: cliflag.FlagValue},
		{ID: "dynamic-forward", Shorts: []byte{'D'}, Kind: cliflag.FlagValue},
		{ID: "tun-forward", Shorts: []byte{'w'}, Kind: cliflag.FlagValue},
		valFlag("tun-mode"),
	}
}

func muxLeafFlagDefs() []cliflag.FlagDef {
	return cliflag.ConcatFlags(
		cliflag.CommonSSHFlagDefs(),
		cliflag.DiagFlagDefs(),
		cliflag.ControlSocketFlagDefs(),
		sshForwardFlagDefs(),
		[]cliflag.FlagDef{
			{ID: "daemon", Long: "daemon", Shorts: []byte{'f'}, Kind: cliflag.FlagBool},
			valFlag("detached-handshake"),
		},
	)
}
