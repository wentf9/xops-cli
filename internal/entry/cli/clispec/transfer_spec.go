package clispec

import "github.com/wentf9/xops-cli/internal/entry/cli/cliflag"

// SCP 返回 `xops scp` 静态命令规格：
// 端口短标为 `-P`（`-p` 为 `--preserve`），统一 10 项 OpenSSH 长别名、`-q`/`--quiet` 合一、
// 批量选择器、中继与统一提权（含 `--sftp-server`）、首连记忆及显式 `FlagValue` 的 `-I`/`--ifile`（R-M4）。
func SCP() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "scp",
		StopPolicy:  cliflag.StopAtDash,
		AllowCommon: true,
		Flags: cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs('P'),
			cliflag.DiagFlagDefs(),
			cliflag.SelectorFlagDefs(true),
			cliflag.PrivilegeFlagDefs(true),
			cliflag.RememberFlagDefs(),
			[]cliflag.FlagDef{
				{ID: "ifile", Long: "ifile", Shorts: []byte{'I'}, Kind: cliflag.FlagValue},
				{ID: "recursive", Long: "recursive", Shorts: []byte{'r'}, Kind: cliflag.FlagBool},
				{ID: "preserve", Long: "preserve", Shorts: []byte{'p'}, Kind: cliflag.FlagBool},
				boolFlag("resume"),
				boolFlag("no-clobber"),
				boolFlag("expand-into-dir"),
				boolFlag("fail-fast"),
				boolFlag("no-progress"),
				valFlag("src-privilege"),
				valFlag("dst-privilege"),
				valFlag("symlink-policy"),
				valFlag("local-root"),
				valFlag("perm"),
				valFlag("chunk-size"),
				valFlag("concurrency"),
				valFlag("max-files"),
				valFlag("max-bytes"),
				valFlag("expected-digest"),
			},
		),
	}
}

// SFTP 返回 `xops sftp` 静态命令规格：
// 启用 OptionalSubcommand（17 个单步远端动作词 + 内置 `help`，单次跃迁、父标志继承、无嵌套子树，R-M1/R-M11），
// 端口短标同时兼容 `-P`/`-p` 与 `--port`，统一 10 项 OpenSSH 长别名与 `-q`/`--quiet`。
func SFTP() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:               "sftp",
		StopPolicy:         cliflag.StopAtDash,
		AllowCommon:        true,
		OptionalSubcommand: true,
		Flags: cliflag.ConcatFlags(
			cliflag.CommonSSHFlagDefs('P', 'p'),
			cliflag.DiagFlagDefs(),
			cliflag.PrivilegeFlagDefs(true),
			cliflag.RememberFlagDefs(),
			[]cliflag.FlagDef{
				{ID: "recursive", Long: "recursive", Shorts: []byte{'r'}, Kind: cliflag.FlagBool},
				boolFlag("follow-symlinks"),
				boolFlag("no-clobber"),
				boolFlag("create-parents"),
				boolFlag("all"),
				boolFlag("prune"),
				boolFlag("preserve"),
				boolFlag("resume"),
				boolFlag("no-progress"),
				boolFlag("no-history"),
				valFlag("dir"),
				valFlag("max-bytes"),
				valFlag("perm"),
				valFlag("local-root"),
				valFlag("file"),
				valFlag("symlink-policy"),
				valFlag("old"),
				valFlag("new"),
				valFlag("chunk-size"),
				valFlag("concurrency"),
				valFlag("max-files"),
				valFlag("expected-digest"),
			},
		),
		Subcommands: []cliflag.CommandSpec{
			{Name: "ls", StopPolicy: cliflag.StopAtDash},
			{Name: "stat", StopPolicy: cliflag.StopAtDash},
			{Name: "cat", Aliases: []string{"read"}, StopPolicy: cliflag.StopAtDash},
			{Name: "write", StopPolicy: cliflag.StopAtDash},
			{Name: "patch", StopPolicy: cliflag.StopAtDash},
			{Name: "mkdir", StopPolicy: cliflag.StopAtDash},
			{Name: "mv", Aliases: []string{"rename"}, StopPolicy: cliflag.StopAtDash},
			{Name: "rm", StopPolicy: cliflag.StopAtDash},
			{Name: "rmdir", StopPolicy: cliflag.StopAtDash},
			{Name: "chmod", StopPolicy: cliflag.StopAtDash},
			{Name: "realpath", StopPolicy: cliflag.StopAtDash},
			{Name: "readlink", StopPolicy: cliflag.StopAtDash},
			{Name: "recover", StopPolicy: cliflag.StopAtDash},
			{Name: "get", StopPolicy: cliflag.StopAtDash},
			{Name: "put", StopPolicy: cliflag.StopAtDash},
			{Name: "help", StopPolicy: cliflag.StopAtDash, DisableHelpShort: true},
		},
	}
}
