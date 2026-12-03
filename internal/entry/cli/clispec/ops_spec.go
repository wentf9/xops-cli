package clispec

import "github.com/wentf9/xops-cli/internal/entry/cli/cliflag"

// Playbook 返回 `xops playbook`（别名 `play`）命令树静态规格：
// 父节点显式设 AllowCommon: true（R-M10），下辖 `validate` 与 `run`，
// 补齐 8 项 OpenSSH 通用长别名并绑定独立 6 项 PlaybookPrivilegeFlagDefs（R-M4）。
func Playbook() cliflag.CommandSpec {
	flags := playbookLeafFlagDefs()
	return parentCmd("playbook", []string{"play"},
		leafCmd("validate", nil, flags...),
		leafCmd("run", nil, flags...),
	)
}

// Doctor 返回 `xops doctor` 静态命令规格（含 `-y`/`--yes` 与 4 类安全修复白名单参数）。
func Doctor() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "doctor",
		StopPolicy:  cliflag.StopAtDash,
		AllowCommon: true,
		Flags: []cliflag.FlagDef{
			valFlag("scope"),
			boolFlag("check-vault"),
			boolFlag("check-keys"),
			boolFlag("skip-vault-probe"),
			boolFlag("fix"),
			boolFlag("dry-run"),
			{ID: "yes", Long: "yes", Shorts: []byte{'y'}, Kind: cliflag.FlagBool},
			valFlag("store"),
			valFlag("class"),
			valFlag("expected-revision"),
		},
	}
}

// Audit 返回 `xops audit` 命令树静态规格（`reconcile`/`list`/`tail`/`inspect`，父节点显式设 AllowCommon: true，R-M10）。
func Audit() cliflag.CommandSpec {
	queryFlags := auditQueryFlagDefs()
	return parentCmd("audit", nil,
		leafCmd("reconcile", nil),
		leafCmd("list", nil, queryFlags...),
		leafCmd("tail", nil, queryFlags...),
		leafCmd("inspect", nil),
	)
}

// MCP 返回 `xops mcp` 静态命令规格：启用 OptionalSubcommand（可选 `serve` 子命令，继承全部父级标志，R-M1/R-M10/R-M11）。
func MCP() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:               "mcp",
		StopPolicy:         cliflag.StopAtDash,
		AllowCommon:        true,
		OptionalSubcommand: true,
		Flags: []cliflag.FlagDef{
			boolFlag("allow-non-loopback"),
			boolFlag("prune-superseded-journals"),
			boolFlag("fail-on-corrupt-journal"),
			valFlag("transport"),
			valFlag("listen"),
			valFlag("public-url"),
			valFlag("token-ref"),
			valFlag("token-file"),
			valFlag("token-env"),
			valFlag("transfer-root"),
			valFlag("artifact-root"),
			valFlag("allowed-origin"),
			valFlag("allowed-host"),
			valFlag("header-timeout"),
			valFlag("shutdown-timeout"),
			valFlag("max-sessions"),
			valFlag("max-tracked-handles"),
			valFlag("max-message-bytes"),
			valFlag("http-chunk-size"),
			valFlag("max-auth-concurrency"),
		},
		Subcommands: []cliflag.CommandSpec{
			{Name: "serve", StopPolicy: cliflag.StopAtDash},
		},
	}
}

// TUI 返回 `xops tui` 静态命令规格。
func TUI() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "tui",
		StopPolicy:  cliflag.StopAtDash,
		AllowCommon: true,
		Flags: []cliflag.FlagDef{
			valFlag("node"),
			valFlag("refresh"),
			boolFlag("no-alt-screen"),
		},
	}
}

func playbookLeafFlagDefs() []cliflag.FlagDef {
	return cliflag.ConcatFlags(
		cliflag.CommonSSHFlagDefs(),
		cliflag.PlaybookPrivilegeFlagDefs(),
		[]cliflag.FlagDef{
			boolFlag("stdin"),
			valFlag("file"),
			valFlag("target", "targets"),
			valFlag("concurrency"),
			valFlag("timeout"),
			valFlag("var"),
			valFlag("scoped-root"),
			valFlag("symlink-policy"),
			valFlag("dialect"),
			valFlag("interpreter"),
			valFlag("login"),
		},
	)
}

func auditQueryFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		valFlag("limit"),
		valFlag("phase"),
		valFlag("outcome"),
		valFlag("node"),
		valFlag("op-id"),
		valFlag("trace-id"),
	}
}
