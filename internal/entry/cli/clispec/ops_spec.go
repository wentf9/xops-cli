package clispec

import "github.com/wentf9/xops-cli/internal/cliflag"

func Playbook() cliflag.CommandSpec {
	flags := playbookLeafFlagDefs()
	return parentCmd("playbook", []string{"play"},
		leafCmd("init", nil),
		leafCmd("schema", nil),
		leafCmd("validate", nil, flags...),
		leafCmd("run", nil, flags...),
	)
}

func Doctor() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "doctor",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsFull,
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

func Audit() cliflag.CommandSpec {
	queryFlags := auditQueryFlagDefs()
	return parentCmd("audit", nil,
		leafCmd("reconcile", nil),
		leafCmd("list", nil, queryFlags...),
		leafCmd("tail", nil, queryFlags...),
		leafCmd("inspect", nil),
	)
}

func MCP() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:               "mcp",
		StopPolicy:         cliflag.StopAtDash,
		CommonFlags:        cliflag.CommonFlagsFull,
		OptionalSubcommand: true,
		Flags: []cliflag.FlagDef{
			boolFlag("allow-non-loopback"),
			boolFlag("prune-superseded-journals"),
			boolFlag("fail-on-corrupt-journal"),
			boolFlag("unlock-vault"),
			boolFlag("unlock-passphrase-stdin"),
			valFlag("transport"),
			valFlag("listen"),
			valFlag("public-url"),
			valFlag("tools"),
			valFlag("token-ref"),
			valFlag("token-file"),
			valFlag("token-env"),
			valFlag("unlock-store"),
			valFlag("unlock-passphrase-env"),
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

func TUI() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "tui",
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsFull,
		Flags: []cliflag.FlagDef{
			valFlag("node"),
			valFlag("refresh"),
			boolFlag("no-alt-screen"),
		},
	}
}

func Upgrade() cliflag.CommandSpec {
	return cliflag.CommandSpec{
		Name:        "upgrade",
		Aliases:     []string{"self-update"},
		StopPolicy:  cliflag.StopAtDash,
		CommonFlags: cliflag.CommonFlagsHelpOnly,
		Flags: []cliflag.FlagDef{
			boolFlag("check"),
			valFlag("version"),
			valFlag("repo"),
			boolFlag("force"),
		},
	}
}

func playbookPrivilegeFlagDefs() []cliflag.FlagDef {
	return []cliflag.FlagDef{
		{ID: "priv", Long: "priv", Kind: cliflag.FlagBool},
		{ID: "sudo", Long: "sudo", Kind: cliflag.FlagBool},
		{ID: "su", Long: "su", Kind: cliflag.FlagBool},
		{ID: "doas", Long: "doas", Kind: cliflag.FlagBool},
		{ID: "privilege", Long: "privilege", Kind: cliflag.FlagValue},
		{ID: "privilege-non-interactive", Long: "privilege-non-interactive", Aliases: []string{"non-interactive"}, Kind: cliflag.FlagBool},
		{ID: "privilege-prompt-pattern", Long: "privilege-prompt-pattern", Kind: cliflag.FlagValue},
		{ID: "privilege-user", Long: "privilege-user", Aliases: []string{"sudo-user"}, Kind: cliflag.FlagValue},
		{ID: "privilege-password-ref", Long: "password-ref", Kind: cliflag.FlagValue},
		{ID: "prompt-password", Long: "prompt-password", Kind: cliflag.FlagBool},
	}
}

func playbookLeafFlagDefs() []cliflag.FlagDef {
	return cliflag.ConcatFlags(
		cliflag.CommonSSHFlagDefs(),
		playbookPrivilegeFlagDefs(),
		[]cliflag.FlagDef{
			boolFlag("stdin"),
			valFlag("file"),
			valFlag("target", "targets"),
			valFlag("concurrency"),
			valFlag("timeout"),
			valFlag("var"),
			valFlag("local-root"),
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
		boolFlag("all-phases"),
		valFlag("phase"),
		valFlag("outcome"),
		valFlag("node"),
		valFlag("op-id"),
		valFlag("trace-id"),
		valFlag("search"),
	}
}
