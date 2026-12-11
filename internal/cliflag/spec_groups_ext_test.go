package cliflag_test

import (
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/internal/cliflag"
)

func TestEnumZeroValuesFailClosed(t *testing.T) {
	assertFlagKindFailClosed(t)
	assertFlagRoleFailClosed(t)
	assertStopPolicyFailClosed(t)
}

func assertFlagKindFailClosed(t *testing.T) {
	t.Helper()
	var zeroKind cliflag.FlagKind
	if zeroKind.IsValid() || zeroKind != cliflag.FlagKindInvalid || zeroKind.String() != "invalid" {
		t.Fatalf("FlagKind 零值必须失败关闭: kind=%v valid=%v str=%q", zeroKind, zeroKind.IsValid(), zeroKind.String())
	}
	for _, k := range []cliflag.FlagKind{cliflag.FlagBool, cliflag.FlagCount, cliflag.FlagValue} {
		if !k.IsValid() || k.String() == "invalid" {
			t.Fatalf("合法 FlagKind %v 状态异常", k)
		}
	}
	if cliflag.FlagKind(99).IsValid() {
		t.Fatal("越界 FlagKind 不得有效")
	}
}

func assertFlagRoleFailClosed(t *testing.T) {
	t.Helper()
	var zeroRole cliflag.FlagRole
	if !zeroRole.IsValid() || zeroRole != cliflag.FlagRoleNone || zeroRole.String() != "none" {
		t.Fatalf("FlagRole 零值必须为 FlagRoleNone: role=%v str=%q", zeroRole, zeroRole.String())
	}
	for _, r := range []cliflag.FlagRole{cliflag.FlagRoleInclusionSelector, cliflag.FlagRoleExclusionSelector, cliflag.FlagRoleScriptMode} {
		if !r.IsValid() || r.String() == "invalid" {
			t.Fatalf("合法 FlagRole %v 状态异常", r)
		}
	}
	if cliflag.FlagRole(99).IsValid() || cliflag.FlagRole(99).String() != "invalid" {
		t.Fatal("越界 FlagRole 不得有效")
	}
}

func assertStopPolicyFailClosed(t *testing.T) {
	t.Helper()
	var zeroPol cliflag.StopPolicy
	if zeroPol.IsValid() || zeroPol != cliflag.StopPolicyInvalid || zeroPol.String() != "invalid" {
		t.Fatalf("StopPolicy 零值必须失败关闭: pol=%v str=%q", zeroPol, zeroPol.String())
	}
	for _, p := range []cliflag.StopPolicy{
		cliflag.StopAtDash,
		cliflag.StopAtFirstPositional,
		cliflag.StopAfterTargetBeforeCommand,
		cliflag.StopExecAware,
	} {
		if !p.IsValid() || p.String() == "invalid" {
			t.Fatalf("合法 StopPolicy %v 状态异常", p)
		}
	}
	if cliflag.StopPolicy(99).IsValid() {
		t.Fatal("越界 StopPolicy 不得有效")
	}
	if _, err := cliflag.Parse(cliflag.CommandSpec{Name: "bad"}, nil); err == nil {
		t.Fatal("零值 StopPolicy 传入 Parse 必须失败关闭")
	}
}

func TestValidateSpec_ValidTreeAndInvalidCases(t *testing.T) {
	if err := cliflag.ValidateSpec(testRootSpec()); err != nil {
		t.Fatalf("标准命令树应通过 ValidateSpec: %v", err)
	}
	if err := cliflag.ValidateSpec(testRootPrefixSpec()); err != nil {
		t.Fatalf("RootPrefix 应通过 ValidateSpec: %v", err)
	}

	invalidCases := []struct {
		name string
		spec cliflag.CommandSpec
	}{
		{"empty_name", cliflag.CommandSpec{StopPolicy: cliflag.StopAtDash}},
		{"dash_name", cliflag.CommandSpec{Name: "-bad", StopPolicy: cliflag.StopAtDash}},
		{"space_name", cliflag.CommandSpec{Name: "a b", StopPolicy: cliflag.StopAtDash}},
		{"zero_stop_policy", cliflag.CommandSpec{Name: "cmd"}},
		{"invalid_common_mode", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, CommonFlags: cliflag.CommonFlagsMode(99)}},
		{"alias_equals_name", cliflag.CommandSpec{Name: "cmd", Aliases: []string{"cmd"}, StopPolicy: cliflag.StopAtDash}},
		{"dup_alias", cliflag.CommandSpec{Name: "cmd", Aliases: []string{"a", "a"}, StopPolicy: cliflag.StopAtDash}},
		{"bad_alias", cliflag.CommandSpec{Name: "cmd", Aliases: []string{"-a"}, StopPolicy: cliflag.StopAtDash}},
		{"empty_flag_id", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{Long: "foo", Kind: cliflag.FlagBool}}}},
		{"dup_flag_id", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{
			{ID: "x", Long: "a", Kind: cliflag.FlagBool},
			{ID: "x", Long: "b", Kind: cliflag.FlagBool},
		}}},
		{"zero_flag_kind", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "x", Long: "x"}}}},
		{"invalid_flag_role", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "x", Long: "x", Kind: cliflag.FlagBool, Role: cliflag.FlagRole(99)}}}},
		{"no_value_eq_on_value", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "x", Long: "x", Kind: cliflag.FlagValue, NoValueEq: true}}}},
		{"no_trigger", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "x", Kind: cliflag.FlagBool}}}},
		{
			"aliases_without_long",
			cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "x", Aliases: []string{"a"}, Shorts: []byte{'x'}, Kind: cliflag.FlagBool}}},
		},
		{"bad_long_eq", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "x", Long: "a=b", Kind: cliflag.FlagBool}}}},
		{"dup_long_alias", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{
			{ID: "a", Long: "foo", Aliases: []string{"bar"}, Kind: cliflag.FlagBool},
			{ID: "b", Long: "bar", Kind: cliflag.FlagBool},
		}}},
		{"register_short_h", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "help2", Shorts: []byte{'h'}, Kind: cliflag.FlagBool}}}},
		{"bad_short_dash", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "x", Shorts: []byte{'-'}, Kind: cliflag.FlagBool}}}},
		{"dup_short", cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{
			{ID: "a", Shorts: []byte{'p'}, Kind: cliflag.FlagValue},
			{ID: "b", Shorts: []byte{'p'}, Kind: cliflag.FlagBool},
		}}},
		{
			"dup_common_override",
			cliflag.CommandSpec{Name: "cmd", StopPolicy: cliflag.StopAtDash, CommonFlags: cliflag.CommonFlagsFull, Flags: []cliflag.FlagDef{{ID: "json", Long: "json", Kind: cliflag.FlagBool}}},
		},
		{"dup_subcommand_alias", cliflag.CommandSpec{
			Name:       "cmd",
			StopPolicy: cliflag.StopAtDash,
			Subcommands: []cliflag.CommandSpec{
				{Name: "list", Aliases: []string{"ls"}, StopPolicy: cliflag.StopAtDash},
				{Name: "ls", StopPolicy: cliflag.StopAtDash},
			},
		}},
		{"optional_sub_parent_child_long_conflict", cliflag.CommandSpec{
			Name:               "sftp",
			StopPolicy:         cliflag.StopAtDash,
			CommonFlags:        cliflag.CommonFlagsFull,
			OptionalSubcommand: true,
			Flags:              []cliflag.FlagDef{{ID: "dir", Long: "dir", Kind: cliflag.FlagValue}},
			Subcommands: []cliflag.CommandSpec{
				{Name: "ls", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "dir2", Long: "dir", Kind: cliflag.FlagValue}}},
			},
		}},
		{"optional_sub_parent_child_short_conflict", cliflag.CommandSpec{
			Name:               "sftp",
			StopPolicy:         cliflag.StopAtDash,
			OptionalSubcommand: true,
			Flags:              []cliflag.FlagDef{{ID: "port", Long: "port", Shorts: []byte{'p'}, Kind: cliflag.FlagValue}},
			Subcommands: []cliflag.CommandSpec{
				{Name: "ls", StopPolicy: cliflag.StopAtDash, Flags: []cliflag.FlagDef{{ID: "preserve", Long: "preserve", Shorts: []byte{'p'}, Kind: cliflag.FlagBool}}},
			},
		}},
		{"optional_sub_child_repeats_common", cliflag.CommandSpec{
			Name:               "sftp",
			StopPolicy:         cliflag.StopAtDash,
			CommonFlags:        cliflag.CommonFlagsFull,
			OptionalSubcommand: true,
			Subcommands: []cliflag.CommandSpec{
				{Name: "ls", StopPolicy: cliflag.StopAtDash, CommonFlags: cliflag.CommonFlagsFull},
			},
		}},
		{"help_flag_value_forbidden", cliflag.CommandSpec{
			Name:       "cmd",
			StopPolicy: cliflag.StopAtDash,
			Flags:      []cliflag.FlagDef{{ID: "hval", Long: "help", Kind: cliflag.FlagValue}},
		}},
		{"help_alias_forbidden", cliflag.CommandSpec{
			Name:       "cmd",
			StopPolicy: cliflag.StopAtDash,
			Flags:      []cliflag.FlagDef{{ID: "other", Long: "other", Aliases: []string{"help"}, Kind: cliflag.FlagBool, NoValueEq: true}},
		}},
		{"help_missing_no_value_eq", cliflag.CommandSpec{
			Name:       "cmd",
			StopPolicy: cliflag.StopAtDash,
			Flags:      []cliflag.FlagDef{{ID: "help", Long: "help", Kind: cliflag.FlagBool}},
		}},
		{"help_with_short_forbidden", cliflag.CommandSpec{
			Name:       "cmd",
			StopPolicy: cliflag.StopAtDash,
			Flags:      []cliflag.FlagDef{{ID: "help", Long: "help", Shorts: []byte{'?'}, Kind: cliflag.FlagBool, NoValueEq: true}},
		}},
		{"help_id_with_other_long_forbidden", cliflag.CommandSpec{
			Name:       "cmd",
			StopPolicy: cliflag.StopAtDash,
			Flags:      []cliflag.FlagDef{{ID: "help", Long: "usage", Kind: cliflag.FlagBool, NoValueEq: true}},
		}},
		{"optional_sub_nested_subcommands_forbidden", cliflag.CommandSpec{
			Name:               "sftp",
			StopPolicy:         cliflag.StopAtDash,
			OptionalSubcommand: true,
			Subcommands: []cliflag.CommandSpec{
				{Name: "ls", StopPolicy: cliflag.StopAtDash, Subcommands: []cliflag.CommandSpec{
					{Name: "deep", StopPolicy: cliflag.StopAtDash},
				}},
			},
		}},
		{"optional_sub_nested_optional_forbidden", cliflag.CommandSpec{
			Name:               "sftp",
			StopPolicy:         cliflag.StopAtDash,
			OptionalSubcommand: true,
			Subcommands: []cliflag.CommandSpec{
				{Name: "ls", StopPolicy: cliflag.StopAtDash, OptionalSubcommand: true},
			},
		}},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := cliflag.ValidateSpec(tc.spec); err == nil {
				t.Fatalf("非法规格 %s 必须被 ValidateSpec 拒绝", tc.name)
			}
		})
	}
}

func TestFlagGroupsContractsAndDefensiveCopies(t *testing.T) {
	assertFlagIDs(t, "CommonFlagDefs", cliflag.CommonFlagDefs(), []string{"json", "policy", "lang", "color", "dns-server", "help"})
	assertFlagIDs(t, "HelpOnlyCommonFlagDefs", cliflag.HelpOnlyCommonFlagDefs(), []string{"json", "lang", "color", "help"})
	assertFlagIDs(t, "CommonSSHFlagDefs", cliflag.CommonSSHFlagDefs(), []string{"port", "user", "identity", "jump", "option", "cipher", "ipv4", "ipv6"})
	assertFlagIDs(t, "DiagFlagDefs", cliflag.DiagFlagDefs(), []string{"verbose", "quiet"})
	assertFlagIDs(t, "ControlSocketFlagDefs", cliflag.ControlSocketFlagDefs(), []string{"control-path"})
	assertFlagIDs(t, "PrivilegeFlagDefs(false)", cliflag.PrivilegeFlagDefs(false), []string{
		"priv", "sudo", "su", "doas", "privilege", "privilege-non-interactive",
		"privilege-prompt-pattern", "privilege-user", "privilege-password-ref",
		"prompt-password", "privilege-timeout",
	})
	assertFlagIDs(t, "PrivilegeFlagDefs(true)", cliflag.PrivilegeFlagDefs(true), []string{
		"priv", "sudo", "su", "doas", "privilege", "privilege-non-interactive",
		"privilege-prompt-pattern", "privilege-user", "privilege-password-ref",
		"prompt-password", "privilege-timeout", "sftp-server",
	})
	assertFlagIDs(t, "PlaybookPrivilegeFlagDefs", cliflag.PlaybookPrivilegeFlagDefs(), []string{
		"priv", "sudo", "su", "doas", "privilege", "privilege-non-interactive", "privilege-prompt-pattern",
		"privilege-user", "privilege-password-ref", "prompt-privilege-password",
	})
	assertFlagIDs(t, "RememberFlagDefs", cliflag.RememberFlagDefs(), []string{"remember", "no-remember", "alias"})
	assertFlagIDs(t, "SelectorFlagDefs(true)", cliflag.SelectorFlagDefs(true), []string{"all", "nodes", "tags", "target", "exclude-nodes", "exclude-tags"})
	assertFlagIDs(t, "SelectorFlagDefs(false)", cliflag.SelectorFlagDefs(false), []string{"all", "nodes", "tags", "exclude-nodes", "exclude-tags"})

	assertSSHPortShortVariants(t)
	assertSelectorRolesAndNoValueEq(t)
	assertColorFlagContracts(t)
	assertGroupsDefensiveCopies(t)
}

func assertFlagIDs(t *testing.T, label string, defs []cliflag.FlagDef, want []string) {
	t.Helper()
	got := make([]string, len(defs))
	for i, d := range defs {
		got[i] = d.ID
	}
	if !slices.Equal(got, want) {
		t.Fatalf("%s 标志 ID 不符: got=%v want=%v", label, got, want)
	}
	spec := cliflag.CommandSpec{Name: "check", StopPolicy: cliflag.StopAtDash, Flags: defs}
	if err := cliflag.ValidateSpec(spec); err != nil {
		t.Fatalf("%s 必须通过 ValidateSpec: %v", label, err)
	}
}

func assertSSHPortShortVariants(t *testing.T) {
	t.Helper()
	defSSH := cliflag.CommonSSHFlagDefs()
	if !slices.Equal(defSSH[0].Shorts, []byte{'p'}) {
		t.Fatalf("默认 SSH 端口短标应为 -p, 实际=%v", defSSH[0].Shorts)
	}
	defSCP := cliflag.CommonSSHFlagDefs('P')
	if !slices.Equal(defSCP[0].Shorts, []byte{'P'}) {
		t.Fatalf("SCP 端口短标应为 -P, 实际=%v", defSCP[0].Shorts)
	}
	defSFTP := cliflag.CommonSSHFlagDefs('P', 'p')
	if !slices.Equal(defSFTP[0].Shorts, []byte{'P', 'p'}) {
		t.Fatalf("SFTP 端口短标应为 -P/-p, 实际=%v", defSFTP[0].Shorts)
	}
	for _, d := range defSSH {
		if (d.ID == "ipv4" || d.ID == "ipv6") && !d.NoValueEq {
			t.Fatalf("%s 必须设置 NoValueEq=true", d.ID)
		}
	}
}

func assertSelectorRolesAndNoValueEq(t *testing.T) {
	t.Helper()
	for _, d := range cliflag.SelectorFlagDefs(true) {
		switch d.ID {
		case "all", "nodes", "tags", "target":
			if d.Role != cliflag.FlagRoleInclusionSelector {
				t.Fatalf("%s 角色应为 FlagRoleInclusionSelector, 实际=%v", d.ID, d.Role)
			}
		case "exclude-nodes", "exclude-tags":
			if d.Role != cliflag.FlagRoleExclusionSelector {
				t.Fatalf("%s 角色应为 FlagRoleExclusionSelector, 实际=%v", d.ID, d.Role)
			}
		}
	}
	for _, d := range cliflag.CommonFlagDefs() {
		if d.ID == "help" && !d.NoValueEq {
			t.Fatal("--help 必须设置 NoValueEq=true")
		}
	}
}

func assertColorFlagContracts(t *testing.T) {
	t.Helper()
	assertColorFlagInGroup(t, "CommonFlagDefs", cliflag.CommonFlagDefs())
	assertColorFlagInGroup(t, "HelpOnlyCommonFlagDefs", cliflag.HelpOnlyCommonFlagDefs())
}

func assertColorFlagInGroup(t *testing.T, label string, defs []cliflag.FlagDef) {
	t.Helper()
	for _, d := range defs {
		if d.ID != "color" {
			continue
		}
		if d.Long != "color" || d.Kind != cliflag.FlagValue || d.NoValueEq || len(d.Shorts) != 0 {
			t.Fatalf("%s --color 契约异常: %+v", label, d)
		}
		return
	}
	t.Fatalf("%s 缺少 --color 标志定义", label)
}

func assertGroupsDefensiveCopies(t *testing.T) {
	t.Helper()
	s1 := cliflag.CommonSSHFlagDefs()
	s1[0].ID = "mutated"
	s2 := cliflag.CommonSSHFlagDefs()
	if s2[0].ID != "port" {
		t.Fatalf("纯函数标志组必须每次返回独立副本: got=%q", s2[0].ID)
	}
	merged := cliflag.ConcatFlags(cliflag.DiagFlagDefs(), cliflag.ControlSocketFlagDefs())
	if len(merged) != 3 || merged[2].ID != "control-path" {
		t.Fatalf("ConcatFlags 拼接结果异常: %+v", merged)
	}
}
