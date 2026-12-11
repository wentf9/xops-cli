package cliflag

import "slices"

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

func CommonFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "json", Long: "json", Kind: FlagBool},
		{ID: "policy", Long: "policy", Kind: FlagValue},
		{ID: "lang", Long: "lang", Kind: FlagValue},
		{ID: "color", Long: "color", Kind: FlagValue},
		{ID: "dns-server", Long: "dns-server", Kind: FlagValue},
		{ID: "help", Long: "help", Kind: FlagBool, NoValueEq: true},
	}
}

func HelpOnlyCommonFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "json", Long: "json", Kind: FlagBool},
		{ID: "lang", Long: "lang", Kind: FlagValue},
		{ID: "color", Long: "color", Kind: FlagValue},
		{ID: "help", Long: "help", Kind: FlagBool, NoValueEq: true},
	}
}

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

func DiagFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "verbose", Long: "verbose", Shorts: []byte{'v'}, Kind: FlagCount},
		{ID: "quiet", Long: "quiet", Shorts: []byte{'q'}, Kind: FlagBool},
	}
}

func ControlSocketFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "control-path", Long: "control-path", Aliases: []string{"socket"}, Shorts: []byte{'S'}, Kind: FlagValue},
	}
}

func PrivilegeFlagDefs(allowSFTPServer bool) []FlagDef {
	flags := []FlagDef{
		{ID: "priv", Long: "priv", Kind: FlagBool},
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

func PlaybookPrivilegeFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "priv", Long: "priv", Kind: FlagBool},
		{ID: "sudo", Long: "sudo", Kind: FlagBool},
		{ID: "su", Long: "su", Kind: FlagBool},
		{ID: "doas", Long: "doas", Kind: FlagBool},
		{ID: "privilege", Long: "privilege", Kind: FlagValue},
		{ID: "privilege-non-interactive", Long: "privilege-non-interactive", Kind: FlagBool},
		{ID: "privilege-prompt-pattern", Long: "privilege-prompt-pattern", Kind: FlagValue},
		{ID: "privilege-user", Long: "privilege-user", Kind: FlagValue},
		{ID: "privilege-password-ref", Long: "privilege-password-ref", Kind: FlagValue},
		{ID: "prompt-privilege-password", Long: "prompt-privilege-password", Kind: FlagBool},
	}
}

func RememberFlagDefs() []FlagDef {
	return []FlagDef{
		{ID: "remember", Long: "remember", Kind: FlagBool},
		{ID: "no-remember", Long: "no-remember", Kind: FlagBool},
		{ID: "alias", Long: "alias", Kind: FlagValue},
	}
}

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
