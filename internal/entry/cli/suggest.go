package cli

import (
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func suggestRootCommandHint(loc *i18n.Localizer, rawCmd string) string {
	cmd := strings.ToLower(strings.TrimSpace(rawCmd))
	if cmd == "" || strings.HasPrefix(cmd, "-") {
		return ""
	}
	if hint := lookupRootSynonymHint(loc, cmd); hint != "" {
		return hint
	}
	cands := clikit.FuzzyMatchSubcommands(clispec.Root().Subcommands, cmd, false)
	if len(cands) == 0 {
		return ""
	}
	return clikit.FormatDidYouMean(loc, "xops ", cands)
}

func suggestHelpTopicHint(loc *i18n.Localizer, topics []string) string {
	if len(topics) == 0 {
		return ""
	}
	if len(topics) == 1 {
		return suggestRootCommandHint(loc, topics[0])
	}
	cur := clispec.Root()
	var matched []string
	for _, seg := range topics {
		next, ok := cliflag.FindSubcommand(cur, seg)
		if !ok || (len(matched) == 0 && next.Name == "help") {
			break
		}
		matched = append(matched, next.Name)
		cur = next
	}
	if len(matched) == 0 {
		return suggestRootCommandHint(loc, topics[0])
	}
	if len(cur.Subcommands) == 0 {
		return clikit.FormatDidYouMean(loc, "xops help ", []string{strings.Join(matched, " ")})
	}
	badSeg := strings.ToLower(strings.TrimSpace(topics[len(matched)]))
	if badSeg == "" || strings.HasPrefix(badSeg, "-") {
		return clikit.FormatDidYouMean(loc, "xops help ", []string{strings.Join(matched, " ")})
	}
	cands := clikit.FuzzyMatchSubcommands(cur.Subcommands, badSeg, true)
	if len(cands) == 0 {
		return clikit.FormatDidYouMean(loc, "xops help ", []string{strings.Join(matched, " ")})
	}
	prefix := "xops help " + strings.Join(matched, " ") + " "
	return clikit.FormatDidYouMean(loc, prefix, cands)
}

func lookupRootSynonymHint(loc *i18n.Localizer, cmd string) string {
	switch cmd {
	case "ls", "list":
		return loc.T(i18n.KeyCLIHintCmdSynonymLS)
	case "migrate", "migration":
		return loc.T(i18n.KeyCLIHintCmdSynonymMigrate)
	}
	if target, ok := rootCommandSynonymTarget(cmd); ok {
		return loc.T(i18n.KeyCLIHintCmdSynonymSingle, i18n.Str("command", target))
	}
	return ""
}

func rootCommandSynonymTarget(cmd string) (string, bool) {
	switch cmd {
	case "nodes", "node", "servers", "server", "machines":
		return "xops hosts list", true
	case "connect", "login", "open", "shell", "term", "console":
		return "xops ssh <target>", true
	case "run", "cmd", "command":
		return "xops exec <target> <command>", true
	case "cp", "copy", "upload", "download", "push", "pull", "sync":
		return "xops scp", true
	case "port-forward", "portforward", "proxy", "socks":
		return "xops tunnel", true
	case "secrets", "secret", "keys", "key", "passwords", "password", "credentials", "auth":
		return "xops creds", true
	case "ansible", "apply", "workflow":
		return "xops playbook", true
	case "check", "health", "diag", "diagnose", "status":
		return "xops doctor", true
	case "logs", "log", "history", "events":
		return "xops audit tail", true
	case "import":
		return "xops config import", true
	case "ui", "dashboard", "top", "monitor":
		return "xops tui", true
	case "serve":
		return "xops mcp", true
	case "reconcile":
		return "xops audit reconcile", true
	case "policy", "policies":
		return "xops help policy", true
	case "update", "selfupdate":
		return "xops upgrade", true
	default:
		return "", false
	}
}

func resolveHelpCommandPath(cmd string, subArgs []string) string {
	cur, ok := cliflag.FindSubcommand(clispec.Root(), cmd)
	if !ok {
		return ""
	}
	parts := []string{cur.Name}
	for i := 0; i < len(subArgs) && len(cur.Subcommands) > 0; i++ {
		tok := subArgs[i]
		if tok == "--" {
			break
		}
		if strings.HasPrefix(tok, "-") && tok != "-" {
			if flagConsumesNextValue(cur, tok) {
				i++
			}
			continue
		}
		next, found := cliflag.FindSubcommand(cur, tok)
		if !found {
			break
		}
		parts = append(parts, next.Name)
		cur = next
	}
	return strings.Join(parts, " ")
}

func flagConsumesNextValue(spec cliflag.CommandSpec, tok string) bool {
	if strings.HasPrefix(tok, "--") {
		return longFlagConsumesNextValue(spec, tok[2:])
	}
	return shortFlagConsumesNextValue(spec, tok[1:])
}

func longFlagConsumesNextValue(spec cliflag.CommandSpec, raw string) bool {
	name, _, hasEq := strings.Cut(raw, "=")
	if hasEq || name == "" {
		return false
	}
	if isCommonValueFlag(spec, name) {
		return true
	}
	for _, f := range spec.Flags {
		if f.Kind == cliflag.FlagValue && (f.Long == name || slices.Contains(f.Aliases, name)) {
			return true
		}
	}
	return false
}

func isCommonValueFlag(spec cliflag.CommandSpec, name string) bool {
	if (spec.CommonFlags == cliflag.CommonFlagsFull || spec.CommonFlags == cliflag.CommonFlagsHelpOnly) && name == "lang" {
		return true
	}
	return spec.CommonFlags == cliflag.CommonFlagsFull && (name == "policy" || name == "dns-server")
}

func shortFlagConsumesNextValue(spec cliflag.CommandSpec, cluster string) bool {
	if len(cluster) != 1 {
		return false
	}
	ch := cluster[0]
	for _, f := range spec.Flags {
		if f.Kind == cliflag.FlagValue && slices.Contains(f.Shorts, ch) {
			return true
		}
	}
	return false
}
