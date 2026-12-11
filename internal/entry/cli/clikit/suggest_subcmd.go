package clikit

import (
	"slices"
	"strings"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/cliflag"
	"github.com/wentf9/xops-cli/internal/entry/cli/clispec"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const maxFuzzySuggestions = 3

func FuzzyMatchSubcommands(subs []cliflag.CommandSpec, query string, skipHelp bool) []string {
	qRunes := []rune(strings.ToLower(strings.TrimSpace(query)))
	if len(qRunes) < 2 {
		return nil
	}
	maxDist := fuzzyMaxEditDistance(len(qRunes))
	bestDist := maxDist + 1
	bestNames := make(map[string]int)
	for _, sub := range subs {
		if isSkippedSuggestionSubcommand(sub.Name, skipHelp) {
			continue
		}
		d := minSubcommandDistance(qRunes, sub)
		if d > maxDist || d > bestDist {
			continue
		}
		if d < bestDist {
			bestDist = d
			clear(bestNames)
		}
		bestNames[sub.Name] = d
	}
	return sortedTopSuggestions(bestNames)
}

func fuzzyMaxEditDistance(queryLen int) int {
	if queryLen <= 3 {
		return 1
	}
	return 2
}

func isSkippedSuggestionSubcommand(name string, skipHelp bool) bool {
	return name == "daemon" || (skipHelp && name == "help")
}

func sortedTopSuggestions(bestNames map[string]int) []string {
	if len(bestNames) == 0 {
		return nil
	}
	out := make([]string, 0, len(bestNames))
	for name := range bestNames {
		out = append(out, name)
	}
	slices.Sort(out)
	if len(out) > maxFuzzySuggestions {
		out = out[:maxFuzzySuggestions]
	}
	return out
}

func FormatDidYouMean(loc *i18n.Localizer, prefix string, names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = "'" + prefix + n + "'"
	}
	return loc.T(i18n.KeyCLIHintDidYouMean, i18n.BoundStr("suggestions", strings.Join(quoted, ", ")))
}

func SuggestUnknownSubcommandHint(loc *i18n.Localizer, err error) string {
	cmd, sub, ok := extractUnknownSubcommand(err)
	if !ok {
		return ""
	}
	if syn, hit := subcommandSynonymTarget(cmd, sub); hit {
		return FormatDidYouMean(loc, "", []string{syn})
	}
	parts := strings.Fields(cmd)
	if spec, found := clispec.Lookup(parts...); found && len(spec.Subcommands) > 0 {
		if cands := FuzzyMatchSubcommands(spec.Subcommands, sub, true); len(cands) > 0 {
			return FormatDidYouMean(loc, "xops "+strings.Join(parts, " ")+" ", cands)
		}
	}
	if len(parts) > 0 {
		return loc.T(i18n.KeyCLIHintUnknownFlagHelp, i18n.BoundStr("cmd", strings.Join(parts, " ")))
	}
	return loc.T(i18n.KeyCLIHintUnknownFlagRootHelp)
}

func extractUnknownSubcommand(err error) (string, string, bool) {
	node, ok := domi18n.InspectNode(err)
	if !ok || !node.Message.IsValid() || node.Message.ID() != i18n.KeyCLIUnknownSubcommand {
		return "", "", false
	}
	cmdP, okCmd := node.Message.ParamByKey("cmd")
	subP, okSub := node.Message.ParamByKey("sub")
	if !okCmd || !okSub {
		return "", "", false
	}
	cmd := strings.TrimSpace(cmdP.FormatCanonical())
	sub := strings.ToLower(strings.TrimSpace(subP.FormatCanonical()))
	if cmd == "" || sub == "" || strings.HasPrefix(sub, "-") {
		return "", "", false
	}
	return cmd, sub, true
}

func subcommandSynonymTarget(cmd, sub string) (string, bool) {
	if cmd == "hosts" {
		return hostsSubcommandSynonym(sub)
	}
	if cmd == "playbook" && (sub == "new" || sub == "template" || sub == "create") {
		return "xops playbook init", true
	}
	if cmd == "playbook" && (sub == "check" || sub == "lint") {
		return "xops playbook validate", true
	}
	return "", false
}

func hostsSubcommandSynonym(sub string) (string, bool) {
	switch sub {
	case "quick-add", "new", "create":
		return "xops hosts add", true
	case "rm", "remove", "del", "delete", "delete-node":
		return "xops hosts node delete", true
	case "add-node", "create-node":
		return "xops hosts node add", true
	case "update-node", "edit", "edit-node", "set":
		return "xops hosts node update", true
	case "rename", "rename-node", "mv":
		return "xops hosts node rename", true
	case "add-host", "create-host":
		return "xops hosts host add", true
	case "update-host", "edit-host":
		return "xops hosts host update", true
	case "delete-host":
		return "xops hosts host delete", true
	case "add-identity", "create-identity":
		return "xops hosts identity add", true
	case "update-identity", "edit-identity":
		return "xops hosts identity update", true
	case "delete-identity":
		return "xops hosts identity delete", true
	case "set-default-identity", "clear-default-identity":
		return "xops hosts default-identity", true
	default:
		return "", false
	}
}

func minSubcommandDistance(query []rune, sub cliflag.CommandSpec) int {
	best := damerauLevenshteinRunes(query, []rune(strings.ToLower(sub.Name)))
	for _, alias := range sub.Aliases {
		if d := damerauLevenshteinRunes(query, []rune(strings.ToLower(alias))); d < best {
			best = d
		}
	}
	return best
}

func damerauLevenshteinRunes(a, b []rune) int {
	la, lb := len(a), len(b)
	if la == 0 {
		return lb
	}
	if lb == 0 {
		return la
	}
	prev2 := make([]int, lb+1)
	prev1 := make([]int, lb+1)
	curr := make([]int, lb+1)
	for j := range lb + 1 {
		prev1[j] = j
	}
	for i := 1; i <= la; i++ {
		curr[0] = i
		for j := 1; j <= lb; j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			val := min(
				prev1[j]+1,
				curr[j-1]+1,
				prev1[j-1]+cost,
			)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				val = min(val, prev2[j-2]+1)
			}
			curr[j] = val
		}
		prev2, prev1, curr = prev1, curr, prev2
	}
	return prev1[lb]
}
