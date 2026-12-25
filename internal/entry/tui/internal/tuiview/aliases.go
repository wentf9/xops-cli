package tuiview

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	aliasColPadCapUnlimited = 32
	targetAliasMaxCols      = 24
	minTargetAliasHintCols  = 6
)

type targetLookupKind uint8

const (
	targetLookupAny targetLookupKind = iota
	targetLookupManagedNode
	targetLookupStandaloneHost
)

func effectiveDisplayAliases(h tuiform.HostItem) []string {
	total := len(h.Aliases) + len(h.HostAliases)
	if total == 0 {
		return nil
	}
	seen := make(map[string]bool, total)
	out := make([]string, 0, total)
	appendClean := func(src []string) {
		for _, raw := range src {
			clean := strings.TrimSpace(SanitizeLogLine(raw))
			if clean == "" || clean == h.NodeID || seen[clean] {
				continue
			}
			seen[clean] = true
			out = append(out, clean)
		}
	}
	appendClean(h.Aliases)
	appendClean(h.HostAliases)
	if len(out) == 0 {
		return nil
	}
	return out
}

func hostAliasMaxCols(termWidth int) int {
	switch {
	case termWidth <= 0:
		return 0
	case termWidth < 72:
		return 14
	case termWidth < 90:
		return 18
	case termWidth < 120:
		return 24
	default:
		return 32
	}
}

func formatHostAliasCell(loc *i18n.Localizer, h tuiform.HostItem, maxCellCols int, filterQuery string) string {
	aliases := effectiveDisplayAliases(h)
	if len(aliases) == 0 {
		return ""
	}
	maxValCols := 0
	if maxCellCols > 0 {
		overhead := termkit.StringWidth(loc.T(i18n.KeyTUIHostsAliasesLabel, i18n.BoundStr("aliases", "")))
		maxValCols = max(maxCellCols-overhead, 4)
	}
	val := compactAliasList(aliases, maxValCols, filterQuery)
	return loc.T(i18n.KeyTUIHostsAliasesLabel, i18n.BoundStr("aliases", val))
}

func compactAliasList(aliases []string, maxCols int, filterQuery string) string {
	if len(aliases) == 0 {
		return ""
	}
	full := strings.Join(aliases, ",")
	if maxCols <= 0 || termkit.StringWidth(full) <= maxCols {
		return full
	}
	ordered := prioritizeMatchingAliases(aliases, filterQuery)
	if len(ordered) == 1 {
		return TruncateColsEllipsis(ordered[0], maxCols)
	}
	for k := len(ordered) - 1; k >= 1; k-- {
		cand := strings.Join(ordered[:k], ",") + fmt.Sprintf(",+%d", len(ordered)-k)
		if termkit.StringWidth(cand) <= maxCols {
			return cand
		}
	}
	suffix := fmt.Sprintf(",+%d", len(ordered)-1)
	suffixW := termkit.StringWidth(suffix)
	if maxCols > suffixW+2 {
		return TruncateColsEllipsis(ordered[0], maxCols-suffixW) + suffix
	}
	return TruncateColsEllipsis(strings.Join(ordered, ","), maxCols)
}

func prioritizeMatchingAliases(aliases []string, filterQuery string) []string {
	q := strings.ToLower(strings.TrimSpace(filterQuery))
	if q == "" || len(aliases) <= 1 {
		return aliases
	}
	var exact, prefix, substr, rest []string
	for _, a := range aliases {
		lower := strings.ToLower(a)
		switch {
		case lower == q:
			exact = append(exact, a)
		case strings.HasPrefix(lower, q):
			prefix = append(prefix, a)
		case strings.Contains(lower, q):
			substr = append(substr, a)
		default:
			rest = append(rest, a)
		}
	}
	if len(exact)+len(prefix)+len(substr) == 0 {
		return aliases
	}
	out := make([]string, 0, len(aliases))
	out = append(out, exact...)
	out = append(out, prefix...)
	out = append(out, substr...)
	return append(out, rest...)
}

func resolveTargetAliasBudget(lineLimitCols, fixedCols int) int {
	if lineLimitCols <= 0 {
		return targetAliasMaxCols
	}
	avail := lineLimitCols - fixedCols - 3 // " (" + ")"
	if avail < minTargetAliasHintCols {
		return 0
	}
	return min(avail, targetAliasMaxCols)
}

func formatTargetWithAliasBudget(snap Snapshot, target string, kind targetLookupKind, maxAliasCols int) string {
	if target == "" {
		return ""
	}
	cleanTarget := SanitizeLogLine(target)
	if maxAliasCols <= 0 {
		return cleanTarget
	}
	h, ok := findHostItemForTarget(snap, target, kind)
	if !ok {
		return cleanTarget
	}
	rawAliases := effectiveDisplayAliases(h)
	aliases := make([]string, 0, len(rawAliases))
	for _, a := range rawAliases {
		if a != cleanTarget {
			aliases = append(aliases, a)
		}
	}
	if len(aliases) == 0 {
		return cleanTarget
	}
	return fmt.Sprintf("%s (%s)", cleanTarget, compactAliasList(aliases, maxAliasCols, ""))
}

func findHostItemForTarget(snap Snapshot, target string, kind targetLookupKind) (tuiform.HostItem, bool) {
	items := snap.AllHosts
	if len(items) == 0 {
		items = snap.FilteredHosts
	}
	switch kind {
	case targetLookupManagedNode:
		return findManagedNodeByID(items, target)
	case targetLookupStandaloneHost:
		return findStandaloneHostByID(items, target)
	default:
		if h, ok := findNonStandaloneByTarget(items, target); ok {
			return h, true
		}
		return findUniqueStandaloneByTarget(items, target)
	}
}

func findManagedNodeByID(items []tuiform.HostItem, id string) (tuiform.HostItem, bool) {
	for _, h := range items {
		if !h.IsStandaloneHost && h.NodeID == id {
			return h, true
		}
	}
	return tuiform.HostItem{}, false
}

func findStandaloneHostByID(items []tuiform.HostItem, id string) (tuiform.HostItem, bool) {
	for _, h := range items {
		if h.IsStandaloneHost && (h.HostID == id || h.NodeID == id) {
			return h, true
		}
	}
	return tuiform.HostItem{}, false
}

func findNonStandaloneByTarget(items []tuiform.HostItem, target string) (tuiform.HostItem, bool) {
	for _, h := range items {
		if !h.IsStandaloneHost && (h.NodeID == target || h.EffectiveTarget() == target) {
			return h, true
		}
	}
	return tuiform.HostItem{}, false
}

func findUniqueStandaloneByTarget(items []tuiform.HostItem, target string) (tuiform.HostItem, bool) {
	var matched tuiform.HostItem
	count := 0
	for _, h := range items {
		if h.IsStandaloneHost && h.EffectiveTarget() == target {
			matched = h
			count++
			if count > 1 {
				return tuiform.HostItem{}, false
			}
		}
	}
	return matched, count == 1
}

func formatSanitizedCSV(items []string) string {
	if len(items) == 0 {
		return ""
	}
	parts := make([]string, 0, len(items))
	for _, raw := range items {
		if clean := strings.TrimSpace(SanitizeLogLine(raw)); clean != "" {
			parts = append(parts, clean)
		}
	}
	return strings.Join(parts, ",")
}
