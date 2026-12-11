package xferfmt

import (
	"fmt"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
)

func FormatHumanDuration(d time.Duration) string {
	if d <= 0 {
		return "0ms"
	}
	if d < time.Millisecond {
		ms := float64(d) / float64(time.Millisecond)
		if ms < 0.05 {
			return "<0.1ms"
		}
		return fmt.Sprintf("%.1fms", ms)
	}
	if d < time.Second {
		ms := (d + time.Millisecond/2) / time.Millisecond
		if ms >= 1000 {
			return "1.0s"
		}
		return fmt.Sprintf("%dms", ms)
	}
	if d < time.Minute {
		tenths := (d + 50*time.Millisecond) / (100 * time.Millisecond)
		if tenths >= 600 {
			return "1m00s"
		}
		return fmt.Sprintf("%d.%ds", tenths/10, tenths%10)
	}
	totalSec := int64((d + time.Second/2) / time.Second)
	hours := totalSec / 3600
	mins := (totalSec % 3600) / 60
	secs := totalSec % 60
	if hours > 0 {
		return fmt.Sprintf("%dh%02dm%02ds", hours, mins, secs)
	}
	return fmt.Sprintf("%dm%02ds", mins, secs)
}

func FormatSFTPLSMTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04")
}

func FormatSFTPStatMTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05 -0700")
}

func BatchProgressLabel(srcRaw, dstRaw string) string {
	dst := strings.TrimSpace(dstRaw)
	if dst == "" || dst == "." || strings.HasSuffix(dst, "/") {
		if base := trailingPathComponent(srcRaw); base != "" {
			return base
		}
	}
	if base := trailingPathComponent(dst); base != "" && len(dst) > 32 {
		return dst
	}
	return dst
}

func trailingPathComponent(raw string) string {
	norm := strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(raw), `\`, "/"), "/")
	if norm == "" || norm == "." {
		return ""
	}
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		return norm[idx+1:]
	}
	return norm
}

func PickSelectionDisplayLabel(item engine.SelectionItem, userNodes, userTargets []string) string {
	canon := item.NodeID.String()
	if raw := strings.TrimSpace(item.Summary.RawInput); raw != "" && raw != canon {
		return raw
	}
	if matched := matchUserAliasInput(item.Summary.Aliases, userNodes, userTargets); matched != "" {
		return matched
	}
	if len(item.Summary.Aliases) > 0 {
		return item.Summary.Aliases[0].String()
	}
	return canon
}

func matchUserAliasInput(aliases []inventory.Alias, groups ...[]string) string {
	if len(aliases) == 0 {
		return ""
	}
	if hit := matchAliasInGroups(aliases, groups, func(a, b string) bool { return a == b }); hit != "" {
		return hit
	}
	return matchAliasInGroups(aliases, groups, strings.EqualFold)
}

func matchAliasInGroups(aliases []inventory.Alias, groups [][]string, eq func(string, string) bool) string {
	for _, group := range groups {
		for _, raw := range group {
			trimmed := strings.TrimSpace(raw)
			if matchesAnyAlias(trimmed, aliases, eq) {
				return trimmed
			}
		}
	}
	return ""
}

func matchesAnyAlias(candidate string, aliases []inventory.Alias, eq func(string, string) bool) bool {
	for _, a := range aliases {
		if eq(candidate, a.String()) {
			return true
		}
	}
	return false
}

func DisplayNodeLabel(nid inventory.NodeID, labels map[inventory.NodeID]string) string {
	if label := strings.TrimSpace(labels[nid]); label != "" {
		return label
	}
	return nid.String()
}
