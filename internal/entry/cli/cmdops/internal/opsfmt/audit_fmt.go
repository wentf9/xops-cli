package opsfmt

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func CompactAuditDetail(command, summary string, canonicalPaths, recursivePaths []string, maxCols int) string {
	text := strings.TrimSpace(command)
	if text == "" {
		text = strings.TrimSpace(summary)
	}
	if text == "" {
		text = FormatAuditPaths(canonicalPaths, recursivePaths)
	}
	text = strings.TrimSpace(termkit.SanitizeDisplay(text))
	if text == "" {
		return "-"
	}
	if maxCols <= 0 || termkit.StringWidth(text) <= maxCols {
		return text
	}
	if maxCols <= 3 {
		return termkit.TruncateCols(text, maxCols)
	}
	return termkit.TruncateCols(text, maxCols-3) + "..."
}

func FormatAuditPaths(canonicalPaths, recursivePaths []string) string {
	if len(canonicalPaths) == 0 && len(recursivePaths) == 0 {
		return ""
	}
	recSet := make(map[string]bool, len(recursivePaths))
	for _, p := range recursivePaths {
		recSet[p] = true
	}
	seen := make(map[string]bool, len(canonicalPaths)+len(recursivePaths))
	parts := make([]string, 0, len(canonicalPaths)+len(recursivePaths))
	for _, p := range canonicalPaths {
		if seen[p] {
			continue
		}
		seen[p] = true
		if recSet[p] {
			parts = append(parts, p+" (recursive)")
		} else {
			parts = append(parts, p)
		}
	}
	for _, p := range recursivePaths {
		if seen[p] {
			continue
		}
		seen[p] = true
		parts = append(parts, p+" (recursive)")
	}
	return strings.Join(parts, ", ")
}

func FormatAuditParams(params map[string]string) string {
	if len(params) == 0 {
		return ""
	}
	parts := make([]string, 0, len(params))
	for _, k := range slices.Sorted(maps.Keys(params)) {
		if k == "playbook_id" || k == "playbook_digest" {
			continue
		}
		parts = append(parts, k+"="+params[k])
	}
	return strings.Join(parts, ", ")
}

func FormatAuditLocalTime(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.Local().Format("2006-01-02 15:04:05")
}

func ShortAuditOpID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}

func FormatAuditAction(tool, action string) string {
	t := strings.TrimSpace(tool)
	a := strings.TrimSpace(action)
	if t == "" && a == "" {
		return "-"
	}
	if a == "" {
		return t
	}
	if t == "" {
		return a
	}
	return t + "/" + a
}

func FormatAuditDuration(opt algebraic.Option[algebraic.Duration]) string {
	d, ok := opt.Get()
	if !ok {
		return "-"
	}
	return FormatDuration(d.Std())
}

func LocalizedAuditOutcome(loc *i18n.Localizer, raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "pending":
		return loc.T(i18n.KeyCLIAuditOutcomePending)
	case "denied":
		return loc.T(i18n.KeyCLIAuditOutcomeDenied)
	case "succeeded":
		return loc.T(i18n.KeyCLIAuditOutcomeSucceeded)
	case "failed":
		return loc.T(i18n.KeyCLIAuditOutcomeFailed)
	case "canceled":
		return loc.T(i18n.KeyCLIAuditOutcomeCanceled)
	case "escalated":
		return loc.T(i18n.KeyCLIAuditOutcomeEscalated)
	case "aborted_by_crash":
		return loc.T(i18n.KeyCLIAuditOutcomeCrashed)
	case "outcome_unknown":
		return loc.T(i18n.KeyCLIAuditOutcomeUnknown)
	default:
		return raw
	}
}

func LocalizedAuditRisk(loc *i18n.Localizer, r security.RiskLevel) string {
	switch r {
	case security.RiskSafe:
		return loc.T(i18n.KeyCLIAuditRiskSafe)
	case security.RiskModerate:
		return loc.T(i18n.KeyCLIAuditRiskModerate)
	case security.RiskDangerous:
		return loc.T(i18n.KeyCLIAuditRiskDangerous)
	case security.RiskUnknown:
		return r.String()
	default:
		return r.String()
	}
}
