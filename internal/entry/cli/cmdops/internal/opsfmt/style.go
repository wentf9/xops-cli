package opsfmt

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	fullwidthColonRune = rune(0xFF1A)
)

func PaintParam(st termstyle.Styler, role termstyle.Role, raw string) string {
	return termstyle.PaintBoundedParam(st, role, raw)
}

func StyleLeadingPrefix(line string, st termstyle.Styler, role termstyle.Role) string {
	if !st.Enabled() || line == "" {
		return line
	}
	lead := 0
	for lead < len(line) && line[lead] == ' ' {
		lead++
	}
	rest := line[lead:]
	for idx, r := range rest {
		if r == ':' || r == fullwidthColonRune {
			end := lead + idx + utf8.RuneLen(r)
			return line[:lead] + st.Paint(role, line[lead:end]) + line[end:]
		}
	}
	return line
}

func StylePlaybookSchemaText(raw string, st termstyle.Styler) string {
	trimmed := strings.TrimRight(raw, "\n")
	if !st.Enabled() || trimmed == "" {
		return trimmed + "\n"
	}
	lines := strings.Split(trimmed, "\n")
	for i, line := range lines {
		if line == "" || strings.HasPrefix(line, " ") {
			continue
		}
		if i == 0 || hasColonSuffix(line) {
			lines[i] = st.Heading(line)
		} else if i == len(lines)-1 {
			lines[i] = st.Hint(line)
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

func hasColonSuffix(s string) bool {
	r, _ := utf8.DecodeLastRuneInString(s)
	return r == ':' || r == fullwidthColonRune
}

func PlaybookNodeStatusRole(st playbook.NodeStatus) termstyle.Role {
	switch st {
	case playbook.NodeStatusSucceeded:
		return termstyle.RoleSuccess
	case playbook.NodeStatusChanged:
		return termstyle.RoleChanged
	case playbook.NodeStatusFailed:
		return termstyle.RoleError
	case playbook.NodeStatusAborted, playbook.NodeStatusOutcomeUnknown:
		return termstyle.RoleWarn
	case playbook.NodeStatusInvalid:
		return termstyle.RoleNone
	default:
		return termstyle.RoleNone
	}
}

func PlaybookStepStatusRole(st playbook.StepStatus) termstyle.Role {
	switch st {
	case playbook.StepStatusSucceeded:
		return termstyle.RoleSuccess
	case playbook.StepStatusChanged:
		return termstyle.RoleChanged
	case playbook.StepStatusSkipped:
		return termstyle.RoleMuted
	case playbook.StepStatusFailed:
		return termstyle.RoleError
	case playbook.StepStatusAborted, playbook.StepStatusOutcomeUnknown:
		return termstyle.RoleWarn
	case playbook.StepStatusInvalid:
		return termstyle.RoleNone
	default:
		return termstyle.RoleNone
	}
}

func LocalizedPlaybookNodeStatus(loc *i18n.Localizer, st playbook.NodeStatus) string {
	switch st {
	case playbook.NodeStatusSucceeded:
		return loc.T(i18n.KeyCLIPlaybookStatusSucceeded)
	case playbook.NodeStatusChanged:
		return loc.T(i18n.KeyCLIPlaybookStatusChanged)
	case playbook.NodeStatusAborted:
		return loc.T(i18n.KeyCLIPlaybookStatusAborted)
	case playbook.NodeStatusFailed:
		return loc.T(i18n.KeyCLIPlaybookStatusFailed)
	case playbook.NodeStatusOutcomeUnknown:
		return loc.T(i18n.KeyCLIPlaybookStatusUnknown)
	case playbook.NodeStatusInvalid:
		return st.String()
	default:
		return st.String()
	}
}

func StyledPlaybookNodeStatus(loc *i18n.Localizer, st termstyle.Styler, status playbook.NodeStatus) string {
	return st.Paint(PlaybookNodeStatusRole(status), LocalizedPlaybookNodeStatus(loc, status))
}

func LocalizedPlaybookStepStatus(loc *i18n.Localizer, st playbook.StepStatus) string {
	switch st {
	case playbook.StepStatusSucceeded:
		return loc.T(i18n.KeyCLIPlaybookStatusSucceeded)
	case playbook.StepStatusChanged:
		return loc.T(i18n.KeyCLIPlaybookStatusChanged)
	case playbook.StepStatusSkipped:
		return loc.T(i18n.KeyCLIPlaybookStatusSkipped)
	case playbook.StepStatusFailed:
		return loc.T(i18n.KeyCLIPlaybookStatusFailed)
	case playbook.StepStatusOutcomeUnknown:
		return loc.T(i18n.KeyCLIPlaybookStatusUnknown)
	case playbook.StepStatusAborted:
		return loc.T(i18n.KeyCLIPlaybookStatusAborted)
	case playbook.StepStatusInvalid:
		return st.String()
	default:
		return st.String()
	}
}

func StylePlaybookStepDetail(st termstyle.Styler, status playbook.StepStatus, detail string) string {
	switch status {
	case playbook.StepStatusFailed:
		return st.PaintUntrusted(termstyle.RoleError, detail)
	case playbook.StepStatusAborted, playbook.StepStatusOutcomeUnknown:
		return st.PaintUntrusted(termstyle.RoleWarn, detail)
	case playbook.StepStatusSkipped:
		return st.PaintUntrusted(termstyle.RoleMuted, detail)
	case playbook.StepStatusSucceeded, playbook.StepStatusChanged, playbook.StepStatusInvalid:
		return st.PaintUntrusted(termstyle.RoleNone, detail)
	default:
		return st.PaintUntrusted(termstyle.RoleNone, detail)
	}
}

func BuildPlaybookCountsSummary(loc *i18n.Localizer, st termstyle.Styler, c playbook.StepCounts) string {
	items := []struct {
		n    int
		key  domi18n.MessageID
		role termstyle.Role
	}{
		{c.Succeeded, i18n.KeyCLIPlaybookStepCountSucceeded, termstyle.RoleSuccess},
		{c.Changed, i18n.KeyCLIPlaybookStepCountChanged, termstyle.RoleChanged},
		{c.Skipped, i18n.KeyCLIPlaybookStepCountSkipped, termstyle.RoleMuted},
		{c.Failed, i18n.KeyCLIPlaybookStepCountFailed, termstyle.RoleError},
		{c.Aborted, i18n.KeyCLIPlaybookStepCountAborted, termstyle.RoleWarn},
		{c.Unknown, i18n.KeyCLIPlaybookStepCountUnknown, termstyle.RoleWarn},
	}
	var parts []string
	for _, item := range items {
		if item.n > 0 {
			parts = append(parts, st.Paint(item.role, loc.T(item.key, i18n.Int("count", item.n))))
		}
	}
	return strings.Join(parts, " · ")
}

func ConciseStderrLines(raw string) []string {
	clean := security.StripTerminalEscapes(raw, security.TerminalStripOptions{PreserveNewlines: true})
	trimmed := strings.TrimSpace(clean)
	if trimmed == "" {
		return nil
	}
	const (
		maxLines = 3
		maxChars = 240
	)
	rawLines := strings.Split(strings.ReplaceAll(trimmed, "\r\n", "\n"), "\n")
	out := make([]string, 0, maxLines)
	total := 0
	for _, l := range rawLines {
		l = strings.TrimSpace(termkit.SanitizeDisplay(l))
		if l == "" {
			continue
		}
		if len(out) >= maxLines {
			out[len(out)-1] += " ..."
			break
		}
		if remaining := maxChars - total; len(l) > remaining {
			l = security.TruncateUTF8Bytes(l, max(remaining, 16)) + "..."
			out = append(out, l)
			break
		}
		total += len(l)
		out = append(out, l)
	}
	return out
}

func FormatPlaybookNodeLabel(id inventory.NodeID, aliases map[inventory.NodeID]string) string {
	if alias := aliases[id]; alias != "" && alias != id.String() {
		return alias + " (" + id.String() + ")"
	}
	return id.String()
}

func DoctorSeverityRole(sev engine.DoctorSeverity) termstyle.Role {
	switch sev {
	case engine.DoctorSeverityError:
		return termstyle.RoleErrorStrong
	case engine.DoctorSeverityWarn:
		return termstyle.RoleWarn
	case engine.DoctorSeverityInfo:
		return termstyle.RoleInfo
	case engine.DoctorSeverityInvalid:
		return termstyle.RoleNone
	default:
		return termstyle.RoleNone
	}
}

func DoctorSeverityLabel(eff *i18n.Localizer, sev engine.DoctorSeverity) string {
	switch sev {
	case engine.DoctorSeverityInfo:
		return eff.T(i18n.KeyCLIDoctorSevInfo)
	case engine.DoctorSeverityWarn:
		return eff.T(i18n.KeyCLIDoctorSevWarn)
	case engine.DoctorSeverityError:
		return eff.T(i18n.KeyCLIDoctorSevError)
	case engine.DoctorSeverityInvalid:
		return sev.String()
	default:
		return sev.String()
	}
}

func DoctorVaultStateRole(st engine.VaultStatus) termstyle.Role {
	if IsAutoUnlockKeyFileStandby(st) {
		return termstyle.RoleInfo
	}
	switch st.State() {
	case engine.VaultStateUnlocked:
		return termstyle.RoleSuccess
	case engine.VaultStateLocked, engine.VaultStateUninitialized:
		return termstyle.RoleWarn
	case engine.VaultStateInvalid:
		return termstyle.RoleNone
	default:
		return termstyle.RoleNone
	}
}

func LocalizedVaultStoreState(eff *i18n.Localizer, st engine.VaultStatus) string {
	if IsAutoUnlockKeyFileStandby(st) {
		return eff.T(i18n.KeyCLIDoctorStateAutoUnlock)
	}
	switch st.State() {
	case engine.VaultStateUnlocked:
		return eff.T(i18n.KeyCLIDoctorStateUnlocked)
	case engine.VaultStateLocked:
		return eff.T(i18n.KeyCLIDoctorStateLocked)
	case engine.VaultStateUninitialized:
		return eff.T(i18n.KeyCLIDoctorStateUninit)
	case engine.VaultStateInvalid:
		return st.State().String()
	default:
		return st.State().String()
	}
}

func StyledDoctorHealth(eff *i18n.Localizer, st termstyle.Styler, healthy bool) string {
	if healthy {
		return st.Success(eff.T(i18n.KeyCLIDoctorHealthOK))
	}
	return st.ErrorStrong(eff.T(i18n.KeyCLIDoctorHealthFail))
}

func LocalizedDoctorScope(eff *i18n.Localizer, scope string) string {
	switch scope {
	case "all":
		return eff.T(i18n.KeyCLIDoctorScopeAll)
	case "inventory":
		return eff.T(i18n.KeyCLIDoctorScopeInventory)
	case "vault":
		return eff.T(i18n.KeyCLIDoctorScopeVault)
	default:
		return scope
	}
}

func IsAutoUnlockKeyFileStandby(st engine.VaultStatus) bool {
	mode, ok := st.UnlockMode().Get()
	return ok && mode.IsValid() && st.State() == engine.VaultStateLocked && mode == engine.VaultUnlockModeKeyFile
}

func IsStandbyKeyFileVaultLocked(f engine.DoctorFinding, primary algebraic.Option[engine.VaultStatus], stores map[string]engine.VaultStatus) bool {
	if f.Code != "vault_locked" {
		return false
	}
	if subj := strings.TrimSpace(f.Subject); subj != "" {
		st, ok := stores[subj]
		return ok && IsAutoUnlockKeyFileStandby(st)
	}
	if st, ok := primary.Get(); ok && IsAutoUnlockKeyFileStandby(st) {
		return true
	}
	if len(stores) == 1 {
		for _, st := range stores {
			return IsAutoUnlockKeyFileStandby(st)
		}
	}
	return false
}

func HasDoctorFindingCode(findings []engine.DoctorFinding, code string) bool {
	for _, f := range findings {
		if f.Code == code {
			return true
		}
	}
	return false
}

func DoctorFixStatusRole(st engine.DoctorFixStatus) termstyle.Role {
	switch st {
	case engine.DoctorFixStatusApplied:
		return termstyle.RoleSuccess
	case engine.DoctorFixStatusPlanned:
		return termstyle.RoleChanged
	case engine.DoctorFixStatusNoOp:
		return termstyle.RoleMuted
	case engine.DoctorFixStatusSkipped:
		return termstyle.RoleWarn
	case engine.DoctorFixStatusFailed:
		return termstyle.RoleErrorStrong
	case engine.DoctorFixStatusInvalid:
		return termstyle.RoleNone
	default:
		return termstyle.RoleNone
	}
}

func LocalizedDoctorFixStatus(eff *i18n.Localizer, st engine.DoctorFixStatus) string {
	switch st {
	case engine.DoctorFixStatusPlanned:
		return eff.T(i18n.KeyCLIDoctorFixStatusPlanned)
	case engine.DoctorFixStatusApplied:
		return eff.T(i18n.KeyCLIDoctorFixStatusApplied)
	case engine.DoctorFixStatusNoOp:
		return eff.T(i18n.KeyCLIDoctorFixStatusNoOp)
	case engine.DoctorFixStatusSkipped:
		return eff.T(i18n.KeyCLIDoctorFixStatusSkipped)
	case engine.DoctorFixStatusFailed:
		return eff.T(i18n.KeyCLIDoctorFixStatusFailed)
	case engine.DoctorFixStatusInvalid:
		return st.String()
	default:
		return st.String()
	}
}

func AuditOutcomeRole(raw string) termstyle.Role {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "succeeded":
		return termstyle.RoleSuccess
	case "failed", "denied", "aborted_by_crash":
		return termstyle.RoleError
	case "pending", "canceled", "outcome_unknown":
		return termstyle.RoleWarn
	case "escalated":
		return termstyle.RoleChanged
	default:
		return termstyle.RoleNone
	}
}

func AuditRiskRole(r security.RiskLevel) termstyle.Role {
	switch r {
	case security.RiskSafe:
		return termstyle.RoleSuccess
	case security.RiskModerate:
		return termstyle.RoleWarn
	case security.RiskDangerous:
		return termstyle.RoleErrorStrong
	case security.RiskUnknown:
		return termstyle.RoleWarn
	default:
		return termstyle.RoleWarn
	}
}
