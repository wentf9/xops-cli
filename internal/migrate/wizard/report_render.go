package wizard

import (
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/buildinfo"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	reportModePlan           = "plan"
	reportModeApply          = "apply"
	reportErrorCodeBlocked   = "migration_blocked"
	reportPlaceholderUnknown = "-"
	maxStyledParamBytes      = domi18n.MaxParamStringBytes - 128
	fullwidthColonRune       = rune(0xFF1A)
)

func BuildConfigReportJSON(plan transform.ConfigMigrationPlan, envNotices []LegacyEnvNotice, applyInfo *ApplySummaryView) ConfigReportJSON {
	mode := reportModePlan
	var applyCopy *ApplySummaryView
	if applyInfo != nil {
		mode = reportModeApply
		cp := *applyInfo
		applyCopy = &cp
	}
	hasBlocking := plan.Report.HasBlocking()
	errCode := ""
	if hasBlocking {
		errCode = reportErrorCodeBlocked
	}
	return ConfigReportJSON{
		Mode:                  mode,
		OK:                    !hasBlocking,
		ErrorCode:             errCode,
		HasBlocking:           hasBlocking,
		BlockingCount:         plan.Report.BlockingCount(),
		WarningCount:          plan.Report.WarningCount(),
		InfoCount:             plan.Report.InfoCount(),
		HostsCount:            len(plan.Document.Inventory.Hosts),
		IdentitiesCount:       len(plan.Document.Inventory.Identities),
		NodesCount:            len(plan.Document.Inventory.Nodes),
		SecretMigrationsCount: len(plan.SecretMigrations),
		Findings:              buildFindingJSONs(plan.Report.Findings),
		Remaps:                slices.Clone(plan.Remaps),
		LegacyEnvNotices:      buildEnvNoticeJSONs(envNotices),
		ApplySummary:          applyCopy,
	}
}

func BuildPlaybookReportJSON(plan transform.PlaybookMigrationPlan) PlaybookReportJSON {
	hasBlocking := plan.Report.HasBlocking()
	errCode := ""
	if hasBlocking {
		errCode = reportErrorCodeBlocked
	}
	steps := 0
	if pb, ok := plan.Playbook.Get(); ok {
		steps = pb.Steps().Len()
	}
	return PlaybookReportJSON{
		OK:            !hasBlocking,
		ErrorCode:     errCode,
		HasBlocking:   hasBlocking,
		BlockingCount: plan.Report.BlockingCount(),
		WarningCount:  plan.Report.WarningCount(),
		InfoCount:     plan.Report.InfoCount(),
		StepsCount:    steps,
		Findings:      buildFindingJSONs(plan.Report.Findings),
		Remaps:        slices.Clone(plan.Remaps),
	}
}

func RenderConfigReportText(w io.Writer, loc *i18n.Localizer, plan transform.ConfigMigrationPlan, envNotices []LegacyEnvNotice, applyInfo *ApplySummaryView) error {
	return RenderConfigReportTextStyled(w, loc, termstyle.Disabled(), plan, envNotices, applyInfo)
}

func RenderConfigReportTextStyled(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, plan transform.ConfigMigrationPlan, envNotices []LegacyEnvNotice, applyInfo *ApplySummaryView) error {
	if w == nil {
		return domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "writer"))
	}
	effLoc := ensureLocalizer(loc)
	if err := writeLine(w, formatConfigSummaryLineStyled(effLoc, st, plan, applyInfo)); err != nil {
		return err
	}
	if err := writeLegacyEnvNoticesStyled(w, effLoc, st, envNotices); err != nil {
		return err
	}
	if err := writeRemapTableStyled(w, effLoc, st, plan.Remaps); err != nil {
		return err
	}
	if err := writeFindingsStyled(w, effLoc, st, plan.Report.Findings); err != nil {
		return err
	}
	if plan.Report.HasBlocking() {
		return writeLine(w, st.Error(effLoc.T(i18n.KeyMigrateWizardNonInteractiveBlocked)))
	}
	return nil
}

func RenderPlaybookReportText(w io.Writer, loc *i18n.Localizer, plan transform.PlaybookMigrationPlan) error {
	return RenderPlaybookReportTextStyled(w, loc, termstyle.Disabled(), plan)
}

func RenderPlaybookReportTextStyled(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, plan transform.PlaybookMigrationPlan) error {
	source, dest := derivePlaybookLabels(plan)
	return RenderPlaybookReportTextWithPathsStyled(w, loc, st, source, dest, plan)
}

func RenderPlaybookReportTextWithPaths(w io.Writer, loc *i18n.Localizer, source, dest string, plan transform.PlaybookMigrationPlan) error {
	return RenderPlaybookReportTextWithPathsStyled(w, loc, termstyle.Disabled(), source, dest, plan)
}

func RenderPlaybookReportTextWithPathsStyled(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, source, dest string, plan transform.PlaybookMigrationPlan) error {
	if w == nil {
		return domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "writer"))
	}
	effLoc := ensureLocalizer(loc)
	if source == "" {
		source = reportPlaceholderUnknown
	}
	if dest == "" {
		dest = reportPlaceholderUnknown
	}
	steps := 0
	if pb, ok := plan.Playbook.Get(); ok {
		steps = pb.Steps().Len()
	}
	summary := effLoc.T(
		i18n.KeyMigrateWizardSummaryPlaybook,
		i18n.BoundStr("source", paintPathOrPlaceholder(st, source)),
		i18n.BoundStr("dest", paintPathOrPlaceholder(st, dest)),
		i18n.Int("steps", steps),
		i18n.Str("blocking", formatPositiveCount(plan.Report.BlockingCount(), st, termstyle.RoleErrorStrong)),
		i18n.Str("warnings", formatPositiveCount(plan.Report.WarningCount(), st, termstyle.RoleWarn)),
	)
	prefixRole := termstyle.RoleSuccess
	if plan.Report.HasBlocking() {
		prefixRole = termstyle.RoleHeading
	}
	if err := writeLine(w, styleLeadingPrefix(summary, st, prefixRole)); err != nil {
		return err
	}
	if err := writeRemapTableStyled(w, effLoc, st, plan.Remaps); err != nil {
		return err
	}
	if err := writeFindingsStyled(w, effLoc, st, plan.Report.Findings); err != nil {
		return err
	}
	if plan.Report.HasBlocking() {
		return writeLine(w, st.Error(effLoc.T(i18n.KeyMigrateWizardNonInteractiveBlocked)))
	}
	return nil
}

func RenderConfigReportJSON(w io.Writer, plan transform.ConfigMigrationPlan, envNotices []LegacyEnvNotice, applyInfo *ApplySummaryView) error {
	if w == nil {
		return domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "writer"))
	}
	return writeCanonicalJSON(w, BuildConfigReportJSON(plan, envNotices, applyInfo))
}

func RenderPlaybookReportJSON(w io.Writer, plan transform.PlaybookMigrationPlan) error {
	if w == nil {
		return domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "writer"))
	}
	return writeCanonicalJSON(w, BuildPlaybookReportJSON(plan))
}

func formatConfigSummaryLineStyled(loc *i18n.Localizer, st termstyle.Styler, plan transform.ConfigMigrationPlan, applyInfo *ApplySummaryView) string {
	if applyInfo != nil {
		line := loc.T(
			i18n.KeyMigrateWizardSummaryApply,
			i18n.BoundStr("config", paintParam(st, termstyle.RoleAccent, applyInfo.ConfigPath)),
			i18n.Str("migrated", formatPositiveCount(applyInfo.SecretsMigrated, st, termstyle.RoleSuccess)),
			i18n.Str("skipped", formatPositiveCount(applyInfo.SecretsSkipped, st, termstyle.RoleWarn)),
			i18n.Str("warnings", formatPositiveCount(plan.Report.WarningCount(), st, termstyle.RoleWarn)),
		)
		return styleLeadingPrefix(line, st, termstyle.RoleSuccess)
	}
	line := loc.T(
		i18n.KeyMigrateWizardSummaryPlan,
		i18n.Int("hosts", len(plan.Document.Inventory.Hosts)),
		i18n.Int("identities", len(plan.Document.Inventory.Identities)),
		i18n.Int("nodes", len(plan.Document.Inventory.Nodes)),
		i18n.Int("secrets", len(plan.SecretMigrations)),
		i18n.Str("blocking", formatPositiveCount(plan.Report.BlockingCount(), st, termstyle.RoleErrorStrong)),
		i18n.Str("warnings", formatPositiveCount(plan.Report.WarningCount(), st, termstyle.RoleWarn)),
	)
	return styleLeadingPrefix(line, st, termstyle.RoleHeading)
}

func derivePlaybookLabels(plan transform.PlaybookMigrationPlan) (source, dest string) {
	if pb, ok := plan.Playbook.Get(); ok {
		id := pb.ID().String()
		name := pb.Name()
		if name == "" {
			name = id
		}
		return name, id
	}
	return reportPlaceholderUnknown, reportPlaceholderUnknown
}

func writeLegacyEnvNoticesStyled(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, notices []LegacyEnvNotice) error {
	if len(notices) == 0 {
		return nil
	}
	sev := loc.T(i18n.KeyMigrateWizardSevInfo)
	for _, n := range notices {
		code := n.Message.ID().String()
		if code == "" {
			code = n.EnvVar
		}
		line := loc.T(
			i18n.KeyMigrateWizardFindingLine,
			i18n.BoundStr("severity", sev),
			i18n.BoundStr("code", paintParam(st, termstyle.RoleLabel, code)),
			i18n.BoundStr("message", sanitizeDisplayText(loc.Render(n.Message))),
		)
		if err := writeLine(w, styleLeadingBracketBadge(line, st, termstyle.RoleInfo)); err != nil {
			return err
		}
	}
	return nil
}

func writeRemapTable(w io.Writer, loc *i18n.Localizer, remaps []transform.IDRemapRecord) error {
	return writeRemapTableStyled(w, loc, termstyle.Disabled(), remaps)
}

func writeRemapTableStyled(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, remaps []transform.IDRemapRecord) error {
	if len(remaps) == 0 {
		return nil
	}
	header := loc.T(i18n.KeyMigrateWizardRemapHeader, i18n.Int("count", len(remaps)))
	if err := writeLine(w, st.Heading(header)); err != nil {
		return err
	}
	for _, r := range remaps {
		row := loc.T(
			i18n.KeyMigrateWizardRemapRow,
			i18n.Str("kind", r.Kind.String()),
			i18n.BoundStr("old_id", paintParam(st, termstyle.RoleMuted, r.OldValue)),
			i18n.BoundStr("new_id", paintParam(st, termstyle.RoleChanged, r.NewValue)),
		)
		if err := writeLine(w, styleLeadingBracketBadge(row, st, termstyle.RoleLabel)); err != nil {
			return err
		}
	}
	return nil
}

func writeBlockingFindings(w io.Writer, loc *i18n.Localizer, rep transform.MigrationReport) error {
	var subset []transform.Finding
	for _, f := range rep.Findings {
		if f.Severity == transform.SeverityBlocking {
			subset = append(subset, f)
		}
	}
	return writeFindingsStyled(w, loc, termstyle.Disabled(), subset)
}

func writeFindingsByCategories(w io.Writer, loc *i18n.Localizer, rep transform.MigrationReport, sev transform.Severity, cats ...transform.IncompatCategory) error {
	var subset []transform.Finding
	for _, f := range rep.Findings {
		if f.Severity == sev && slices.Contains(cats, f.Category) {
			subset = append(subset, f)
		}
	}
	return writeFindingsStyled(w, loc, termstyle.Disabled(), subset)
}

func writeFindingsStyled(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, findings []transform.Finding) error {
	for _, f := range findings {
		line := loc.T(
			i18n.KeyMigrateWizardFindingLine,
			i18n.BoundStr("severity", formatSeverityLabel(loc, f.Severity)),
			i18n.BoundStr("code", formatFindingCodeStyled(f, st)),
			i18n.BoundStr("message", sanitizeDisplayText(loc.Render(f.Message))),
		)
		if err := writeLine(w, styleLeadingBracketBadge(line, st, findingSeverityRole(f.Severity))); err != nil {
			return err
		}
	}
	return nil
}

func formatSeverityLabel(loc *i18n.Localizer, sev transform.Severity) string {
	switch sev {
	case transform.SeverityBlocking:
		return loc.T(i18n.KeyMigrateWizardSevBlocking)
	case transform.SeverityWarning:
		return loc.T(i18n.KeyMigrateWizardSevWarning)
	case transform.SeverityInfo:
		return loc.T(i18n.KeyMigrateWizardSevInfo)
	case transform.SeverityInvalid:
		return sev.String()
	default:
		return sev.String()
	}
}

func findingSeverityRole(sev transform.Severity) termstyle.Role {
	switch sev {
	case transform.SeverityBlocking:
		return termstyle.RoleErrorStrong
	case transform.SeverityWarning:
		return termstyle.RoleWarn
	case transform.SeverityInfo:
		return termstyle.RoleInfo
	case transform.SeverityInvalid:
		return termstyle.RoleNone
	default:
		return termstyle.RoleNone
	}
}

func formatFindingCodeStyled(f transform.Finding, st termstyle.Styler) string {
	cat := f.Category.String()
	if f.Path == "" {
		return st.Label(cat)
	}
	cleanPath := sanitizeDisplayText(f.Path)
	if !st.Enabled() {
		return cat + "(" + cleanPath + ")"
	}
	limit := max(maxStyledParamBytes-len(cat)-24, 64)
	if len(cleanPath) > limit {
		cleanPath = domi18n.BoundDisplayText(cleanPath, limit)
	}
	return st.Label(cat) + "(" + st.Paint(termstyle.RoleAccent, cleanPath) + ")"
}

func sanitizeDisplayText(raw string) string {
	return security.StripTerminalEscapes(raw, security.TerminalStripOptions{})
}

func paintParam(st termstyle.Styler, role termstyle.Role, raw string) string {
	clean := sanitizeDisplayText(raw)
	if !st.Enabled() {
		return clean
	}
	if len(clean) > maxStyledParamBytes {
		clean = domi18n.BoundDisplayText(clean, maxStyledParamBytes)
	}
	return st.Paint(role, clean)
}

func paintPathOrPlaceholder(st termstyle.Styler, raw string) string {
	if raw == reportPlaceholderUnknown {
		return st.Muted(raw)
	}
	return paintParam(st, termstyle.RoleAccent, raw)
}

func formatPositiveCount(n int, st termstyle.Styler, role termstyle.Role) string {
	s := strconv.Itoa(n)
	if n > 0 && st.Enabled() {
		return st.Paint(role, s)
	}
	return s
}

func styleLeadingPrefix(line string, st termstyle.Styler, role termstyle.Role) string {
	if !st.Enabled() || line == "" {
		return line
	}
	lead := 0
	for lead < len(line) && line[lead] == ' ' {
		lead++
	}
	for idx, r := range line[lead:] {
		if r == ':' || r == fullwidthColonRune {
			end := lead + idx + utf8.RuneLen(r)
			return line[:lead] + st.Paint(role, line[lead:end]) + line[end:]
		}
	}
	return line
}

func styleLeadingBracketBadge(line string, st termstyle.Styler, role termstyle.Role) string {
	if !st.Enabled() || line == "" {
		return line
	}
	openIdx := 0
	for openIdx < len(line) && line[openIdx] == ' ' {
		openIdx++
	}
	if openIdx >= len(line) || line[openIdx] != '[' {
		return line
	}
	closeRel := strings.IndexByte(line[openIdx:], ']')
	if closeRel <= 1 {
		return line
	}
	closeIdx := openIdx + closeRel + 1
	return line[:openIdx] + st.Paint(role, line[openIdx:closeIdx]) + line[closeIdx:]
}

func buildFindingJSONs(findings []transform.Finding) []FindingJSON {
	if len(findings) == 0 {
		return nil
	}
	out := make([]FindingJSON, 0, len(findings))
	for _, f := range findings {
		code := f.Message.ID().String()
		if code == "" {
			code = f.Category.String()
		}
		out = append(out, FindingJSON{
			Severity:  f.Severity,
			Category:  f.Category,
			Path:      f.Path,
			ErrorCode: code,
			Message:   f.Message.Canonical(),
		})
	}
	return out
}

func buildEnvNoticeJSONs(notices []LegacyEnvNotice) []LegacyEnvNoticeJSON {
	if len(notices) == 0 {
		return nil
	}
	out := make([]LegacyEnvNoticeJSON, 0, len(notices))
	for _, n := range notices {
		code := n.Message.ID().String()
		if code == "" {
			code = string(i18n.KeyMigrateWizardLegacyEnvHint)
		}
		out = append(out, LegacyEnvNoticeJSON{
			EnvVar:         n.EnvVar,
			RecommendedEnv: n.RecommendedEnv,
			ErrorCode:      code,
			Message:        n.Message.Canonical(),
		})
	}
	return out
}

func writeLine(w io.Writer, text string) error {
	_, err := io.WriteString(w, text+"\n")
	return err
}

func writeCanonicalJSON(w io.Writer, v any) error {
	return buildinfo.WriteCanonicalJSON(w, v)
}
