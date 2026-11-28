package wizard

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"io"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/migrate/transform"
)

const (
	reportModePlan           = "plan"
	reportModeApply          = "apply"
	reportErrorCodeBlocked   = "migration_blocked"
	reportPlaceholderUnknown = "-"
)

// BuildConfigReportJSON 构造配置迁移（plan/apply）的确定性规范英文 JSON/v2 报告 DTO（零明文）。
func BuildConfigReportJSON(
	plan transform.ConfigMigrationPlan,
	envNotices []LegacyEnvNotice,
	applyInfo *ApplySummaryView,
) ConfigReportJSON {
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

// BuildPlaybookReportJSON 构造 Playbook 迁移的确定性规范英文 JSON/v2 报告 DTO（零明文）。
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

// RenderConfigReportText 使用指定 Localizer 渲染配置迁移（plan/apply）双语可读文本报告，
// 包含摘要行、旧环境变量迁移指引、标识符重映射对照表、全量诊断明细与阻断指引。
func RenderConfigReportText(
	w io.Writer,
	loc *i18n.Localizer,
	plan transform.ConfigMigrationPlan,
	envNotices []LegacyEnvNotice,
	applyInfo *ApplySummaryView,
) error {
	if w == nil {
		return domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "writer"))
	}
	effLoc := ensureLocalizer(loc)
	if err := writeLine(w, formatConfigSummaryLine(effLoc, plan, applyInfo)); err != nil {
		return err
	}
	if err := writeLegacyEnvNotices(w, effLoc, envNotices); err != nil {
		return err
	}
	if err := writeRemapTable(w, effLoc, plan.Remaps); err != nil {
		return err
	}
	if err := writeFindings(w, effLoc, plan.Report.Findings); err != nil {
		return err
	}
	if plan.Report.HasBlocking() {
		return writeLine(w, effLoc.T(i18n.KeyMigrateWizardNonInteractiveBlocked))
	}
	return nil
}

// RenderPlaybookReportText 使用指定 Localizer 渲染 Playbook 迁移双语可读文本报告。
func RenderPlaybookReportText(
	w io.Writer,
	loc *i18n.Localizer,
	plan transform.PlaybookMigrationPlan,
) error {
	source, dest := derivePlaybookLabels(plan)
	return RenderPlaybookReportTextWithPaths(w, loc, source, dest, plan)
}

// RenderPlaybookReportTextWithPaths 使用指定源/目标路径标签与 Localizer 渲染 Playbook 迁移双语文本报告。
func RenderPlaybookReportTextWithPaths(
	w io.Writer,
	loc *i18n.Localizer,
	source, dest string,
	plan transform.PlaybookMigrationPlan,
) error {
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
		i18n.BoundStr("source", source),
		i18n.BoundStr("dest", dest),
		i18n.Int("steps", steps),
		i18n.Int("blocking", plan.Report.BlockingCount()),
		i18n.Int("warnings", plan.Report.WarningCount()),
	)
	if err := writeLine(w, summary); err != nil {
		return err
	}
	if err := writeRemapTable(w, effLoc, plan.Remaps); err != nil {
		return err
	}
	if err := writeFindings(w, effLoc, plan.Report.Findings); err != nil {
		return err
	}
	if plan.Report.HasBlocking() {
		return writeLine(w, effLoc.T(i18n.KeyMigrateWizardNonInteractiveBlocked))
	}
	return nil
}

// RenderConfigReportJSON 使用 Go 1.27 encoding/json/v2 Deterministic(true) 写出配置迁移规范英文 JSON 报告。
func RenderConfigReportJSON(
	w io.Writer,
	plan transform.ConfigMigrationPlan,
	envNotices []LegacyEnvNotice,
	applyInfo *ApplySummaryView,
) error {
	if w == nil {
		return domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "writer"))
	}
	return writeCanonicalJSON(w, BuildConfigReportJSON(plan, envNotices, applyInfo))
}

// RenderPlaybookReportJSON 使用 Go 1.27 encoding/json/v2 Deterministic(true) 写出 Playbook 迁移规范英文 JSON 报告。
func RenderPlaybookReportJSON(w io.Writer, plan transform.PlaybookMigrationPlan) error {
	if w == nil {
		return domi18n.EF(domi18n.ErrInvalidParam, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "writer"))
	}
	return writeCanonicalJSON(w, BuildPlaybookReportJSON(plan))
}

func formatConfigSummaryLine(
	loc *i18n.Localizer,
	plan transform.ConfigMigrationPlan,
	applyInfo *ApplySummaryView,
) string {
	if applyInfo != nil {
		return loc.T(
			i18n.KeyMigrateWizardSummaryApply,
			i18n.BoundStr("config", applyInfo.ConfigPath),
			i18n.Int("migrated", applyInfo.SecretsMigrated),
			i18n.Int("skipped", applyInfo.SecretsSkipped),
			i18n.Int("warnings", plan.Report.WarningCount()),
		)
	}
	return loc.T(
		i18n.KeyMigrateWizardSummaryPlan,
		i18n.Int("hosts", len(plan.Document.Inventory.Hosts)),
		i18n.Int("identities", len(plan.Document.Inventory.Identities)),
		i18n.Int("nodes", len(plan.Document.Inventory.Nodes)),
		i18n.Int("secrets", len(plan.SecretMigrations)),
		i18n.Int("blocking", plan.Report.BlockingCount()),
		i18n.Int("warnings", plan.Report.WarningCount()),
	)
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

func writeLegacyEnvNotices(w io.Writer, loc *i18n.Localizer, notices []LegacyEnvNotice) error {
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
			i18n.BoundStr("code", code),
			i18n.BoundStr("message", loc.Render(n.Message)),
		)
		if err := writeLine(w, line); err != nil {
			return err
		}
	}
	return nil
}

func writeRemapTable(w io.Writer, loc *i18n.Localizer, remaps []transform.IDRemapRecord) error {
	if len(remaps) == 0 {
		return nil
	}
	if err := writeLine(w, loc.T(i18n.KeyMigrateWizardRemapHeader, i18n.Int("count", len(remaps)))); err != nil {
		return err
	}
	for _, r := range remaps {
		row := loc.T(
			i18n.KeyMigrateWizardRemapRow,
			i18n.Str("kind", r.Kind.String()),
			i18n.BoundStr("old_id", r.OldValue),
			i18n.BoundStr("new_id", r.NewValue),
		)
		if err := writeLine(w, row); err != nil {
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
	return writeFindings(w, loc, subset)
}

func writeFindingsByCategories(
	w io.Writer,
	loc *i18n.Localizer,
	rep transform.MigrationReport,
	sev transform.Severity,
	cats ...transform.IncompatCategory,
) error {
	var subset []transform.Finding
	for _, f := range rep.Findings {
		if f.Severity == sev && slices.Contains(cats, f.Category) {
			subset = append(subset, f)
		}
	}
	return writeFindings(w, loc, subset)
}

func writeFindings(w io.Writer, loc *i18n.Localizer, findings []transform.Finding) error {
	for _, f := range findings {
		line := loc.T(
			i18n.KeyMigrateWizardFindingLine,
			i18n.BoundStr("severity", formatSeverityLabel(loc, f.Severity)),
			i18n.BoundStr("code", formatFindingCode(f)),
			i18n.BoundStr("message", loc.Render(f.Message)),
		)
		if err := writeLine(w, line); err != nil {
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
	default:
		return sev.String()
	}
}

func formatFindingCode(f transform.Finding) string {
	cat := f.Category.String()
	if f.Path == "" {
		return cat
	}
	return cat + "(" + f.Path + ")"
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
	raw, err := jsonv2.Marshal(v, jsonv2.Deterministic(true))
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	buf.Grow(len(raw) + 1)
	_, _ = buf.Write(raw)
	_ = buf.WriteByte('\n')
	_, err = w.Write(buf.Bytes())
	return err
}
