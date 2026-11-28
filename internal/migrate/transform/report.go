package transform

import (
	"cmp"
	jsonv2 "encoding/json/v2"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// Finding 表示单条结构化迁移诊断记录，携带严重等级、残余不兼容分类、配置路径与可延迟本地化的结构化消息。
type Finding struct {
	Severity Severity         `json:"severity"`
	Category IncompatCategory `json:"category"`
	Path     string           `json:"path"`
	Message  domi18n.Message  `json:"message"`
}

// MigrationReport 汇总配置或 Playbook 转换期间发现的全部阻断项、告警与信息条目，支持确定性 JSON/v2 序列化。
type MigrationReport struct {
	Findings []Finding `json:"findings,omitzero"`
}

// BlockingCount 返回报告中 SeverityBlocking 条目总数。
func (r MigrationReport) BlockingCount() int {
	return r.countBySeverity(SeverityBlocking)
}

// WarningCount 返回报告中 SeverityWarning 条目总数。
func (r MigrationReport) WarningCount() int {
	return r.countBySeverity(SeverityWarning)
}

// InfoCount 返回报告中 SeverityInfo 条目总数。
func (r MigrationReport) InfoCount() int {
	return r.countBySeverity(SeverityInfo)
}

// HasBlocking 报告是否存在至少一条阻断迁移落盘的不兼容项。
func (r MigrationReport) HasBlocking() bool {
	return r.BlockingCount() > 0
}

// HasCategory 报告报告中是否存在任意严重等级的指定分类条目。
func (r MigrationReport) HasCategory(cat IncompatCategory) bool {
	if !cat.IsValid() {
		return false
	}
	return slices.ContainsFunc(r.Findings, func(f Finding) bool {
		return f.Category == cat
	})
}

// HasBlockingCategory 报告报告中是否存在指定分类的 SeverityBlocking 条目。
func (r MigrationReport) HasBlockingCategory(cat IncompatCategory) bool {
	if !cat.IsValid() {
		return false
	}
	return slices.ContainsFunc(r.Findings, func(f Finding) bool {
		return f.Severity == SeverityBlocking && f.Category == cat
	})
}

// BlockingCategories 按字典序去重返回全部存在阻断条目的不兼容分类列表（供 TTY 向导分项确认使用）。
func (r MigrationReport) BlockingCategories() []IncompatCategory {
	var cats []IncompatCategory
	for _, f := range r.Findings {
		if f.Severity == SeverityBlocking && f.Category.IsValid() {
			cats = append(cats, f.Category)
		}
	}
	if len(cats) == 0 {
		return nil
	}
	slices.Sort(cats)
	return slices.Compact(cats)
}

// BlockingError 若报告存在阻断项，则返回包装 ErrTransformFailed 与阻断计数的结构化错误；否则返回 nil。
func (r MigrationReport) BlockingError() error {
	n := r.BlockingCount()
	if n == 0 {
		return nil
	}
	return i18n.EF(ErrTransformFailed, i18n.KeyMigrateTransformBlockingIssues, i18n.Int("count", n))
}

// CanonicalJSON 将迁移报告以 Go 1.27 encoding/json/v2 Deterministic(true) 编码为确定性 JSON。
func (r MigrationReport) CanonicalJSON() ([]byte, error) {
	return jsonv2.Marshal(r, jsonv2.Deterministic(true))
}

func (r MigrationReport) countBySeverity(sev Severity) int {
	n := 0
	for _, f := range r.Findings {
		if f.Severity == sev {
			n++
		}
	}
	return n
}

type reportBuilder struct {
	findings []Finding
}

func (b *reportBuilder) add(sev Severity, cat IncompatCategory, path string, msg domi18n.Message) {
	if !sev.IsValid() || !cat.IsValid() || !msg.IsValid() {
		return
	}
	b.findings = append(b.findings, Finding{
		Severity: sev,
		Category: cat,
		Path:     path,
		Message:  msg,
	})
}

func (b *reportBuilder) build() MigrationReport {
	if len(b.findings) == 0 {
		return MigrationReport{}
	}
	out := slices.Clone(b.findings)
	slices.SortStableFunc(out, compareFinding)
	return MigrationReport{Findings: out}
}

func compareFinding(a, b Finding) int {
	return cmp.Or(
		cmp.Compare(severityRank(a.Severity), severityRank(b.Severity)),
		cmp.Compare(a.Category, b.Category),
		cmp.Compare(a.Path, b.Path),
		cmp.Compare(a.Message.ID(), b.Message.ID()),
		cmp.Compare(a.Message.Canonical(), b.Message.Canonical()),
	)
}

func severityRank(s Severity) int {
	switch s {
	case SeverityBlocking:
		return 0
	case SeverityWarning:
		return 1
	case SeverityInfo:
		return 2
	default:
		return 3
	}
}

func consentSeverity(consented bool) Severity {
	if consented {
		return SeverityWarning
	}
	return SeverityBlocking
}
