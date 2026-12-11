package transform

import (
	"cmp"
	jsonv2 "encoding/json/v2"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type Finding struct {
	Severity Severity         `json:"severity"`
	Category IncompatCategory `json:"category"`
	Path     string           `json:"path"`
	Message  domi18n.Message  `json:"message"`
}

type MigrationReport struct {
	Findings []Finding `json:"findings,omitzero"`
}

func (r MigrationReport) BlockingCount() int {
	return r.countBySeverity(SeverityBlocking)
}

func (r MigrationReport) WarningCount() int {
	return r.countBySeverity(SeverityWarning)
}

func (r MigrationReport) InfoCount() int {
	return r.countBySeverity(SeverityInfo)
}

func (r MigrationReport) HasBlocking() bool {
	return r.BlockingCount() > 0
}

func (r MigrationReport) HasCategory(cat IncompatCategory) bool {
	if !cat.IsValid() {
		return false
	}
	return slices.ContainsFunc(r.Findings, func(f Finding) bool {
		return f.Category == cat
	})
}

func (r MigrationReport) HasBlockingCategory(cat IncompatCategory) bool {
	if !cat.IsValid() {
		return false
	}
	return slices.ContainsFunc(r.Findings, func(f Finding) bool {
		return f.Severity == SeverityBlocking && f.Category == cat
	})
}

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

func (r MigrationReport) BlockingError() error {
	n := r.BlockingCount()
	if n == 0 {
		return nil
	}
	return i18n.EF(ErrTransformFailed, i18n.KeyMigrateTransformBlockingIssues, i18n.Int("count", n))
}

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
