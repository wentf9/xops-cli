package assetfmt

import (
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// RenderImportFormats 输出 `config formats` 支持的导入格式清单。
func RenderImportFormats(rt *clikit.Runtime, formats []string, jsonOut bool) int {
	type view struct {
		OK      bool     `json:"ok"`
		Formats []string `json:"formats"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Formats: formats}, func(w io.Writer) {
		if len(formats) == 0 {
			_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLIConfigNoFormats))
			return
		}
		for _, f := range formats {
			_, _ = fmt.Fprintf(w, "%s\n", f)
		}
	})
}

// RenderImportPlan 输出 `config import --plan` 预检报告。
func RenderImportPlan(rt *clikit.Runtime, preview engine.ImportPreview, jsonOut bool) int {
	rep := preview.Report()
	type view struct {
		OK           bool                   `json:"ok"`
		BaseRevision engine.Revision        `json:"base_revision"`
		Report       inventory.ImportReport `json:"report"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, BaseRevision: preview.BaseRevision(), Report: rep}, func(w io.Writer) {
		RenderImportReportText(loc, w, i18n.KeyCLIConfigImportLabelPlan, preview.BaseRevision(), false, rep)
	})
}

// RenderImportApply 输出 `config import` 执行落盘报告（sync 模式使用 sync 标签）。
func RenderImportApply(rt *clikit.Runtime, res engine.ImportResult, isSync, jsonOut bool) int {
	rep := res.Report()
	type view struct {
		OK         bool                                       `json:"ok"`
		Applied    bool                                       `json:"applied"`
		Revision   engine.Revision                            `json:"revision"`
		Durability algebraic.Option[engine.DurabilityOutcome] `json:"durability,omitzero"`
		Report     inventory.ImportReport                     `json:"report"`
	}
	labelKey := i18n.KeyCLIConfigImportLabelImport
	if isSync {
		labelKey = i18n.KeyCLIConfigImportLabelSync
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{
		OK: true, Applied: res.Applied(), Revision: res.Revision(), Durability: res.Durability(), Report: rep,
	}, func(w io.Writer) {
		RenderImportReportText(loc, w, labelKey, res.Revision(), res.Applied(), rep)
	})
}

// RenderImportReportText 以双语文本渲染导入/同步摘要（含 update/prune 计数）、变更明细与双轨告警列表。
func RenderImportReportText(loc *i18n.Localizer, w io.Writer, labelKey domi18n.MessageID, rev engine.Revision, applied bool, rep inventory.ImportReport) {
	eff := clikit.EnsureLocalizer(loc)
	_, _ = fmt.Fprintln(w, eff.T(
		i18n.KeyCLIConfigImportSummary,
		i18n.BoundStr("label", eff.T(labelKey)),
		i18n.BoundStr("format", rep.SourceFormat),
		i18n.BoundStr("revision", rev.String()),
		i18n.Bool("applied", applied),
		i18n.Int("add", rep.AddCount),
		i18n.Int("update", rep.UpdateCount),
		i18n.Int("prune", rep.PruneCount),
		i18n.Int("unchanged", rep.UnchangedCount),
		i18n.Int("conflict", rep.ConflictCount),
		i18n.Int("warnings", len(rep.Warnings)),
	))
	for _, entry := range rep.Entries {
		_, _ = fmt.Fprintf(w, "  [%s] %s/%s %s\n", entry.Action, entry.AssetKind, entry.AssetID, entry.Reason)
	}
	for _, warn := range rep.Warnings {
		msgText := warn.Message()
		if msg, ok := warn.LocalizedMessage().Get(); ok && msg.IsValid() {
			msgText = eff.Render(msg)
		}
		_, _ = fmt.Fprintln(w, eff.T(i18n.KeyCLIConfigImportWarnLine, i18n.BoundStr("code", warn.Code()), i18n.BoundStr("subject", warn.Subject()), i18n.BoundStr("message", msgText)))
	}
}
