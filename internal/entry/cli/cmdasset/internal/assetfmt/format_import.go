package assetfmt

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdasset/internal/assetview"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func RenderImportFormats(rt *clikit.Runtime, formats []string, jsonOut bool) int {
	type view struct {
		OK      bool     `json:"ok"`
		Formats []string `json:"formats"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, Formats: formats}, func(w io.Writer) {
		if len(formats) == 0 {
			_, _ = fmt.Fprintln(w, rt.StdoutStyle(false).Muted(loc.T(i18n.KeyCLIConfigNoFormats)))
			return
		}
		for _, f := range formats {
			_, _ = fmt.Fprintf(w, "%s\n", termkit.SanitizeDisplay(f))
		}
	})
}

type ImportRenderMode uint8

const (
	ImportRenderPlan ImportRenderMode = iota
	ImportRenderDryRun
	ImportRenderApplied
	ImportRenderNoChanges
	ImportRenderFailed
)

func RenderImportPlan(rt *clikit.Runtime, preview engine.ImportPreview, jsonOut bool) int {
	rep := preview.Report()
	type view struct {
		OK           bool                   `json:"ok"`
		BaseRevision engine.Revision        `json:"base_revision"`
		Report       inventory.ImportReport `json:"report"`
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{OK: true, BaseRevision: preview.BaseRevision(), Report: rep}, func(w io.Writer) {
		renderImportReportText(loc, rt.StdoutStyle(false), w, i18n.KeyCLIConfigImportLabelPlan, ImportRenderPlan, preview.BaseRevision(), rep)
	})
}

func RenderImportApply(rt *clikit.Runtime, res engine.ImportResult, isSync, dryRun, jsonOut bool) int {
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
	mode := ImportRenderNoChanges
	switch {
	case dryRun:
		mode = ImportRenderDryRun
	case res.Applied():
		mode = ImportRenderApplied
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, view{
		OK: true, Applied: res.Applied(), Revision: res.Revision(), Durability: res.Durability(), Report: rep,
	}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		renderImportReportText(loc, st, w, labelKey, mode, res.Revision(), rep)
		if dur, ok := res.Durability().Get(); ok {
			assetview.WriteDurabilityWarningIfUncertain(loc, st, w, dur)
		}
	})
}

func RenderImportReportText(loc *i18n.Localizer, w io.Writer, labelKey domi18n.MessageID, rev engine.Revision, applied bool, rep inventory.ImportReport) {
	mode := ImportRenderNoChanges
	switch {
	case labelKey == i18n.KeyCLIConfigImportLabelPlan:
		mode = ImportRenderPlan
	case applied:
		mode = ImportRenderApplied
	}
	renderImportReportText(loc, termstyle.Disabled(), w, labelKey, mode, rev, rep)
}

func RenderImportReportTextWithMode(loc *i18n.Localizer, w io.Writer, labelKey domi18n.MessageID, mode ImportRenderMode, rev engine.Revision, rep inventory.ImportReport) {
	renderImportReportText(loc, termstyle.Disabled(), w, labelKey, mode, rev, rep)
}

func renderImportReportText(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, labelKey domi18n.MessageID, mode ImportRenderMode, rev engine.Revision, rep inventory.ImportReport) {
	eff := clikit.EnsureLocalizer(loc)
	revText := termkit.ShortRevision(rev.String())
	if mode == ImportRenderPlan || labelKey == i18n.KeyCLIConfigImportLabelPlan {
		summary := eff.T(
			i18n.KeyCLIConfigImportPlanSummary,
			i18n.BoundStr("format", rep.SourceFormat),
			i18n.BoundStr("revision", revText),
			i18n.Int("add", rep.AddCount),
			i18n.Int("update", rep.UpdateCount),
			i18n.Int("prune", rep.PruneCount),
			i18n.Int("unchanged", rep.UnchangedCount),
			i18n.Int("conflict", rep.ConflictCount),
			i18n.Int("warnings", len(rep.Warnings)),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleHeading, summary))
	} else {
		summaryKey, role := importSummaryKeyAndRole(mode)
		summary := eff.T(
			summaryKey,
			i18n.BoundStr("label", eff.T(labelKey)),
			i18n.BoundStr("format", rep.SourceFormat),
			i18n.BoundStr("revision", revText),
			i18n.Int("add", rep.AddCount),
			i18n.Int("update", rep.UpdateCount),
			i18n.Int("prune", rep.PruneCount),
			i18n.Int("unchanged", rep.UnchangedCount),
			i18n.Int("conflict", rep.ConflictCount),
			i18n.Int("warnings", len(rep.Warnings)),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(role, summary))
	}
	for _, entry := range rep.Entries {
		badge := st.Paint(importActionRole(entry.Action), "["+entry.Action.String()+"]")
		kind := termkit.SanitizeDisplay(entry.AssetKind)
		assetID := termkit.SanitizeDisplay(entry.AssetID)
		reason := termkit.SanitizeDisplay(strings.TrimSpace(entry.Reason))
		if reason != "" {
			_, _ = fmt.Fprintf(w, "  %s %s/%s %s\n", badge, kind, assetID, reason)
			continue
		}
		_, _ = fmt.Fprintf(w, "  %s %s/%s\n", badge, kind, assetID)
	}
	for _, warn := range rep.Warnings {
		msgText := warn.Message()
		if msg, ok := warn.LocalizedMessage().Get(); ok && msg.IsValid() {
			msgText = eff.Render(msg)
		}
		warnLine := eff.T(i18n.KeyCLIConfigImportWarnLine, i18n.BoundStr("code", warn.Code()), i18n.BoundStr("subject", warn.Subject()), i18n.BoundStr("message", msgText))
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, warnLine))
	}
}

func importSummaryKeyAndRole(mode ImportRenderMode) (domi18n.MessageID, termstyle.Role) {
	switch mode {
	case ImportRenderApplied:
		return i18n.KeyCLIConfigImportApplySummary, termstyle.RoleSuccess
	case ImportRenderNoChanges:
		return i18n.KeyCLIConfigImportNoOpSummary, termstyle.RoleMuted
	case ImportRenderFailed:
		return i18n.KeyCLIConfigImportFailedSummary, termstyle.RoleError
	default:
		return i18n.KeyCLIConfigImportDryRunSummary, termstyle.RoleMuted
	}
}

func importActionRole(action inventory.ImportActionKind) termstyle.Role {
	switch action {
	case inventory.ImportActionAdd:
		return termstyle.RoleSuccess
	case inventory.ImportActionUpdate:
		return termstyle.RoleChanged
	case inventory.ImportActionPrune:
		return termstyle.RoleWarn
	case inventory.ImportActionUnchanged:
		return termstyle.RoleMuted
	case inventory.ImportActionConflict:
		return termstyle.RoleError
	case inventory.ImportActionInvalid:
		return termstyle.RoleNone
	default:
		return termstyle.RoleNone
	}
}

func DetectImportFormatFromPath(rawPath string) string {
	norm := strings.ToLower(strings.TrimRight(strings.ReplaceAll(strings.TrimSpace(rawPath), `\`, "/"), "/"))
	if norm == "" {
		return ""
	}
	base := norm
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		base = norm[idx+1:]
	}
	if strings.HasSuffix(base, ".csv") {
		return "csv"
	}
	if strings.HasSuffix(base, ".xlsx") {
		return "xlsx"
	}
	switch base {
	case "config", "ssh_config", "sshd_config", ".sshconfig", ".ssh_config":
		return "openssh"
	}
	if strings.HasSuffix(base, ".sshconfig") || strings.HasSuffix(base, ".ssh_config") {
		return "openssh"
	}
	if strings.Contains(norm, "/.ssh/config.d/") || (strings.Contains(norm, "/.ssh/") && !strings.Contains(base, ".")) {
		return "openssh"
	}
	return ""
}

func IsOLE2Content(raw []byte) bool {
	return bytes.HasPrefix(raw, []byte{0xD0, 0xCF, 0x11, 0xE0})
}

func DetectImportFormatFromContent(raw []byte) string {
	if IsOLE2Content(raw) {
		return ""
	}
	if (bytes.HasPrefix(raw, []byte{'P', 'K', 0x03, 0x04}) || bytes.HasPrefix(raw, []byte{'P', 'K', 0x05, 0x06})) &&
		bytes.Contains(raw, []byte("xl/")) {
		return "xlsx"
	}
	text, ok := engine.DecodeImportSample(raw)
	if !ok {
		return ""
	}
	lines := strings.Split(text, "\n")
	checked := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if checked < 10 {
			if cells, err := parseCSVHeaderCells(trimmed); err == nil && looksLikeCSVHeaderCells(cells) {
				return "csv"
			}
		}
		if looksLikeOpenSSHDirective(trimmed) {
			return "openssh"
		}
		checked++
		if checked >= 48 {
			break
		}
	}
	return ""
}

func parseCSVHeaderCells(line string) ([]string, error) {
	if !strings.Contains(line, ",") {
		return nil, nil
	}
	cr := csv.NewReader(strings.NewReader(line))
	cr.FieldsPerRecord = -1
	cr.TrimLeadingSpace = true
	return cr.Read()
}

func looksLikeCSVHeaderCells(cells []string) bool {
	if len(cells) < 2 {
		return false
	}
	if looksLikeOpenSSHDirective(strings.TrimSpace(cells[0])) {
		return false
	}
	knownNames := i18n.TableAllKnownHeaderNames()
	known := 0
	for _, c := range cells {
		col := strings.ToLower(strings.TrimSpace(c))
		if col == "" {
			continue
		}
		if slices.Contains(knownNames, col) {
			known++
		}
	}
	return known >= 2
}

func looksLikeOpenSSHDirective(line string) bool {
	sepIdx := strings.IndexAny(line, " \t=")
	if sepIdx <= 0 || sepIdx >= len(line)-1 {
		return false
	}
	kw := strings.ToLower(line[:sepIdx])
	rest := strings.TrimSpace(strings.TrimPrefix(line[sepIdx:], "="))
	if rest == "" {
		return false
	}
	switch kw {
	case "host", "match", "include", "hostname", "proxyjump", "proxycommand", "identityfile":
		return true
	default:
		return false
	}
}
