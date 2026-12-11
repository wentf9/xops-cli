package cmdops

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops/internal/opsfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type auditQueryJSONEnvelope struct {
	OK           bool                     `json:"ok"`
	Aggregated   bool                     `json:"aggregated,omitzero"`
	TotalMatched int                      `json:"total_matched"`
	Truncated    bool                     `json:"truncated,omitzero"`
	Entries      []clikit.AuditRecordView `json:"entries"`
}

type auditInspectJSONEnvelope struct {
	OK           bool                     `json:"ok"`
	OperationID  string                   `json:"operation_id"`
	TotalMatched int                      `json:"total_matched"`
	Entries      []clikit.AuditRecordView `json:"entries"`
}

type auditOpAccumulator struct {
	view         clikit.AuditRecordView
	authorizedAt time.Time
	finalizedAt  time.Time
	hasFinal     bool
}

func aggregateAuditEntries(entries []clikit.AuditRecordView, outcomeFilter string) []clikit.AuditRecordView {
	if len(entries) == 0 {
		return nil
	}
	var order []string
	byOp := make(map[string]*auditOpAccumulator, len(entries))
	for _, e := range entries {
		key := e.OperationID.String()
		acc, ok := byOp[key]
		if !ok {
			acc = &auditOpAccumulator{view: e}
			byOp[key] = acc
			order = append(order, key)
		}
		mergeAuditPhaseEntry(acc, e)
	}
	return finalizeAggregatedAuditOps(order, byOp, outcomeFilter)
}

const maxAuditListDetailCols = 56

func preserveAuditDetail(dst *clikit.AuditRecordView, prevCmd, prevSum string) {
	if dst.Command == "" {
		dst.Command = prevCmd
	}
	if dst.Summary == "" {
		dst.Summary = prevSum
	}
}

func mergeAuditPhaseEntry(acc *auditOpAccumulator, e clikit.AuditRecordView) {
	prevCmd, prevSum := acc.view.Command, acc.view.Summary
	switch strings.ToLower(strings.TrimSpace(e.Phase)) {
	case "authorized":
		if acc.authorizedAt.IsZero() {
			acc.authorizedAt = e.Timestamp
		}
		if !acc.hasFinal {
			acc.view = e
		}
	case "finalized", "denied":
		acc.finalizedAt = e.Timestamp
		acc.hasFinal = true
		acc.view = e
	default:
		if !acc.hasFinal {
			acc.view = e
		}
	}
	preserveAuditDetail(&acc.view, prevCmd, prevSum)
}

func finalizeAggregatedAuditOps(order []string, byOp map[string]*auditOpAccumulator, outcomeFilter string) []clikit.AuditRecordView {
	wantOutcome := strings.ToLower(strings.TrimSpace(outcomeFilter))
	out := make([]clikit.AuditRecordView, 0, len(order))
	for _, key := range order {
		acc := byOp[key]
		v := acc.view
		if !v.Duration.IsSome() && !acc.authorizedAt.IsZero() && !acc.finalizedAt.IsZero() && !acc.finalizedAt.Before(acc.authorizedAt) {
			v.Duration = algebraic.Some(algebraic.FromStdDuration(acc.finalizedAt.Sub(acc.authorizedAt)))
		}
		if wantOutcome != "" && !strings.EqualFold(v.Outcome, wantOutcome) {
			continue
		}
		out = append(out, v)
	}
	return out
}

func sliceAuditViews(items []clikit.AuditRecordView, limit int, tail bool) ([]clikit.AuditRecordView, bool) {
	total := len(items)
	if limit <= 0 || total <= limit {
		return items, false
	}
	if tail {
		return slices.Clone(items[total-limit:]), true
	}
	return slices.Clone(items[:limit]), true
}

func renderAuditAggregated(rt *clikit.Runtime, entries []clikit.AuditRecordView, total int, truncated, jsonOut bool) int {
	if entries == nil {
		entries = []clikit.AuditRecordView{}
	}
	env := auditQueryJSONEnvelope{
		OK:           true,
		Aggregated:   true,
		TotalMatched: total,
		Truncated:    truncated,
		Entries:      entries,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, env, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		if len(entries) == 0 {
			_, _ = fmt.Fprintln(w, st.Muted(loc.T(i18n.KeyCLIAuditSummaryEmpty)))
			return
		}
		tbl := termkit.NewTable(
			loc.T(i18n.KeyCLIAuditColTime),
			loc.T(i18n.KeyCLIAuditColOpID),
			loc.T(i18n.KeyCLIAuditColAction),
			loc.T(i18n.KeyCLIAuditColNode),
			loc.T(i18n.KeyCLIAuditColStatus),
			loc.T(i18n.KeyCLIAuditColRisk),
			loc.T(i18n.KeyCLIAuditColDuration),
			loc.T(i18n.KeyCLIAuditColDetail),
		).SetStyle(st)
		for _, e := range entries {
			tbl.AddRow(
				st.Muted(opsfmt.FormatAuditLocalTime(e.Timestamp)),
				st.Accent(opsfmt.ShortAuditOpID(termkit.SanitizeDisplay(e.OperationID.String()))),
				termkit.SanitizeDisplay(formatAuditActionView(e)),
				termkit.SanitizeDisplay(formatAuditNodeView(e, true)),
				styleAuditOutcome(loc, st, e.Outcome),
				styleAuditRisk(loc, st, e.Risk),
				st.Muted(opsfmt.FormatAuditDuration(e.Duration)),
				termkit.SanitizeDisplay(opsfmt.CompactAuditDetail(e.Command, e.Summary, e.CanonicalPaths, e.RecursivePaths, maxAuditListDetailCols)),
			)
		}
		tbl.RenderTo(w)
		if truncated {
			_, _ = fmt.Fprintln(w, st.Muted(loc.T(i18n.KeyCLIAuditSummaryOpsTrunc, i18n.Int("shown", len(entries)), i18n.Int("matched", total))))
		} else {
			_, _ = fmt.Fprintln(w, st.Muted(loc.T(i18n.KeyCLIAuditSummaryOps, i18n.Int("shown", len(entries)), i18n.Int("matched", total))))
		}
	})
}

func renderAuditRaw(rt *clikit.Runtime, res clikit.AuditQueryResult, jsonOut bool) int {
	entries := res.Entries
	if entries == nil {
		entries = []clikit.AuditRecordView{}
	}
	env := auditQueryJSONEnvelope{
		OK:           true,
		TotalMatched: res.TotalMatched,
		Truncated:    res.Truncated,
		Entries:      entries,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, env, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		if len(entries) == 0 {
			_, _ = fmt.Fprintln(w, st.Muted(loc.T(i18n.KeyCLIAuditSummaryEmpty)))
			return
		}
		tbl := termkit.NewTable(
			loc.T(i18n.KeyCLIAuditColTime),
			loc.T(i18n.KeyCLIAuditColOpID),
			loc.T(i18n.KeyCLIAuditColPhase),
			loc.T(i18n.KeyCLIAuditColAction),
			loc.T(i18n.KeyCLIAuditColNode),
			loc.T(i18n.KeyCLIAuditColStatus),
			loc.T(i18n.KeyCLIAuditColRisk),
			loc.T(i18n.KeyCLIAuditColDuration),
			loc.T(i18n.KeyCLIAuditColDetail),
		).SetStyle(st)
		for _, e := range entries {
			tbl.AddRow(
				st.Muted(opsfmt.FormatAuditLocalTime(e.Timestamp)),
				st.Accent(opsfmt.ShortAuditOpID(termkit.SanitizeDisplay(e.OperationID.String()))),
				termkit.SanitizeDisplay(e.Phase),
				termkit.SanitizeDisplay(formatAuditActionView(e)),
				termkit.SanitizeDisplay(formatAuditNodeView(e, true)),
				styleAuditOutcome(loc, st, e.Outcome),
				styleAuditRisk(loc, st, e.Risk),
				st.Muted(opsfmt.FormatAuditDuration(e.Duration)),
				termkit.SanitizeDisplay(opsfmt.CompactAuditDetail(e.Command, e.Summary, e.CanonicalPaths, e.RecursivePaths, maxAuditListDetailCols)),
			)
		}
		tbl.RenderTo(w)
		if res.Truncated {
			_, _ = fmt.Fprintln(w, st.Muted(loc.T(i18n.KeyCLIAuditSummaryRawTrunc, i18n.Int("shown", len(entries)), i18n.Int("matched", res.TotalMatched))))
		} else {
			_, _ = fmt.Fprintln(w, st.Muted(loc.T(i18n.KeyCLIAuditSummaryRaw, i18n.Int("shown", len(entries)), i18n.Int("matched", res.TotalMatched))))
		}
	})
}

func renderAuditInspect(rt *clikit.Runtime, opID string, entries []clikit.AuditRecordView, jsonOut bool) int {
	env := auditInspectJSONEnvelope{
		OK:           true,
		OperationID:  opID,
		TotalMatched: len(entries),
		Entries:      entries,
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, env, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		fields := buildAuditInspectFields(loc, st, opID, summarizeAuditInspect(entries))
		maxLabelW := 0
		for _, f := range fields {
			maxLabelW = max(maxLabelW, termkit.StringWidth(f.label))
		}
		for _, f := range fields {
			_, _ = fmt.Fprintf(w, "%s  %s\n", st.Label(termkit.PadRightCols(f.label, maxLabelW)), f.value)
		}
	})
}

type auditInspectField struct {
	label string
	value string
}

func buildAuditInspectFields(loc *i18n.Localizer, st termstyle.Styler, opID string, summary auditInspectSummary) []auditInspectField {
	actionVal := termkit.SanitizeDisplay(opsfmt.FormatAuditAction(summary.finalView.Tool, summary.finalView.Action))
	if capStr := summary.finalView.Capability.String(); capStr != "" && capStr != "invalid" {
		actionVal = loc.T(i18n.KeyCLIAuditInspectCap, i18n.BoundStr("action", actionVal), i18n.BoundStr("capability", termkit.SanitizeDisplay(capStr)))
	}
	decisionVal := loc.T(i18n.KeyCLIAuditInspectRisk,
		i18n.BoundStr("decision", termkit.SanitizeDisplay(summary.finalView.Decision.String())),
		i18n.BoundStr("risk", styleAuditRisk(loc, st, summary.finalView.Risk)),
	)
	timelineVal := termkit.SanitizeDisplay(summary.timeline)
	if dur, ok := summary.duration.Get(); ok {
		timelineVal = loc.T(i18n.KeyCLIAuditInspectDuration,
			i18n.BoundStr("timeline", timelineVal),
			i18n.BoundStr("duration", st.Muted(opsfmt.FormatDuration(dur.Std()))),
		)
	}
	outcomeVal := styleAuditOutcome(loc, st, summary.finalView.Outcome)
	if summary.finalView.ErrorCode != "" {
		outcomeVal = loc.T(i18n.KeyCLIAuditInspectErrCode,
			i18n.BoundStr("outcome", outcomeVal),
			i18n.BoundStr("code", opsfmt.PaintParam(st, termstyle.RoleError, summary.finalView.ErrorCode)),
		)
	}
	fields := []auditInspectField{
		{loc.T(i18n.KeyCLIAuditInspectOpID), opsfmt.PaintParam(st, termstyle.RoleAccent, opID)},
		{loc.T(i18n.KeyCLIAuditInspectTraceID), opsfmt.PaintParam(st, termstyle.RoleMuted, summary.finalView.TraceID.String())},
		{loc.T(i18n.KeyCLIAuditInspectAction), actionVal},
	}
	if pbVal := formatAuditPlaybookView(summary.finalView); pbVal != "" {
		fields = append(fields, auditInspectField{loc.T(i18n.KeyCLIAuditInspectPlaybook), termkit.SanitizeDisplay(pbVal)})
	}
	rawNode := formatAuditNodeView(summary.finalView, false)
	fields = append(fields, auditInspectField{loc.T(i18n.KeyCLIAuditInspectNode), opsfmt.PaintParam(st, termstyle.RoleAccent, rawNode)})
	fields = appendAuditInspectOptionalFields(loc, st, summary.finalView, rawNode, fields)
	fields = append(fields,
		auditInspectField{loc.T(i18n.KeyCLIAuditInspectDecision), decisionVal},
		auditInspectField{loc.T(i18n.KeyCLIAuditInspectTimeline), timelineVal},
		auditInspectField{loc.T(i18n.KeyCLIAuditInspectOutcome), outcomeVal},
	)
	if reason := formatAuditInspectReason(st, summary.finalView); reason != "" {
		fields = append(fields, auditInspectField{loc.T(i18n.KeyCLIAuditInspectReason), reason})
	}
	return fields
}

func appendAuditInspectOptionalFields(loc *i18n.Localizer, st termstyle.Styler, v clikit.AuditRecordView, rawNode string, fields []auditInspectField) []auditInspectField {
	if ep := strings.TrimSpace(v.Endpoint); ep != "" && ep != rawNode {
		fields = append(fields, auditInspectField{loc.T(i18n.KeyCLIAuditInspectEndpoint), termkit.SanitizeDisplay(ep)})
	}
	if sumVal := strings.TrimSpace(v.Summary); sumVal != "" {
		fields = append(fields, auditInspectField{loc.T(i18n.KeyCLIAuditInspectSummary), termkit.SanitizeDisplay(sumVal)})
	}
	if cmdVal := strings.TrimSpace(v.Command); cmdVal != "" {
		fields = append(fields, auditInspectField{loc.T(i18n.KeyCLIAuditInspectCommand), termkit.SanitizeDisplay(cmdVal)})
	}
	if digVal := strings.TrimSpace(v.CommandDigest); digVal != "" {
		fields = append(fields, auditInspectField{loc.T(i18n.KeyCLIAuditInspectCommandDigest), opsfmt.PaintParam(st, termstyle.RoleMuted, digVal)})
	}
	if pathVal := opsfmt.FormatAuditPaths(v.CanonicalPaths, v.RecursivePaths); pathVal != "" {
		fields = append(fields, auditInspectField{loc.T(i18n.KeyCLIAuditInspectPaths), termkit.SanitizeDisplay(pathVal)})
	}
	if paramVal := opsfmt.FormatAuditParams(v.Parameters); paramVal != "" {
		fields = append(fields, auditInspectField{loc.T(i18n.KeyCLIAuditInspectParams), termkit.SanitizeDisplay(paramVal)})
	}
	return fields
}

func formatAuditInspectReason(st termstyle.Styler, v clikit.AuditRecordView) string {
	reason := opsfmt.StripInternalPrefixes(v.Reason)
	if reason == "" {
		return ""
	}
	if v.ErrorCode != "" || opsfmt.AuditOutcomeRole(v.Outcome) == termstyle.RoleError {
		return opsfmt.PaintParam(st, termstyle.RoleError, reason)
	}
	return termkit.SanitizeDisplay(reason)
}

func styleAuditOutcome(loc *i18n.Localizer, st termstyle.Styler, raw string) string {
	return opsfmt.PaintParam(st, opsfmt.AuditOutcomeRole(raw), opsfmt.LocalizedAuditOutcome(loc, raw))
}

func styleAuditRisk(loc *i18n.Localizer, st termstyle.Styler, r security.RiskLevel) string {
	return st.Paint(opsfmt.AuditRiskRole(r), opsfmt.LocalizedAuditRisk(loc, r))
}

type auditInspectSummary struct {
	finalView clikit.AuditRecordView
	timeline  string
	duration  algebraic.Option[algebraic.Duration]
}

func summarizeAuditInspect(entries []clikit.AuditRecordView) auditInspectSummary {
	finalView := entries[len(entries)-1]
	var authAt, finalAt time.Time
	var timelineParts []string
	for _, e := range entries {
		phase := strings.ToLower(strings.TrimSpace(e.Phase))
		ts := opsfmt.FormatAuditLocalTime(e.Timestamp)
		if len(timelineParts) > 0 && !e.Timestamp.IsZero() {
			ts = e.Timestamp.Local().Format("15:04:05")
		}
		timelineParts = append(timelineParts, fmt.Sprintf("%s (%s)", ts, phase))
		switch phase {
		case "authorized":
			if authAt.IsZero() {
				authAt = e.Timestamp
			}
		case "finalized", "denied":
			finalAt = e.Timestamp
			prevCmd, prevSum := finalView.Command, finalView.Summary
			finalView = e
			preserveAuditDetail(&finalView, prevCmd, prevSum)
		}
	}
	dur := finalView.Duration
	if !dur.IsSome() && !authAt.IsZero() && !finalAt.IsZero() && !finalAt.Before(authAt) {
		dur = algebraic.Some(algebraic.FromStdDuration(finalAt.Sub(authAt)))
	}
	return auditInspectSummary{
		finalView: finalView,
		timeline:  strings.Join(timelineParts, " -> "),
		duration:  dur,
	}
}

func failAuditAmbiguous(rt *clikit.Runtime, prefix string, matchedIDs []string, grouped map[string][]clikit.AuditRecordView, jsonOut bool) int {
	err := i18n.E(i18n.KeyCLIAuditOpAmbiguous, i18n.BoundStr("value", prefix), i18n.Int("count", len(matchedIDs)))
	if jsonOut {
		return rt.Fail(clikit.ExitGeneral, true, err)
	}
	loc := rt.Loc()
	rt.WriteErr(loc.RenderError(err))
	rt.WriteErr(loc.T(i18n.KeyCLIAuditCandidatesHeader))
	for i, id := range matchedIDs {
		if i >= maxAuditAmbiguousDisplay {
			break
		}
		recs := grouped[id]
		last := recs[len(recs)-1]
		rt.WriteErr(fmt.Sprintf("  %s  %s  %s  %s",
			termkit.SanitizeDisplay(id),
			opsfmt.FormatAuditLocalTime(last.Timestamp),
			termkit.SanitizeDisplay(formatAuditActionView(last)),
			termkit.SanitizeDisplay(formatAuditNodeView(last, true)),
		))
	}
	return clikit.ExitGeneral
}

func formatAuditActionView(e clikit.AuditRecordView) string {
	base := opsfmt.FormatAuditAction(e.Tool, e.Action)
	if pbID := strings.TrimSpace(e.PlaybookID); pbID != "" {
		return base + "(" + pbID + ")"
	}
	return base
}

func formatAuditPlaybookView(e clikit.AuditRecordView) string {
	pbID := strings.TrimSpace(e.PlaybookID)
	pbDig := strings.TrimSpace(e.PlaybookDigest)
	switch {
	case pbID != "" && pbDig != "":
		return pbID + " (" + pbDig + ")"
	case pbID != "":
		return pbID
	default:
		return pbDig
	}
}

func formatAuditNodeView(e clikit.AuditRecordView, compact bool) string {
	if n := strings.TrimSpace(e.NodeID); n != "" {
		return n
	}
	if len(e.NodeIDs) == 0 {
		return "-"
	}
	if !compact || len(e.NodeIDs) <= 3 {
		return strings.Join(e.NodeIDs, ",")
	}
	return fmt.Sprintf("%s,%s,+%d", e.NodeIDs[0], e.NodeIDs[1], len(e.NodeIDs)-2)
}
