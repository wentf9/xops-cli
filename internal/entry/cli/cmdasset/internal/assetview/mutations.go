package assetview

import (
	"fmt"
	"io"
	"strings"
	"time"

	domdns "github.com/wentf9/xops-cli/core/domain/dns"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type MutationView struct {
	OK              bool                      `json:"ok"`
	Action          string                    `json:"action"`
	Revision        engine.Revision           `json:"revision"`
	Durability      engine.DurabilityOutcome  `json:"durability"`
	DeletedSecrets  []secret.Ref              `json:"deleted_secrets,omitzero"`
	RetainedSecrets []engine.RetainedSecret   `json:"retained_secrets,omitzero"`
	RenamedNodes    []engine.NodeRenameRecord `json:"renamed_nodes,omitzero"`
	Warnings        []engine.MutationWarning  `json:"warnings,omitzero"`
}

func RenderMutationResult(rt *clikit.Runtime, action, subjectID string, res engine.MutationResult, jsonOut bool) int {
	renamed := res.RenamedNodes()
	warnings := res.Warnings()
	v := MutationView{
		OK:              true,
		Action:          action,
		Revision:        res.Revision(),
		Durability:      res.Durability(),
		DeletedSecrets:  res.DeletedSecrets(),
		RetainedSecrets: res.RetainedSecrets(),
		RenamedNodes:    renamed,
		Warnings:        warnings,
	}
	loc := rt.Loc()
	shortRev := termkit.ShortRevision(res.Revision().String())
	if shortRev == "" {
		shortRev = "-"
	}
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		writeMutationHeadline(loc, st, w, action, subjectID, shortRev)
		WriteDurabilityWarningIfUncertain(loc, st, w, res.Durability())
		writeMutationFollowups(loc, st, w, renamed, warnings)
	})
}

func writeMutationHeadline(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, action, subjectID, shortRev string) {
	if msgKey, ok := mutationActionMessageKey(action); ok && strings.TrimSpace(subjectID) != "" {
		line := loc.T(msgKey, i18n.BoundStr("id", subjectID), i18n.BoundStr("rev", shortRev))
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, line))
		return
	}
	line := loc.T(
		i18n.KeyCLIHostsMutationOK,
		i18n.Str("action", action),
		i18n.BoundStr("revision", shortRev),
		i18n.Str("durability", "committed"),
	)
	_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, line))
}

func mutationActionMessageKey(action string) (domi18n.MessageID, bool) {
	switch action {
	case "create_host":
		return i18n.KeyCLIHostsMutHostCreated, true
	case "update_host":
		return i18n.KeyCLIHostsMutHostUpdated, true
	case "delete_host":
		return i18n.KeyCLIHostsMutHostDeleted, true
	case "create_identity":
		return i18n.KeyCLIHostsMutIdentCreated, true
	case "update_identity":
		return i18n.KeyCLIHostsMutIdentUpdated, true
	case "delete_identity":
		return i18n.KeyCLIHostsMutIdentDeleted, true
	case "create_node", "upsert_managed_node_bundle_create":
		return i18n.KeyCLIHostsMutNodeCreated, true
	case "update_node", "upsert_managed_node_bundle_update", "upsert_managed_node_bundle":
		return i18n.KeyCLIHostsMutNodeUpdated, true
	case "delete_node":
		return i18n.KeyCLIHostsMutNodeDeleted, true
	default:
		var zero domi18n.MessageID
		return zero, false
	}
}

func WriteDurabilityWarningIfUncertain(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, dur engine.DurabilityOutcome) {
	if !dur.IsValid() || dur.Durable() {
		return
	}
	msg := loc.T(i18n.KeyCLIHostsMutDurabilityWarn, i18n.Str("status", dur.Status().String()))
	_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, msg))
}

func writeMutationFollowups(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, renamed []engine.NodeRenameRecord, warnings []engine.MutationWarning) {
	for _, rec := range renamed {
		syncLine := loc.T(
			i18n.KeyCLIHostsSyncRenameLine,
			i18n.BoundStr("old", rec.OldID.String()),
			i18n.BoundStr("new", rec.NewID.String()),
			i18n.Int("jumps", len(rec.RewrittenJumpNodes)),
			i18n.Int("parents", len(rec.RewrittenParentNodes)),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleChanged, syncLine))
		for range rec.PolicyDriftWarnings {
			driftLine := loc.T(i18n.KeyCLIHostsPolicyDriftWarn,
				i18n.BoundStr("old", rec.OldID.String()),
				i18n.BoundStr("new", rec.NewID.String()))
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, driftLine))
		}
	}
	for _, warn := range warnings {
		sug := warn.SuggestedID
		if sug == "" {
			sug = "new-node-id"
		}
		staleLine := loc.T(
			i18n.KeyCLIHostsStaleIDWarn,
			i18n.BoundStr("node", warn.Subject),
			i18n.BoundStr("endpoint", warn.Endpoint),
			i18n.BoundStr("suggested", sug),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, staleLine))
	}
}

func RenderRenameNodeResult(rt *clikit.Runtime, res engine.RenameNodeResult, jsonOut bool) int {
	type view struct {
		OK                   bool                     `json:"ok"`
		Action               string                   `json:"action"`
		OldID                inventory.NodeID         `json:"old_id"`
		NewID                inventory.NodeID         `json:"new_id"`
		KeptOldAlias         bool                     `json:"kept_old_alias,omitzero"`
		RewrittenJumpNodes   []inventory.NodeID       `json:"rewritten_jump_nodes,omitzero"`
		RewrittenParentNodes []inventory.NodeID       `json:"rewritten_parent_nodes,omitzero"`
		PolicyDriftWarnings  []domi18n.Message        `json:"policy_drift_warnings,omitzero"`
		Revision             engine.Revision          `json:"revision"`
		Durability           engine.DurabilityOutcome `json:"durability"`
	}
	v := view{
		OK:                   true,
		Action:               "rename_node",
		OldID:                res.OldID(),
		NewID:                res.NewID(),
		KeptOldAlias:         res.KeptOldAlias(),
		RewrittenJumpNodes:   res.RewrittenJumpNodes(),
		RewrittenParentNodes: res.RewrittenParentNodes(),
		PolicyDriftWarnings:  res.PolicyDriftWarnings(),
		Revision:             res.Mutation().Revision(),
		Durability:           res.Mutation().Durability(),
	}
	loc := rt.Loc()
	return rt.WriteResult(jsonOut, v, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			i18n.KeyCLIHostsRenameOKClean,
			i18n.BoundStr("old", v.OldID.String()),
			i18n.BoundStr("new", v.NewID.String()),
			i18n.BoundStr("rev", termkit.ShortRevision(v.Revision.String())),
			i18n.Int("jumps", len(v.RewrittenJumpNodes)),
			i18n.Int("parents", len(v.RewrittenParentNodes)),
		)
		if v.KeptOldAlias {
			line += loc.T(i18n.KeyCLIHostsRenameKeptAliasNote)
		}
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleSuccess, line))
		WriteDurabilityWarningIfUncertain(loc, st, w, v.Durability)
		for range v.PolicyDriftWarnings {
			driftLine := loc.T(i18n.KeyCLIHostsPolicyDriftWarn,
				i18n.BoundStr("old", v.OldID.String()),
				i18n.BoundStr("new", v.NewID.String()))
			_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleWarn, driftLine))
		}
	})
}

func FormatLocalizedTraceLine(loc *i18n.Localizer, tr domdns.ResolutionTrace) string {
	if !tr.IsValid() {
		return ""
	}
	v := tr.ToView()
	if len(v.Steps) == 0 && v.ProbeError == "" {
		return ""
	}
	eff := clikit.EnsureLocalizer(loc)
	parts := make([]string, 0, len(v.Steps)+1)
	for _, st := range v.Steps {
		parts = append(parts, formatTraceStepSummary(st))
	}
	if v.ProbeError != "" {
		parts = append(parts, eff.T(i18n.KeyCLIHostsResolveProbeErr, i18n.BoundStr("err", v.ProbeError)))
	}
	return eff.T(i18n.KeyCLIHostsResolveTrace, i18n.BoundStr("trace", strings.Join(parts, " -> ")))
}

func formatTraceStepSummary(st domdns.TraceStepView) string {
	seg := st.Tier + ":" + st.MatchKind
	if st.Resolved != "" {
		seg += "(" + st.Resolved + ")"
	}
	if st.Server != "" {
		seg += "@" + st.Server
	}
	if len(st.Addrs) > 0 {
		seg += "[" + strings.Join(st.Addrs, ",") + "]"
	}
	return seg
}

type ProbeItemRow struct {
	Target          string
	DisplayTarget   string
	OK              bool
	Dialect         string
	Interpreter     string
	OSFamily        string
	PrivilegeMethod string
	Saved           bool
	Duration        time.Duration
	ErrorText       string
	CauseErr        error
}

func (r ProbeItemRow) DisplayLabel() string {
	if s := strings.TrimSpace(r.DisplayTarget); s != "" {
		return s
	}
	return r.Target
}

func RenderProbeHuman(
	rt *clikit.Runtime,
	w io.Writer,
	rows []ProbeItemRow,
	succeeded, failed, saved int,
	totalDur time.Duration,
	showPriv, showSaved bool,
) {
	loc := rt.Loc()
	st := rt.StdoutStyle(false)
	if len(rows) == 1 {
		writeSingleProbeRow(loc, st, w, rows[0])
		return
	}
	writeMultiProbeTable(loc, st, w, rows, showPriv, showSaved)
	writeMultiProbeFailures(loc, st, w, rows)
	_, _ = fmt.Fprintln(w)
	durStr := st.Muted(termkit.FormatDuration(totalDur))
	if saved > 0 {
		_, _ = fmt.Fprintln(w, loc.T(
			i18n.KeyCLIHostsProbeBatchDoneSaved,
			i18n.Int("succeeded", succeeded),
			i18n.Int("failed", failed),
			i18n.Int("saved", saved),
			i18n.BoundStr("duration", durStr),
		))
		return
	}
	_, _ = fmt.Fprintln(w, loc.T(
		i18n.KeyCLIHostsProbeBatchDone,
		i18n.Int("succeeded", succeeded),
		i18n.Int("failed", failed),
		i18n.BoundStr("duration", durStr),
	))
}

func writeSingleProbeRow(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, item ProbeItemRow) {
	label := termkit.SanitizeDisplay(item.DisplayLabel())
	if !item.OK {
		errText := resolveProbeErrText(loc, item)
		failLine := loc.T(
			i18n.KeyCLIHostsProbeFail,
			i18n.BoundStr("target", label),
			i18n.BoundStr("err", security.SanitizePromptText(errText)),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleError, failLine))
		return
	}
	osFam := termkit.SanitizeDisplay(fallbackStr(item.OSFamily, "-"))
	dialect := termkit.SanitizeDisplay(item.Dialect)
	interp := termkit.SanitizeDisplay(item.Interpreter)
	status := st.Success(loc.T(i18n.KeyCLIHostsProbeStatusOK))
	var line string
	if item.PrivilegeMethod != "" {
		line = loc.T(
			i18n.KeyCLIHostsProbeSingleOKPriv,
			i18n.BoundStr("status", status),
			i18n.BoundStr("target", label),
			i18n.BoundStr("os", osFam),
			i18n.BoundStr("dialect", dialect),
			i18n.BoundStr("interpreter", interp),
			i18n.BoundStr("privilege", termkit.SanitizeDisplay(item.PrivilegeMethod)),
		)
	} else {
		line = loc.T(
			i18n.KeyCLIHostsProbeSingleOK,
			i18n.BoundStr("status", status),
			i18n.BoundStr("target", label),
			i18n.BoundStr("os", osFam),
			i18n.BoundStr("dialect", dialect),
			i18n.BoundStr("interpreter", interp),
		)
	}
	if item.Saved {
		line += st.Muted(loc.T(i18n.KeyCLIHostsProbeSavedNote))
	}
	_, _ = fmt.Fprintln(w, line)
}

func writeMultiProbeTable(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, rows []ProbeItemRow, showPriv, showSaved bool) {
	headers := []string{
		loc.T(i18n.KeyCLIHostsColTarget),
		loc.T(i18n.KeyCLIHostsColStatus),
		loc.T(i18n.KeyCLIHostsColOS),
		loc.T(i18n.KeyCLIHostsColDialect),
		loc.T(i18n.KeyCLIHostsColInterpreter),
	}
	if showPriv {
		headers = append(headers, loc.T(i18n.KeyCLIHostsColPrivilege))
	}
	if showSaved {
		headers = append(headers, loc.T(i18n.KeyCLIHostsColSaved))
	}
	headers = append(headers, loc.T(i18n.KeyCLIHostsColDuration))

	tbl := termkit.NewTable(headers...).SetStyle(st)
	for _, r := range rows {
		label := termkit.SanitizeDisplay(r.DisplayLabel())
		durStr := st.Muted(termkit.FormatDuration(r.Duration))
		var statusCell, osCell, dialectCell, interpCell, privCell, savedCell string
		if r.OK {
			statusCell = st.Success(loc.T(i18n.KeyCLIHostsProbeStatusOK))
			osCell = termkit.SanitizeDisplay(fallbackStr(r.OSFamily, "-"))
			dialectCell = termkit.SanitizeDisplay(fallbackStr(r.Dialect, "-"))
			interpCell = termkit.SanitizeDisplay(fallbackStr(r.Interpreter, "-"))
			privCell = termkit.SanitizeDisplay(fallbackStr(r.PrivilegeMethod, "-"))
			if r.Saved {
				savedCell = loc.T(i18n.KeyCLIHostsValYes)
			} else {
				savedCell = "-"
			}
		} else {
			statusCell = st.Error(loc.T(i18n.KeyCLIHostsProbeStatusFail))
			osCell, dialectCell, interpCell, privCell, savedCell = "-", "-", "-", "-", "-"
		}
		cols := []string{label, statusCell, osCell, dialectCell, interpCell}
		if showPriv {
			cols = append(cols, privCell)
		}
		if showSaved {
			cols = append(cols, savedCell)
		}
		cols = append(cols, durStr)
		tbl.AddRow(cols...)
	}
	tbl.RenderTo(w)
}

func writeMultiProbeFailures(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, rows []ProbeItemRow) {
	printed := false
	for _, r := range rows {
		if r.OK {
			continue
		}
		if !printed {
			_, _ = fmt.Fprintln(w)
			printed = true
		}
		errText := resolveProbeErrText(loc, r)
		failLine := loc.T(
			i18n.KeyCLIHostsProbeFail,
			i18n.BoundStr("target", termkit.SanitizeDisplay(r.DisplayLabel())),
			i18n.BoundStr("err", security.SanitizePromptText(errText)),
		)
		_, _ = fmt.Fprintln(w, st.PaintUntrusted(termstyle.RoleError, failLine))
	}
}

func resolveProbeErrText(loc *i18n.Localizer, item ProbeItemRow) string {
	if item.CauseErr != nil {
		return loc.RenderError(item.CauseErr)
	}
	return item.ErrorText
}
