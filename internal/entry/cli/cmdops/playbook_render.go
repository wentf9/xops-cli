package cmdops

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops/internal/opsfmt"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type playbookRunJSONEnvelope struct {
	OK          bool                     `json:"ok"`
	OperationID security.OperationID     `json:"operation_id,omitzero"`
	TraceID     security.TraceID         `json:"trace_id,omitzero"`
	Error       string                   `json:"error,omitzero"`
	ErrorCode   string                   `json:"error_code,omitzero"`
	Result      engine.PlaybookRunResult `json:"result"`
}

func renderPlaybookRunResult(
	rt *clikit.Runtime,
	pb playbook.Playbook,
	parsed playbookArgs,
	aliases map[inventory.NodeID]string,
	res engine.PlaybookRunResult,
	runErr error,
	jsonOut bool,
	trace clikit.OperationTrace,
) int {
	if !res.IsValid() {
		return renderInvalidPlaybookResult(rt, pb, parsed, runErr, jsonOut, trace)
	}
	rep := res.Report()
	code := playbookRunExitCode(res, rep, runErr)
	if jsonOut {
		return renderPlaybookRunJSON(rt, res, runErr, code, trace)
	}
	renderPlaybookTree(rt, pb, parsed, aliases, rep, res.Duration().Std(), res.HasUnknownOutcome(), runErr)
	return code
}

func renderInvalidPlaybookResult(rt *clikit.Runtime, pb playbook.Playbook, parsed playbookArgs, runErr error, jsonOut bool, trace clikit.OperationTrace) int {
	exitCode := clikit.ExitGeneral
	if errors.Is(runErr, engine.ErrInvalidRequest) {
		exitCode = clikit.ExitUsage
	}
	if jsonOut {
		return rt.FailWithTrace(exitCode, true, trace, runErr)
	}
	if runErr != nil {
		loc := rt.Loc()
		rt.WriteErr(opsfmt.StripInternalPrefixes(loc.RenderError(runErr)))
		rt.WriteErrorHints(runErr)
		if shouldSuggestLocalRoot(pb, parsed, runErr, "") {
			rt.WriteWarn(loc.T(i18n.KeyCLIPlaybookHintLocalRoot))
		}
	}
	return exitCode
}

func playbookRunExitCode(res engine.PlaybookRunResult, rep playbook.PlaybookReport, runErr error) int {
	if runErr != nil || res.Aborted() || res.HasUnknownOutcome() ||
		rep.Status() == playbook.NodeStatusFailed || rep.Status() == playbook.NodeStatusAborted || rep.Status() == playbook.NodeStatusOutcomeUnknown {
		return clikit.ExitGeneral
	}
	return clikit.ExitOK
}

func renderPlaybookRunJSON(rt *clikit.Runtime, res engine.PlaybookRunResult, runErr error, code int, trace clikit.OperationTrace) int {
	loc := rt.Loc()
	env := playbookRunJSONEnvelope{OK: code == clikit.ExitOK, Result: res}
	if trace.IsValid() {
		env.OperationID = trace.OperationID
		env.TraceID = trace.TraceID
	}
	if runErr != nil {
		env.Error = opsfmt.StripInternalPrefixes(loc.RenderError(runErr))
		env.ErrorCode = clikit.ClassifyErrorCode(runErr)
	}
	if err := clikit.WriteJSON(rt.Stdout, env); err != nil {
		rt.WriteErr(loc.T(i18n.KeyCLIMarshalJSONFailed, i18n.BoundStr("err", loc.RenderError(err))))
		return clikit.ExitGeneral
	}
	return code
}

func renderPlaybookTree(
	rt *clikit.Runtime,
	pb playbook.Playbook,
	parsed playbookArgs,
	aliases map[inventory.NodeID]string,
	rep playbook.PlaybookReport,
	totalDur time.Duration,
	hasUnknown bool,
	runErr error,
) {
	loc := rt.Loc()
	st := rt.StdoutStyle(false)
	_, _ = fmt.Fprintln(rt.Stdout, loc.T(i18n.KeyCLIPlaybookRunHeader,
		i18n.BoundStr("id", opsfmt.PaintParam(st, termstyle.RoleHeading, rep.PlaybookID().String())),
		i18n.BoundStr("status", opsfmt.StyledPlaybookNodeStatus(loc, st, rep.Status())),
		i18n.BoundStr("duration", st.Muted(opsfmt.FormatDuration(totalDur))),
	))
	var hints playbookStepHints
	nodesOK, nodesFail := 0, 0
	for _, nr := range rep.Nodes() {
		if nr.Status() == playbook.NodeStatusSucceeded || nr.Status() == playbook.NodeStatusChanged {
			nodesOK++
		} else {
			nodesFail++
		}
		_, _ = fmt.Fprintln(rt.Stdout)
		nodeLabel := opsfmt.FormatPlaybookNodeLabel(nr.NodeID(), aliases)
		_, _ = fmt.Fprintln(rt.Stdout, loc.T(i18n.KeyCLIPlaybookNodeHeader,
			i18n.BoundStr("node", opsfmt.PaintParam(st, termstyle.RoleAccent, nodeLabel)),
			i18n.BoundStr("status", opsfmt.StyledPlaybookNodeStatus(loc, st, nr.Status())),
			i18n.BoundStr("duration", st.Muted(opsfmt.FormatDuration(nr.TotalDuration().Std()))),
		))
		nodeHints := renderPlaybookNodeSteps(rt, loc, st, pb, parsed, nr.Steps())
		hints.overwrite = hints.overwrite || nodeHints.overwrite
		hints.localRoot = hints.localRoot || nodeHints.localRoot
		hints.vaultLocked = hints.vaultLocked || nodeHints.vaultLocked
	}
	if stepsDetail := opsfmt.BuildPlaybookCountsSummary(loc, st, rep.StepCounts()); stepsDetail != "" {
		_, _ = fmt.Fprintln(rt.Stdout)
		_, _ = fmt.Fprintln(rt.Stdout, loc.T(i18n.KeyCLIPlaybookRunFooter,
			i18n.Int("nodes_ok", nodesOK),
			i18n.Int("nodes_fail", nodesFail),
			i18n.BoundStr("steps_detail", stepsDetail),
			i18n.BoundStr("duration", st.Muted(opsfmt.FormatDuration(totalDur))),
		))
	}
	renderPlaybookTreeHintsAndErrors(rt, loc, pb, parsed, hints, hasUnknown, runErr)
}

func renderPlaybookTreeHintsAndErrors(
	rt *clikit.Runtime,
	loc *i18n.Localizer,
	pb playbook.Playbook,
	parsed playbookArgs,
	hints playbookStepHints,
	hasUnknown bool,
	runErr error,
) {
	if hints.overwrite {
		rt.WriteWarn(loc.T(i18n.KeyCLIPlaybookHintOverwrite))
	}
	if hints.localRoot || shouldSuggestLocalRoot(pb, parsed, runErr, "") {
		rt.WriteWarn(loc.T(i18n.KeyCLIPlaybookHintLocalRoot))
	}
	if hasUnknown {
		rt.WriteWarn(loc.T(i18n.KeyCLIPlaybookUnknownWarning))
	}
	hintedLocked := false
	if runErr != nil {
		rt.WriteErr(opsfmt.StripInternalPrefixes(loc.RenderError(runErr)))
		rt.WriteErrorHints(runErr)
		hintedLocked = clikit.IsVaultLockedError(runErr)
	}
	if hints.vaultLocked && !hintedLocked {
		rt.WriteErrorHints(engine.ErrVaultLocked)
	}
}

type playbookStepHints struct {
	overwrite   bool
	localRoot   bool
	vaultLocked bool
}

func renderPlaybookNodeSteps(
	rt *clikit.Runtime,
	loc *i18n.Localizer,
	st termstyle.Styler,
	pb playbook.Playbook,
	parsed playbookArgs,
	steps []playbook.StepExecutionRecord,
) playbookStepHints {
	badges, maxBadgeW, maxIDW := computeStepColumnWidths(loc, steps)
	var hints playbookStepHints
	for i, sr := range steps {
		renderPlaybookStepRow(rt, loc, st, sr, badges[i], maxBadgeW, maxIDW)
		stepHints := renderPlaybookStepFailureExtras(rt, st, pb, parsed, sr)
		hints.overwrite = hints.overwrite || stepHints.overwrite
		hints.localRoot = hints.localRoot || stepHints.localRoot
		hints.vaultLocked = hints.vaultLocked || stepHints.vaultLocked
	}
	return hints
}

func computeStepColumnWidths(loc *i18n.Localizer, steps []playbook.StepExecutionRecord) ([]string, int, int) {
	badges := make([]string, len(steps))
	maxBadgeW, maxIDW := 0, 0
	for i, sr := range steps {
		badges[i] = "[" + opsfmt.LocalizedPlaybookStepStatus(loc, sr.Status()) + "]"
		maxBadgeW = max(maxBadgeW, termkit.StringWidth(badges[i]))
		maxIDW = max(maxIDW, termkit.StringWidth(sr.StepID().String()))
	}
	return badges, maxBadgeW, maxIDW
}

func renderPlaybookStepRow(rt *clikit.Runtime, loc *i18n.Localizer, st termstyle.Styler, sr playbook.StepExecutionRecord, badge string, maxBadgeW, maxIDW int) {
	var line strings.Builder
	line.WriteString("    ")
	styledBadge := st.Paint(opsfmt.PlaybookStepStatusRole(sr.Status()), badge)
	line.WriteString(termkit.PadRightVisible(styledBadge, maxBadgeW))
	line.WriteString("  ")
	line.WriteString(termkit.PadRightCols(sr.StepID().String(), maxIDW))
	dur := sr.Duration().Std()
	if dur > 0 || (sr.Status() != playbook.StepStatusSkipped && sr.Status() != playbook.StepStatusAborted) {
		line.WriteString("  ")
		line.WriteString(st.Muted("(" + opsfmt.FormatDuration(dur) + ")"))
	}
	if detail := formatStepDetail(loc, sr); detail != "" {
		line.WriteString("  — ")
		line.WriteString(opsfmt.StylePlaybookStepDetail(st, sr.Status(), detail))
	}
	_, _ = fmt.Fprintln(rt.Stdout, line.String())
}

func renderPlaybookStepFailureExtras(rt *clikit.Runtime, st termstyle.Styler, pb playbook.Playbook, parsed playbookArgs, sr playbook.StepExecutionRecord) playbookStepHints {
	if sr.Status() != playbook.StepStatusFailed && sr.Status() != playbook.StepStatusOutcomeUnknown {
		return playbookStepHints{}
	}
	msgLower := strings.ToLower(sr.Message())
	hints := playbookStepHints{
		overwrite:   strings.Contains(msgLower, "overwrite") || strings.Contains(msgLower, "already exists") || strings.Contains(msgLower, "no_clobber"),
		localRoot:   shouldSuggestLocalRoot(pb, parsed, nil, sr.Message()),
		vaultLocked: stepOutcomeIsVaultLocked(sr),
	}
	for _, snippetLine := range opsfmt.ConciseStderrLines(sr.StderrPreview()) {
		_, _ = fmt.Fprintf(rt.Stdout, "      %s %s\n", st.Label("stderr:"), st.PaintUntrusted(termstyle.RoleError, snippetLine))
	}
	return hints
}

func stepOutcomeIsVaultLocked(sr playbook.StepExecutionRecord) bool {
	out, ok := sr.Outcome().Get()
	if !ok || out == nil {
		return false
	}
	ns, isNS := out.(*execution.OutcomeNotStarted)
	return isNS && ns.IsValid() && ns.Code() == "vault_locked"
}

func formatStepDetail(loc *i18n.Localizer, sr playbook.StepExecutionRecord) string {
	switch sr.Status() {
	case playbook.StepStatusSucceeded, playbook.StepStatusChanged:
		return ""
	case playbook.StepStatusAborted:
		msg := opsfmt.StripInternalPrefixes(sr.Message())
		lower := strings.ToLower(msg)
		if strings.Contains(lower, "fail_fast") {
			return loc.T(i18n.KeyCLIPlaybookAbortFailFast)
		}
		if strings.Contains(lower, "aborted by policy") || strings.Contains(lower, "playbook aborted") {
			return loc.T(i18n.KeyCLIPlaybookAbortPolicy)
		}
		return msg
	case playbook.StepStatusSkipped:
		return opsfmt.StripInternalPrefixes(sr.Message())
	default:
		var parts []string
		exitLabel := formatStepOutcomeExit(loc, sr)
		if exitLabel != "" {
			parts = append(parts, exitLabel)
		}
		msg := opsfmt.StripInternalPrefixes(sr.Message())
		if msg == "" {
			msg = fallbackOutcomeReason(sr)
		}
		if msg != "" && (exitLabel == "" || !strings.EqualFold(msg, "non-zero exit status")) && !strings.EqualFold(msg, exitLabel) {
			parts = append(parts, msg)
		}
		return strings.Join(parts, "; ")
	}
}

func fallbackOutcomeReason(sr playbook.StepExecutionRecord) string {
	out, ok := sr.Outcome().Get()
	if !ok || out == nil {
		return ""
	}
	switch v := out.(type) {
	case *execution.OutcomeNotStarted:
		return opsfmt.StripInternalPrefixes(v.Reason())
	case *execution.OutcomeUnknown:
		return opsfmt.StripInternalPrefixes(v.Reason())
	case *execution.OutcomeCompleted:
		return ""
	default:
		return ""
	}
}

func formatStepOutcomeExit(loc *i18n.Localizer, sr playbook.StepExecutionRecord) string {
	out, ok := sr.Outcome().Get()
	if !ok || out == nil {
		return ""
	}
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok || !comp.IsValid() || comp.Succeeded() {
		return ""
	}
	switch st := comp.Status().(type) {
	case *execution.ExitCode:
		if code, valid := st.Code(); valid {
			return loc.T(i18n.KeyCLIPlaybookStepExitCode, i18n.Int("code", int(code)))
		}
	case *execution.ExitSignal:
		if sig := st.Signal(); sig != "" {
			return loc.T(i18n.KeyCLIPlaybookStepSignal, i18n.BoundStr("signal", sig))
		}
	case *execution.ExitUnknown:
		return ""
	default:
		return ""
	}
	return ""
}

func playbookUsesLocalSource(pb playbook.Playbook) bool {
	for _, st := range pb.StepSlice() {
		if actionUsesLocalSource(st.Action()) {
			return true
		}
	}
	return false
}

func actionUsesLocalSource(act playbook.StepAction) bool {
	if act == nil {
		return false
	}
	switch a := act.(type) {
	case *playbook.StepCopy, *playbook.StepTemplate, *playbook.StepScript:
		return true
	case *playbook.StepEnsure:
		return actionUsesLocalSource(a.Check()) || actionUsesLocalSource(a.Action())
	case *playbook.StepShell:
		return false
	default:
		return false
	}
}

func shouldSuggestLocalRoot(pb playbook.Playbook, parsed playbookArgs, err error, stepMsg string) bool {
	if parsed.scopedRoot.IsSome() || !playbookUsesLocalSource(pb) {
		return false
	}
	if err != nil {
		if errors.Is(err, engine.ErrNotFound) {
			return true
		}
		lower := strings.ToLower(err.Error())
		if strings.Contains(lower, "no such file") || strings.Contains(lower, "not found") || strings.Contains(lower, "does not exist") {
			return true
		}
	}
	if stepMsg != "" {
		lower := strings.ToLower(stepMsg)
		if strings.Contains(lower, "no such file") || strings.Contains(lower, "not found") || strings.Contains(lower, "does not exist") {
			return true
		}
	}
	return false
}
