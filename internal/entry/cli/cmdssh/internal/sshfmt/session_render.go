package sshfmt

import (
	"fmt"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type activeTunnelSummary struct {
	OK         bool                `json:"ok"`
	Target     string              `json:"target"`
	MasterSock string              `json:"master_socket,omitzero"`
	Forwards   []forwardRecordView `json:"forwards,omitzero"`
}

type forwardRecordView struct {
	Direction  engine.ForwardDirection `json:"direction"`
	BindAddr   string                  `json:"bind_addr"`
	TargetAddr string                  `json:"target_addr,omitzero"`
}

type muxResponseView struct {
	OK        bool   `json:"ok"`
	Action    string `json:"action"`
	Alive     bool   `json:"alive"`
	MasterPID uint32 `json:"master_pid,omitzero"`
	Detail    string `json:"detail,omitzero"`
}

func styleUntrustedParam(st termstyle.Styler, role termstyle.Role, raw string) string {
	clean := security.StripTerminalEscapes(raw, security.TerminalStripOptions{})
	if st.Enabled() && len(clean) > domi18n.MaxParamStringBytes-32 {
		clean = domi18n.BoundDisplayText(clean, domi18n.MaxParamStringBytes-32)
	}
	return st.Paint(role, clean)
}

func renderStyledPrefixTemplate(loc *i18n.Localizer, st termstyle.Styler, id domi18n.MessageID, firstKey, firstStyled string, prefixRole termstyle.Role, extraParams ...domi18n.Param) string {
	const marker = "\x00"
	params := append([]domi18n.Param{i18n.Str(firstKey, marker)}, extraParams...)
	tmpl := loc.T(id, params...)
	before, after, found := strings.Cut(tmpl, marker)
	if !found {
		return tmpl
	}
	label := strings.TrimRight(before, " ")
	return st.Paint(prefixRole, label) + before[len(label):] + firstStyled + after
}

func formatForwardListeningLine(loc *i18n.Localizer, st termstyle.Styler, dir engine.ForwardDirection, bindAddr, targetAddr string) string {
	dirText := st.Success(dir.String())
	bindText := styleUntrustedParam(st, termstyle.RoleAccent, bindAddr)
	if strings.TrimSpace(targetAddr) == "" {
		return loc.T(i18n.KeyCLISSHForwardListeningDyn, i18n.Str("direction", dirText), i18n.BoundStr("bind", bindText))
	}
	targetText := styleUntrustedParam(st, termstyle.RoleAccent, targetAddr)
	return loc.T(i18n.KeyCLISSHForwardListening, i18n.Str("direction", dirText), i18n.BoundStr("bind", bindText), i18n.BoundStr("target", targetText))
}

func AnnounceActiveSession(rt *clikit.Runtime, jsonOut bool, target string, infos []engine.ForwardInfo, master *engine.ControlMasterInfo) {
	summary := activeTunnelSummary{OK: true, Target: target}
	if master != nil && master.IsValid() {
		summary.MasterSock = master.SocketPath().String()
	}
	for _, info := range infos {
		if !info.IsValid() {
			continue
		}
		summary.Forwards = append(summary.Forwards, forwardRecordView{
			Direction:  info.Spec().Direction(),
			BindAddr:   info.BoundAddr(),
			TargetAddr: info.Spec().TargetAddr(),
		})
	}
	writeActiveSessionSummary(rt, jsonOut, summary)
}

func writeActiveSessionSummary(rt *clikit.Runtime, jsonOut bool, summary activeTunnelSummary) {
	loc := rt.Loc()
	_ = rt.WriteResult(jsonOut, summary, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		if summary.MasterSock != "" {
			sock := styleUntrustedParam(st, termstyle.RoleAccent, summary.MasterSock)
			if st.Enabled() {
				_, _ = fmt.Fprintln(w, renderStyledPrefixTemplate(loc, st, i18n.KeyCLISSHMasterActive, "socket", sock, termstyle.RoleSuccess))
			} else {
				_, _ = fmt.Fprintln(w, loc.T(i18n.KeyCLISSHMasterActive, i18n.BoundStr("socket", sock)))
			}
		}
		for _, f := range summary.Forwards {
			_, _ = fmt.Fprintln(w, formatForwardListeningLine(loc, st, f.Direction, f.BindAddr, f.TargetAddr))
		}
	})
}

func ReportPolicyForwardFailures(rt *clikit.Runtime, failures []engine.ForwardActivationFailure) {
	if len(failures) == 0 {
		return
	}
	loc := rt.Loc()
	for _, f := range failures {
		if !f.IsValid() {
			continue
		}
		rt.WriteWarn(loc.T(
			i18n.KeyCLISSHForwardFailed,
			i18n.Str("direction", f.Spec().Direction().String()),
			i18n.BoundStr("bind", f.Spec().BindAddr()),
			i18n.BoundStr("err", loc.RenderError(f.Err())),
		))
	}
}

func trimRedundantMuxDetail(action engine.MuxControlAction, alive bool, raw string) string {
	detail := strings.TrimSpace(raw)
	if detail == "" {
		return ""
	}
	if strings.EqualFold(detail, action.String()) || strings.EqualFold(detail, "ok") {
		return ""
	}
	if alive {
		if strings.EqualFold(detail, "alive") || strings.EqualFold(detail, "running") {
			return ""
		}
		return detail
	}
	if action == engine.MuxActionCheck {
		if strings.EqualFold(detail, "not running") || strings.EqualFold(detail, "master not running") {
			return ""
		}
	}
	return detail
}

// RenderMuxResponse 保持 OpenSSH `-O` 规范纯英文零 ANSI 回执契约（区别于人类双语视图 RenderMuxResponseHuman）。
func RenderMuxResponse(rt *clikit.Runtime, jsonOut bool, action engine.MuxControlAction, resp engine.MuxControlResponse) int {
	return renderMuxResponse(rt, jsonOut, action, resp, false)
}

func RenderMuxResponseHuman(rt *clikit.Runtime, jsonOut bool, action engine.MuxControlAction, resp engine.MuxControlResponse) int {
	return renderMuxResponse(rt, jsonOut, action, resp, true)
}

func renderMuxResponse(rt *clikit.Runtime, jsonOut bool, action engine.MuxControlAction, resp engine.MuxControlResponse, human bool) int {
	ok := action != engine.MuxActionCheck || resp.Alive()
	code := clikit.ExitOK
	if !ok {
		code = clikit.ExitSSHError
	}
	view := muxResponseView{
		OK:        ok,
		Action:    action.String(),
		Alive:     resp.Alive(),
		MasterPID: resp.MasterPID(),
		Detail:    resp.Detail(),
	}
	detail := trimRedundantMuxDetail(action, resp.Alive(), resp.Detail())
	loc := rt.Loc()
	if rt.WriteResult(jsonOut, view, func(w io.Writer) {
		if human {
			writeMuxResponseHuman(w, loc, rt.StdoutStyle(false), action, resp, detail)
			return
		}
		writeMuxResponseOpenSSH(w, action, resp, detail)
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func writeMuxResponseOpenSSH(w io.Writer, action engine.MuxControlAction, resp engine.MuxControlResponse, detail string) {
	if resp.Alive() {
		if detail != "" {
			_, _ = fmt.Fprintf(w, "mux %s: master running (pid=%d) %s\n", action, resp.MasterPID(), detail)
			return
		}
		_, _ = fmt.Fprintf(w, "mux %s: master running (pid=%d)\n", action, resp.MasterPID())
		return
	}
	if action == engine.MuxActionCheck {
		if detail != "" {
			_, _ = fmt.Fprintf(w, "mux %s: master not running (%s)\n", action, detail)
			return
		}
		_, _ = fmt.Fprintf(w, "mux %s: master not running\n", action)
		return
	}
	if detail != "" {
		_, _ = fmt.Fprintf(w, "mux %s: ok %s\n", action, detail)
		return
	}
	_, _ = fmt.Fprintf(w, "mux %s: ok\n", action)
}

func writeMuxResponseHuman(w io.Writer, loc *i18n.Localizer, st termstyle.Styler, action engine.MuxControlAction, resp engine.MuxControlResponse, detail string) {
	cleanDetail := security.StripTerminalEscapes(detail, security.TerminalStripOptions{})
	if action == engine.MuxActionCheck {
		if !resp.Alive() {
			_, _ = fmt.Fprintln(w, st.Warn(loc.T(i18n.KeyCLIMuxStatusNotRunning)))
			return
		}
		if cleanDetail != "" {
			_, _ = fmt.Fprintln(w, st.Success(loc.T(i18n.KeyCLIMuxStatusRunningDetail, i18n.Int("pid", int(resp.MasterPID())), i18n.BoundStr("detail", cleanDetail))))
			return
		}
		_, _ = fmt.Fprintln(w, st.Success(loc.T(i18n.KeyCLIMuxStatusRunning, i18n.Int("pid", int(resp.MasterPID())))))
		return
	}
	if cleanDetail != "" {
		_, _ = fmt.Fprintln(w, st.Success(loc.T(i18n.KeyCLIMuxStatusOKDetail, i18n.Str("action", action.String()), i18n.BoundStr("detail", cleanDetail))))
		return
	}
	_, _ = fmt.Fprintln(w, st.Success(loc.T(i18n.KeyCLIMuxStatusOK, i18n.Str("action", action.String()))))
}

func FinishExecOutcome(rt *clikit.Runtime, outcome execution.ExecutionOutcome, runErr error, stdoutText, stderrText string, jsonOut bool) int {
	return FinishExecOutcomeWithHints(rt, outcome, runErr, stdoutText, stderrText, jsonOut, "", "", false)
}

func FinishExecOutcomeWithHints(
	rt *clikit.Runtime,
	outcome execution.ExecutionOutcome,
	runErr error,
	stdoutText, stderrText string,
	jsonOut bool,
	target, shellPath string,
	privNonInteractive bool,
) int {
	return FinishExecOutcomeWithHintsAndTrace(rt, outcome, runErr, stdoutText, stderrText, jsonOut, target, shellPath, privNonInteractive, clikit.OperationTrace{})
}

func FinishExecOutcomeWithHintsAndTrace(
	rt *clikit.Runtime,
	outcome execution.ExecutionOutcome,
	runErr error,
	stdoutText, stderrText string,
	jsonOut bool,
	target, shellPath string,
	privNonInteractive bool,
	trace clikit.OperationTrace,
) int {
	loc := rt.Loc()
	if jsonOut {
		view, code, _ := clikit.BuildExecOutcomeViewLocalized(loc, outcome, runErr, stdoutText, stderrText)
		if trace.IsValid() {
			view.OperationID = trace.OperationID
			view.TraceID = trace.TraceID
		}
		if mErr := clikit.WriteJSON(rt.Stdout, view); mErr != nil {
			rt.WriteErr(loc.T(i18n.KeyCLIMarshalJSONFailed, i18n.BoundStr("err", loc.RenderError(mErr))))
			return clikit.ExitGeneral
		}
		return code
	}
	if hint, code, matched := FormatExecHumanHint(loc, target, shellPath, privNonInteractive, outcome, runErr); matched {
		rt.WriteErr(hint)
		return code
	}
	code, diag, _ := clikit.MapOutcomeToExitLocalized(loc, outcome, runErr)
	if diag != "" {
		rt.WriteErr(diag)
	}
	rt.WriteErrorHints(runErr)
	return code
}

func ReportCleanupError(rt *clikit.Runtime, err error, exitCode *int) {
	if err == nil {
		return
	}
	loc := rt.Loc()
	rt.WriteErr(loc.T(i18n.KeyCLICleanupFailed, i18n.BoundStr("err", loc.RenderError(err))))
	if *exitCode == clikit.ExitOK {
		*exitCode = clikit.ExitGeneral
	}
}

func FailAfterAnnounce(rt *clikit.Runtime, jsonOut bool, err error) int {
	if jsonOut {
		rt.WriteErr(rt.Loc().RenderError(err))
		return clikit.ExitSSHError
	}
	if IsUserCanceledError(err) {
		rt.WriteErr(rt.Loc().T(domi18n.KeyCommonCanceled))
		return ExitInterrupted
	}
	return rt.Fail(clikit.ExitSSHError, false, err)
}
