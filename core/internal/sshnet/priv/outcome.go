package priv

import (
	"cmp"
	"context"
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

type driveResult struct {
	sentAttempts int
	waitOut      execution.ExecutionOutcome
	waitErr      error
	runErr       error
}

func buildDriveResult(
	runCtx context.Context,
	sentAttempts int,
	waitOut execution.ExecutionOutcome,
	waitErr, hsErr, nurseryErr error,
) driveResult {
	res := driveResult{
		sentAttempts: sentAttempts,
		waitOut:      waitOut,
		waitErr:      waitErr,
	}
	if hsErr != nil {
		if runCtx.Err() == nil && errors.Is(hsErr, context.Canceled) && nurseryErr != nil {
			res.runErr = nurseryErr
		} else {
			res.runErr = hsErr
		}
		return res
	}
	if nurseryErr != nil {
		res.runErr = nurseryErr
		return res
	}
	if err := runCtx.Err(); err != nil {
		res.runErr = err
	}
	return res
}

func finalizeEscalationResult(
	runCtx context.Context,
	req ports.PrivilegeRequest,
	state *sharedHandshakeState,
	res driveResult,
) (execution.ExecutionOutcome, error) {
	if !state.readyFlag.Load() {
		err := cmp.Or(res.runErr, res.waitErr, errHandshakeEndedBeforeReady)
		exitCode, hasExit := extractCompletedExitCode(res.waitOut)
		return nil, classifyEscalationErr(runCtx, req, state, res.sentAttempts, exitCode, hasExit, err)
	}
	if ctxErr := runCtx.Err(); ctxErr != nil {
		return synthesizePostReadyUnknown(ctxErr), ctxErr
	}
	if err := cmp.Or(res.runErr, res.waitErr, nil); err != nil {
		if res.waitOut != nil && res.waitOut.IsValid() {
			return applyTruncationOutcome(res.waitOut, state.truncated.Load()), err
		}
		return synthesizePostReadyUnknown(err), err
	}
	if res.waitOut == nil || !res.waitOut.IsValid() {
		return synthesizePostReadyUnknown(ports.ErrClosed), ports.ErrClosed
	}
	return applyTruncationOutcome(res.waitOut, state.truncated.Load()), nil
}

func synthesizePostReadyUnknown(err error) execution.ExecutionOutcome {
	phase := execution.ExecPhaseTransportLost
	code := "priv_aborted_post_ready"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		phase = execution.ExecPhaseTimedOut
		code = "priv_timeout_post_ready"
	case errors.Is(err, context.Canceled):
		phase = execution.ExecPhaseCanceled
		code = "priv_canceled_post_ready"
	}
	detail := "elevated command aborted after ready"
	if err != nil {
		detail = err.Error()
	}
	out, _ := execution.NewOutcomeUnknown(phase, code, detail)
	return out
}

func applyOptionalRequestTimeout(ctx context.Context, req ports.PrivilegeRequest) (context.Context, context.CancelFunc) {
	var chosen time.Duration
	if d, ok := req.Timeout().Get(); ok && d.IsPositive() {
		chosen = d.Std()
	}
	if d, ok := req.Command().Timeout().Get(); ok && d.IsPositive() {
		if chosen == 0 || d.Std() < chosen {
			chosen = d.Std()
		}
	}
	if chosen > 0 {
		return context.WithTimeout(ctx, chosen)
	}
	return context.WithCancel(ctx)
}

func isPassThroughHandshakeErr(err error) bool {
	return errors.Is(err, ports.ErrAuthFailed) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, ports.ErrPermissionDenied) || errors.Is(err, ports.ErrUnsupported) ||
		errors.Is(err, ports.ErrNotFound) || errors.Is(err, ports.ErrInvalidArgument)
}

type preReadyDiagClassifySpec struct {
	method         ports.PrivilegeMethod
	diag           string
	preSendDiag    string
	stripTokens    []string
	sentAttempts   int
	exitCode       int
	hasExit        bool
	isSFTP         bool
	sftpNotFound   bool
	nonInteractive bool
}

type preReadyDiagResult struct {
	diagErr     error
	authErr     error
	safeSummary string
}

func classifyPreReadyDiagSnapshot(sp preReadyDiagClassifySpec) preReadyDiagResult {
	safeSummary := sanitizePreReadyDiag(sp.preSendDiag, sp.stripTokens, maxPreReadyDiagSummaryBytes)
	diagErr := classifyPreReadyDiagnostic(preReadyDiagInput{
		Method: sp.method, Diag: sp.diag, PreSendDiag: sp.preSendDiag, SentAttempts: sp.sentAttempts,
		ExitCode: sp.exitCode, HasExitCode: sp.hasExit, IsSFTP: sp.isSFTP, SFTPNotFound: sp.sftpNotFound,
		SafeSummary: safeSummary,
	})
	if diagErr != nil {
		return preReadyDiagResult{diagErr: diagErr, safeSummary: safeSummary}
	}
	authErr := classifyPreReadyAuthEnded(sp.diag, sp.sentAttempts, sp.nonInteractive)
	return preReadyDiagResult{authErr: authErr, safeSummary: safeSummary}
}

func classifyEscalationErr(
	ctx context.Context,
	req ports.PrivilegeRequest,
	state *sharedHandshakeState,
	sentAttempts int,
	exitCode int,
	hasExit bool,
	err error,
) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if isPassThroughHandshakeErr(err) {
		return err
	}
	if errors.Is(err, errHandshakeEndedBeforeReady) {
		cls := classifyPreReadyDiagSnapshot(preReadyDiagClassifySpec{
			method: req.Method(), diag: state.diagText(), preSendDiag: state.safePreSendDiagText(sentAttempts),
			stripTokens: handshakeDiagStripTokens(state.tokens), sentAttempts: sentAttempts,
			exitCode: exitCode, hasExit: hasExit, nonInteractive: req.NonInteractive(),
		})
		if cls.diagErr != nil {
			return cls.diagErr
		}
		if cls.authErr != nil {
			return cls.authErr
		}
		if cls.safeSummary != "" {
			return domi18n.WrapSentinelDetail(ports.ErrAuthFailed, err, cls.safeSummary)
		}
		return domi18n.WrapSentinel(ports.ErrAuthFailed, err)
	}
	return err
}

func extractCompletedExitCode(out execution.ExecutionOutcome) (int, bool) {
	if out == nil || !out.IsValid() {
		return 0, false
	}
	switch v := out.(type) {
	case *execution.OutcomeCompleted:
		return extractStatusExitCode(v.Status())
	case *execution.OutcomeNotStarted, *execution.OutcomeUnknown:
		return 0, false
	default:
		return 0, false
	}
}

func extractStatusExitCode(st execution.ExitStatus) (int, bool) {
	if st == nil || !st.IsValid() {
		return 0, false
	}
	switch v := st.(type) {
	case *execution.ExitCode:
		code, ok := v.Code()
		return int(code), ok
	case *execution.ExitSignal, *execution.ExitUnknown:
		return 0, false
	default:
		return 0, false
	}
}

func applyTruncationOutcome(out execution.ExecutionOutcome, truncated bool) execution.ExecutionOutcome {
	if !truncated || out == nil {
		return out
	}
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok || comp.Truncated() {
		return out
	}
	rebuilt, err := execution.NewOutcomeCompleted(comp.Status(), true)
	if err != nil {
		return out
	}
	return rebuilt
}
