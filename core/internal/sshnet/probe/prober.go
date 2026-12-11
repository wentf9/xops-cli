package probe

import (
	"bytes"
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	maxProbeStderrCaptureBytes = 1024
	maxProbeStderrSummaryBytes = 256
)

var _ ports.DialectProbePort = (*Prober)(nil)

func (p *Prober) ProbeShell(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
) (ports.ShellProbeResult, error) {
	var zero ports.ShellProbeResult
	if p == nil || !p.valid {
		return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "Prober"))
	}
	if ctx == nil {
		return zero, ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if opener == nil {
		return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "SessionOpener"))
	}

	hit, err := p.runStage1(ctx, opener)
	if err != nil {
		return zero, err
	}
	if p.stage1Only {
		return buildStage1ProbeResult(hit)
	}
	return p.runStage2(ctx, opener, hit)
}

func (p *Prober) ProbeDialect(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
) (ports.ShellProbeResult, error) {
	var zero ports.ShellProbeResult
	if err := p.validateCall(ctx, opener); err != nil {
		return zero, err
	}
	hit, err := p.runStage1(ctx, opener)
	if err != nil {
		return zero, err
	}
	return buildStage1ProbeResult(hit)
}

func (p *Prober) validateCall(ctx context.Context, opener ports.SessionOpener) error {
	if p == nil || !p.valid {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "Prober"))
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if opener == nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "SessionOpener"))
	}
	return nil
}

func buildStage1ProbeResult(hit stage1Hit) (ports.ShellProbeResult, error) {
	return ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect:     hit.dialect,
		Interpreter: execution.InterpreterServer,
		OSFamily:    hit.osFamily,
		ProbeStage:  1,
		RawBanner:   hit.rawBanner,
	})
}

func (p *Prober) runStage1(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
) (stage1Hit, error) {
	var lastStderr string
	for _, spec := range stage1ProbeSequence(p.preferWindows) {
		output, stderrDiag, succeeded, err := p.execProbeCommand(ctx, opener, spec.command)
		if err != nil {
			return stage1Hit{}, err
		}
		if stderrDiag != "" {
			lastStderr = stderrDiag
		}
		if !succeeded {
			continue
		}
		if hit, ok := parseStage1Output(spec.dialect, output); ok {
			return hit, nil
		}
	}
	baseErr := domi18n.EF(ErrProbeFailed, domi18n.KeyProbeNoDialect)
	return stage1Hit{}, attachProbeStderrDetail(baseErr, lastStderr)
}

func (p *Prober) runStage2(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	hit stage1Hit,
) (ports.ShellProbeResult, error) {
	var zero ports.ShellProbeResult
	enumCmd, err := stage2EnumCommand(hit.dialect)
	if err != nil {
		return zero, err
	}
	output, stderrDiag, succeeded, err := p.execProbeCommand(ctx, opener, enumCmd)
	if err != nil {
		return zero, err
	}
	if !succeeded {
		baseErr := domi18n.EF(ErrProbeFailed, domi18n.KeyProbeStage2EnumFailed, domi18n.Str("dialect", hit.dialect.String()))
		return zero, attachProbeStderrDetail(baseErr, stderrDiag)
	}
	interpreters, err := parseStage2Interpreters(output)
	if err != nil {
		return zero, attachProbeStderrDetail(err, stderrDiag)
	}
	selected, ok := selectRecommendedInterpreter(hit, interpreters)
	if !ok {
		baseErr := domi18n.EF(ErrProbeFailed, domi18n.KeyProbeNoInterpreter, domi18n.Str("dialect", hit.dialect.String()))
		return zero, attachProbeStderrDetail(baseErr, stderrDiag)
	}
	return ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect:     hit.dialect,
		Interpreter: selected,
		OSFamily:    hit.osFamily,
		ProbeStage:  2,
		RawBanner:   hit.rawBanner,
	})
}

func (p *Prober) execProbeCommand(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	command string,
) (string, string, bool, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, p.commandTimeout)
	defer cancel()

	plan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:           execution.PlanKindCommand,
		Profile:        execution.DefaultServerLaunchProfile(),
		Command:        command,
		MaxOutputBytes: algebraic.Some(p.maxOutputBytes),
	})
	if err != nil {
		return "", "", false, domi18n.WrapSentinel(ErrProbeFailed, err)
	}
	sess, err := opener.OpenSession(cmdCtx)
	if err != nil {
		return "", "", false, err
	}
	defer func() { _ = sess.Close() }()

	var stdout bytes.Buffer
	stderr := &boundedProbeBuf{limit: maxProbeStderrCaptureBytes}
	if err := sess.Start(cmdCtx, plan, ports.ExecStreams{Stdout: &stdout, Stderr: stderr}); err != nil {
		return "", "", false, err
	}
	out, err := sess.Wait(cmdCtx)
	if err != nil {
		return "", "", false, err
	}
	stdOut, ok, oErr := inspectProbeOutcome(out, stdout.String(), p.maxOutputBytes)
	return stdOut, sanitizeProbeDiag(stderr.String(), maxProbeStderrSummaryBytes), ok, oErr
}

type boundedProbeBuf struct {
	limit int
	buf   bytes.Buffer
}

func (b *boundedProbeBuf) Write(p []byte) (int, error) {
	if rem := b.limit - b.buf.Len(); rem > 0 {
		b.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}

func (b *boundedProbeBuf) String() string { return b.buf.String() }

func attachProbeStderrDetail(baseErr error, diag string) error {
	if diag == "" {
		return baseErr
	}
	return domi18n.WrapSentinelDetail(ErrProbeFailed, baseErr, diag)
}

func sanitizeProbeDiag(raw string, maxBytes int) string {
	if raw == "" || maxBytes <= 0 {
		return ""
	}
	return security.StripTerminalEscapes(raw, security.TerminalStripOptions{
		CollapseSpaces: true,
		MaxBytes:       maxBytes,
	})
}

func inspectProbeOutcome(out execution.ExecutionOutcome, stdout string, maxBytes uint64) (string, bool, error) {
	if out == nil || !out.IsValid() {
		return "", false, domi18n.WrapSentinel(ErrProbeFailed, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "ExecutionOutcome")))
	}
	switch v := out.(type) {
	case *execution.OutcomeCompleted:
		if v.Truncated() || uint64(len(stdout)) > maxBytes {
			return "", false, domi18n.EF(ErrProbeFailed, domi18n.KeyProbeOutputLimit, domi18n.Uint64("size", uint64(len(stdout))), domi18n.Uint64("limit", maxBytes))
		}
		return stdout, v.Succeeded(), nil
	case *execution.OutcomeNotStarted:
		return "", false, domi18n.EF(ErrProbeFailed, domi18n.KeyProbeSessionStartFailed, domi18n.BoundStr("code", v.Code()))
	case *execution.OutcomeUnknown:
		return "", false, domi18n.EF(ErrProbeFailed, domi18n.KeyProbeSessionExecFailed, domi18n.BoundStr("code", v.Code()))
	default:
		return "", false, domi18n.EF(ErrProbeFailed, domi18n.KeyCommonUnsupportedVariant, domi18n.Str("type", "ExecutionOutcome"))
	}
}
