package sesspriv

import (
	"context"
	"io"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdbind"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

func ValidatePrivilegeOuterDialect(dialect execution.LaunchDialect) error {
	return cmdbind.ValidatePrivilegeOuterDialect(dialect, sessplan.ErrInvalidRequest)
}

func ReprojectPrivilegeOuterDialect(cmd execution.CommandPlan, probed execution.LaunchDialect) (execution.CommandPlan, error) {
	if cmd.Profile().Dialect() != execution.DialectUnknown || probed == execution.DialectUnknown {
		return cmd, nil
	}
	reproj, err := cmd.WithOuterDialect(probed)
	if err != nil {
		return algebraic.Zero[execution.CommandPlan](), domi18n.WrapSentinel(sessplan.ErrInvalidRequest, err)
	}
	return reproj, nil
}

type BoundedBuffer struct {
	limit int
	buf   strings.Builder
}

func NewBoundedBuffer(limit int) *BoundedBuffer { return &BoundedBuffer{limit: limit} }

func (b *BoundedBuffer) Write(p []byte) (int, error) {
	if rem := b.limit - b.buf.Len(); rem > 0 {
		b.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}

func (b *BoundedBuffer) String() string { return b.buf.String() }

func ResolvePrivilegeTimeout(priv ports.PrivilegeRequest) algebraic.Option[algebraic.Duration] {
	pDur, hasP := priv.Timeout().Get()
	cDur, hasC := priv.Command().Timeout().Get()
	if hasP && (!hasC || pDur.Std() <= cDur.Std()) {
		return algebraic.Some(pDur)
	}
	return priv.Command().Timeout()
}

func ClassifyPrivilegeOutcome(ctx context.Context, out execution.ExecutionOutcome, runErr error) execution.ExecutionOutcome {
	return privpass.ClassifyPrivilegeOutcome(ctx, out, runErr)
}

func PreparePrivilegedStreamPTY(
	termPort ports.TerminalPort,
	env ports.EnvPort,
	reqTerm string,
	wantPTY bool,
) (string, algebraic.Option[ports.PTYRequest], error) {
	termName := sessplan.ResolvePTYTerm(reqTerm, env)
	var initSize ports.TerminalSize
	if wantPTY && termPort != nil {
		initSize, _ = termPort.Size()
	}
	ptyOpt, err := sessplan.PrepareOptionalPTY(wantPTY, termName, initSize)
	return termName, ptyOpt, err
}

func BuildPrivilegeStreams(
	ctx context.Context,
	termPort ports.TerminalPort,
	env ports.EnvPort,
	reqTerm string,
	reqTTY option.RequestTTYMode,
	cmd execution.CommandPlan,
	targetHop plan.HopSpec,
	stdin io.Reader,
	stdout, stderr io.Writer,
	emitter *sessplan.OperationEmitter,
) (ports.ExecStreams, error) {
	localInteractive := stdin != nil && termPort != nil && termPort.IsInteractive()
	wantPTY := sessplan.ResolveTTYDecision(reqTTY, false, cmd.PTY(), localInteractive).RequestPTY
	var sz ports.TerminalSize
	if wantPTY && localInteractive {
		sz, _ = termPort.Size()
	}
	ptyOpt, err := sessplan.PrepareOptionalPTY(wantPTY, sessplan.ResolvePTYTerm(reqTerm, env), sz)
	if err != nil {
		return ports.ExecStreams{}, err
	}
	return ports.ExecStreams{
		Stdin:  stdin,
		Stdout: sessplan.WrapOutputWriter(ctx, stdout, emitter, events.OutputStreamStdout),
		Stderr: sessplan.WrapOutputWriter(ctx, stderr, emitter, events.OutputStreamStderr),
		PTY:    ptyOpt,
		Env:    sessplan.FilterSendEnv(targetHop, env),
	}, nil
}

func ConcreteAllowsLoginFallback(opt algebraic.Option[ports.PrivilegeRequest]) bool {
	priv, ok := opt.Get()
	return ok && privpass.MethodAllowsLoginFallback(priv.Method())
}

func WillRetryPrivilegeAttempt(in privpass.AttemptInput, unretryable bool, err error) bool {
	return in.WillRetryOnAuth && !unretryable && (privpass.IsPasswordRequired(err) || (in.LoginFallbackOnly && privpass.IsAuthRejected(err)))
}

func RunOptionalHookOnce(fn func() error, ran *bool) error {
	if *ran {
		return nil
	}
	err := sessplan.CallOptionalHook(fn)
	if err == nil {
		*ran = true
	}
	return err
}
