package sessrt

import (
	"cmp"
	"context"
	"errors"
	"io"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessplan"
	"github.com/wentf9/xops-cli/core/ports"
)

type SessionStarter func(ctx context.Context, streams ports.ExecStreams) error

type RawSessionConfig struct {
	TermName       string
	SendEnv        map[string]string
	StderrDst      io.Writer
	Emitter        *sessplan.OperationEmitter
	WantPTY        bool
	ForwardAgent   algebraic.Option[inventory.AgentSpec]
	ForwardX11     algebraic.Option[ports.X11ForwardSpec]
	EscapeChar     option.EscapeCharSpec
	EscapeHelpText string
	HostLabel      string
	OnStarted      func() error
}

// For DirectNativeTTY, call starter before WithRawTerminal so native OpenSSH Master captures cooked /dev/tty termios, then relay SIGWINCH.
func RunRawTerminalSession(
	ctx context.Context,
	channels ports.ActiveChannelSnapshotProvider,
	sess ports.RemoteSession,
	termPort ports.TerminalPort,
	starter SessionStarter,
	cfg RawSessionConfig,
) (execution.ExecutionOutcome, error) {
	if cfg.WantPTY && ports.UsesDirectNativeTTY(sess) {
		return runDirectNativeTTYSession(ctx, sess, termPort, starter, cfg)
	}
	return runPtyEmulatedSession(ctx, channels, sess, termPort, starter, cfg)
}

func runPtyEmulatedSession(
	ctx context.Context,
	channels ports.ActiveChannelSnapshotProvider,
	sess ports.RemoteSession,
	termPort ports.TerminalPort,
	starter SessionStarter,
	cfg RawSessionConfig,
) (execution.ExecutionOutcome, error) {
	started, startPhase, startCode := false, execution.StartPhaseSessionOpen, "raw_terminal_failed"
	var escapedDisconnect atomic.Bool
	relayErr := termPort.WithRawTerminal(ctx, func(term ports.TerminalHandle) error {
		remoteIn, remoteOut, remoteErr, pErr := ClaimSessionPipes(sess)
		if pErr != nil {
			startPhase, startCode = execution.StartPhaseSessionOpen, "session_pipes_failed"
			return pErr
		}
		var sz ports.TerminalSize
		if cfg.WantPTY {
			sz, _ = term.Size()
		}
		ptyOpt, ptyErr := sessplan.PrepareOptionalPTY(cfg.WantPTY, cfg.TermName, sz)
		if ptyErr != nil {
			startPhase, startCode = execution.StartPhaseValidate, "invalid_pty"
			return ptyErr
		}
		if sErr := starter(ctx, ports.ExecStreams{PTY: ptyOpt, Env: cfg.SendEnv, ForwardAgent: cfg.ForwardAgent, ForwardX11: cfg.ForwardX11}); sErr != nil {
			startPhase, startCode = execution.StartPhaseRequestRejected, "session_start_failed"
			return sErr
		}
		if cfg.OnStarted != nil {
			if oErr := cfg.OnStarted(); oErr != nil {
				startPhase, startCode = execution.StartPhaseRequestRejected, "on_started_failed"
				return oErr
			}
		}
		started = true
		return relayPipesThroughTerminal(ctx, channels, sess, termPort, term, remoteIn, remoteOut, remoteErr, cfg, &escapedDisconnect)
	})
	if !started {
		err := cmp.Or(relayErr, ctx.Err(), ports.ErrClosed)
		return sessplan.NotStartedOutcome(startPhase, startCode, err), err
	}
	return evaluateRelayCompletion(ctx, sess, relayErr, escapedDisconnect.Load())
}

func evaluateRelayCompletion(
	ctx context.Context,
	sess ports.RemoteSession,
	relayErr error,
	escaped bool,
) (execution.ExecutionOutcome, error) {
	if escaped || errors.Is(relayErr, sessplan.ErrEscapeDisconnected) {
		_ = sess.Close()
		out, _ := execution.NewOutcomeCompleted(execution.NewExitCode(255), false)
		return out, nil
	}
	if relayErr != nil || ctx.Err() != nil {
		_ = sess.Close()
		err := cmp.Or(relayErr, ctx.Err(), nil)
		return sessplan.OutcomeForAbortedRun(ctx, err), err
	}
	return sess.Wait(ctx)
}

func runDirectNativeTTYSession(
	ctx context.Context,
	sess ports.RemoteSession,
	termPort ports.TerminalPort,
	starter SessionStarter,
	cfg RawSessionConfig,
) (execution.ExecutionOutcome, error) {
	sz, _ := termPort.Size()
	ptyOpt, ptyErr := sessplan.PrepareOptionalPTY(true, cfg.TermName, sz)
	if ptyErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", ptyErr), ptyErr
	}
	var escOpt algebraic.Option[option.EscapeCharSpec]
	if cfg.EscapeChar.IsValid() {
		escOpt = algebraic.Some(cfg.EscapeChar)
	}
	streams := ports.ExecStreams{
		PTY:          ptyOpt,
		Env:          cfg.SendEnv,
		ForwardAgent: cfg.ForwardAgent,
		ForwardX11:   cfg.ForwardX11,
		EscapeChar:   escOpt,
	}
	if sErr := starter(ctx, streams); sErr != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "session_start_failed", sErr), sErr
	}
	if cfg.OnStarted != nil {
		if err := cfg.OnStarted(); err != nil {
			_ = sess.Close()
			return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "on_started_failed", err), err
		}
	}
	return awaitDirectNativeTTYSession(ctx, sess, termPort)
}

func awaitDirectNativeTTYSession(ctx context.Context, sess ports.RemoteSession, termPort ports.TerminalPort) (execution.ExecutionOutcome, error) {
	var outcome execution.ExecutionOutcome
	rawErr := termPort.WithRawTerminal(ctx, func(term ports.TerminalHandle) error {
		resizeCh := term.ResizeEvents()
		onResize := BuildResizeCallback(sess, true)
		return conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
			defer sessplan.RegisterSyncAbort(wCtx, func() { _ = sess.Close() })()
			if resizeCh != nil {
				if err := n.Go(func(rCtx context.Context) error { return forwardDirectTTYResizes(rCtx, resizeCh, onResize) }); err != nil {
					return err
				}
			}
			var wErr error
			outcome, wErr = sess.Wait(wCtx)
			return wErr
		})
	})
	if rawErr != nil || ctx.Err() != nil {
		_ = sess.Close()
		err := cmp.Or(rawErr, ctx.Err(), nil)
		if outcome != nil && outcome.IsValid() {
			return outcome, err
		}
		return sessplan.OutcomeForAbortedRun(ctx, err), err
	}
	if outcome == nil || !outcome.IsValid() {
		return sessplan.OutcomeForAbortedRun(ctx, ports.ErrClosed), ports.ErrClosed
	}
	return outcome, nil
}

func forwardDirectTTYResizes(ctx context.Context, resizeCh <-chan ports.TerminalSize, onResize func(context.Context, ports.TerminalSize) error) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case sz, ok := <-resizeCh:
			if !ok {
				return nil
			}
			if err := onResize(ctx, sz); err != nil {
				return err
			}
		}
	}
}

func RunStreamSession(
	ctx context.Context,
	sess ports.RemoteSession,
	starter SessionStarter,
	termName string,
	sendEnv map[string]string,
	forwardAgent algebraic.Option[inventory.AgentSpec],
	forwardX11 algebraic.Option[ports.X11ForwardSpec],
	stdin io.Reader,
	stdout, stderr io.Writer,
	emitter *sessplan.OperationEmitter,
	wantPTY bool,
	onStarted func() error,
) (execution.ExecutionOutcome, error) {
	if wantPTY && ports.UsesDirectNativeTTY(sess) {
		err := domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "direct_native_tty_headless"))
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "direct_native_tty_unsupported", err), err
	}
	ptyOpt, err := sessplan.PrepareOptionalPTY(wantPTY, termName, algebraic.Zero[ports.TerminalSize]())
	if err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseValidate, "invalid_pty", err), err
	}
	streams := ports.ExecStreams{
		Stdin:        stdin,
		Stdout:       sessplan.WrapOutputWriter(ctx, stdout, emitter, events.OutputStreamStdout),
		Stderr:       sessplan.WrapOutputWriter(ctx, stderr, emitter, events.OutputStreamStderr),
		PTY:          ptyOpt,
		Env:          sendEnv,
		ForwardAgent: forwardAgent,
		ForwardX11:   forwardX11,
	}
	if err := starter(ctx, streams); err != nil {
		return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "session_start_failed", err), err
	}
	if onStarted != nil {
		if err := onStarted(); err != nil {
			_ = sess.Close()
			return sessplan.NotStartedOutcome(execution.StartPhaseRequestRejected, "on_started_failed", err), err
		}
	}
	return sess.Wait(ctx)
}

func BuildSessionStarter(
	sess ports.RemoteSession,
	subsystem string,
	cmdOpt algebraic.Option[execution.CommandPlan],
) (starter SessionStarter, isShell, cmdPTY bool, err error) {
	if subsystem != "" {
		subSess, ok := sess.(ports.SubsystemRemoteSession)
		if !ok {
			return nil, false, false, domi18n.WrapS(sessplan.ErrInvalidRequest, ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "subsystem"))
		}
		subName := subsystem
		return func(c context.Context, streams ports.ExecStreams) error {
			streams.ForwardX11 = algebraic.None[ports.X11ForwardSpec]()
			return subSess.StartSubsystem(c, subName, streams)
		}, false, false, nil
	}
	if cmd, hasCmd := cmdOpt.Get(); hasCmd {
		return func(c context.Context, streams ports.ExecStreams) error { return sess.Start(c, cmd, streams) }, false, cmd.PTY(), nil
	}
	return sess.StartShell, true, false, nil
}
