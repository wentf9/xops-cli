package remotesess

import (
	"context"
	"io"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

type SessionHooks struct {
	ActivateAgentForward func(ctx context.Context, spec inventory.AgentSpec) (revoke func(), allowed bool, err error)
	ActivateX11Forward   func(ctx context.Context, spec ports.X11ForwardSpec) (act chanconn.X11Activation, allowed bool, err error)
	OnClose              func()
	OnDiag               func(ctx context.Context, level uint8, msg string)
}

type channelExitResult struct {
	hasCode    bool
	exitCode   int32
	hasSignal  bool
	signalName string
	coreDumped bool
	signalMsg  string
	err        error
}

//xops:opaque
//xops:failclosed
type Session struct {
	lifeNursery *conc.Nursery
	isAlive     func() bool
	sshSess     *ssh.Session
	ch          ssh.Channel
	hooks       SessionHooks
	stdinPipe   io.WriteCloser
	stdoutPipe  io.Reader
	stderrPipe  io.Reader
	exitCh      chan channelExitResult
	exitDone    chan struct{}

	mu              sync.Mutex
	stdinPipeTaken  bool
	stdoutPipeTaken bool
	stderrPipeTaken bool
	starting        bool
	subsystemLegacy bool
	agentRevoke     func()
	x11Revoke       func()
	outBridgeW      *io.PipeWriter
	errBridgeW      *io.PipeWriter
	bridgesDone     chan struct{}

	outMu           sync.Mutex
	discardOutput   bool
	ioErrMu         sync.Mutex
	ioErr           error
	pumpsDone       chan struct{}
	stdinDone       chan struct{}
	stdinCancel     context.CancelFunc
	stdinCancelable bool

	started   atomic.Bool
	truncated atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
	valid     bool
}

var (
	_ ports.RemoteSession          = (*Session)(nil)
	_ ports.SubsystemRemoteSession = (*Session)(nil)
)

func New(lifeNursery *conc.Nursery, isAlive func() bool, sshSess *ssh.Session) (*Session, error) {
	if lifeNursery == nil || isAlive == nil || sshSess == nil {
		if sshSess != nil {
			_ = sshSess.Close()
		}
		return nil, ports.ErrClosed
	}
	inPipe, err := sshSess.StdinPipe()
	if err != nil {
		_ = sshSess.Close()
		return nil, err
	}
	outPipe, err := sshSess.StdoutPipe()
	if err != nil {
		_ = sshSess.Close()
		return nil, err
	}
	errPipe, err := sshSess.StderrPipe()
	if err != nil {
		_ = sshSess.Close()
		return nil, err
	}
	done := make(chan struct{})
	close(done)
	return &Session{
		lifeNursery: lifeNursery,
		isAlive:     isAlive,
		sshSess:     sshSess,
		stdinPipe:   &idempotentStdinPipe{w: inPipe},
		stdoutPipe:  outPipe,
		stderrPipe:  errPipe,
		pumpsDone:   done,
		stdinDone:   done,
		bridgesDone: done,
		exitDone:    done,
		valid:       true,
	}, nil
}

type channelStdinCloser struct {
	ch ssh.Channel
}

func (c *channelStdinCloser) Write(p []byte) (int, error) { return c.ch.Write(p) }
func (c *channelStdinCloser) Close() error                { return c.ch.CloseWrite() }

func NewFromChannel(
	lifeNursery *conc.Nursery,
	isAlive func() bool,
	ch ssh.Channel,
	reqs <-chan *ssh.Request,
	hooks SessionHooks,
) (*Session, error) {
	if lifeNursery == nil || isAlive == nil || ch == nil {
		if ch != nil {
			_ = ch.Close()
		}
		return nil, ports.ErrClosed
	}
	done := make(chan struct{})
	close(done)
	exitDone := make(chan struct{})
	exitCh := make(chan channelExitResult, 1)
	s := &Session{
		lifeNursery: lifeNursery,
		isAlive:     isAlive,
		ch:          ch,
		hooks:       hooks,
		stdinPipe:   &idempotentStdinPipe{w: &channelStdinCloser{ch: ch}},
		stdoutPipe:  ch,
		stderrPipe:  ch.Stderr(),
		exitCh:      exitCh,
		exitDone:    exitDone,
		pumpsDone:   done,
		stdinDone:   done,
		bridgesDone: done,
		valid:       true,
	}
	if err := lifeNursery.Go(func(context.Context) error {
		defer close(exitDone)
		exitCh <- collectChannelExit(reqs)
		return nil
	}); err != nil {
		_ = ch.Close()
		close(exitDone)
		return nil, ports.ErrClosed
	}
	return s, nil
}

func (s *Session) StdinPipe() (io.WriteCloser, error) {
	if err := s.claimPipe(&s.stdinPipeTaken); err != nil {
		return nil, err
	}
	return s.stdinPipe, nil
}

func (s *Session) StdoutPipe() (io.Reader, error) {
	return s.claimOutputBridge(&s.stdoutPipeTaken, &s.outBridgeW)
}

func (s *Session) StderrPipe() (io.Reader, error) {
	return s.claimOutputBridge(&s.stderrPipeTaken, &s.errBridgeW)
}

func (s *Session) claimOutputBridge(taken *bool, brW **io.PipeWriter) (io.Reader, error) {
	if s == nil || !s.valid {
		return nil, ports.ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return nil, ports.ErrClosed
	}
	if s.starting || s.started.Load() || *taken {
		return nil, ports.ErrInvalidArgument
	}
	pr, pw := io.Pipe()
	*taken = true
	*brW = pw
	return pr, nil
}

func (s *Session) claimPipe(taken *bool) error {
	if s == nil || !s.valid {
		return ports.ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return ports.ErrClosed
	}
	if s.starting || s.started.Load() || *taken {
		return ports.ErrInvalidArgument
	}
	*taken = true
	return nil
}

func (s *Session) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	if err := checkSessionStartArgs(ctx, streams); err != nil {
		return err
	}
	if !cmd.IsValid() {
		return ports.ErrInvalidArgument
	}
	rendered, err := cmd.RenderCommand()
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	stdinSrc, _ := buildCommandStdinReader(cmd, streams.Stdin)
	return s.launchSession(ctx, cmd, streams, cmd.MaxOutputBytes(), stdinSrc, true, func() error {
		return s.requestExecStart(rendered)
	})
}

func (s *Session) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	if err := checkSessionStartArgs(ctx, streams); err != nil {
		return err
	}
	var noCmd execution.CommandPlan
	return s.launchSession(ctx, noCmd, streams, 0, streams.Stdin, false, func() error {
		return s.requestShellStart()
	})
}

func (s *Session) StartSubsystem(ctx context.Context, subsystem string, streams ports.ExecStreams) error {
	if err := checkSessionStartArgs(ctx, streams); err != nil {
		return err
	}
	if streams.ForwardX11.IsSome() {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "subsystem_forward_x11"))
	}
	if !execution.IsValidSubsystemName(subsystem) {
		return ports.ErrInvalidArgument
	}
	var noCmd execution.CommandPlan
	return s.launchSession(ctx, noCmd, streams, 0, streams.Stdin, true, func() error {
		return s.requestSubsystemStart(subsystem)
	})
}

func checkSessionStartArgs(ctx context.Context, streams ports.ExecStreams) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if ptyReq, ok := streams.PTY.Get(); ok && !ptyReq.IsValid() {
		return ports.ErrInvalidArgument
	}
	if fa, ok := streams.ForwardAgent.Get(); ok && !fa.IsValid() {
		return ports.ErrInvalidArgument
	}
	if fx11, ok := streams.ForwardX11.Get(); ok && !fx11.IsValid() {
		return ports.ErrInvalidArgument
	}
	if esc, ok := streams.EscapeChar.Get(); ok && !esc.IsValid() {
		return ports.ErrInvalidArgument
	}
	return nil
}

func (s *Session) launchSession(
	ctx context.Context,
	cmd execution.CommandPlan,
	streams ports.ExecStreams,
	maxOutputBytes uint64,
	stdinSrc io.Reader,
	closeEmptyStdin bool,
	startOp func() error,
) error {
	inTaken, outTaken, errTaken, err := s.beginStart(cmd, streams, stdinSrc != nil)
	if err != nil {
		return err
	}
	_, startErr := chanconn.RunMultiplexedOp(ctx, s.lifeNursery, func() (struct{}, error) {
		if eErr := s.applyForwardAgentEnvAndPTY(ctx, streams); eErr != nil {
			s.revokeAgentEpoch()
			s.revokeX11Epoch()
			return struct{}{}, eErr
		}
		if opErr := startOp(); opErr != nil {
			s.revokeAgentEpoch()
			s.revokeX11Epoch()
			return struct{}{}, opErr
		}
		return struct{}{}, nil
	}, func(struct{}) {
		s.revokeAgentEpoch()
		s.revokeX11Epoch()
		s.closeUnderlying()
	})
	if startErr != nil {
		_ = s.Close()
		return startErr
	}
	if err := s.startIOPumps(streams, maxOutputBytes, stdinSrc, closeEmptyStdin, inTaken, outTaken, errTaken); err != nil {
		_ = s.Close()
		return err
	}
	if err := s.withOpenMuLocked(func() { s.started.Store(true) }); err != nil {
		_ = s.Close()
		return err
	}
	return nil
}

func (s *Session) withOpenMuLocked(fn func()) error {
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		return ports.ErrClosed
	}
	fn()
	s.mu.Unlock()
	return nil
}

func (s *Session) beginStart(cmd execution.CommandPlan, streams ports.ExecStreams, hasStdinSrc bool) (inTaken, outTaken, errTaken bool, err error) {
	if s == nil || !s.valid {
		return false, false, false, ports.ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() || !s.isAlive() {
		return false, false, false, ports.ErrClosed
	}
	if s.starting || s.started.Load() {
		return false, false, false, ports.ErrInvalidArgument
	}
	if err := ports.ValidateExecStreamsForPlan(cmd, streams, s.stdinPipeTaken); err != nil {
		return false, false, false, err
	}
	if (s.stdinPipeTaken && hasStdinSrc) || (s.stdoutPipeTaken && streams.Stdout != nil) || (s.stderrPipeTaken && streams.Stderr != nil) {
		return false, false, false, ports.ErrInvalidArgument
	}
	s.starting = true
	return s.stdinPipeTaken, s.stdoutPipeTaken, s.stderrPipeTaken, nil
}
