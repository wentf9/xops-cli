//go:build unix

package nativemux

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
)

type waitResult struct {
	outcome execution.ExecutionOutcome
	err     error
}

//xops:opaque
//xops:failclosed
type RemoteSession struct {
	deps ClientDeps

	mu             sync.Mutex
	stdinTaken     bool
	stdoutTaken    bool
	stderrTaken    bool
	starting       bool
	stdinPipeW     *io.PipeWriter
	stdinPipeR     *io.PipeReader
	stdoutPipe     *muxstream.BufferedPipe
	stderrPipe     *muxstream.BufferedPipe
	stdoutDst      io.Writer
	stderrDst      io.Writer
	maxOutputBytes uint64
	outputUsed     atomic.Uint64
	truncated      atomic.Bool

	ctrlConn   *net.UnixConn
	ctrlCancel context.CancelFunc
	inW        *os.File
	outR       *os.File
	errR       *os.File

	outMu         sync.Mutex
	discardOutput bool
	ioErrMu       sync.Mutex
	ioErr         error

	outcomeCh     chan waitResult
	ctrlDone      chan struct{}
	outDone       chan struct{}
	stdinPumpDone chan struct{}
	started       atomic.Bool
	closed        atomic.Bool
	closeOnce     sync.Once
	closeErr      error
	valid         bool
}

func NewRemoteSession(deps ClientDeps) (*RemoteSession, error) {
	if deps.LifeNursery == nil || deps.IsAlive == nil || deps.DialUnix == nil {
		return nil, ports.ErrClosed
	}
	done := make(chan struct{})
	close(done)
	return &RemoteSession{
		deps:          deps,
		outcomeCh:     make(chan waitResult, 1),
		ctrlDone:      done,
		outDone:       done,
		stdinPumpDone: done,
		valid:         true,
	}, nil
}

func (s *RemoteSession) UsesDirectNativeTTY() bool {
	return s != nil && s.valid && !s.closed.Load()
}

func (s *RemoteSession) StdinPipe() (io.WriteCloser, error) {
	if s == nil || !s.valid {
		return nil, ports.ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() {
		return nil, ports.ErrClosed
	}
	if s.starting || s.started.Load() || s.stdinTaken {
		return nil, ports.ErrInvalidArgument
	}
	pr, pw := io.Pipe()
	s.stdinTaken, s.stdinPipeR, s.stdinPipeW = true, pr, pw
	return muxstream.NewIdempotentPipeWriter(pw), nil
}

func (s *RemoteSession) StdoutPipe() (io.Reader, error) {
	return s.claimOutputPipe(&s.stdoutTaken, &s.stdoutPipe)
}

func (s *RemoteSession) StderrPipe() (io.Reader, error) {
	return s.claimOutputPipe(&s.stderrTaken, &s.stderrPipe)
}

func (s *RemoteSession) claimOutputPipe(taken *bool, dst **muxstream.BufferedPipe) (io.Reader, error) {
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
	bp := muxstream.NewBufferedPipe()
	*taken, *dst = true, bp
	return bp, nil
}

func (s *RemoteSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	if err := validateStartArgs(ctx, streams); err != nil {
		return err
	}
	if !cmd.IsValid() {
		return ports.ErrInvalidArgument
	}
	rendered, err := cmd.RenderCommand()
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	stdinSrc, _ := buildCmdStdin(cmd, streams.Stdin)
	return s.launch(ctx, cmd, rendered, false, streams, cmd.MaxOutputBytes(), stdinSrc, true)
}

func (s *RemoteSession) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	if err := validateStartArgs(ctx, streams); err != nil {
		return err
	}
	var noCmd execution.CommandPlan
	return s.launch(ctx, noCmd, "", false, streams, 0, streams.Stdin, false)
}

func (s *RemoteSession) StartSubsystem(ctx context.Context, subsystem string, streams ports.ExecStreams) error {
	if err := validateStartArgs(ctx, streams); err != nil {
		return err
	}
	if streams.ForwardX11.IsSome() {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "subsystem_forward_x11"))
	}
	if !muxstream.IsValidSubsystemName(subsystem) {
		return ports.ErrInvalidArgument
	}
	var noCmd execution.CommandPlan
	return s.launch(ctx, noCmd, subsystem, true, streams, 0, streams.Stdin, true)
}

func validateStartArgs(ctx context.Context, streams ports.ExecStreams) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if pty, ok := streams.PTY.Get(); ok && !pty.IsValid() {
		return ports.ErrInvalidArgument
	}
	if ag, ok := streams.ForwardAgent.Get(); ok {
		if !ag.IsValid() || muxstream.IsDisabledAgentSpec(ag) {
			return ports.ErrInvalidArgument
		}
		if !muxstream.IsDefaultAgentSpec(ag) {
			// 原生 PROTOCOL.mux v4 仅支持布尔 want_agent_forwarding，无法传自定义路径，失败关闭。
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_agent"))
		}
	}
	if fx11, ok := streams.ForwardX11.Get(); ok {
		if !fx11.IsValid() {
			return ports.ErrInvalidArgument
		}
		if fx11.XAuthLocation().IsSome() {
			// 原生 PROTOCOL.mux v4 仅支持布尔 want_x11_forwarding，无法传递自定义 XAuthLocation，失败关闭。
			return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_x11"))
		}
	}
	if esc, ok := streams.EscapeChar.Get(); ok && !esc.IsValid() {
		return ports.ErrInvalidArgument
	}
	return nil
}

func buildCmdStdin(cmd execution.CommandPlan, userStdin io.Reader) (io.Reader, bool) {
	body, hasScript := cmd.StdinPayload()
	if !hasScript {
		return userStdin, false
	}
	return strings.NewReader(body), true
}

func (s *RemoteSession) beginStart(cmd execution.CommandPlan, streams ports.ExecStreams, maxBytes uint64, hasStdin bool) error {
	if s == nil || !s.valid {
		return ports.ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() || !s.deps.IsAlive() {
		return ports.ErrClosed
	}
	if s.starting || s.started.Load() {
		return ports.ErrInvalidArgument
	}
	if err := ports.ValidateExecStreamsForPlan(cmd, streams, s.stdinTaken); err != nil {
		return err
	}
	if s.hasStreamConflictLocked(streams, hasStdin) {
		return ports.ErrInvalidArgument
	}
	if err := s.checkNativePTYPreconditions(streams, hasStdin); err != nil {
		return err
	}
	s.starting, s.stdoutDst, s.stderrDst, s.maxOutputBytes = true, streams.Stdout, streams.Stderr, maxBytes
	return nil
}

func (s *RemoteSession) hasStreamConflictLocked(streams ports.ExecStreams, hasStdin bool) bool {
	return (s.stdinTaken && hasStdin) || (s.stdoutTaken && streams.Stdout != nil) || (s.stderrTaken && streams.Stderr != nil)
}

func (s *RemoteSession) checkNativePTYPreconditions(streams ports.ExecStreams, hasStdin bool) error {
	if !streams.PTY.IsSome() {
		return nil
	}
	if _, ok := s.deps.Terminal.(ports.NativeTTYFDProvider); !ok {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxNativePTYRequiresTTY)
	}
	hasPipes := s.stdinTaken || s.stdoutTaken || s.stderrTaken
	hasStreams := hasStdin || streams.Stdout != nil || streams.Stderr != nil
	if hasPipes || hasStreams {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyMuxNativePTYRequiresTTY)
	}
	return nil
}

func resolveNativeEscapeChar(wantTTY bool, streams ports.ExecStreams) uint32 {
	if !wantTTY {
		return EscapeCharNone
	}
	if esc, ok := streams.EscapeChar.Get(); ok {
		if ch, enabled := esc.Byte(); enabled {
			return uint32(ch)
		}
	}
	return EscapeCharNone
}

func applyNativeReadDeadline(ctx context.Context, conn *net.UnixConn) {
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(dl)
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
}

func (s *RemoteSession) launch(
	ctx context.Context,
	cmd execution.CommandPlan,
	cmdStr string,
	subsystem bool,
	streams ports.ExecStreams,
	maxBytes uint64,
	stdinSrc io.Reader,
	closeEmptyStdin bool,
) error {
	if err := s.beginStart(cmd, streams, maxBytes, stdinSrc != nil); err != nil {
		return err
	}
	var err error
	if pty, hasPTY := streams.PTY.Get(); hasPTY {
		err = s.launchWithNativeTTY(ctx, cmdStr, subsystem, pty, streams)
	} else {
		err = s.launchWithPipes(ctx, cmdStr, subsystem, streams, stdinSrc, closeEmptyStdin)
	}
	if err != nil {
		_ = s.Close()
		return err
	}
	s.started.Store(true)
	if ctxErr := ctx.Err(); ctxErr != nil {
		_ = s.Close()
		return ctxErr
	}
	return nil
}

func (s *RemoteSession) launchWithNativeTTY(ctx context.Context, cmdStr string, subsystem bool, pty ports.PTYRequest, streams ports.ExecStreams) error {
	prov, ok := s.deps.Terminal.(ports.NativeTTYFDProvider)
	if !ok {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxNativePTYRequiresTTY)
	}
	conn, err := s.deps.DialUnix(ctx)
	if err != nil {
		return err
	}
	wire := NewSessionWire{
		ReqID: 1, WantTTY: true, WantX11: streams.ForwardX11.IsSome(), WantAgent: streams.ForwardAgent.IsSome(),
		Subsystem: subsystem, EscapeChar: resolveNativeEscapeChar(true, streams), Term: pty.Term(), Cmd: cmdStr, Env: streams.Env,
	}
	err = chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		if _, hErr := muxstream.ExchangeClientHello(conn); hErr != nil {
			return domi18n.WrapSentinel(ports.ErrMuxUnavailable, hErr)
		}
		return prov.WithNativeTTYFiles(ctx, func(ttyIn, ttyOut, ttyErr *ports.NativeTTYFile) error {
			return sendNativePTYRequest(ctx, conn, wire, ttyIn, ttyOut, ttyErr)
		})
	})
	if err != nil {
		_ = conn.Close()
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	s.mu.Lock()
	s.ctrlConn = conn
	s.mu.Unlock()
	return s.startCtrlReader(conn, nil)
}

func sendNativePTYRequest(ctx context.Context, conn *net.UnixConn, wire NewSessionWire, ttyIn, ttyOut, ttyErr *ports.NativeTTYFile) error {
	if ttyIn == nil || ttyOut == nil {
		return ports.ErrInvalidArgument
	}
	errFile := ttyErr
	if errFile == nil {
		// 仅持有 (stdin, stdout) 时复用 stdout 作为 stderr FD 传入原生 Master。
		errFile = ttyOut
	}
	if wErr := muxstream.WritePacket(conn, CNewSession, EncodeNewSession(wire)); wErr != nil {
		return wErr
	}
	if fErr := SendFDs(conn, ttyIn, ttyOut, errFile); fErr != nil {
		return fErr
	}
	applyNativeReadDeadline(ctx, conn)
	_, rErr := readSessionOpened(conn, 1)
	return rErr
}

func (s *RemoteSession) launchWithPipes(ctx context.Context, cmdStr string, subsystem bool, streams ports.ExecStreams, stdinSrc io.Reader, closeEmptyStdin bool) error {
	inR, inW, outR, outW, errR, errW, err := openSessionPipeTriplet()
	if err != nil {
		return err
	}
	conn, err := s.deps.DialUnix(ctx)
	if err != nil {
		closeFiles(inR, inW, outR, outW, errR, errW)
		return err
	}
	wire := NewSessionWire{
		ReqID: 1, WantX11: streams.ForwardX11.IsSome(), WantAgent: streams.ForwardAgent.IsSome(),
		Subsystem: subsystem, EscapeChar: resolveNativeEscapeChar(false, streams), Cmd: cmdStr, Env: streams.Env,
	}
	err = chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		if _, hErr := muxstream.ExchangeClientHello(conn); hErr != nil {
			return domi18n.WrapSentinel(ports.ErrMuxUnavailable, hErr)
		}
		if wErr := muxstream.WritePacket(conn, CNewSession, EncodeNewSession(wire)); wErr != nil {
			return wErr
		}
		if fErr := SendFDs(conn, inR, outW, errW); fErr != nil {
			return fErr
		}
		applyNativeReadDeadline(ctx, conn)
		_, rErr := readSessionOpened(conn, 1)
		return rErr
	})
	closeFiles(inR, outW, errW)
	if err != nil {
		closeFiles(inW, outR, errR)
		_ = conn.Close()
		return err
	}
	_ = conn.SetDeadline(time.Time{})
	s.mu.Lock()
	s.ctrlConn, s.inW, s.outR, s.errR = conn, inW, outR, errR
	stdinTaken, stdinPipeR := s.stdinTaken, s.stdinPipeR
	s.mu.Unlock()
	outDone, err := s.startOutputPumps(outR, errR)
	if err != nil {
		return err
	}
	if err := s.startCtrlReader(conn, outDone); err != nil {
		return err
	}
	return s.wireStdinPump(stdinTaken, stdinPipeR, stdinSrc, inW, closeEmptyStdin)
}
