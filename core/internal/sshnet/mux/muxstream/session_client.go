package muxstream

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type RemoteSession struct {
	lifeNursery *conc.Nursery
	isAlive     func() bool
	conn        io.ReadWriteCloser
	fw          *SyncFrameWriter
	caps        XOpsCaps

	mu             sync.Mutex
	stdinTaken     bool
	stdoutTaken    bool
	stderrTaken    bool
	starting       bool
	stdinPipeW     *io.PipeWriter
	stdinPipeR     *io.PipeReader
	stdoutPipe     *BufferedPipe
	stderrPipe     *BufferedPipe
	stdoutDst      io.Writer
	stderrDst      io.Writer
	maxOutputBytes uint64
	outputUsed     atomic.Uint64
	truncated      atomic.Bool

	outMu         sync.Mutex
	discardOutput bool
	ioErrMu       sync.Mutex
	ioErr         error

	ctrlMu      sync.Mutex
	nextCtrlID  atomic.Uint32
	pendingCtrl map[uint32]chan error

	outcomeCh     chan sessionWaitResult
	readerDone    chan struct{}
	stdinPumpDone chan struct{}
	started       atomic.Bool
	closed        atomic.Bool
	closeOnce     sync.Once
	closeErr      error
	valid         bool
}

type sessionWaitResult struct {
	outcome execution.ExecutionOutcome
	err     error
}

func NewRemoteSession(lifeNursery *conc.Nursery, isAlive func() bool, conn io.ReadWriteCloser) (*RemoteSession, error) {
	return NewRemoteSessionWithCaps(lifeNursery, isAlive, conn, AllXOpsCaps)
}

func NewRemoteSessionWithCaps(lifeNursery *conc.Nursery, isAlive func() bool, conn io.ReadWriteCloser, caps XOpsCaps) (*RemoteSession, error) {
	if lifeNursery == nil || isAlive == nil || conn == nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, ports.ErrClosed
	}
	done := make(chan struct{})
	close(done)
	return &RemoteSession{
		lifeNursery:   lifeNursery,
		isAlive:       isAlive,
		conn:          conn,
		fw:            NewSyncFrameWriter(conn),
		caps:          caps,
		pendingCtrl:   make(map[uint32]chan error),
		outcomeCh:     make(chan sessionWaitResult, 1),
		readerDone:    done,
		stdinPumpDone: done,
		valid:         true,
	}, nil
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
	s.stdinTaken = true
	s.stdinPipeR = pr
	s.stdinPipeW = pw
	return &idempotentPipeWriter{pw: pw}, nil
}

func (s *RemoteSession) StdoutPipe() (io.Reader, error) {
	return s.claimOutputPipe(&s.stdoutTaken, &s.stdoutPipe)
}

func (s *RemoteSession) StderrPipe() (io.Reader, error) {
	return s.claimOutputPipe(&s.stderrTaken, &s.stderrPipe)
}

func (s *RemoteSession) claimOutputPipe(taken *bool, dstPipe **BufferedPipe) (io.Reader, error) {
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
	bp := NewBufferedPipe()
	*taken = true
	*dstPipe = bp
	return bp, nil
}

func (s *RemoteSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	if err := checkSessionCtxAndPTY(ctx, streams); err != nil {
		return err
	}
	if !cmd.IsValid() {
		return ports.ErrInvalidArgument
	}
	if err := s.checkSessionForwardCaps(streams); err != nil {
		return err
	}
	cmdJSON, err := EncodeCommandPlan(cmd)
	if err != nil {
		return err
	}
	body := s.appendSessionAttrs(AppendBytes(nil, cmdJSON), streams)
	// 保持 closeEmptyStdin=true（Stdin==nil 仍发 SessMsgStdinEOF），兼容未升级的 v1.5.0 ControlMaster。
	return s.launch(ctx, SessMsgStartExec, body, cmd, streams, cmd.MaxOutputBytes(), streams.Stdin, true)
}

func (s *RemoteSession) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	if err := checkSessionCtxAndPTY(ctx, streams); err != nil {
		return err
	}
	if err := s.checkSessionForwardCaps(streams); err != nil {
		return err
	}
	body := s.appendSessionAttrs(nil, streams)
	var noCmd execution.CommandPlan
	return s.launch(ctx, SessMsgStartShell, body, noCmd, streams, 0, streams.Stdin, false)
}

func (s *RemoteSession) StartSubsystem(ctx context.Context, subsystem string, streams ports.ExecStreams) error {
	if err := checkSessionCtxAndPTY(ctx, streams); err != nil {
		return err
	}
	if streams.ForwardX11.IsSome() {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyCommonNotSupported, domi18n.Str("feature", "subsystem_forward_x11"))
	}
	if !IsValidSubsystemName(subsystem) {
		return ports.ErrInvalidArgument
	}
	if s == nil || !s.valid {
		return ports.ErrClosed
	}
	if !s.caps.Has(CapXOpsSubsystem) {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "subsystem"))
	}
	if err := s.checkSessionForwardCaps(streams); err != nil {
		return err
	}
	body := s.appendSessionAttrs(AppendStr(nil, subsystem), streams)
	var noCmd execution.CommandPlan
	return s.launch(ctx, SessMsgStartSubsystem, body, noCmd, streams, 0, streams.Stdin, true)
}

func (s *RemoteSession) checkSessionForwardCaps(streams ports.ExecStreams) error {
	if s == nil || !s.valid {
		return ports.ErrClosed
	}
	if streams.ForwardAgent.IsSome() && !s.caps.Has(CapXOpsForwardAgent) {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_agent"))
	}
	if streams.ForwardX11.IsSome() && !s.caps.Has(CapXOpsForwardX11) {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_x11"))
	}
	return nil
}

func (s *RemoteSession) appendSessionAttrs(dst []byte, streams ports.ExecStreams) []byte {
	dst = EncodePTYAndEnv(dst, streams.PTY, streams.Env)
	// 若协商了 CapXOpsForwardX11，即使未协商 CapXOpsForwardAgent 亦须先写出 ForwardAgentOpt(0) 以保帧位置对齐。
	if s.caps.Has(CapXOpsForwardAgent) || s.caps.Has(CapXOpsForwardX11) {
		dst = EncodeForwardAgentOpt(dst, streams.ForwardAgent)
	}
	if s.caps.Has(CapXOpsForwardX11) {
		dst = EncodeForwardX11Opt(dst, streams.ForwardX11)
	}
	return dst
}

func checkSessionCtxAndPTY(ctx context.Context, streams ports.ExecStreams) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if pty, ok := streams.PTY.Get(); ok && !pty.IsValid() {
		return ports.ErrInvalidArgument
	}
	if ag, ok := streams.ForwardAgent.Get(); ok && (!ag.IsValid() || IsDisabledAgentSpec(ag)) {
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

func (s *RemoteSession) launch(
	ctx context.Context,
	msgType uint32,
	body []byte,
	cmd execution.CommandPlan,
	streams ports.ExecStreams,
	maxBytes uint64,
	stdinSrc io.Reader,
	closeEmptyStdin bool,
) error {
	_, hasScript := cmd.StdinPayload()
	if err := s.beginStart(cmd, streams, maxBytes, stdinSrc != nil || hasScript); err != nil {
		return err
	}
	if err := chanconn.RunWithAbortWatchdog(ctx, func() { _ = s.conn.Close() }, func() error {
		if err := s.fw.Write(msgType, body); err != nil {
			return err
		}
		respType, respBody, err := ReadPacket(s.conn)
		if err != nil {
			return err
		}
		return checkStartedReply(respType, respBody)
	}); err != nil {
		_ = s.Close()
		return err
	}
	if err := s.startBackgroundPumps(stdinSrc, closeEmptyStdin); err != nil {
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

func (s *RemoteSession) beginStart(cmd execution.CommandPlan, streams ports.ExecStreams, maxBytes uint64, hasStdinSrc bool) error {
	if s == nil || !s.valid {
		return ports.ErrClosed
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed.Load() || !s.isAlive() {
		return ports.ErrClosed
	}
	if s.starting || s.started.Load() {
		return ports.ErrInvalidArgument
	}
	if err := ports.ValidateExecStreamsForPlan(cmd, streams, s.stdinTaken); err != nil {
		return err
	}
	if (s.stdinTaken && hasStdinSrc) || (s.stdoutTaken && streams.Stdout != nil) || (s.stderrTaken && streams.Stderr != nil) {
		return ports.ErrInvalidArgument
	}
	s.starting = true
	s.stdoutDst = streams.Stdout
	s.stderrDst = streams.Stderr
	s.maxOutputBytes = maxBytes
	return nil
}

func checkStartedReply(respType uint32, respBody []byte) error {
	if respType != SessMsgStarted {
		return domi18n.EF(ports.ErrCorruptData, domi18n.KeyMuxUnexpectedFrame, domi18n.Str("actual", fmt.Sprintf("%#x", respType)), domi18n.Str("expected", "SessMsgStarted"))
	}
	rd := NewReader(respBody)
	okFlag, e1 := rd.ReadUint32()
	msg, e2 := rd.ReadString()
	if err := cmp.Or(e1, e2); err != nil {
		return err
	}
	if okFlag == 0 {
		errCode := sessStartErrInvalid
		if rd.Remaining() >= 4 {
			if c, cErr := rd.ReadUint32(); cErr == nil {
				errCode = c
			}
		}
		return domi18n.WrapSentinel(mapSessionStartErrSentinel(errCode, msg), domi18n.E(domi18n.KeyMuxRemoteError, domi18n.BoundStr("detail", msg)))
	}
	return nil
}
