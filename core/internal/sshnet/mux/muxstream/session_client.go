package muxstream

import (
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

// RemoteSession 通过独立帧流实现 ports.RemoteSession 与具名可选接口 ports.SubsystemRemoteSession，
// 严格保持管道互斥、缓冲解耦与零泄漏语义；零值恒失败关闭。
//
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

// NewRemoteSession 在已通过 XOpsCOpenSession 握手的连接上构造客户端 RemoteSession（默认开启全部 v2 能力）。
func NewRemoteSession(lifeNursery *conc.Nursery, isAlive func() bool, conn io.ReadWriteCloser) (*RemoteSession, error) {
	return NewRemoteSessionWithCaps(lifeNursery, isAlive, conn, AllXOpsCaps)
}

// NewRemoteSessionWithCaps 在已通过 XOpsCOpenSession 握手的连接上构造绑定精确协商能力掩码的 RemoteSession。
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

// StdinPipe 在 Start/StartShell 前借出远端标准输入写入管道（与 ExecStreams.Stdin 互斥）。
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

// StdoutPipe 在 Start/StartShell 前借出带独立缓冲的远端标准输出读取管道（与 ExecStreams.Stdout 互斥）。
func (s *RemoteSession) StdoutPipe() (io.Reader, error) {
	return s.claimOutputPipe(&s.stdoutTaken, &s.stdoutPipe)
}

// StderrPipe 在 Start/StartShell 前借出带独立缓冲的远端标准错误读取管道（与 ExecStreams.Stderr 互斥）。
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

// Start 通过 ControlMaster 启动远端不可变 CommandPlan 执行。
func (s *RemoteSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	if err := checkSessionCtxAndPTY(ctx, streams); err != nil {
		return err
	}
	if !cmd.IsValid() {
		return ports.ErrInvalidArgument
	}
	if err := s.checkForwardAgentCap(streams); err != nil {
		return err
	}
	cmdJSON, err := EncodeCommandPlan(cmd)
	if err != nil {
		return err
	}
	body := s.appendSessionAttrs(AppendBytes(nil, cmdJSON), streams)
	_, hasScript := cmd.StdinPayload()
	// 保持 closeEmptyStdin=true（Stdin==nil 时仍发 1 枚 SessMsgStdinEOF），兼容尚未升级的 v1.5.0 ControlMaster 服务端。
	return s.launch(ctx, SessMsgStartExec, body, streams, cmd.MaxOutputBytes(), streams.Stdin, hasScript, true)
}

// StartShell 通过 ControlMaster 启动远端交互式 Shell。
func (s *RemoteSession) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	if err := checkSessionCtxAndPTY(ctx, streams); err != nil {
		return err
	}
	if err := s.checkForwardAgentCap(streams); err != nil {
		return err
	}
	body := s.appendSessionAttrs(nil, streams)
	return s.launch(ctx, SessMsgStartShell, body, streams, 0, streams.Stdin, false, false)
}

// StartSubsystem 实现 ports.SubsystemRemoteSession，通过 ControlMaster 启动指定远端 SSH 子系统。
func (s *RemoteSession) StartSubsystem(ctx context.Context, subsystem string, streams ports.ExecStreams) error {
	if err := checkSessionCtxAndPTY(ctx, streams); err != nil {
		return err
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
	if err := s.checkForwardAgentCap(streams); err != nil {
		return err
	}
	body := s.appendSessionAttrs(AppendStr(nil, subsystem), streams)
	return s.launch(ctx, SessMsgStartSubsystem, body, streams, 0, streams.Stdin, false, true)
}

func (s *RemoteSession) checkForwardAgentCap(streams ports.ExecStreams) error {
	if s == nil || !s.valid {
		return ports.ErrClosed
	}
	if streams.ForwardAgent.IsSome() && !s.caps.Has(CapXOpsForwardAgent) {
		return domi18n.EF(ports.ErrUnsupported, domi18n.KeyMuxCapNotNegotiated, domi18n.Str("feature", "forward_agent"))
	}
	return nil
}

func (s *RemoteSession) appendSessionAttrs(dst []byte, streams ports.ExecStreams) []byte {
	dst = EncodePTYAndEnv(dst, streams.PTY, streams.Env)
	if s.caps.Has(CapXOpsForwardAgent) {
		dst = EncodeForwardAgentOpt(dst, streams.ForwardAgent)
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
	if esc, ok := streams.EscapeChar.Get(); ok && !esc.IsValid() {
		return ports.ErrInvalidArgument
	}
	return nil
}

func (s *RemoteSession) launch(ctx context.Context, msgType uint32, body []byte, streams ports.ExecStreams, maxBytes uint64, stdinSrc io.Reader, hasScript, closeEmptyStdin bool) error {
	if err := s.beginStart(streams, maxBytes, stdinSrc != nil || hasScript, hasScript); err != nil {
		return err
	}
	// 启动握手受 chanconn.RunWithAbortWatchdog 监督，确保对端黑洞时 ctx 取消立即 O(1) 解阻。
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

func (s *RemoteSession) beginStart(streams ports.ExecStreams, maxBytes uint64, hasStdinSrc, hasScript bool) error {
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
	// PlanKindScript 独占远端标准输入，严禁携带非空 streams.Stdin 或与 StdinPipe 混用。
	if hasScript && (streams.Stdin != nil || s.stdinTaken) {
		return ports.ErrInvalidArgument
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
	if err := FirstErr(e1, e2); err != nil {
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
