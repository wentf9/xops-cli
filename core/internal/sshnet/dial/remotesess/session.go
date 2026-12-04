package remotesess

import (
	"context"
	"io"
	"strings"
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

// SessionHooks 为 remotesess.Session 注入来自父 TransportConn 的可选生命周期、ForwardAgent 与诊断回调。
type SessionHooks struct {
	// ActivateAgentForward 在会话启动前激活父连接上的 ForwardAgent 会话 epoch，
	// 返回幂等撤权回调、是否允许发送 auth-agent-req@openssh.com 及硬错误（如目标冲突或上下文取消）。
	ActivateAgentForward func(ctx context.Context, spec inventory.AgentSpec) (revoke func(), allowed bool, err error)
	// OnClose 在会话关闭时恰好在锁外触发一次，用于维护父连接活跃会话快照。
	OnClose func()
	// OnDiag 在锁外发送脱敏诊断记录。
	OnDiag func(ctx context.Context, level uint8, msg string)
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

// Session 封装单条 SSH 会话通道，实现 ports.RemoteSession 与 ports.SubsystemRemoteSession；零值恒失败关闭。
//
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

// New 预绑定 *ssh.Session 的 StdinPipe / StdoutPipe / StderrPipe 并构造受 lifeNursery 监督的 Session。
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

// NewFromChannel 基于原始 "session" ssh.Channel 与请求流构造受 lifeNursery 监督的 Session，
// 统一支持 Start / StartShell / StartSubsystem 与完整 RFC 4254 exit-status/exit-signal 采集（零未托管协程）。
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

// StdinPipe 在 Start/StartShell/StartSubsystem 前借出远端标准输入写入管道（与非空 ExecStreams.Stdin 及 PlanKindScript 互斥）。
func (s *Session) StdinPipe() (io.WriteCloser, error) {
	if err := s.claimPipe(&s.stdinPipeTaken); err != nil {
		return nil, err
	}
	return s.stdinPipe, nil
}

// StdoutPipe 在 Start/StartShell/StartSubsystem 前借出远端标准输出读取管道（与非空 ExecStreams.Stdout 互斥）。
func (s *Session) StdoutPipe() (io.Reader, error) {
	return s.claimOutputBridge(&s.stdoutPipeTaken, &s.outBridgeW)
}

// StderrPipe 在 Start/StartShell/StartSubsystem 前借出远端标准错误读取管道（与非空 ExecStreams.Stderr 互斥）。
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

// Start 在远端会话通道上渲染并启动不可变 CommandPlan（含可选 ForwardAgent、PTY、环境变量与输出上限截断）。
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
	stdinSrc, hasScript := buildCommandStdinReader(cmd, streams.Stdin)
	return s.launchSession(ctx, streams, cmd.MaxOutputBytes(), stdinSrc, hasScript, true, func() error {
		return s.requestExecStart(rendered)
	})
}

// StartShell 在远端会话通道上启动交互式 Shell（可选 ForwardAgent、PTY 与环境变量统一由 streams 承载）。
func (s *Session) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	if err := checkSessionStartArgs(ctx, streams); err != nil {
		return err
	}
	return s.launchSession(ctx, streams, 0, streams.Stdin, false, false, func() error {
		return s.requestShellStart()
	})
}

// StartSubsystem 在远端会话通道上按 RFC 4254 subsystem 请求启动命名子系统（如 netconf / sftp，ADR-019 C1）。
func (s *Session) StartSubsystem(ctx context.Context, subsystem string, streams ports.ExecStreams) error {
	if err := checkSessionStartArgs(ctx, streams); err != nil {
		return err
	}
	if !isValidSubsystemName(subsystem) {
		return ports.ErrInvalidArgument
	}
	return s.launchSession(ctx, streams, 0, streams.Stdin, false, true, func() error {
		return s.requestSubsystemStart(subsystem)
	})
}

func isValidSubsystemName(name string) bool {
	if name == "" || strings.TrimSpace(name) != name {
		return false
	}
	for i := range len(name) {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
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
	if esc, ok := streams.EscapeChar.Get(); ok && !esc.IsValid() {
		return ports.ErrInvalidArgument
	}
	return nil
}

func (s *Session) launchSession(
	ctx context.Context,
	streams ports.ExecStreams,
	maxOutputBytes uint64,
	stdinSrc io.Reader,
	hasScript, closeEmptyStdin bool,
	startOp func() error,
) error {
	inTaken, outTaken, errTaken, err := s.beginStart(streams, stdinSrc != nil, hasScript)
	if err != nil {
		return err
	}
	_, startErr := chanconn.RunMultiplexedOp(ctx, s.lifeNursery, func() (struct{}, error) {
		if eErr := s.applyForwardAgentEnvAndPTY(ctx, streams); eErr != nil {
			s.revokeAgentEpoch()
			return struct{}{}, eErr
		}
		if opErr := startOp(); opErr != nil {
			s.revokeAgentEpoch()
			return struct{}{}, opErr
		}
		return struct{}{}, nil
	}, func(struct{}) {
		s.revokeAgentEpoch()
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
	// 在全部 I/O 泵就绪后与 Close() 共享 s.mu 原子发布 started，
	// 防止 Start 与并发 Close 交错时回滚遗漏或在已关闭会话上返回 nil。
	s.mu.Lock()
	if s.closed.Load() {
		s.mu.Unlock()
		_ = s.Close()
		return ports.ErrClosed
	}
	s.started.Store(true)
	s.mu.Unlock()
	return nil
}

func (s *Session) beginStart(streams ports.ExecStreams, hasStdinSrc, hasScript bool) (inTaken, outTaken, errTaken bool, err error) {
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
	// PlanKindScript 独占远端标准输入，严禁携带非空 streams.Stdin 或与 StdinPipe 混用。
	if hasScript && (streams.Stdin != nil || s.stdinPipeTaken) {
		return false, false, false, ports.ErrInvalidArgument
	}
	if (s.stdinPipeTaken && hasStdinSrc) || (s.stdoutPipeTaken && streams.Stdout != nil) || (s.stderrPipeTaken && streams.Stderr != nil) {
		return false, false, false, ports.ErrInvalidArgument
	}
	s.starting = true
	return s.stdinPipeTaken, s.stdoutPipeTaken, s.stderrPipeTaken, nil
}
