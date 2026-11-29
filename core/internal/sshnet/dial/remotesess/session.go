package remotesess

import (
	"context"
	"io"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

// Session 封装单条 *ssh.Session，实现 ports.RemoteSession；零值恒失败关闭。
//
//xops:opaque
//xops:failclosed
type Session struct {
	lifeNursery *conc.Nursery
	isAlive     func() bool
	sshSess     *ssh.Session
	stdinPipe   io.WriteCloser
	stdoutPipe  io.Reader
	stderrPipe  io.Reader

	mu              sync.Mutex
	stdinPipeTaken  bool
	stdoutPipeTaken bool
	stderrPipeTaken bool
	starting        bool
	outBridgeW      *io.PipeWriter
	errBridgeW      *io.PipeWriter
	bridgesDone     chan struct{}

	outMu         sync.Mutex
	discardOutput bool
	ioErrMu       sync.Mutex
	ioErr         error
	pumpsDone     chan struct{}
	stdinCancel   context.CancelFunc

	started   atomic.Bool
	truncated atomic.Bool
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
	valid     bool
}

// New 预绑定 StdinPipe / StdoutPipe / StderrPipe 并构造受 lifeNursery 监督的 Session。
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
		bridgesDone: done,
		valid:       true,
	}, nil
}

// StdinPipe 在 Start/StartShell 前借出远端标准输入写入管道（与非空 ExecStreams.Stdin 及 PlanKindScript 互斥）。
func (s *Session) StdinPipe() (io.WriteCloser, error) {
	if err := s.claimPipe(&s.stdinPipeTaken); err != nil {
		return nil, err
	}
	return s.stdinPipe, nil
}

// StdoutPipe 在 Start/StartShell 前借出远端标准输出读取管道（与非空 ExecStreams.Stdout 互斥）。
// 底层由独立 lifeNursery 监督的 io.Pipe 桥接：该流到达 EOF 时立即独立关闭写端（解耦 stderr 与 Wait），
// 且在 Session.Close 时 O(1) 关闭写端以解除半开 TCP 黑洞下的读取阻塞（ADR-015）。
func (s *Session) StdoutPipe() (io.Reader, error) {
	return s.claimOutputBridge(&s.stdoutPipeTaken, &s.outBridgeW)
}

// StderrPipe 在 Start/StartShell 前借出远端标准错误读取管道（与非空 ExecStreams.Stderr 互斥）。
// 底层由独立 lifeNursery 监督的 io.Pipe 桥接：该流到达 EOF 时立即独立关闭写端（解耦 stdout 与 Wait），
// 且在 Session.Close 时 O(1) 关闭写端以解除半开 TCP 黑洞下的读取阻塞（ADR-015）。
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

// Start 在远端会话通道上渲染并启动不可变 CommandPlan（含可选 PTY、环境变量、脚本 stdin 投递与输出上限截断）。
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
	stdinSrc := buildCommandStdinReader(cmd, streams.Stdin)
	return s.launchSession(ctx, streams, cmd.MaxOutputBytes(), stdinSrc, true, func() error {
		return s.sshSess.Start(rendered)
	})
}

// StartShell 在远端会话通道上启动交互式 Shell（可选 PTY 与环境变量统一由 streams 承载）。
func (s *Session) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	if err := checkSessionStartArgs(ctx, streams); err != nil {
		return err
	}
	return s.launchSession(ctx, streams, 0, streams.Stdin, false, func() error {
		return s.sshSess.Shell()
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
	return nil
}

func (s *Session) launchSession(
	ctx context.Context,
	streams ports.ExecStreams,
	maxOutputBytes uint64,
	stdinSrc io.Reader,
	closeEmptyStdin bool,
	startOp func() error,
) error {
	inTaken, outTaken, errTaken, err := s.beginStart(streams, stdinSrc != nil)
	if err != nil {
		return err
	}
	_, startErr := chanconn.RunMultiplexedOp(ctx, s.lifeNursery, func() (struct{}, error) {
		if eErr := s.applyEnvAndPTY(ctx, streams); eErr != nil {
			return struct{}{}, eErr
		}
		return struct{}{}, startOp()
	}, func(struct{}) {
		_ = s.sshSess.Close()
	})
	if startErr != nil {
		_ = s.Close()
		return startErr
	}
	s.started.Store(true)
	if err := s.startIOPumps(streams, maxOutputBytes, stdinSrc, closeEmptyStdin, inTaken, outTaken, errTaken); err != nil {
		_ = s.Close()
		return err
	}
	return nil
}

func (s *Session) beginStart(streams ports.ExecStreams, hasStdinSrc bool) (inTaken, outTaken, errTaken bool, err error) {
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
	if (s.stdinPipeTaken && hasStdinSrc) || (s.stdoutPipeTaken && streams.Stdout != nil) || (s.stderrPipeTaken && streams.Stderr != nil) {
		return false, false, false, ports.ErrInvalidArgument
	}
	s.starting = true
	return s.stdinPipeTaken, s.stdoutPipeTaken, s.stderrPipeTaken, nil
}

type setenvPayload struct {
	Name  string
	Value string
}

func (s *Session) applyEnvAndPTY(ctx context.Context, streams ports.ExecStreams) error {
	if len(streams.Env) > 0 {
		for _, k := range slices.Sorted(maps.Keys(streams.Env)) {
			if err := ctx.Err(); err != nil {
				return err
			}
			// 按 OpenSSH SendEnv 惯例：服务端 AcceptEnv 拒绝（ok==false）不中断启动，仅透传传输级错误。
			if _, err := s.sshSess.SendRequest("env", true, ssh.Marshal(&setenvPayload{Name: k, Value: streams.Env[k]})); err != nil {
				return err
			}
		}
	}
	if ptyReq, ok := streams.PTY.Get(); ok {
		sz := ptyReq.Size()
		if err := s.sshSess.RequestPty(ptyReq.Term(), int(sz.Rows()), int(sz.Cols()), defaultPTYModes()); err != nil {
			return err
		}
	}
	return nil
}

func defaultPTYModes() ssh.TerminalModes {
	return ssh.TerminalModes{
		ssh.ECHO:          1,
		ssh.TTY_OP_ISPEED: 14400,
		ssh.TTY_OP_OSPEED: 14400,
	}
}
