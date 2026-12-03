package memtree

import (
	"cmp"
	"context"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/ports"
)

// SessionFaultConfig 封装 RemoteSession 的仿真输出与错误注入参数。
type SessionFaultConfig struct {
	Output   string
	Outcome  execution.ExecutionOutcome
	StartErr error
	WaitErr  error
}

// RemoteSession 实现 ports.RemoteSession，支持前置管道获取、与 ExecStreams 互斥校验及脚本载荷单次消费。
//
//xops:opaque
//xops:failclosed
type RemoteSession struct {
	mu                                sync.Mutex
	aliveFn                           func() bool
	cfg                               SessionFaultConfig
	initialized                       bool
	started, closed                   atomic.Bool
	stdinPipe, stdoutPipe, stderrPipe *StreamPipe
	scriptStdin                       string
	hasScriptStdin                    bool
}

// NewRemoteSession 构造绑定至底层连接探活回调与故障配置的纯内存远端会话。
func NewRemoteSession(aliveFn func() bool, cfg SessionFaultConfig) *RemoteSession {
	return &RemoteSession{aliveFn: aliveFn, cfg: cfg, initialized: true}
}

func (s *RemoteSession) checkOpen(ctx context.Context, needConn bool) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !s.initialized || s.closed.Load() || (needConn && (s.aliveFn == nil || !s.aliveFn())) {
		return ports.ErrClosed
	}
	return nil
}

func (s *RemoteSession) allocPipe(slot **StreamPipe) (*StreamPipe, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.initialized || s.closed.Load() {
		return nil, ports.ErrClosed
	}
	if s.started.Load() || *slot != nil {
		return nil, ports.ErrInvalidArgument
	}
	*slot = NewStreamPipe()
	return *slot, nil
}

func (s *RemoteSession) StdinPipe() (io.WriteCloser, error) { return s.allocPipe(&s.stdinPipe) }
func (s *RemoteSession) StdoutPipe() (io.Reader, error)     { return s.allocPipe(&s.stdoutPipe) }
func (s *RemoteSession) StderrPipe() (io.Reader, error)     { return s.allocPipe(&s.stderrPipe) }

// BeginStartLocked 在持锁复核会话未关闭、未重复启动且流管道无冲突后标记已启动（仅供包内外白盒复核）。
func (s *RemoteSession) BeginStartLocked(streams ports.ExecStreams) error {
	if !s.initialized || s.closed.Load() {
		return ports.ErrClosed
	}
	if s.started.Load() || (s.stdinPipe != nil && streams.Stdin != nil) || (s.stdoutPipe != nil && streams.Stdout != nil) || (s.stderrPipe != nil && streams.Stderr != nil) {
		return ports.ErrInvalidArgument
	}
	s.started.Store(true)
	return nil
}

func (s *RemoteSession) beginExecLocked(streams ports.ExecStreams, scriptPayload string, hasScript bool) (*StreamPipe, *StreamPipe, error) {
	if hasScript && s.stdinPipe != nil {
		return nil, nil, ports.ErrInvalidArgument
	}
	if err := s.BeginStartLocked(streams); err != nil {
		return nil, nil, err
	}
	if hasScript {
		s.scriptStdin = scriptPayload
		s.hasScriptStdin = true
	}
	return s.stdoutPipe, s.stderrPipe, nil
}

func (s *RemoteSession) emitConfiguredOutput(stdout io.Writer, outPipe, errPipe *StreamPipe) {
	payload := cmp.Or(s.cfg.Output, "tck-ok\n")
	if outPipe != nil {
		_, _ = io.WriteString(outPipe, payload)
		_ = outPipe.Close()
	} else if stdout != nil {
		_, _ = io.WriteString(stdout, payload)
	}
	if errPipe != nil {
		_ = errPipe.Close()
	}
}

func (s *RemoteSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	if err := s.checkOpen(ctx, true); err != nil {
		return err
	}
	if s.cfg.StartErr != nil {
		return s.cfg.StartErr
	}
	if !cmd.IsValid() {
		return ports.ErrInvalidArgument
	}
	scriptPayload, hasScript := cmd.StdinPayload()
	// PlanKindScript 的脚本载荷必须由 Start 经 cmd.StdinPayload() 唯一消费，
	// 严格拒绝调用方通过 streams.Stdin 重复传入（与真实传输层契约一致，防止脚本双发）。
	if hasScript && streams.Stdin != nil {
		return ports.ErrInvalidArgument
	}
	s.mu.Lock()
	outPipe, errPipe, err := s.beginExecLocked(streams, scriptPayload, hasScript)
	s.mu.Unlock()
	if err != nil {
		return err
	}
	s.emitConfiguredOutput(streams.Stdout, outPipe, errPipe)
	return nil
}

// LastScriptStdin 返回最近一次 PlanKindScript 启动时由 Start 唯一消费的脚本标准输入载荷；
// 未初始化、未启动或非脚本执行计划时严格失败关闭返回 ("", false)。
func (s *RemoteSession) LastScriptStdin() (string, bool) {
	if s == nil || !s.initialized {
		return "", false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.hasScriptStdin {
		return "", false
	}
	return s.scriptStdin, true
}

func (s *RemoteSession) StartShell(ctx context.Context, streams ports.ExecStreams) error {
	if err := s.checkOpen(ctx, true); err != nil {
		return err
	}
	if ptyReq, ok := streams.PTY.Get(); ok && !ptyReq.IsValid() {
		return ports.ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.BeginStartLocked(streams)
}

func (s *RemoteSession) ResizePTY(ctx context.Context, size ports.TerminalSize) error {
	if err := s.checkOpen(ctx, false); err != nil {
		return err
	}
	if !size.IsValid() {
		return ports.ErrInvalidTTYSize
	}
	return nil
}

func (s *RemoteSession) Signal(ctx context.Context, sig string) error {
	if err := s.checkOpen(ctx, false); err != nil {
		return err
	}
	if sig == "" {
		return ports.ErrInvalidArgument
	}
	return nil
}

func (s *RemoteSession) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	if err := s.checkOpen(ctx, false); err != nil {
		return nil, err
	}
	if s.cfg.WaitErr != nil {
		return nil, s.cfg.WaitErr
	}
	if !s.started.Load() {
		return nil, ports.ErrInvalidArgument
	}
	if s.cfg.Outcome != nil && s.cfg.Outcome.IsValid() {
		return s.cfg.Outcome, nil
	}
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func (s *RemoteSession) Close() error {
	s.closed.Store(true)
	s.mu.Lock()
	pipes := [3]*StreamPipe{s.stdinPipe, s.stdoutPipe, s.stderrPipe}
	s.mu.Unlock()
	for _, p := range pipes {
		if p != nil {
			_ = p.Close()
		}
	}
	return nil
}
