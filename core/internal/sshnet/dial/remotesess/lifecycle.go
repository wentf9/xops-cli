package remotesess

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

// ResizePTY 在 lifeNursery 监督下向远端会话发送 RFC 4254 window-change 窗口尺寸更新请求（防黑洞阻塞）。
func (s *Session) ResizePTY(ctx context.Context, size ports.TerminalSize) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid || s.closed.Load() || !s.isAlive() {
		return ports.ErrClosed
	}
	if !size.IsValid() {
		return ports.ErrInvalidTTYSize
	}
	_, err := chanconn.RunMultiplexedOp(ctx, s.lifeNursery, func() (struct{}, error) {
		return struct{}{}, s.sshSess.WindowChange(int(size.Rows()), int(size.Cols()))
	}, nil)
	return err
}

// Signal 在 lifeNursery 监督下向远端进程发送规范化 POSIX 信号（如 "INT"、"TERM"、"KILL"，兼容可选 "SIG" 前缀）。
func (s *Session) Signal(ctx context.Context, signal string) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid || s.closed.Load() || !s.isAlive() {
		return ports.ErrClosed
	}
	norm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(signal)), "SIG")
	if norm == "" {
		return ports.ErrInvalidArgument
	}
	_, err := chanconn.RunMultiplexedOp(ctx, s.lifeNursery, func() (struct{}, error) {
		return struct{}{}, s.sshSess.Signal(ssh.Signal(norm))
	}, nil)
	return err
}

// Wait 在上游连接 lifeNursery 监督下等待远端进程退出、排空输出泵并映射为封闭 execution.ExecutionOutcome。
// 对端进入半开黑洞且 ctx 取消/超时时立即返回 OutcomeUnknown 与 ctx.Err()，绝不永久挂起。
func (s *Session) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if s == nil || !s.valid || s.closed.Load() {
		return nil, ports.ErrClosed
	}
	if !s.started.Load() {
		return nil, ports.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		s.abortWaitOnCancel()
		return s.buildWaitOutcome(ctx, err, nil)
	}
	_, waitErr := chanconn.RunMultiplexedOp(ctx, s.lifeNursery, func() (struct{}, error) {
		return struct{}{}, s.sshSess.Wait()
	}, nil)
	if ctx.Err() != nil {
		s.abortWaitOnCancel()
		return s.buildWaitOutcome(ctx, ctx.Err(), nil)
	}
	select {
	case <-s.currentPumpsDone():
	case <-ctx.Done():
		s.abortWaitOnCancel()
		return s.buildWaitOutcome(ctx, ctx.Err(), nil)
	}
	s.cancelStdin()
	return s.buildWaitOutcome(ctx, waitErr, s.firstIOErr())
}

func (s *Session) abortWaitOnCancel() {
	s.markDiscardOutput()
	s.closeBridgeWriters()
	s.cancelStdin()
	_ = s.sshSess.Close()
}

func (s *Session) buildWaitOutcome(ctx context.Context, waitErr, ioErr error) (execution.ExecutionOutcome, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		phase := execution.ExecPhaseCanceled
		if errors.Is(ctxErr, context.DeadlineExceeded) {
			phase = execution.ExecPhaseTimedOut
		}
		out, _ := execution.NewOutcomeUnknown(phase, "wait_canceled", ctxErr.Error())
		return out, ctxErr
	}
	trunc := s.truncated.Load()
	if waitErr == nil {
		out, err := execution.NewOutcomeCompleted(execution.NewExitCode(0), trunc)
		if err == nil && ioErr != nil {
			return out, ioErr
		}
		return out, err
	}
	var exitErr *ssh.ExitError
	if errors.As(waitErr, &exitErr) {
		out, err := buildExitErrorOutcome(exitErr, trunc)
		if err == nil && ioErr != nil {
			return out, ioErr
		}
		return out, err
	}
	var missingErr *ssh.ExitMissingError
	if errors.As(waitErr, &missingErr) {
		out, err := execution.NewOutcomeCompleted(execution.NewExitUnknown(missingErr.Error()), trunc)
		if err == nil && ioErr != nil {
			return out, ioErr
		}
		return out, err
	}
	out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "transport_lost", waitErr.Error())
	return out, waitErr
}

func buildExitErrorOutcome(exitErr *ssh.ExitError, truncated bool) (execution.ExecutionOutcome, error) {
	if sigName := exitErr.Signal(); sigName != "" {
		sig, err := execution.NewExitSignal(sigName, false, exitErr.Msg())
		if err != nil {
			return execution.NewOutcomeCompleted(execution.NewExitUnknown(exitErr.Error()), truncated)
		}
		return execution.NewOutcomeCompleted(sig, truncated)
	}
	return execution.NewOutcomeCompleted(execution.NewExitCode(int32(exitErr.ExitStatus())), truncated)
}

// Close 幂等关闭远端会话通道、停用本地输出写入、O(1) 关闭借出管道桥接写端并在有界宽限内收敛排空（零泄漏）。
func (s *Session) Close() error {
	if s == nil || !s.valid {
		return nil
	}
	s.closeOnce.Do(func() {
		s.closed.Store(true)
		s.markDiscardOutput()
		s.closeBridgeWriters()
		s.cancelStdin()
		sessErr := s.sshSess.Close()
		if errors.Is(sessErr, io.EOF) || errors.Is(sessErr, net.ErrClosed) {
			sessErr = nil
		}
		chanconn.WaitBounded(s.currentPumpsDone(), chanconn.CloseGraceTimeout)
		chanconn.WaitBounded(s.currentBridgesDone(), chanconn.CloseGraceTimeout)
		s.closeErr = sessErr
	})
	return s.closeErr
}
