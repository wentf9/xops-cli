package remotesess

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	windowChangePayload struct {
		Columns uint32
		Rows    uint32
		Width   uint32
		Height  uint32
	}
	signalReqPayload struct {
		Signal string
	}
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
		if s.ch == nil {
			return struct{}{}, s.sshSess.WindowChange(int(size.Rows()), int(size.Cols()))
		}
		req := windowChangePayload{
			Columns: uint32(size.Cols()),
			Rows:    uint32(size.Rows()),
			Width:   uint32(size.Cols()) * 8,
			Height:  uint32(size.Rows()) * 8,
		}
		_, rErr := s.ch.SendRequest("window-change", false, ssh.Marshal(&req))
		return struct{}{}, rErr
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
		if s.ch == nil {
			return struct{}{}, s.sshSess.Signal(ssh.Signal(norm))
		}
		_, rErr := s.ch.SendRequest("signal", false, ssh.Marshal(&signalReqPayload{Signal: norm}))
		return struct{}{}, rErr
	}, nil)
	return err
}

// Wait 在上游连接 lifeNursery 监督下等待远端进程退出、排空输出泵并映射为封闭 execution.ExecutionOutcome。
// 对端进入半开黑洞且 ctx 取消/超时时立即返回 OutcomeUnknown 与 ctx.Err()，退出后立刻撤销会话 ForwardAgent epoch。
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
	if s.ch != nil {
		return s.waitChannelSession(ctx)
	}
	return s.waitLegacySession(ctx)
}

func (s *Session) waitChannelSession(ctx context.Context) (execution.ExecutionOutcome, error) {
	var res channelExitResult
	select {
	case res = <-s.exitCh:
	case <-ctx.Done():
		s.abortWaitOnCancel()
		return s.buildWaitOutcome(ctx, ctx.Err(), nil)
	}
	s.revokeAgentEpoch()
	select {
	case <-s.currentPumpsDone():
	case <-ctx.Done():
		s.abortWaitOnCancel()
		return s.buildWaitOutcome(ctx, ctx.Err(), nil)
	}
	s.cancelAndDrainStdin()
	return s.buildChannelOutcome(ctx, res, s.firstIOErr())
}

func (s *Session) waitLegacySession(ctx context.Context) (execution.ExecutionOutcome, error) {
	s.mu.Lock()
	isLegacySub := s.subsystemLegacy
	s.mu.Unlock()
	if isLegacySub {
		select {
		case <-s.currentPumpsDone():
		case <-ctx.Done():
			s.abortWaitOnCancel()
			return s.buildWaitOutcome(ctx, ctx.Err(), nil)
		}
		s.revokeAgentEpoch()
		s.cancelAndDrainStdin()
		return s.buildWaitOutcome(ctx, nil, s.firstIOErr())
	}
	_, waitErr := chanconn.RunMultiplexedOp(ctx, s.lifeNursery, func() (struct{}, error) {
		return struct{}{}, s.sshSess.Wait()
	}, nil)
	s.revokeAgentEpoch()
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
	s.cancelAndDrainStdin()
	return s.buildWaitOutcome(ctx, waitErr, s.firstIOErr())
}

func (s *Session) abortWaitOnCancel() {
	s.revokeAgentEpoch()
	s.markDiscardOutput()
	s.closeBridgeWriters()
	s.cancelStdin()
	s.closeUnderlying()
	if s.isStdinCancelable() {
		chanconn.WaitBounded(s.currentStdinDone(), chanconn.CloseGraceTimeout)
	}
}

// cancelAndDrainStdin 取消标准输入泵；当输入源实现 ports.ContextReader 时在有界宽限内等待泵协程收敛（零孤儿协程）。
func (s *Session) cancelAndDrainStdin() {
	s.cancelStdin()
	if s.isStdinCancelable() {
		chanconn.WaitBounded(s.currentStdinDone(), chanconn.CloseGraceTimeout)
	}
}

func (s *Session) buildChannelOutcome(ctx context.Context, res channelExitResult, ioErr error) (execution.ExecutionOutcome, error) {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return s.buildWaitOutcome(ctx, ctxErr, nil)
	}
	trunc := s.truncated.Load()
	if res.err != nil {
		out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "transport_lost", res.err.Error())
		return out, res.err
	}
	var (
		out execution.ExecutionOutcome
		err error
	)
	switch {
	case res.hasCode:
		out, err = execution.NewOutcomeCompleted(execution.NewExitCode(res.exitCode), trunc)
	case res.hasSignal:
		sig, sErr := execution.NewExitSignal(res.signalName, res.coreDumped, res.signalMsg)
		if sErr != nil {
			out, err = execution.NewOutcomeCompleted(execution.NewExitUnknown(res.signalMsg), trunc)
		} else {
			out, err = execution.NewOutcomeCompleted(sig, trunc)
		}
	default:
		out, err = execution.NewOutcomeCompleted(execution.NewExitUnknown("remote exited without exit status or signal"), trunc)
	}
	if err == nil && ioErr != nil {
		return out, ioErr
	}
	return out, err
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

func collectChannelExit(reqs <-chan *ssh.Request) channelExitResult {
	var res channelExitResult
	for msg := range reqs {
		switch msg.Type {
		case "exit-status":
			if len(msg.Payload) < 4 {
				res.err = ports.ErrCorruptData
				continue
			}
			res.hasCode = true
			res.exitCode = int32(binary.BigEndian.Uint32(msg.Payload))
		case "exit-signal":
			var sigval struct {
				Signal     string
				CoreDumped bool
				Error      string
				Lang       string
			}
			if err := ssh.Unmarshal(msg.Payload, &sigval); err != nil {
				res.err = err
				continue
			}
			res.hasSignal = true
			res.signalName = sigval.Signal
			res.coreDumped = sigval.CoreDumped
			res.signalMsg = sigval.Error
		default:
			if msg.WantReply {
				_ = msg.Reply(false, nil)
			}
		}
	}
	return res
}

// Close 幂等关闭远端会话通道、撤销会话 ForwardAgent epoch、停用本地输出写入并在有界宽限内收敛排空（零泄漏）。
func (s *Session) Close() error {
	if s == nil || !s.valid {
		return nil
	}
	s.closeOnce.Do(func() {
		// 与 setAgentRevoke 共享 s.mu 建立严格全序：确保关闭与异步启动撤权登记间零 epoch 泄漏窗口。
		s.mu.Lock()
		s.closed.Store(true)
		revokeFn := s.agentRevoke
		s.agentRevoke = nil
		s.mu.Unlock()
		if revokeFn != nil {
			revokeFn()
		}
		s.markDiscardOutput()
		s.closeBridgeWriters()
		s.cancelStdin()
		var sessErr error
		if s.ch != nil {
			sessErr = s.ch.Close()
		} else if s.sshSess != nil {
			sessErr = s.sshSess.Close()
		}
		if errors.Is(sessErr, io.EOF) || errors.Is(sessErr, net.ErrClosed) {
			sessErr = nil
		}
		chanconn.WaitBounded(s.currentPumpsDone(), chanconn.CloseGraceTimeout)
		chanconn.WaitBounded(s.currentBridgesDone(), chanconn.CloseGraceTimeout)
		if s.isStdinCancelable() {
			chanconn.WaitBounded(s.currentStdinDone(), chanconn.CloseGraceTimeout)
		}
		chanconn.WaitBounded(s.exitDone, chanconn.CloseGraceTimeout)
		if s.hooks.OnClose != nil {
			s.hooks.OnClose()
		}
		s.closeErr = sessErr
	})
	return s.closeErr
}
