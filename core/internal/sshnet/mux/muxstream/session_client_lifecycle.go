package muxstream

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/ports"
)

// ResizePTY 向已启动的复用会话发送带关联 reqID 的窗口尺寸更新请求。
func (s *RemoteSession) ResizePTY(ctx context.Context, size ports.TerminalSize) error {
	if err := s.checkControlActive(ctx); err != nil {
		return err
	}
	if !size.IsValid() {
		return ports.ErrInvalidTTYSize
	}
	reqID := s.nextCtrlID.Add(1)
	body := AppendU32(AppendU32(AppendU32(nil, reqID), uint32(size.Cols())), uint32(size.Rows()))
	return s.sendSessionControl(ctx, reqID, SessMsgResizePTY, body)
}

// Signal 向已启动的复用会话发送带关联 reqID 的规范化 POSIX 信号。
func (s *RemoteSession) Signal(ctx context.Context, signal string) error {
	if err := s.checkControlActive(ctx); err != nil {
		return err
	}
	norm := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(signal)), "SIG")
	if norm == "" {
		return ports.ErrInvalidArgument
	}
	reqID := s.nextCtrlID.Add(1)
	return s.sendSessionControl(ctx, reqID, SessMsgSignal, AppendStr(AppendU32(nil, reqID), norm))
}

func (s *RemoteSession) checkControlActive(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid || s.closed.Load() || !s.isAlive() {
		return ports.ErrClosed
	}
	if !s.started.Load() {
		return ports.ErrInvalidArgument
	}
	return nil
}

func (s *RemoteSession) sendSessionControl(ctx context.Context, reqID, msgType uint32, body []byte) error {
	ch, err := s.registerCtrlPending(reqID)
	if err != nil {
		return err
	}
	defer s.unregisterCtrlPending(reqID)

	if err := s.fw.Write(msgType, body); err != nil {
		return err
	}
	select {
	case repErr := <-ch:
		return repErr
	case <-s.currentReaderDone():
		return ports.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Wait 等待远端复用会话退出并返回完整封闭 execution.ExecutionOutcome。
// 当 ctx 取消或超时时立即停用本地输出写入、关闭管道与底层连接，O(1) 返回 (OutcomeUnknown, ctx.Err())，
// 绝不因调用方阻塞态 ExecStreams.Stdin 挂死。
func (s *RemoteSession) Wait(ctx context.Context) (execution.ExecutionOutcome, error) {
	if ctx == nil {
		return nil, ports.ErrNilContext
	}
	if s == nil || !s.valid || s.closed.Load() {
		return nil, ports.ErrClosed
	}
	if !s.started.Load() {
		return nil, ports.ErrInvalidArgument
	}
	select {
	case res := <-s.outcomeCh:
		if res.err == nil {
			if ioErr := s.firstIOErr(); ioErr != nil {
				return res.outcome, ioErr
			}
		}
		return res.outcome, res.err
	case <-ctx.Done():
		s.abortWaitOnCancel()
		phase := execution.ExecPhaseCanceled
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			phase = execution.ExecPhaseTimedOut
		}
		out, _ := execution.NewOutcomeUnknown(phase, "mux_wait_canceled", ctx.Err().Error())
		return out, ctx.Err()
	}
}

type writeDeadliner interface {
	SetWriteDeadline(time.Time) error
}

// sendBestEffortCloseFrame 仅在会话已启动后以极短写截止时间尽力发送 SessMsgClose，
// 防止对端黑洞、未读管道或满发送缓冲导致 abortWaitOnCancel / Close 阻塞。
func (s *RemoteSession) sendBestEffortCloseFrame() {
	if !s.started.Load() {
		return
	}
	if wd, ok := s.conn.(writeDeadliner); ok {
		_ = wd.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	}
	_ = s.fw.Write(SessMsgClose, nil)
}

// abortWaitOnCancel 对齐 dial/remotesess：取消 Wait 时立即停用输出缓冲与管道并断开底层帧流，
// 绝不在外部调用方拥有的 ExecStreams.Stdin 读泵上无界等待。
func (s *RemoteSession) abortWaitOnCancel() {
	s.markDiscardOutput()
	s.failAllCtrlPending(ports.ErrClosed)
	s.mu.Lock()
	inW, inR := s.stdinPipeW, s.stdinPipeR
	s.mu.Unlock()
	if inW != nil {
		_ = inW.Close()
	}
	if inR != nil {
		_ = inR.Close()
	}
	s.closeOutputPipesAbort()
	s.sendBestEffortCloseFrame()
	_ = s.conn.Close()
}

// Close 幂等关闭复用会话管道与底层连接并在有界宽限内收敛后台读泵（零泄漏、对阻塞态外部 Stdin 有界解阻）。
func (s *RemoteSession) Close() error {
	if s == nil || !s.valid {
		return nil
	}
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed.Store(true)
		inTaken := s.stdinTaken
		inW, inR := s.stdinPipeW, s.stdinPipeR
		rDone, inDone := s.readerDone, s.stdinPumpDone
		s.mu.Unlock()

		s.markDiscardOutput()
		s.failAllCtrlPending(ports.ErrClosed)
		s.sendBestEffortCloseFrame()
		if inW != nil {
			_ = inW.Close()
		}
		if inR != nil {
			_ = inR.Close()
		}
		s.closeOutputPipesAbort()
		cErr := s.conn.Close()
		if IsBenignIOErr(cErr) {
			cErr = nil
		}
		<-rDone
		if inTaken {
			<-inDone
		} else {
			chanconn.WaitBounded(inDone, chanconn.CloseGraceTimeout)
		}
		s.closeErr = cErr
	})
	return s.closeErr
}
