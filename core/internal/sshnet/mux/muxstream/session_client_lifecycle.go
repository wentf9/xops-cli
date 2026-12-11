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

func (s *RemoteSession) sendBestEffortCloseFrame() {
	if !s.started.Load() {
		return
	}
	if wd, ok := s.conn.(writeDeadliner); ok {
		_ = wd.SetWriteDeadline(time.Now().Add(20 * time.Millisecond))
	}
	_ = s.fw.Write(SessMsgClose, nil)
}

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
