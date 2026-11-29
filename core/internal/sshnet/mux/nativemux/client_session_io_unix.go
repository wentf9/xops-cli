//go:build unix

package nativemux

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
)

func (s *RemoteSession) wireStdinPump(stdinTaken bool, stdinPipeR, stdinSrc io.Reader, inW *os.File, closeEmptyStdin bool) error {
	if stdinTaken {
		return s.startStdinPump(stdinPipeR, inW)
	}
	if stdinSrc != nil {
		return s.startStdinPump(stdinSrc, inW)
	}
	if closeEmptyStdin {
		_ = inW.Close()
	}
	return nil
}

func (s *RemoteSession) startOutputPumps(outR, errR *os.File) (<-chan struct{}, error) {
	outDone := make(chan struct{})
	s.mu.Lock()
	s.outDone = outDone
	s.mu.Unlock()
	if err := s.deps.LifeNursery.Go(func(context.Context) error {
		defer close(outDone)
		var wg sync.WaitGroup
		wg.Add(1)
		if gErr := s.deps.LifeNursery.Go(func(context.Context) error {
			defer wg.Done()
			s.pumpPipeOutput(false, errR)
			return nil
		}); gErr != nil {
			wg.Done()
			_ = errR.Close()
		}
		s.pumpPipeOutput(true, outR)
		wg.Wait()
		return nil
	}); err != nil {
		close(outDone)
		return nil, ports.ErrClosed
	}
	return outDone, nil
}

func (s *RemoteSession) pumpPipeOutput(isStdout bool, r *os.File) {
	defer func() { _ = r.Close() }()
	defer s.closeOutputPipeEOF(isStdout)
	buf := make([]byte, muxstream.CopyChunkBytes)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			s.deliverOutputChunk(isStdout, buf[:n])
		}
		if err != nil {
			return
		}
	}
}

func (s *RemoteSession) deliverOutputChunk(isStdout bool, data []byte) {
	if s.closed.Load() {
		return
	}
	s.mu.Lock()
	bp, dst, maxB := s.stdoutPipe, s.stdoutDst, s.maxOutputBytes
	if !isStdout {
		bp, dst = s.stderrPipe, s.stderrDst
	}
	s.mu.Unlock()
	if bp != nil {
		bp.WriteChunk(data)
		return
	}
	if dst == nil {
		return
	}
	chunk := muxstream.SliceOutputBudget(data, maxB, &s.outputUsed, &s.truncated)
	if len(chunk) == 0 {
		return
	}
	s.writeGuardedOutput(isStdout, dst, chunk)
}

func (s *RemoteSession) writeGuardedOutput(isStdout bool, dst io.Writer, chunk []byte) {
	s.outMu.Lock()
	defer s.outMu.Unlock()
	if s.discardOutput {
		return
	}
	if _, err := dst.Write(chunk); err != nil {
		s.ioErrMu.Lock()
		if s.ioErr == nil {
			s.ioErr = err
		}
		s.ioErrMu.Unlock()
		s.mu.Lock()
		if isStdout {
			s.stdoutDst = io.Discard
		} else {
			s.stderrDst = io.Discard
		}
		s.mu.Unlock()
	}
}

func (s *RemoteSession) closeOutputPipeEOF(isStdout bool) {
	s.mu.Lock()
	var bp *muxstream.BufferedPipe
	if isStdout {
		bp, s.stdoutPipe = s.stdoutPipe, nil
	} else {
		bp, s.stderrPipe = s.stderrPipe, nil
	}
	s.mu.Unlock()
	if bp != nil {
		bp.CloseEOF()
	}
}

func (s *RemoteSession) startStdinPump(src io.Reader, inW *os.File) error {
	done := make(chan struct{})
	s.mu.Lock()
	s.stdinPumpDone = done
	s.mu.Unlock()
	if err := s.deps.LifeNursery.Go(func(context.Context) error {
		defer close(done)
		defer func() { _ = inW.Close() }()
		_, _ = io.Copy(inW, src)
		return nil
	}); err != nil {
		close(done)
		return ports.ErrClosed
	}
	return nil
}

func (s *RemoteSession) startCtrlReader(conn *net.UnixConn, outDone <-chan struct{}) error {
	done := make(chan struct{})
	s.mu.Lock()
	s.ctrlDone = done
	s.mu.Unlock()
	if err := s.deps.LifeNursery.Go(func(nCtx context.Context) error {
		defer close(done)
		ctrlCtx, cancelCtrl := context.WithCancel(nCtx)
		defer cancelCtrl()
		s.mu.Lock()
		alreadyClosed := s.closed.Load()
		if !alreadyClosed {
			s.ctrlCancel = cancelCtrl
		}
		s.mu.Unlock()
		if alreadyClosed {
			cancelCtrl()
		}
		s.readCtrlLoop(ctrlCtx, conn, outDone)
		return nil
	}); err != nil {
		close(done)
		return ports.ErrClosed
	}
	return nil
}

func (s *RemoteSession) readCtrlLoop(ctx context.Context, conn *net.UnixConn, outDone <-chan struct{}) {
	defer s.closeSessionPipesOnExit()
	defer waitDoneChan(outDone)
	for {
		msgType, body, err := muxstream.ReadPacket(conn)
		if err != nil {
			// 先等输出泵排空缓冲的 stdout/stderr 再释放退出结果，避免信号杀死无 EXIT_MESSAGE 时丢失输出或数据竞争。
			waitDoneChan(outDone)
			s.closeSessionPipesOnExit()
			out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "mux_native_transport_lost", err.Error())
			s.pushOutcome(waitResult{outcome: out, err: err})
			return
		}
		switch msgType {
		case STTYAllocFail:
			if s.deps.EmitDiag != nil {
				s.deps.EmitDiag(ctx, 2, "mux", s.deps.Endpoint, "native ControlMaster reported MUX_S_TTY_ALLOC_FAIL")
			}
		case SExitMessage:
			s.handleExitMessage(body, outDone)
			return
		}
	}
}

func (s *RemoteSession) handleExitMessage(body []byte, outDone <-chan struct{}) {
	rd := muxstream.NewReader(body)
	_, e1 := rd.ReadUint32() // sessionID
	code, e2 := rd.ReadUint32()
	waitDoneChan(outDone)
	s.closeSessionPipesOnExit()
	if dErr := muxstream.FirstErr(e1, e2); dErr != nil {
		out, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "mux_native_exit_corrupt", dErr.Error())
		s.pushOutcome(waitResult{outcome: out, err: dErr})
		return
	}
	var status execution.ExitStatus
	if int32(code) < 0 {
		// 原生 OpenSSH 对未携带明确退出码的会话（如信号终止或 0xffffffff）回报负值，映射为 ExitUnknown。
		status = execution.NewExitUnknown("native mux session exited with unknown status")
	} else {
		status = execution.NewExitCode(int32(code))
	}
	out, _ := execution.NewOutcomeCompleted(status, s.truncated.Load())
	s.pushOutcome(waitResult{outcome: out})
}

func waitDoneChan(done <-chan struct{}) {
	if done != nil {
		<-done
	}
}

func (s *RemoteSession) closeSessionPipesOnExit() {
	s.closeOutputPipeEOF(true)
	s.closeOutputPipeEOF(false)
	s.mu.Lock()
	pR := s.stdinPipeR
	s.mu.Unlock()
	if pR != nil {
		_ = pR.Close()
	}
}

func (s *RemoteSession) pushOutcome(res waitResult) {
	select {
	case s.outcomeCh <- res:
	default:
	}
}

// ResizePTY 向原生 OpenSSH ControlMaster 主进程发送 SIGWINCH 通知终端尺寸变化（无虚构 MUX_C_TERM_CHNG）。
func (s *RemoteSession) ResizePTY(ctx context.Context, size ports.TerminalSize) error {
	if err := s.checkControlActive(ctx); err != nil {
		return err
	}
	if !size.IsValid() {
		return ports.ErrInvalidTTYSize
	}
	return SignalMasterWINCH(s.deps.MasterPID)
}

// Signal 在原生 PROTOCOL.mux v4 协议中无对应帧类型，校验活跃状态后诚实返回 ports.ErrUnsupported。
func (s *RemoteSession) Signal(ctx context.Context, signal string) error {
	if err := s.checkControlActive(ctx); err != nil {
		return err
	}
	if strings.TrimSpace(signal) == "" {
		return ports.ErrInvalidArgument
	}
	return ports.ErrUnsupported
}

func (s *RemoteSession) checkControlActive(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || !s.valid || s.closed.Load() || !s.deps.IsAlive() {
		return ports.ErrClosed
	}
	if !s.started.Load() {
		return ports.ErrInvalidArgument
	}
	return nil
}

// Wait 等待原生会话退出帧并交付封闭 execution.ExecutionOutcome，取消时 O(1) 中止。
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
			s.ioErrMu.Lock()
			ioErr := s.ioErr
			s.ioErrMu.Unlock()
			if ioErr != nil {
				return res.outcome, ioErr
			}
		}
		return res.outcome, res.err
	case <-ctx.Done():
		_ = s.Close()
		phase := execution.ExecPhaseCanceled
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			phase = execution.ExecPhaseTimedOut
		}
		out, _ := execution.NewOutcomeUnknown(phase, "mux_wait_canceled", ctx.Err().Error())
		return out, ctx.Err()
	}
}

// Close 幂等关闭所有原生管道句柄与控制套接字并回收全部后台协程（零 FD / goroutine 泄漏）。
func (s *RemoteSession) Close() error {
	if s == nil || !s.valid {
		return nil
	}
	s.closeOnce.Do(func() {
		s.outMu.Lock()
		s.discardOutput = true
		s.outMu.Unlock()
		s.mu.Lock()
		s.closed.Store(true)
		inTaken := s.stdinTaken
		inW, outR, errR, ctrl := s.inW, s.outR, s.errR, s.ctrlConn
		cancelCtrl := s.ctrlCancel
		s.ctrlCancel = nil
		pW, pR := s.stdinPipeW, s.stdinPipeR
		outBP, errBP := s.stdoutPipe, s.stderrPipe
		s.stdoutPipe, s.stderrPipe = nil, nil
		cDone, oDone, iDone := s.ctrlDone, s.outDone, s.stdinPumpDone
		s.mu.Unlock()
		if cancelCtrl != nil {
			cancelCtrl()
		}
		closePipesAndConn(pW, pR, outBP, errBP, inW, outR, errR, ctrl, &s.closeErr)
		<-cDone
		<-oDone
		if inTaken {
			<-iDone
		} else {
			chanconn.WaitBounded(iDone, chanconn.CloseGraceTimeout)
		}
	})
	return s.closeErr
}

func closePipesAndConn(
	pW *io.PipeWriter, pR *io.PipeReader,
	outBP, errBP *muxstream.BufferedPipe,
	inW, outR, errR *os.File,
	ctrl *net.UnixConn,
	closeErr *error,
) {
	if pW != nil {
		_ = pW.Close()
	}
	if pR != nil {
		_ = pR.Close()
	}
	if outBP != nil {
		outBP.CloseAbort()
	}
	if errBP != nil {
		errBP.CloseAbort()
	}
	closeFiles(inW, outR, errR)
	if ctrl != nil {
		if cErr := ctrl.Close(); cErr != nil && !muxstream.IsBenignIOErr(cErr) {
			*closeErr = cErr
		}
	}
}
