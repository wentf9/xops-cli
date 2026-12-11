package remotesess

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/ports"
)

// idempotentStdinPipe 使 StdinPipe.Close 幂等，并吞掉快速退出命令已关通道引发的 io.EOF/net.ErrClosed。
type idempotentStdinPipe struct {
	w         io.WriteCloser
	closeOnce sync.Once
	closeErr  error
}

func (p *idempotentStdinPipe) Write(b []byte) (int, error) {
	return p.w.Write(b)
}

func (p *idempotentStdinPipe) Close() error {
	p.closeOnce.Do(func() {
		err := p.w.Close()
		if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
			err = nil
		}
		p.closeErr = err
	})
	return p.closeErr
}

func buildCommandStdinReader(cmd execution.CommandPlan, userStdin io.Reader) (io.Reader, bool) {
	scriptBody, hasScript := cmd.StdinPayload()
	if !hasScript {
		return userStdin, false
	}
	return strings.NewReader(scriptBody), true
}

type outputPumpTarget struct {
	dst io.Writer
	src io.Reader
}

func (s *Session) startIOPumps(
	streams ports.ExecStreams,
	maxOutputBytes uint64,
	stdinSrc io.Reader,
	closeEmptyStdin, inTaken, outTaken, errTaken bool,
) error {
	targets := s.collectOutputPumpTargets(streams, outTaken, errTaken)
	if err := s.startOutputPumps(targets, maxOutputBytes); err != nil {
		return err
	}
	if err := s.startClaimedOutputBridges(outTaken, errTaken); err != nil {
		return err
	}
	return s.startStdinPump(stdinSrc, closeEmptyStdin, inTaken)
}

type pipeBridgeTarget struct {
	pw  *io.PipeWriter
	src io.Reader
}

func (s *Session) startClaimedOutputBridges(outTaken, errTaken bool) error {
	bridges := s.collectClaimedBridges(outTaken, errTaken)
	if len(bridges) == 0 {
		return nil
	}
	done := make(chan struct{})
	if err := s.withOpenMuLocked(func() { s.bridgesDone = done }); err != nil {
		close(done)
		return err
	}
	var rem atomic.Int32
	rem.Store(int32(len(bridges)))
	doneOne := func() {
		if rem.Add(-1) == 0 {
			close(done)
		}
	}
	for i, b := range bridges {
		bridge := b
		if err := s.lifeNursery.Go(func(context.Context) error {
			defer doneOne()
			s.pumpClaimedBridge(bridge.pw, bridge.src)
			return nil
		}); err != nil {
			for j := i; j < len(bridges); j++ {
				_ = bridges[j].pw.Close()
				doneOne()
			}
			return ports.ErrClosed
		}
	}
	return nil
}

func (s *Session) collectClaimedBridges(outTaken, errTaken bool) []pipeBridgeTarget {
	s.mu.Lock()
	outW, errW := s.outBridgeW, s.errBridgeW
	s.mu.Unlock()
	var bridges []pipeBridgeTarget
	if outTaken && outW != nil {
		bridges = append(bridges, pipeBridgeTarget{pw: outW, src: s.stdoutPipe})
	}
	if errTaken && errW != nil {
		bridges = append(bridges, pipeBridgeTarget{pw: errW, src: s.stderrPipe})
	}
	return bridges
}

func (s *Session) pumpClaimedBridge(pw *io.PipeWriter, src io.Reader) {
	defer func() { _ = pw.Close() }()
	buf := make([]byte, sessionCopyBufferBytes)
	dropping := false
	for {
		n, rErr := src.Read(buf)
		if n > 0 && !dropping {
			dropping = s.writeBridgeChunk(pw, buf[:n]) != nil
		}
		if rErr != nil {
			if !errors.Is(rErr, io.EOF) && !dropping {
				_ = pw.CloseWithError(rErr)
			}
			return
		}
	}
}

func (s *Session) writeBridgeChunk(pw *io.PipeWriter, chunk []byte) error {
	if s.closed.Load() {
		return ports.ErrClosed
	}
	_, err := pw.Write(chunk)
	return err
}

func (s *Session) closeBridgeWriters() {
	s.mu.Lock()
	outW, errW := s.outBridgeW, s.errBridgeW
	s.mu.Unlock()
	if outW != nil {
		_ = outW.Close()
	}
	if errW != nil {
		_ = errW.Close()
	}
}

func (s *Session) currentBridgesDone() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bridgesDone
}

func (s *Session) collectOutputPumpTargets(streams ports.ExecStreams, outTaken, errTaken bool) []outputPumpTarget {
	var targets []outputPumpTarget
	if !outTaken {
		targets = append(targets, outputPumpTarget{dst: streams.Stdout, src: s.stdoutPipe})
	}
	if !errTaken {
		targets = append(targets, outputPumpTarget{dst: streams.Stderr, src: s.stderrPipe})
	}
	return targets
}

func (s *Session) startOutputPumps(targets []outputPumpTarget, maxOutputBytes uint64) error {
	if len(targets) == 0 {
		return nil
	}
	var budget atomic.Uint64
	done := make(chan struct{})
	if err := s.withOpenMuLocked(func() { s.pumpsDone = done }); err != nil {
		close(done)
		return err
	}
	var rem atomic.Int32
	rem.Store(int32(len(targets)))
	finishOne := func(pErr error) {
		s.recordIOErr(pErr)
		if rem.Add(-1) == 0 {
			close(done)
		}
	}
	for i, tgt := range targets {
		if err := s.spawnOutputPump(tgt.dst, tgt.src, maxOutputBytes, &budget, finishOne); err != nil {
			for j := i; j < len(targets); j++ {
				finishOne(ports.ErrClosed)
			}
			return ports.ErrClosed
		}
	}
	return nil
}

func (s *Session) spawnOutputPump(
	dst io.Writer,
	src io.Reader,
	maxBytes uint64,
	budget *atomic.Uint64,
	finishOne func(error),
) error {
	if dst == nil {
		dst = io.Discard
	}
	if err := s.lifeNursery.Go(func(context.Context) error {
		err := copyBoundedOutput(dst, src, maxBytes, budget, &s.truncated, &s.outMu, &s.discardOutput)
		finishOne(err)
		return nil
	}); err != nil {
		return ports.ErrClosed
	}
	return nil
}

func (s *Session) startStdinPump(stdinSrc io.Reader, closeEmptyStdin, inTaken bool) error {
	if inTaken {
		return nil
	}
	if stdinSrc == nil {
		if closeEmptyStdin {
			_ = s.stdinPipe.Close()
		}
		return nil
	}
	inCtx, cancel := context.WithCancel(context.Background())
	_, cancelable := stdinSrc.(ports.ContextReader)
	done := make(chan struct{})
	if err := s.withOpenMuLocked(func() {
		s.stdinCancel = cancel
		s.stdinDone = done
		s.stdinCancelable = cancelable
	}); err != nil {
		close(done)
		cancel()
		return err
	}
	if err := s.lifeNursery.Go(func(context.Context) error {
		defer close(done)
		defer cancel()
		return copyStdinToPipe(inCtx, s.stdinPipe, stdinSrc)
	}); err != nil {
		close(done)
		cancel()
		return ports.ErrClosed
	}
	return nil
}

func (s *Session) recordIOErr(err error) {
	if err == nil {
		return
	}
	s.ioErrMu.Lock()
	if s.ioErr == nil {
		s.ioErr = err
	}
	s.ioErrMu.Unlock()
}

func (s *Session) firstIOErr() error {
	s.ioErrMu.Lock()
	defer s.ioErrMu.Unlock()
	return s.ioErr
}

func (s *Session) markDiscardOutput() {
	s.outMu.Lock()
	s.discardOutput = true
	s.outMu.Unlock()
}

func (s *Session) cancelStdin() {
	s.mu.Lock()
	cancel := s.stdinCancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (s *Session) currentPumpsDone() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pumpsDone
}

func (s *Session) currentStdinDone() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stdinDone
}

func (s *Session) isStdinCancelable() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stdinCancelable
}

func copyBoundedOutput(
	dst io.Writer,
	src io.Reader,
	maxBytes uint64,
	used *atomic.Uint64,
	truncated *atomic.Bool,
	outMu *sync.Mutex,
	discard *bool,
) error {
	var firstWriteErr error
	buf := make([]byte, sessionCopyBufferBytes)
	for {
		n, rErr := src.Read(buf)
		if n > 0 && dst != nil && firstWriteErr == nil {
			if chunk := sliceWithinOutputBudget(buf[:n], maxBytes, used, truncated); len(chunk) > 0 {
				dst, firstWriteErr = writeGuardedChunk(dst, chunk, outMu, discard)
			}
		}
		if rErr != nil {
			if firstWriteErr != nil {
				return firstWriteErr
			}
			if errors.Is(rErr, io.EOF) {
				return nil
			}
			return rErr
		}
	}
}

func writeGuardedChunk(dst io.Writer, chunk []byte, outMu *sync.Mutex, discard *bool) (io.Writer, error) {
	outMu.Lock()
	defer outMu.Unlock()
	if *discard {
		return io.Discard, nil
	}
	if _, err := dst.Write(chunk); err != nil {
		return io.Discard, err
	}
	return dst, nil
}

func sliceWithinOutputBudget(data []byte, maxBytes uint64, used *atomic.Uint64, truncated *atomic.Bool) []byte {
	if maxBytes == 0 {
		return data
	}
	for {
		cur := used.Load()
		if cur >= maxBytes {
			truncated.Store(true)
			return nil
		}
		rem := maxBytes - cur
		take := min(uint64(len(data)), rem)
		if used.CompareAndSwap(cur, cur+take) {
			if take < uint64(len(data)) {
				truncated.Store(true)
			}
			return data[:take]
		}
	}
}

func copyStdinToPipe(ctx context.Context, dst io.WriteCloser, src io.Reader) error {
	defer func() { _ = dst.Close() }()
	buf := make([]byte, sessionCopyBufferBytes)
	cr, _ := src.(ports.ContextReader)
	for {
		if ctx.Err() != nil {
			return nil
		}
		n, rErr := readStdinChunk(ctx, src, cr, buf)
		if n > 0 && ctx.Err() == nil {
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return nil
			}
		}
		if rErr != nil {
			return nil
		}
	}
}

func readStdinChunk(ctx context.Context, src io.Reader, cr ports.ContextReader, buf []byte) (int, error) {
	if cr != nil {
		return cr.ReadContext(ctx, buf)
	}
	return src.Read(buf)
}
