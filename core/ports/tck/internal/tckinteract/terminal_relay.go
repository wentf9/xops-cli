package tckinteract

import (
	"bytes"
	"cmp"
	"context"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

type halfCloseSink struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	closedCh chan struct{}
	once     sync.Once
}

func (s *halfCloseSink) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}
func (s *halfCloseSink) Close() error { s.once.Do(func() { close(s.closedCh) }); return nil }

type waitHalfCloseReader struct {
	gate <-chan struct{}
	r    *strings.Reader
}

func (w *waitHalfCloseReader) Read(p []byte) (int, error) { <-w.gate; return w.r.Read(p) }

func verifyTerminalHalfCloseAndRemoteEOF(t *testing.T, fx TerminalFixture) {
	t.Helper()
	termHC := fx.NewTerminal(t)
	sink := &halfCloseSink{closedCh: make(chan struct{})}
	tail := strings.NewReader("after-half-close")
	err := termHC.WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		return h.Relay(context.Background(), sink, &waitHalfCloseReader{gate: sink.closedCh, r: tail}, nil)
	})
	tckutil.RequireNoErr(t, err, "Relay(local EOF half-close)")
	select {
	case <-sink.closedCh:
	default:
		t.Fatal("localIn EOF 后 Relay 必须半关闭实现 io.Closer 的 remoteIn")
	}
	tckutil.RequireTrue(t, tail.Len() == 0, "localIn 半关闭后 Relay 必须将 remoteOut 剩余数据排空至 EOF")
	if fx.NewBlockingInputTerminal != nil {
		var blkSink bytes.Buffer
		err = fx.NewBlockingInputTerminal(t).WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
			return h.Relay(context.Background(), &blkSink, strings.NewReader("remote-exit-first"), func(context.Context, ports.TerminalSize) error { return nil })
		})
		tckutil.RequireNoErr(t, err, "Relay(remote EOF first with blocking localIn)")
	}
}

type concurrentRelayInSink struct {
	readyOnce sync.Once
	readyCh   chan struct{}
	burstOnce sync.Once
	onBurst   func()
}

func (s *concurrentRelayInSink) trigger() {
	s.readyOnce.Do(func() { close(s.readyCh) })
	s.burstOnce.Do(s.onBurst)
}
func (s *concurrentRelayInSink) Write(p []byte) (int, error) { s.trigger(); return len(p), nil }
func (s *concurrentRelayInSink) Close() error                { s.trigger(); return nil }

type chunkedConcurrentReader struct {
	readyCh <-chan struct{}
	waited  bool
	rem     int
}

func (r *chunkedConcurrentReader) Read(p []byte) (int, error) {
	if !r.waited {
		r.waited = true
		<-r.readyCh
	}
	if r.rem <= 0 {
		return 0, io.EOF
	}
	r.rem--
	return copy(p, "remote-stream-chunk\n"), nil
}

//xops:syncclosure
func withConcurrentWriteRelayHook(writeNotice func() error, fn func(remoteIn io.WriteCloser, remoteOut io.Reader) error) error {
	var errMu sync.Mutex
	var firstErr error
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}
	readyCh := make(chan struct{})
	inSink := &concurrentRelayInSink{
		readyCh: readyCh,
		onBurst: func() {
			for range 32 {
				recordErr(writeNotice())
			}
		},
	}
	outSrc := &chunkedConcurrentReader{readyCh: readyCh, rem: 64}
	defer func() { inSink.onBurst = nil }()
	err := fn(inSink, outSrc)
	errMu.Lock()
	defer errMu.Unlock()
	return cmp.Or(err, firstErr)
}

func verifyTerminalConcurrentWriteDuringRelay(t *testing.T, fx TerminalFixture) {
	t.Helper()
	term := fx.NewTerminal(t)
	err := term.WithRawTerminal(context.Background(), func(h ports.TerminalHandle) error {
		return withConcurrentWriteRelayHook(
			func() error {
				_, wErr := h.Write([]byte("concurrent-notice\n"))
				return wErr
			},
			func(remoteIn io.WriteCloser, remoteOut io.Reader) error {
				return h.Relay(context.Background(), remoteIn, remoteOut, func(context.Context, ports.TerminalSize) error {
					_, wErr := h.Write([]byte("concurrent-resize-notice\n"))
					return wErr
				})
			},
		)
	})
	tckutil.RequireNoErr(t, err, "TerminalHandle.Write concurrent with Relay")
}
