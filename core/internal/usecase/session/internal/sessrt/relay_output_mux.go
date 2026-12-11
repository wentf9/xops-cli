package sessrt

import (
	"bytes"
	"context"
	"io"
	"sync"
)

const (
	relayRemoteChCap = 8
	relayNoticeChCap = 16
)

type relayOutputMux struct {
	remoteCh        chan []byte
	noticeCh        chan []byte
	abortCh         chan struct{}
	abortOnce       sync.Once
	closeRemoteOnce sync.Once
	pending         []byte
}

func newRelayOutputMux() *relayOutputMux {
	return &relayOutputMux{
		remoteCh: make(chan []byte, relayRemoteChCap),
		noticeCh: make(chan []byte, relayNoticeChCap),
		abortCh:  make(chan struct{}),
	}
}

func (m *relayOutputMux) WriteRemote(ctx context.Context, p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	select {
	case <-m.abortCh:
		return 0, io.ErrClosedPipe
	case <-ctx.Done():
		return 0, ctx.Err()
	default:
	}
	buf := bytes.Clone(p)
	select {
	case m.remoteCh <- buf:
		return len(p), nil
	case <-m.abortCh:
		return 0, io.ErrClosedPipe
	case <-ctx.Done():
		return 0, ctx.Err()
	}
}

func (m *relayOutputMux) CloseRemote() {
	m.closeRemoteOnce.Do(func() { close(m.remoteCh) })
}

func (m *relayOutputMux) EnqueueNotice(msg string) {
	if msg == "" {
		return
	}
	select {
	case m.noticeCh <- []byte(msg):
	default:
	}
}

func (m *relayOutputMux) Abort() {
	m.abortOnce.Do(func() { close(m.abortCh) })
}

func (m *relayOutputMux) Read(p []byte) (int, error) {
	if len(m.pending) > 0 {
		n := copy(p, m.pending)
		m.pending = m.pending[n:]
		return n, nil
	}
	select {
	case chunk := <-m.noticeCh:
		return m.serveChunk(p, chunk)
	default:
	}
	select {
	case <-m.abortCh:
		return m.readAfterStop(p)
	default:
	}
	select {
	case chunk := <-m.noticeCh:
		return m.serveChunk(p, chunk)
	case chunk, ok := <-m.remoteCh:
		if !ok {
			return m.readAfterStop(p)
		}
		return m.serveChunk(p, chunk)
	case <-m.abortCh:
		return m.readAfterStop(p)
	}
}

func (m *relayOutputMux) DrainNotices() []byte {
	var out []byte
	if len(m.pending) > 0 {
		out = append(out, m.pending...)
		m.pending = nil
	}
	for {
		select {
		case chunk := <-m.noticeCh:
			out = append(out, chunk...)
		default:
			return out
		}
	}
}

func (m *relayOutputMux) readAfterStop(p []byte) (int, error) {
	select {
	case chunk := <-m.noticeCh:
		return m.serveChunk(p, chunk)
	default:
		return 0, io.EOF
	}
}

func (m *relayOutputMux) serveChunk(p, chunk []byte) (int, error) {
	if len(chunk) == 0 {
		return 0, nil
	}
	n := copy(p, chunk)
	if n < len(chunk) {
		m.pending = chunk[n:]
	}
	return n, nil
}

type relayRemoteWriter struct {
	ctx context.Context
	mux *relayOutputMux
}

func (w relayRemoteWriter) Write(p []byte) (int, error) {
	return w.mux.WriteRemote(w.ctx, p)
}
