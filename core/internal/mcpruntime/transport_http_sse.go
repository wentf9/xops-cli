package mcpruntime

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync"

	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

type httpPostSinkMode uint8

const (
	httpPostModeBuffered httpPostSinkMode = iota
	httpPostModeStreamingSSE
	httpPostModeClosed
)

var _ session.FrameSink = (*httpPostFrameSink)(nil)

type httpPostFrameSink struct {
	mu           sync.Mutex
	w            http.ResponseWriter
	flusher      http.Flusher
	sessionID    string
	acceptSSE    bool
	wantsSSEOnly bool
	mode         httpPostSinkMode
	startedSSE   bool
}

func newHTTPPostFrameSink(w http.ResponseWriter, r *http.Request, sessionID string) *httpPostFrameSink {
	flusher, _ := w.(http.Flusher)
	acceptVals := r.Header.Values(headerAccept)
	acceptSSE := session.HasExplicitMediaType(acceptVals, mimeEventStream)
	acceptJSON := session.HasExplicitMediaType(acceptVals, mimeJSON)
	return &httpPostFrameSink{
		w:            w,
		flusher:      flusher,
		sessionID:    sessionID,
		acceptSSE:    acceptSSE,
		wantsSSEOnly: acceptSSE && !acceptJSON,
		mode:         httpPostModeBuffered,
	}
}

func (f *httpPostFrameSink) CanPushServerRequest() bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	ok := f.w != nil && f.flusher != nil && f.acceptSSE && f.mode != httpPostModeClosed
	f.mu.Unlock()
	return ok
}

func (f *httpPostFrameSink) SendFrame(ctx context.Context, canonicalJSON []byte) error {
	if err := protocol.ValidateSingleLineJSON(canonicalJSON); err != nil {
		return err
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if f.mode == httpPostModeClosed || f.w == nil || f.flusher == nil || !f.acceptSSE {
		return ports.ErrApprovalChannelUnavailable
	}
	if f.mode == httpPostModeBuffered {
		f.upgradeToSSELocked()
	}
	if err := writeSSEMessageFrame(f.w, canonicalJSON); err != nil {
		f.mode = httpPostModeClosed
		return err
	}
	f.flusher.Flush()
	return nil
}

func (f *httpPostFrameSink) SendKeepalive(ctx context.Context) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	if f.mode != httpPostModeStreamingSSE || f.w == nil || f.flusher == nil {
		return ports.ErrApprovalChannelUnavailable
	}
	if _, err := io.WriteString(f.w, ": keepalive\n\n"); err != nil {
		f.mode = httpPostModeClosed
		return err
	}
	f.flusher.Flush()
	return nil
}

func (f *httpPostFrameSink) Finish(resp protocol.Response, hasResp, cancelledByClient, halted bool) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mode == httpPostModeClosed || f.w == nil {
		return
	}
	prevMode := f.mode
	f.mode = httpPostModeClosed
	if prevMode == httpPostModeStreamingSSE {
		f.finishStreamingLocked(resp, hasResp, cancelledByClient, halted)
		return
	}
	f.finishBufferedLocked(resp, hasResp, cancelledByClient, halted)
}

func (f *httpPostFrameSink) Close() {
	if f == nil {
		return
	}
	f.mu.Lock()
	f.mode = httpPostModeClosed
	f.mu.Unlock()
}

func (f *httpPostFrameSink) FinishHTTPJSONError(status int, code, msg string, halted bool) {
	if f == nil {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.mode != httpPostModeBuffered || f.startedSSE || f.w == nil {
		return
	}
	f.mode = httpPostModeClosed
	writeHTTPJSONError(f.w, status, code, msg, halted)
}

func (f *httpPostFrameSink) hasStartedSSE() bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	started := f.startedSSE
	f.mu.Unlock()
	return started
}

func (f *httpPostFrameSink) isClosed() bool {
	if f == nil {
		return true
	}
	f.mu.Lock()
	closed := f.mode == httpPostModeClosed
	f.mu.Unlock()
	return closed
}

func (f *httpPostFrameSink) upgradeToSSELocked() {
	f.w.Header().Set(headerContentType, mimeEventStream)
	f.w.Header().Set("Cache-Control", "no-cache")
	if f.sessionID != "" {
		f.w.Header().Set(headerMCPSessionID, f.sessionID)
	}
	f.w.WriteHeader(http.StatusOK)
	f.startedSSE = true
	f.mode = httpPostModeStreamingSSE
}

func (f *httpPostFrameSink) finishStreamingLocked(resp protocol.Response, hasResp, cancelledByClient, halted bool) {
	if !hasResp || (cancelledByClient && !halted) {
		return
	}
	raw, err := protocol.MarshalCanonical(resp)
	if err != nil || protocol.ValidateSingleLineJSON(raw) != nil {
		return
	}
	_ = writeSSEMessageFrame(f.w, raw)
	if f.flusher != nil {
		f.flusher.Flush()
	}
}

func (f *httpPostFrameSink) finishBufferedLocked(resp protocol.Response, hasResp, cancelledByClient, halted bool) {
	if f.sessionID != "" {
		f.w.Header().Set(headerMCPSessionID, f.sessionID)
	}
	if cancelledByClient && !halted {
		f.w.WriteHeader(http.StatusNoContent)
		return
	}
	if !hasResp {
		f.w.WriteHeader(http.StatusAccepted)
		return
	}
	respBytes, err := protocol.MarshalCanonical(resp)
	if err != nil {
		writeHTTPJSONError(f.w, http.StatusInternalServerError, "internal_error", protocol.SanitizeErrorMessage(err.Error()), false)
		return
	}
	status := http.StatusOK
	if halted {
		status = http.StatusServiceUnavailable
	}
	if f.wantsSSEOnly {
		writeSSEResponse(f.w, status, respBytes)
		if f.flusher != nil {
			f.flusher.Flush()
		}
		return
	}
	writeRawJSON(f.w, status, respBytes)
}

func writeSSEMessageFrame(w io.Writer, canonicalJSON []byte) error {
	if _, err := io.WriteString(w, "event: message\ndata: "); err != nil {
		return err
	}
	if _, err := w.Write(canonicalJSON); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n\n")
	return err
}

type httpConnTracker struct {
	mu        sync.Mutex
	draining  bool
	conns     map[net.Conn]struct{}
	handlerWG sync.WaitGroup
	wg        sync.WaitGroup
}

func newHTTPConnTracker() *httpConnTracker {
	return &httpConnTracker{conns: make(map[net.Conn]struct{})}
}

func (t *httpConnTracker) EnterHandler() bool {
	t.mu.Lock()
	if t.draining {
		t.mu.Unlock()
		return false
	}
	t.handlerWG.Add(1)
	t.mu.Unlock()
	return true
}

func (t *httpConnTracker) LeaveHandler() { t.handlerWG.Done() }

func (t *httpConnTracker) OnState(c net.Conn, st http.ConnState) {
	if c == nil {
		return
	}
	switch st {
	case http.StateNew:
		t.mu.Lock()
		if _, exists := t.conns[c]; !exists {
			t.conns[c] = struct{}{}
			t.wg.Add(1)
		}
		t.mu.Unlock()
	case http.StateClosed, http.StateHijacked:
		t.mu.Lock()
		if _, exists := t.conns[c]; exists {
			delete(t.conns, c)
			t.wg.Done()
		}
		t.mu.Unlock()
	}
}

func (t *httpConnTracker) Drain() {
	t.mu.Lock()
	t.draining = true
	t.mu.Unlock()
	t.handlerWG.Wait()
	t.wg.Wait()
}

func wrapDrainingHTTPHandler(conns *httpConnTracker, base http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !conns.EnterHandler() {
			writeHTTPJSONError(w, http.StatusServiceUnavailable, "server_closed", ErrServerClosed.Error(), false)
			return
		}
		defer conns.LeaveHandler()
		base.ServeHTTP(w, r)
	})
}
