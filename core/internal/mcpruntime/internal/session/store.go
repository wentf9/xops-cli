package session

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

const sessionIDEntropyBytes = 16

var _ FrameSink = (*NDJSONFrameSink)(nil)

type NDJSONFrameSink struct {
	mu  sync.Mutex
	out io.Writer
}

func NewNDJSONFrameSink(out io.Writer) *NDJSONFrameSink {
	return &NDJSONFrameSink{out: out}
}

func (f *NDJSONFrameSink) CanPushServerRequest() bool { return f != nil && f.out != nil }

func (f *NDJSONFrameSink) SendFrame(ctx context.Context, canonicalJSON []byte) error {
	if f == nil || f.out == nil {
		return ports.ErrApprovalChannelUnavailable
	}
	if err := protocol.ValidateSingleLineJSON(canonicalJSON); err != nil {
		return err
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	frame := make([]byte, len(canonicalJSON)+1)
	copy(frame, canonicalJSON)
	frame[len(canonicalJSON)] = '\n'
	f.mu.Lock()
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			f.mu.Unlock()
			return err
		}
	}
	_, wErr := f.out.Write(frame)
	f.mu.Unlock()
	return wErr
}

func (f *NDJSONFrameSink) SendKeepalive(context.Context) error { return nil }

//xops:opaque
//xops:failclosed
type Store struct {
	mu                 sync.Mutex
	seq                uint64
	maxHTTPSessions    int
	maxQueuedApprovals int
	httpSessions       map[string]*Session
	stdioSessions      map[*Session]struct{}
	valid              bool
}

func NewStore(maxHTTPSessions, maxQueuedApprovals int) *Store {
	return &Store{
		maxHTTPSessions:    maxHTTPSessions,
		maxQueuedApprovals: maxQueuedApprovals,
		httpSessions:       make(map[string]*Session),
		stdioSessions:      make(map[*Session]struct{}),
		valid:              true,
	}
}

func (st *Store) CreateHTTP(
	entropy ports.Entropy,
	now time.Time,
	protoVer string,
	caps protocol.ClientCapabilities,
	evictCause error,
	preCheck func() error,
) (*Session, error) {
	if st == nil || !st.valid {
		return nil, ErrSessionNotInitialized
	}
	var raw [sessionIDEntropyBytes]byte
	if _, err := io.ReadFull(entropy, raw[:]); err != nil {
		return nil, fmt.Errorf("failed to generate session_id: %w", err)
	}
	sid := hex.EncodeToString(raw[:])

	var evicted *Session
	st.mu.Lock()
	if preCheck != nil {
		if err := preCheck(); err != nil {
			st.mu.Unlock()
			return nil, err
		}
	}
	if len(st.httpSessions) >= st.maxHTTPSessions {
		var ok bool
		evicted, ok = evictOldestIdleLocked(st.httpSessions)
		if !ok {
			st.mu.Unlock()
			return nil, protocol.ErrServerBusy
		}
	}
	st.seq++
	sess, err := NewSession(sid, now, st.seq, st.maxQueuedApprovals)
	if err == nil {
		err = sess.CompleteInitialize(protoVer, caps)
	}
	if err != nil {
		st.mu.Unlock()
		if evicted != nil {
			evicted.Close(evictCause)
		}
		return nil, err
	}
	st.httpSessions[sid] = sess
	st.mu.Unlock()

	if evicted != nil {
		evicted.Close(evictCause)
	}
	return sess, nil
}

func evictOldestIdleLocked(sessions map[string]*Session) (*Session, bool) {
	var oldest *Session
	for _, sess := range sessions {
		if sess == nil || sess.InflightCount() > 0 {
			continue
		}
		if oldest == nil || sess.Seq() < oldest.Seq() {
			oldest = sess
		}
	}
	if oldest == nil {
		return nil, false
	}
	delete(sessions, oldest.ID())
	return oldest, true
}

func (st *Store) GetHTTP(id string) (*Session, bool) {
	if st == nil || !st.valid || id == "" {
		return nil, false
	}
	st.mu.Lock()
	sess, ok := st.httpSessions[id]
	st.mu.Unlock()
	return sess, ok && sess != nil
}

func (st *Store) HasHTTP(id string) bool {
	sess, ok := st.GetHTTP(id)
	return ok && !sess.IsClosed()
}

func (st *Store) DeleteHTTP(id string) (*Session, bool) {
	if st == nil || !st.valid || id == "" {
		return nil, false
	}
	st.mu.Lock()
	sess, ok := st.httpSessions[id]
	if ok {
		delete(st.httpSessions, id)
	}
	st.mu.Unlock()
	return sess, ok && sess != nil
}

func (st *Store) RegisterStdio(sess *Session, preCheck func() error) error {
	if st == nil || !st.valid || sess == nil || !sess.IsValid() {
		return ErrSessionNotInitialized
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if preCheck != nil {
		if err := preCheck(); err != nil {
			return err
		}
	}
	st.stdioSessions[sess] = struct{}{}
	return nil
}

func (st *Store) UnregisterStdio(sess *Session) {
	if st == nil || !st.valid || sess == nil {
		return
	}
	st.mu.Lock()
	delete(st.stdioSessions, sess)
	st.mu.Unlock()
}

func (st *Store) CloseAll(cause error) {
	if st == nil || !st.valid {
		return
	}
	st.mu.Lock()
	snap := make([]*Session, 0, len(st.httpSessions)+len(st.stdioSessions))
	for _, sess := range st.httpSessions {
		if sess != nil {
			snap = append(snap, sess)
		}
	}
	for sess := range st.stdioSessions {
		if sess != nil {
			snap = append(snap, sess)
		}
	}
	clear(st.httpSessions)
	clear(st.stdioSessions)
	st.mu.Unlock()
	for _, sess := range snap {
		sess.Close(cause)
	}
}
