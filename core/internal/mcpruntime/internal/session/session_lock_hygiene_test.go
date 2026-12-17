package session

import (
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
)

func TestSession_AbortAndCloseInvokeCancelSendOutsideLock(t *testing.T) {
	defer goleak.VerifyNone(t)
	now := time.Date(2026, 4, 15, 0, 0, 0, 0, time.UTC)

	assertCancelSendRunsOutsideLockOnAbort(t, now)
	assertCancelSendRunsOutsideLockOnClose(t, now)
}

func assertCancelSendRunsOutsideLockOnAbort(t *testing.T, now time.Time) {
	t.Helper()
	sess, err := NewSession("sid-lock-abort", now, 1, 4)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer sess.Close(nil)

	rpcID := protocol.IntRequestID(101)
	var called atomic.Bool
	var gotCause error
	_, err = sess.registerPendingElicit(rpcID, func(cause error) {
		// Re-entering Session methods acquiring s.mu would immediately deadlock if s.mu were held!
		if !sess.isElicitAborted() {
			t.Error("expected elicitAborted to be true before cancelSend runs")
		}
		_ = sess.InflightCount()
		gotCause = cause
		called.Store(true)
	})
	if err != nil {
		t.Fatalf("registerPendingElicit: %v", err)
	}

	sess.AbortPendingElicits(io.EOF)
	if !called.Load() || !errors.Is(gotCause, io.EOF) {
		t.Fatalf("expected cancelSend invoked outside lock with io.EOF: called=%v cause=%v", called.Load(), gotCause)
	}
}

func assertCancelSendRunsOutsideLockOnClose(t *testing.T, now time.Time) {
	t.Helper()
	sess, err := NewSession("sid-lock-close", now, 2, 4)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	rpcID := protocol.IntRequestID(102)
	var sendCancelCalled atomic.Bool
	var inflightCancelCalled atomic.Bool
	var gotSendCause error

	_, err = sess.registerPendingElicit(rpcID, func(cause error) {
		if !sess.IsClosed() || !errors.Is(sess.CloseCause(), gate.ErrGateHalted) {
			t.Errorf("expected session closed with ErrGateHalted before cancelSend runs: closed=%v cause=%v", sess.IsClosed(), sess.CloseCause())
		}
		gotSendCause = cause
		sendCancelCalled.Store(true)
	})
	if err != nil {
		t.Fatalf("registerPendingElicit: %v", err)
	}

	reqID := protocol.IntRequestID(202)
	_, err = sess.BeginInflight(reqID, func(cause error) {
		if !sess.IsClosed() {
			t.Error("expected session closed before inflight cancel runs")
		}
		if errors.Is(cause, gate.ErrGateHalted) {
			inflightCancelCalled.Store(true)
		}
	}, true)
	if err != nil {
		t.Fatalf("BeginInflight: %v", err)
	}

	sess.Close(gate.ErrGateHalted)
	if !sendCancelCalled.Load() || !errors.Is(gotSendCause, gate.ErrGateHalted) || !inflightCancelCalled.Load() {
		t.Fatalf("expected both cancelSend and inflight cancel invoked outside lock: send=%v cause=%v inflight=%v",
			sendCancelCalled.Load(), gotSendCause, inflightCancelCalled.Load())
	}
}

func TestSession_CancelInflightVsCloseHaltedSingleLinearization(t *testing.T) {
	defer goleak.VerifyNone(t)
	now := time.Date(2026, 4, 16, 0, 0, 0, 0, time.UTC)

	assertCancelInflightWinsUnlockWindowOverCloseHalted(t, now)
	assertCloseHaltedWinsUnlockWindowOverCancelInflight(t, now)
	assertConcurrentCancelInflightVsCloseHaltedConsistent(t, now)
}

func assertCancelInflightWinsUnlockWindowOverCloseHalted(t *testing.T, now time.Time) {
	t.Helper()
	sess, err := NewSession("sid-race-cancel-wins", now, 1, 4)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	reqCtx, reqCancel := context.WithCancelCause(context.Background())
	defer reqCancel(nil)

	entered := make(chan struct{})
	release := make(chan struct{})
	var firstCall atomic.Bool
	hookCancel := func(cause error) {
		if firstCall.CompareAndSwap(false, true) {
			close(entered)
			<-release
		}
		reqCancel(cause)
	}

	reqID := protocol.IntRequestID(301)
	entry, err := sess.BeginInflight(reqID, hookCancel, true)
	if err != nil {
		t.Fatalf("BeginInflight: %v", err)
	}
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			if !sess.CancelInflight(reqID, "client cancel first") {
				return errors.New("expected CancelInflight to succeed")
			}
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-entered
			// CancelInflight has released s.mu but has NOT yet called reqCancel.
			sess.Close(gate.ErrGateHalted)
			close(release)
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("RunWait: %v", runErr)
	}
	if !entry.WasCancelledByClient() || !errors.Is(entry.CancelCause(), ErrClientCancelled) {
		t.Fatalf("expected ErrClientCancelled winner: cancelled=%v entryCause=%v", entry.WasCancelledByClient(), entry.CancelCause())
	}
	if !errors.Is(context.Cause(reqCtx), ErrClientCancelled) || errors.Is(context.Cause(reqCtx), gate.ErrGateHalted) {
		t.Fatalf("Session.Close(ErrGateHalted) must NOT overwrite CancelInflight winner on reqCtx: got=%v", context.Cause(reqCtx))
	}
}

func assertCloseHaltedWinsUnlockWindowOverCancelInflight(t *testing.T, now time.Time) {
	t.Helper()
	sess, err := NewSession("sid-race-halt-wins", now, 2, 4)
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	reqCtx, reqCancel := context.WithCancelCause(context.Background())
	defer reqCancel(nil)

	entered := make(chan struct{})
	release := make(chan struct{})
	hookCancel := func(cause error) {
		close(entered)
		<-release
		reqCancel(cause)
	}

	reqID := protocol.IntRequestID(302)
	entry, err := sess.BeginInflight(reqID, hookCancel, true)
	if err != nil {
		t.Fatalf("BeginInflight: %v", err)
	}
	var cancelRes atomic.Bool
	runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			sess.Close(gate.ErrGateHalted)
			return nil
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(context.Context) error {
			<-entered
			// Session.Close released s.mu, has not finished reqCancel(ErrGateHalted) yet.
			if !errors.Is(entry.CancelCause(), gate.ErrGateHalted) {
				close(release)
				return errors.New("expected entry.CancelCause() == ErrGateHalted immediately after unlock")
			}
			cancelRes.Store(sess.CancelInflight(reqID, "late cancel"))
			close(release)
			return nil
		})
	})
	if runErr != nil {
		t.Fatalf("RunWait: %v", runErr)
	}
	if cancelRes.Load() || entry.WasCancelledByClient() {
		t.Fatalf("CancelInflight after Close(ErrGateHalted) must fail: res=%v cancelled=%v", cancelRes.Load(), entry.WasCancelledByClient())
	}
	if !errors.Is(context.Cause(reqCtx), gate.ErrGateHalted) {
		t.Fatalf("expected reqCtx cause ErrGateHalted, got=%v", context.Cause(reqCtx))
	}
}

func assertConcurrentCancelInflightVsCloseHaltedConsistent(t *testing.T, now time.Time) {
	t.Helper()
	for i := range 200 {
		sess, err := NewSession("sid-stress", now, uint64(i+1), 4)
		if err != nil {
			t.Fatalf("NewSession(%d): %v", i, err)
		}
		reqCtx, reqCancel := context.WithCancelCause(context.Background())
		reqID := protocol.IntRequestID(int64(i + 1))
		entry, err := sess.BeginInflight(reqID, reqCancel, true)
		if err != nil {
			reqCancel(nil)
			t.Fatalf("BeginInflight(%d): %v", i, err)
		}
		start := make(chan struct{})
		runErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
			if gErr := n.Go(func(context.Context) error {
				<-start
				sess.CancelInflight(reqID, "concurrent cancel")
				return nil
			}); gErr != nil {
				return gErr
			}
			if gErr := n.Go(func(context.Context) error {
				<-start
				sess.Close(gate.ErrGateHalted)
				return nil
			}); gErr != nil {
				return gErr
			}
			close(start)
			return nil
		})
		if runErr != nil {
			reqCancel(nil)
			t.Fatalf("RunWait(%d): %v", i, runErr)
		}
		ctxCause := context.Cause(reqCtx)
		entryCause := entry.CancelCause()
		if entry.WasCancelledByClient() && (errors.Is(ctxCause, gate.ErrGateHalted) || errors.Is(entryCause, gate.ErrGateHalted)) {
			reqCancel(nil)
			t.Fatalf("iter %d: split-brain! WasCancelledByClient=true while halt won: ctxCause=%v entryCause=%v", i, ctxCause, entryCause)
		}
		if !errors.Is(ctxCause, entryCause) {
			reqCancel(nil)
			t.Fatalf("iter %d: ctxCause=%v disagrees with entryCause=%v", i, ctxCause, entryCause)
		}
		reqCancel(nil)
	}
}
