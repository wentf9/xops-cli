package muxstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"go.uber.org/goleak"
)

type testMuxFrame struct {
	msgType uint32
	body    []byte
}

func newOverflowTestListener(t *testing.T) (*RemoteListener, net.Conn) {
	t.Helper()
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	c1, c2 := net.Pipe()
	ln, err := NewRemoteListener(n, c1, "tcp", "127.0.0.1:0")
	if err != nil {
		_ = c1.Close()
		_ = c2.Close()
		_ = n.Close()
		t.Fatalf("NewRemoteListener: %v", err)
	}
	t.Cleanup(func() {
		_ = c2.Close()
		_ = ln.Close()
		_ = n.Close()
	})
	return ln, c2
}

func fillPendingCloseQueue(ln *RemoteListener) {
	// Hold closeQueueMu to fill the queue deterministically without 4096 wire frames.
	ln.closeQueueMu.Lock()
	for i := range maxPendingCloseQueueLen {
		ln.closeQueue = append(ln.closeQueue, pendingStreamClose{id: uint32(i + 1)})
	}
	ln.closeQueueMu.Unlock()
}

func assertFailClosedOnFrames(t *testing.T, ln *RemoteListener, peer net.Conn, frames []testMuxFrame) {
	t.Helper()
	if err := peer.SetWriteDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatalf("SetWriteDeadline: %v", err)
	}
	for i, f := range frames {
		err := WritePacket(peer, f.msgType, f.body)
		if err == nil {
			continue
		}
		if i > 0 && (errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed)) {
			break
		}
		t.Fatalf("WritePacket frame %d (type=%#x): %v", i, f.msgType, err)
	}
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-ln.closedCh:
	case <-timer.C:
		t.Fatal("listener closedCh did not close after closeQueue overflow")
	}
	if conn, err := ln.Accept(); !errors.Is(err, net.ErrClosed) {
		if conn != nil {
			_ = conn.Close()
		}
		t.Fatalf("Accept after closeQueue overflow = (%v, %v), want net.ErrClosed", conn, err)
	}
	if err := ln.Close(); err != nil {
		t.Fatalf("Close after overflow: %v", err)
	}
}

func TestRemoteListener_CloseQueueOverflowAndLifeNurseryCancel(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("life_nursery_cancel_closes_open_listener", func(t *testing.T) {
		n, err := conc.NewNursery(context.Background())
		if err != nil {
			t.Fatalf("NewNursery: %v", err)
		}
		c1, c2 := net.Pipe()
		defer func() { _ = c2.Close() }()
		ln, err := NewRemoteListener(n, c1, "tcp", "127.0.0.1:0")
		if err != nil {
			_ = c1.Close()
			_ = n.Close()
			t.Fatalf("NewRemoteListener: %v", err)
		}
		if err := n.Close(); err != nil {
			t.Fatalf("Nursery.Close with open RemoteListener: %v", err)
		}
		if _, err := ln.Accept(); err == nil {
			t.Fatal("Accept after lifeNursery cancel returned nil, want error")
		}
	})

	t.Run("enqueue_close_overflow_fails_closed", func(t *testing.T) {
		ln, c2 := newOverflowTestListener(t)
		for i := range maxAcceptQueueLen {
			ln.acceptCh <- newMuxAcceptedConn(uint32(i+1), ln, ln.localAddr, muxAddr{network: "tcp", address: "127.0.0.1:1"})
		}
		fillPendingCloseQueue(ln)
		// Because c2 is not reading, closeSenderLoop may pop at most 1 item and block on c1.Write;
		// sending 2 LstMsgAccept frames while acceptCh is full guarantees hitting
		// maxPendingCloseQueueLen in readLoop -> handleAcceptFrame and failing closed.
		assertFailClosedOnFrames(t, ln, c2, []testMuxFrame{
			{msgType: LstMsgAccept, body: AppendStr(AppendStr(AppendU32(nil, 10001), "tcp"), "127.0.0.1:10001")},
			{msgType: LstMsgAccept, body: AppendStr(AppendStr(AppendU32(nil, 10002), "tcp"), "127.0.0.1:10002")},
		})
	})

	t.Run("data_overflow_close_queue_full_fails_closed", func(t *testing.T) {
		ln, c2 := newOverflowTestListener(t)
		// Register two streams already at maxAcceptedConnBufBytes: handleFrame removes the first
		// stream on overflow, so a second stream guarantees overflow if closeSenderLoop popped 1 slot.
		const firstID, secondID uint32 = 20001, 20002
		for _, id := range []uint32{firstID, secondID} {
			ac := newMuxAcceptedConn(id, ln, ln.localAddr, muxAddr{network: "tcp", address: "127.0.0.1:1"})
			ac.buf = *bytes.NewBuffer(make([]byte, maxAcceptedConnBufBytes))
			ln.mu.Lock()
			ln.streams[id] = ac
			ln.mu.Unlock()
		}
		fillPendingCloseQueue(ln)
		assertFailClosedOnFrames(t, ln, c2, []testMuxFrame{
			{msgType: LstMsgData, body: AppendBytes(AppendU32(nil, firstID), []byte{0x42})},
			{msgType: LstMsgData, body: AppendBytes(AppendU32(nil, secondID), []byte{0x42})},
		})
	})
}
