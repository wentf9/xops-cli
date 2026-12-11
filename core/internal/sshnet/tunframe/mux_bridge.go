package tunframe

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

const muxFrameLengthBytes = 4

func WriteMuxFrame(w io.Writer, pkt []byte) error {
	return writeMuxFrameBuf(w, pkt, nil)
}

func writeMuxFrameBuf(w io.Writer, pkt, scratch []byte) error {
	if len(pkt) < MinWirePayloadBytes {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyMuxTUNFrameInvalid,
			domi18n.Int("size", len(pkt)), domi18n.Int("min", MinWirePayloadBytes), domi18n.Int("max", MaxWirePayloadBytes))
	}
	if len(pkt) > MaxWirePayloadBytes {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyMuxTUNFrameInvalid,
			domi18n.Int("size", len(pkt)), domi18n.Int("min", MinWirePayloadBytes), domi18n.Int("max", MaxWirePayloadBytes))
	}
	need := muxFrameLengthBytes + len(pkt)
	var frame []byte
	if cap(scratch) >= need {
		frame = scratch[:need]
	} else {
		frame = make([]byte, need)
	}
	binary.BigEndian.PutUint32(frame[:muxFrameLengthBytes], uint32(len(pkt)))
	copy(frame[muxFrameLengthBytes:], pkt)
	return WriteFull(w, frame)
}

func ReadMuxFrame(r io.Reader, scratch []byte) ([]byte, error) {
	var hdr [muxFrameLengthBytes]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.EOF
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyMuxTUNFrameInvalid,
				domi18n.Int("size", 0), domi18n.Int("min", MinWirePayloadBytes), domi18n.Int("max", MaxWirePayloadBytes))
		}
		return nil, err
	}
	frameLen := binary.BigEndian.Uint32(hdr[:])
	if frameLen < MinWirePayloadBytes || frameLen > MaxWirePayloadBytes {
		return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyMuxTUNFrameInvalid,
			domi18n.Uint64("size", uint64(frameLen)), domi18n.Int("min", MinWirePayloadBytes), domi18n.Int("max", MaxWirePayloadBytes))
	}
	var dst []byte
	if len(scratch) >= int(frameLen) {
		dst = scratch[:frameLen]
	} else {
		dst = make([]byte, frameLen)
	}
	if _, err := io.ReadFull(r, dst); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, domi18n.EF(ports.ErrCorruptData, domi18n.KeyMuxTUNFrameInvalid,
				domi18n.Uint64("size", uint64(frameLen)), domi18n.Int("min", MinWirePayloadBytes), domi18n.Int("max", MaxWirePayloadBytes))
		}
		return nil, err
	}
	return dst, nil
}

//xops:opaque
//xops:failclosed
type FramedConn struct {
	conn      io.ReadWriteCloser
	txMu      sync.Mutex
	rxMu      sync.Mutex
	txBuf     []byte
	rxBuf     []byte
	rxRem     []byte
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
	valid     bool
}

func NewFramedConn(conn io.ReadWriteCloser) (*FramedConn, error) {
	if conn == nil {
		return nil, ports.ErrClosed
	}
	return &FramedConn{
		conn:  conn,
		txBuf: make([]byte, muxFrameLengthBytes+MaxWirePayloadBytes),
		rxBuf: make([]byte, MaxWirePayloadBytes),
		valid: true,
	}, nil
}

func (c *FramedConn) Write(p []byte) (int, error) {
	if c == nil || !c.valid || c.closed.Load() {
		return 0, ports.ErrClosed
	}
	c.txMu.Lock()
	defer c.txMu.Unlock()
	if c.closed.Load() {
		return 0, ports.ErrClosed
	}
	if err := writeMuxFrameBuf(c.conn, p, c.txBuf); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *FramedConn) Read(dst []byte) (int, error) {
	if c == nil || !c.valid || c.closed.Load() {
		return 0, ports.ErrClosed
	}
	c.rxMu.Lock()
	defer c.rxMu.Unlock()
	if c.closed.Load() {
		return 0, ports.ErrClosed
	}
	if len(c.rxRem) > 0 {
		n := copy(dst, c.rxRem)
		c.rxRem = c.rxRem[n:]
		return n, nil
	}
	pkt, err := ReadMuxFrame(c.conn, c.rxBuf)
	if err != nil {
		if c.closed.Load() && !errors.Is(err, io.EOF) {
			return 0, ports.ErrClosed
		}
		return 0, err
	}
	n := copy(dst, pkt)
	if n < len(pkt) {
		c.rxRem = pkt[n:]
	}
	return n, nil
}

func (c *FramedConn) Close() error {
	if c == nil || !c.valid {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.closeErr = c.conn.Close()
	})
	return c.closeErr
}

func CancelThenClose(cancel, closeFn func()) {
	if cancel != nil {
		cancel()
	}
	if closeFn != nil {
		closeFn()
	}
}

func BridgeMux(ctx context.Context, muxConn, remoteTUN io.ReadWriteCloser) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if muxConn == nil || remoteTUN == nil {
		return ports.ErrClosed
	}
	bridgeCtx, cancelBridge := context.WithCancel(ctx)
	var closeOnce sync.Once
	closeBoth := func() {
		closeOnce.Do(func() {
			_ = muxConn.Close()
			_ = remoteTUN.Close()
		})
	}
	shutdown := func() {
		CancelThenClose(cancelBridge, closeBoth)
	}
	defer shutdown()
	if err := ctx.Err(); err != nil {
		return err
	}

	var state bridgeState
	runErr := conc.RunScoped(bridgeCtx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			<-c.Done()
			closeBoth()
			return nil
		}); err != nil {
			return err
		}
		return runMuxBridgeLoops(wCtx, muxConn, remoteTUN, &state, shutdown)
	})
	return resolveBridgeResult(ctx, state.loadErr(), runErr)
}

type bridgeState struct {
	mu       sync.Mutex
	firstErr error
}

func (s *bridgeState) record(ctx context.Context, err error) {
	if err == nil || ctx.Err() != nil || isBenignBridgeErr(err) {
		return
	}
	s.mu.Lock()
	if s.firstErr == nil {
		s.firstErr = err
	}
	s.mu.Unlock()
}

func (s *bridgeState) loadErr() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.firstErr
}

func runMuxBridgeLoops(
	ctx context.Context,
	muxConn, remoteTUN io.ReadWriteCloser,
	state *bridgeState,
	shutdown func(),
) error {
	return conc.RunWait(ctx, func(pCtx context.Context, cn *conc.Nursery) error {
		if err := cn.Go(func(tCtx context.Context) error {
			state.record(tCtx, pumpClientToRemote(tCtx, muxConn, remoteTUN))
			shutdown()
			return nil
		}); err != nil {
			return err
		}
		state.record(pCtx, pumpRemoteToClient(pCtx, muxConn, remoteTUN))
		shutdown()
		return nil
	})
}

func resolveBridgeResult(outerCtx context.Context, firstErr, runErr error) error {
	if firstErr != nil {
		return firstErr
	}
	if outerCtx.Err() != nil {
		return outerCtx.Err()
	}
	if errors.Is(runErr, context.Canceled) {
		return nil
	}
	return runErr
}

func pumpClientToRemote(ctx context.Context, muxConn io.Reader, remoteTUN io.Writer) error {
	br := bufio.NewReaderSize(muxConn, muxFrameLengthBytes+MaxWirePayloadBytes)
	buf := make([]byte, MaxWirePayloadBytes)
	for {
		frame, err := ReadMuxFrame(br, buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if err := ValidateWireFrame(frame); err != nil {
			return err
		}
		if err := WriteFull(remoteTUN, frame); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

func pumpRemoteToClient(ctx context.Context, muxConn io.Writer, remoteTUN io.Reader) error {
	br := bufio.NewReaderSize(remoteTUN, MaxWirePayloadBytes)
	rxBuf := make([]byte, MaxWirePayloadBytes)
	txBuf := make([]byte, muxFrameLengthBytes+MaxWirePayloadBytes)
	for {
		frame, err := ReadWireFrame(br, rxBuf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		if err := writeMuxFrameBuf(muxConn, frame, txBuf); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
	}
}

func isBenignBridgeErr(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, ports.ErrClosed) ||
		errors.Is(err, context.Canceled)
}
