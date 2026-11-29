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

// WriteMuxFrame 按 [4B big-endian frameLen][4B big-endian OpenBSD AF][IP pkt] 线缆格式原子写出单个复用 TUN 包帧，
// 严格校验帧长位于 [MinWirePayloadBytes, MaxWirePayloadBytes]（[4, 32768]）区间，防止空包、截断头或超限包破坏流式复用帧边界。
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

// ReadMuxFrame 从流式复用连接读取单个长度前缀 TUN 包帧并校验帧长位于 [MinWirePayloadBytes, MaxWirePayloadBytes] 区间；
// 仅在帧边界读取到 0 字节时返回 io.EOF，帧头或帧体截断一律 fail-closed 返回包装 ports.ErrCorruptData 的错误（绝不包装 io.EOF）。
// 优先复用调用方传入的 scratch 缓冲区以减少高频包转发堆分配。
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

// FramedConn 在客户端将 XOpsCOpenTUN 的长度前缀流封装为满足 [4B AF][IP pkt] 单包边界契约的 io.ReadWriteCloser；
// 每次 Write 原子写入单帧，每次 Read 在目标缓冲足够时精确交付单个完整包（绝不跨包粘合），
// 当调用方以分段 io.ReadFull 消费单包头/体时亦安全缓冲余量；零值恒失败关闭。
//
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

// NewFramedConn 构造基于已协商 XOpsCOpenTUN 底层流的单包帧隧道连接。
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

// Write 将单个 [4B AF][IP pkt] 包作为独立长度前缀帧原子写入复用连接。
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

// Read 读取单个 [4B AF][IP pkt] 包帧：当 dst 足以容纳整包时精确返回单包不跨帧粘合，
// 当 dst 小于单包时保留包尾余量供后续分段读取。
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

// Close 幂等关闭底层复用 TUN 连接。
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

// BridgeMux 在服务端（mux/server_dispatch.go）将客户端长度前缀 TUN 帧流与上游 OpenTUN 字节流双向逐包桥接：
//   - 客户端 -> 上游：逐帧解包并通过 ValidateWireFrame 校验 L3 [4B AF][IP] 后整包写入 remoteTUN；
//   - 上游 -> 客户端：以 bufio + ReadWireFrame 严格按 OpenSSH L3 状态机切分完整单包后加长度前缀写回 muxConn，
//     彻底消除 1–3B 尾分片死锁、跨包粘合、半包切片与静默丢弃；
//   - 任一侧帧失步/畸形、EOF 或 ctx 取消时，恒先取消内部上下文再同步关闭双端连接，杜绝正常关停触发误报 ErrCorruptData。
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
		// 必须先取消内部上下文再关闭双端连接，防止另一方向处于帧中读取时将正常关停误判为 ErrCorruptData。
		cancelBridge()
		closeBoth()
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
