// Package muxstream 提供 PROTOCOL.mux v4 线缆编解码与跨平台 XOps 流式复用桥接原语。
package muxstream

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	MaxPacketBytes = 1 << 20
	CopyChunkBytes = 32 * 1024
	// DefaultHalfCloseDrainTimeout 限制终态回复后的半关闭排空时长，防 Windows afunix.sys 立即 closesocket 引发 WSAECONNRESET。
	DefaultHalfCloseDrainTimeout = 250 * time.Millisecond
)

type HalfWriteCloser interface {
	CloseWrite() error
}

type SyncFrameWriter struct {
	mu     sync.Mutex
	w      io.Writer
	closed atomic.Bool
	failed atomic.Bool
	err    error
}

func NewSyncFrameWriter(w io.Writer) *SyncFrameWriter {
	return &SyncFrameWriter{w: w}
}

func (fw *SyncFrameWriter) Write(msgType uint32, body []byte) error {
	if fw == nil || fw.w == nil || fw.closed.Load() {
		return net.ErrClosed
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed.Load() {
		return net.ErrClosed
	}
	if fw.err != nil {
		return fw.err
	}
	err := WritePacket(fw.w, msgType, body)
	if err != nil && !errors.Is(err, ports.ErrLimitExceeded) {
		fw.err = err
		fw.failed.Store(true)
	}
	return err
}

// WriteFinal 原子写出终态帧并封锁后续写出，保证终态帧（如 LstMsgListenerClosed）之后不会再出现任何帧。
func (fw *SyncFrameWriter) WriteFinal(msgType uint32, body []byte) error {
	if fw == nil || fw.w == nil || fw.closed.Load() {
		return net.ErrClosed
	}
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if fw.closed.Load() {
		return net.ErrClosed
	}
	fw.closed.Store(true)
	if fw.err != nil {
		return fw.err
	}
	err := WritePacket(fw.w, msgType, body)
	if err != nil && !errors.Is(err, ports.ErrLimitExceeded) {
		fw.err = err
		fw.failed.Store(true)
	}
	return err
}

// Close 无锁封锁后续 Write/WriteFinal，确保关流路径不会与阻塞在底层 io.Writer 的写协程死锁。
func (fw *SyncFrameWriter) Close() {
	if fw == nil {
		return
	}
	fw.closed.Store(true)
}

// Failed 报告底层传输是否已发生不可恢复写错误（排除写前包长超限校验错误）。
func (fw *SyncFrameWriter) Failed() bool {
	return fw != nil && fw.failed.Load()
}

func SpliceStreams(ctx context.Context, left, right io.ReadWriteCloser) error {
	return spliceCore(ctx, left, right, true)
}

func SpliceStreamsStrict(ctx context.Context, left, right io.ReadWriteCloser) error {
	return spliceCore(ctx, left, right, false)
}

func spliceCore(ctx context.Context, left, right io.ReadWriteCloser, allowHalfClose bool) error {
	var once sync.Once
	closeBoth := func() {
		once.Do(func() {
			_ = left.Close()
			_ = right.Close()
		})
	}
	defer closeBoth()
	return conc.RunScoped(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error {
			<-c.Done()
			closeBoth()
			return nil
		}); err != nil {
			return err
		}
		return conc.RunWait(wCtx, func(_ context.Context, cn *conc.Nursery) error {
			if err := cn.Go(func(context.Context) error {
				copyDirection(right, left, allowHalfClose, closeBoth)
				return nil
			}); err != nil {
				return err
			}
			copyDirection(left, right, allowHalfClose, closeBoth)
			return nil
		})
	})
}

func copyDirection(dst io.Writer, src io.Reader, allowHalfClose bool, closeBoth func()) {
	buf := make([]byte, CopyChunkBytes)
	if _, err := io.CopyBuffer(dst, src, buf); err != nil {
		closeBoth()
		return
	}
	if allowHalfClose {
		if hc, ok := dst.(HalfWriteCloser); ok {
			if cwErr := hc.CloseWrite(); cwErr == nil {
				return
			}
		}
	}
	closeBoth()
}

func IsBenignIOErr(err error) bool {
	return errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrClosedPipe) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, fs.ErrClosed) ||
		errors.Is(err, ports.ErrClosed) ||
		errors.Is(err, context.Canceled)
}

// GracefulHalfClose 写出终态帧后半关闭并有界等对端关闭，防 Windows afunix.sys 触发 WSAECONNRESET。
func GracefulHalfClose(conn net.Conn, maxWait time.Duration) {
	if conn == nil {
		return
	}
	if hc, ok := conn.(HalfWriteCloser); ok {
		_ = hc.CloseWrite()
	}
	if maxWait <= 0 {
		maxWait = DefaultHalfCloseDrainTimeout
	}
	_ = conn.SetReadDeadline(time.Now().Add(maxWait))
	var drain [64]byte
	for {
		if _, err := conn.Read(drain[:]); err != nil {
			return
		}
	}
}
