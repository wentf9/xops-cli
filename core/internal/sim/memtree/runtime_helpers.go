package memtree

import (
	"bytes"
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"math/bits"
	"net"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/ports"
)

type Addr string

func (a Addr) Network() string { return "sim" }
func (a Addr) String() string  { return string(a) }

type MemListener struct {
	addr    Addr
	expired *atomic.Bool
}

func NewMemListener(addr string, expired *atomic.Bool) *MemListener {
	return &MemListener{addr: Addr(addr), expired: expired}
}
func (l *MemListener) Addr() net.Addr { return l.addr }
func (l *MemListener) Close() error {
	if l != nil && l.expired != nil && l.expired.Load() {
		return ports.ErrHandleExpired
	}
	return nil
}
func (l *MemListener) Accept() (net.Conn, error) { return nil, cmp.Or(l.Close(), ports.ErrClosed) }

type EchoConn struct {
	mu     sync.Mutex
	addr   Addr
	buf    bytes.Buffer
	closed bool
}

func NewEchoConn(addr string) *EchoConn { return &EchoConn{addr: Addr(addr)} }
func (c *EchoConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.EOF
	}
	return c.buf.Read(p)
}
func (c *EchoConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, ports.ErrClosed
	}
	return c.buf.Write(p)
}
func (c *EchoConn) Close() error                     { c.mu.Lock(); c.closed = true; c.mu.Unlock(); return nil }
func (c *EchoConn) LocalAddr() net.Addr              { return c.addr }
func (c *EchoConn) RemoteAddr() net.Addr             { return c.addr }
func (c *EchoConn) SetDeadline(time.Time) error      { return nil }
func (c *EchoConn) SetReadDeadline(time.Time) error  { return nil }
func (c *EchoConn) SetWriteDeadline(time.Time) error { return nil }

type StreamPipe struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	closed bool
	notify chan struct{}
}

func NewStreamPipe() *StreamPipe { return &StreamPipe{notify: make(chan struct{})} }

func (p *StreamPipe) broadcastLocked() {
	close(p.notify)
	p.notify = make(chan struct{})
}

func (p *StreamPipe) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return 0, io.ErrClosedPipe
	}
	n, _ := p.buf.Write(b)
	p.broadcastLocked()
	return n, nil
}

func (p *StreamPipe) Read(b []byte) (int, error) {
	for {
		p.mu.Lock()
		if p.buf.Len() > 0 {
			n, err := p.buf.Read(b)
			p.mu.Unlock()
			return n, err
		}
		if p.closed {
			p.mu.Unlock()
			return 0, io.EOF
		}
		ch := p.notify
		p.mu.Unlock()
		<-ch
	}
}

func (p *StreamPipe) Close() error {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		p.broadcastLocked()
	}
	p.mu.Unlock()
	return nil
}

type BlockingTUNConn struct {
	addr Addr
	pipe *StreamPipe
}

func NewBlockingTUNConn(label string) *BlockingTUNConn {
	return &BlockingTUNConn{addr: Addr(label), pipe: NewStreamPipe()}
}

func (c *BlockingTUNConn) Read(p []byte) (int, error) {
	if c == nil || c.pipe == nil {
		return 0, io.EOF
	}
	return c.pipe.Read(p)
}

func (c *BlockingTUNConn) Write(p []byte) (int, error) {
	if c == nil || c.pipe == nil {
		return 0, ports.ErrClosed
	}
	n, err := c.pipe.Write(p)
	if errors.Is(err, io.ErrClosedPipe) {
		return 0, ports.ErrClosed
	}
	return n, err
}

func (c *BlockingTUNConn) Close() error {
	if c == nil || c.pipe == nil {
		return nil
	}
	return c.pipe.Close()
}

func (c *BlockingTUNConn) LocalAddr() net.Addr              { return c.addr }
func (c *BlockingTUNConn) RemoteAddr() net.Addr             { return c.addr }
func (c *BlockingTUNConn) SetDeadline(time.Time) error      { return nil }
func (c *BlockingTUNConn) SetReadDeadline(time.Time) error  { return nil }
func (c *BlockingTUNConn) SetWriteDeadline(time.Time) error { return nil }

func SeedXoshiro256(seed uint64) (st [4]uint64) {
	sm := seed
	for i := range st {
		sm += 0x9e3779b97f4a7c15
		z := (sm ^ (sm >> 30)) * 0xbf58476d1ce4e5b9
		z = (z ^ (z >> 27)) * 0x94d049bb133111eb
		st[i] = z ^ (z >> 31)
	}
	if st == ([4]uint64{}) {
		st[0] = 0x9e3779b97f4a7c15
	}
	return st
}

func NextXoshiro256(s *[4]uint64) uint64 {
	res, t := bits.RotateLeft64(s[0]+s[3], 23)+s[0], s[1]<<17
	s[2] ^= s[0]
	s[3] ^= s[1]
	s[1] ^= s[2]
	s[0] ^= s[3]
	s[2] ^= t
	s[3] = bits.RotateLeft64(s[3], 45)
	return res
}

func FillXoshiro256Bytes(s *[4]uint64, p []byte) {
	var buf [8]byte
	for off := 0; off < len(p); off += 8 {
		binary.LittleEndian.PutUint64(buf[:], NextXoshiro256(s))
		copy(p[off:], buf[:])
	}
	if len(p) >= 16 && !slices.ContainsFunc(p, func(b byte) bool { return b != 0 }) {
		p[0] = 1
	}
}

//xops:syncclosure
func RelayTerminalStreams(
	ctx context.Context,
	localIn io.Reader,
	localOut io.Writer,
	remoteIn io.Writer,
	remoteOut io.Reader,
	resizeCh <-chan ports.TerminalSize,
	onResize func(ctx context.Context, size ports.TerminalSize) error,
	onRemoteDone func(),
) error {
	remoteDone := make(chan struct{})
	if onRemoteDone != nil {
		stopCancel := context.AfterFunc(ctx, onRemoteDone)
		defer stopCancel()
	}
	return conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error { return relayInputWorker(c, remoteIn, localIn, remoteDone) }); err != nil {
			return err
		}
		if err := n.Go(func(c context.Context) error {
			return relayOutputWorker(c, localOut, remoteOut, remoteDone, onRemoteDone)
		}); err != nil {
			return err
		}
		if onResize == nil {
			return nil
		}
		return n.Go(func(c context.Context) error {
			return relayResizeWorker(c, resizeCh, remoteDone, onResize, onRemoteDone)
		})
	})
}

func relayInputWorker(ctx context.Context, remoteIn io.Writer, localIn io.Reader, remoteDone <-chan struct{}) error {
	err := copyStreamWithCtx(ctx, remoteIn, localIn)
	if err == nil {
		closeRemoteInIfOpen(remoteIn, remoteDone)
	}
	return err
}

func relayOutputWorker(ctx context.Context, localOut io.Writer, remoteOut io.Reader, remoteDone chan struct{}, onRemoteDone func()) error {
	defer func() {
		close(remoteDone)
		if onRemoteDone != nil {
			onRemoteDone()
		}
	}()
	return copyStreamWithCtx(ctx, localOut, remoteOut)
}

func relayResizeWorker(ctx context.Context, resizeCh <-chan ports.TerminalSize, remoteDone <-chan struct{}, onResize func(context.Context, ports.TerminalSize) error, onRemoteDone func()) error {
	err := pumpResizes(ctx, resizeCh, remoteDone, onResize)
	if err != nil && onRemoteDone != nil {
		onRemoteDone()
	}
	return err
}

func closeRemoteInIfOpen(remoteIn io.Writer, remoteDone <-chan struct{}) {
	select {
	case <-remoteDone:
		return
	default:
	}
	if cl, ok := remoteIn.(io.Closer); ok {
		_ = cl.Close()
	}
}

func copyStreamWithCtx(ctx context.Context, dst io.Writer, src io.Reader) error {
	buf := make([]byte, 4096)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, rErr := src.Read(buf)
		if n > 0 {
			if _, wErr := dst.Write(buf[:n]); wErr != nil {
				return wErr
			}
		}
		if rErr != nil {
			if errors.Is(rErr, io.EOF) || (ctx.Err() != nil && errors.Is(rErr, io.ErrClosedPipe)) {
				return ctx.Err()
			}
			return rErr
		}
	}
}

func pumpResizes(ctx context.Context, ch <-chan ports.TerminalSize, remoteDone <-chan struct{}, onResize func(context.Context, ports.TerminalSize) error) error {
	for {
		sz, ok, done, err := nextResizeEvent(ctx, ch, remoteDone)
		if err != nil || done || !ok {
			return err
		}
		if err := onResize(ctx, sz); err != nil {
			return err
		}
	}
}

func nextResizeEvent(ctx context.Context, ch <-chan ports.TerminalSize, remoteDone <-chan struct{}) (ports.TerminalSize, bool, bool, error) {
	var zero ports.TerminalSize
	select {
	case sz, ok := <-ch:
		return sz, ok, false, nil
	default:
	}
	select {
	case sz, ok := <-ch:
		return sz, ok, false, nil
	case <-remoteDone:
		return zero, false, true, nil
	case <-ctx.Done():
		return zero, false, true, ctx.Err()
	}
}
