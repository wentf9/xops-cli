//go:build windows

package winpipe

import (
	"errors"
	"io"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
)

type pipeAddr string

func (pipeAddr) Network() string  { return "pipe" }
func (a pipeAddr) String() string { return string(a) }

type opSlot struct {
	mu     sync.Mutex
	dlMu   sync.Mutex
	dl     time.Time
	ioEv   windows.Handle
	wake   windows.Handle
	ov     windows.Overlapped
	closed bool
}

func (s *opSlot) setDeadline(t time.Time) error {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	if s.closed {
		return net.ErrClosed
	}
	s.dl = t
	return windows.SetEvent(s.wake)
}

func (s *opSlot) markClosed() {
	s.dlMu.Lock()
	s.closed = true
	_ = windows.SetEvent(s.wake)
	s.dlMu.Unlock()
}

func (s *opSlot) waitBudget(connClosed *atomic.Bool) (uint32, error) {
	s.dlMu.Lock()
	var resetErr error
	if !connClosed.Load() {
		resetErr = windows.ResetEvent(s.wake)
	}
	dl := s.dl
	s.dlMu.Unlock()
	if resetErr != nil {
		return 0, resetErr
	}
	if dl.IsZero() {
		return windows.INFINITE, nil
	}
	rem := time.Until(dl)
	if rem <= 0 {
		return 0, os.ErrDeadlineExceeded
	}
	ms := (rem + time.Millisecond - 1) / time.Millisecond
	return uint32(min(ms, time.Duration(windows.INFINITE-1))), nil
}

type Conn struct {
	h         windows.Handle
	addr      pipeAddr
	rSlot     opSlot
	wSlot     opSlot
	closed    atomic.Bool
	closeMu   sync.RWMutex
	closeOnce sync.Once
	closeErr  error
}

func NewConn(h windows.Handle, pipePath string) (*Conn, error) {
	var evs [4]windows.Handle
	for i := range evs {
		ev, err := windows.CreateEvent(nil, 1, 0, nil)
		if err != nil {
			for j := range i {
				_ = windows.CloseHandle(evs[j])
			}
			return nil, err
		}
		evs[i] = ev
	}
	return &Conn{
		h:     h,
		addr:  pipeAddr(pipePath),
		rSlot: opSlot{ioEv: evs[0], wake: evs[1]},
		wSlot: opSlot{ioEv: evs[2], wake: evs[3]},
	}, nil
}

func (c *Conn) LocalAddr() net.Addr { return c.addr }

func (c *Conn) RemoteAddr() net.Addr { return c.addr }

func (c *Conn) SetReadDeadline(t time.Time) error { return c.rSlot.setDeadline(t) }

func (c *Conn) SetWriteDeadline(t time.Time) error { return c.wSlot.setDeadline(t) }

func (c *Conn) SetDeadline(t time.Time) error {
	return errors.Join(c.rSlot.setDeadline(t), c.wSlot.setDeadline(t))
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		c.rSlot.markClosed()
		c.wSlot.markClosed()
		_ = windows.CancelIoEx(c.h, nil)
		c.closeMu.Lock()
		c.closeErr = errors.Join(
			windows.CloseHandle(c.h),
			windows.CloseHandle(c.rSlot.ioEv),
			windows.CloseHandle(c.rSlot.wake),
			windows.CloseHandle(c.wSlot.ioEv),
			windows.CloseHandle(c.wSlot.wake),
		)
		c.closeMu.Unlock()
	})
	return c.closeErr
}

func (c *Conn) Read(p []byte) (int, error) {
	return c.doOverlapped(&c.rSlot, true, p)
}

func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return c.doOverlapped(&c.wSlot, false, nil)
	}
	written := 0
	for written < len(p) {
		n, err := c.doOverlapped(&c.wSlot, false, p[written:])
		written += n
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func (c *Conn) doOverlapped(slot *opSlot, isRead bool, p []byte) (int, error) {
	slot.mu.Lock()
	defer slot.mu.Unlock()
	c.closeMu.RLock()
	defer c.closeMu.RUnlock()
	if c.closed.Load() {
		return 0, net.ErrClosed
	}
	if _, err := slot.waitBudget(&c.closed); err != nil {
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	if err := windows.ResetEvent(slot.ioEv); err != nil {
		return 0, err
	}
	// Pin Overlapped and buffer on heap during async kernel I/O so goroutine stack growth cannot corrupt IO_STATUS_BLOCK.
	slot.ov = windows.Overlapped{HEvent: slot.ioEv}
	var pinner runtime.Pinner
	pinner.Pin(&slot.ov)
	pinner.Pin(&p[0])
	defer pinner.Unpin()

	// Pass non-nil &done (avoids x/sys/windows -race nil deref) and still call GetOverlappedResult on sync err==nil so done==0 never causes false io.EOF.
	var done uint32
	err := startPipeIO(c.h, isRead, p, &done, &slot.ov)
	switch {
	case err == nil:
		err = windows.GetOverlappedResult(c.h, &slot.ov, &done, true)
	case errors.Is(err, windows.ERROR_IO_PENDING):
		done, err = c.waitOverlapped(slot, &slot.ov)
	}
	return int(done), c.mapIOErr(isRead, done, err)
}

func startPipeIO(h windows.Handle, isRead bool, p []byte, done *uint32, ov *windows.Overlapped) error {
	if isRead {
		return windows.ReadFile(h, p, done, ov)
	}
	return windows.WriteFile(h, p, done, ov)
}

func (c *Conn) waitOverlapped(slot *opSlot, ov *windows.Overlapped) (uint32, error) {
	var waitErr error
	for {
		ms, bErr := slot.waitBudget(&c.closed)
		if bErr != nil || c.closed.Load() {
			_ = windows.CancelIoEx(c.h, ov)
			break
		}
		res, wErr := windows.WaitForMultipleObjects([]windows.Handle{ov.HEvent, slot.wake}, false, ms)
		if wErr != nil || res == windows.WAIT_OBJECT_0 {
			if wErr != nil {
				waitErr = wErr
				_ = windows.CancelIoEx(c.h, ov)
			}
			break
		}
	}
	var done uint32
	// Must wait=true before returning so kernel releases Overlapped and caller buffer before unpinning.
	err := windows.GetOverlappedResult(c.h, ov, &done, true)
	if waitErr != nil && errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		return done, waitErr
	}
	return done, err
}

func (c *Conn) mapIOErr(isRead bool, done uint32, err error) error {
	if err == nil {
		if isRead && done == 0 {
			return io.EOF
		}
		return nil
	}
	if isRead && (errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_HANDLE_EOF)) {
		if done > 0 {
			return nil
		}
		return io.EOF
	}
	if errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
		if c.closed.Load() {
			return net.ErrClosed
		}
		return os.ErrDeadlineExceeded
	}
	return err
}
