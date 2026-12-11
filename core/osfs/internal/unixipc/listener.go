package unixipc

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/ports"
)

//xops:syncclosure
func RunUnixRawControl[T any](conn *net.UnixConn, op func(fd uintptr) (T, error), errUnauthorized error) (zero T, err error) {
	if conn == nil {
		return zero, fmt.Errorf("%w: unix_conn must not be nil", ports.ErrInvalidArgument)
	}
	if op == nil {
		return zero, ports.ErrNilCallback
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return zero, fmt.Errorf("%w: OS call SyscallConn failed: %w", errUnauthorized, err)
	}
	var out T
	var opErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) { out, opErr = op(fd) }); ctrlErr != nil {
		return zero, fmt.Errorf("%w: OS call RawConn.Control failed: %w", errUnauthorized, ctrlErr)
	}
	return out, opErr
}

func CloseUnixListenerSafe(uln *net.UnixListener) error {
	if uln == nil {
		return nil
	}
	if err := uln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

func DialUnixProbe(ctx context.Context, nativePath string) error {
	var dialer net.Dialer
	conn, err := dialer.DialUnix(ctx, "unix", nil, &net.UnixAddr{Net: "unix", Name: nativePath})
	if err == nil {
		_ = conn.Close()
	}
	return err
}

type BorrowedUnixListener struct {
	ln         *net.UnixListener
	active     *atomic.Bool
	targetAddr *net.UnixAddr
	acceptFn   func(*net.UnixConn, error) (*net.UnixConn, error)
}

func NewBorrowedUnixListener(
	ln *net.UnixListener,
	active *atomic.Bool,
	targetAddr *net.UnixAddr,
	acceptFn func(*net.UnixConn, error) (*net.UnixConn, error),
) *BorrowedUnixListener {
	return &BorrowedUnixListener{
		ln:         ln,
		active:     active,
		targetAddr: targetAddr,
		acceptFn:   acceptFn,
	}
}

func (b *BorrowedUnixListener) isActive() bool {
	return b != nil && b.active != nil && b.active.Load() && b.ln != nil && b.acceptFn != nil
}

func (b *BorrowedUnixListener) Accept() (net.Conn, error) {
	if !b.isActive() {
		return nil, ports.ErrHandleExpired
	}
	conn, err := b.acceptFn(b.ln.AcceptUnix())
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (b *BorrowedUnixListener) Close() error {
	if !b.isActive() {
		return ports.ErrHandleExpired
	}
	return b.ln.Close()
}

func (b *BorrowedUnixListener) Addr() net.Addr {
	if b != nil && b.targetAddr != nil {
		return b.targetAddr
	}
	if b == nil || b.ln == nil {
		return &net.UnixAddr{Net: "unix"}
	}
	return b.ln.Addr()
}
