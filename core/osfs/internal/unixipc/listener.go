package unixipc

import (
	"context"
	"errors"
	"net"
	"sync/atomic"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/ports"
)

// RunUnixRawControl 在受控同步闭包内通过 *net.UnixConn.SyscallConn().Control 对底层 fd 执行操作，
// 失败时以 errUnauthorized 哨兵包装系统调用错误并禁止原始 fd 逃逸。
//
//xops:syncclosure
func RunUnixRawControl[T any](conn *net.UnixConn, op func(fd uintptr) (T, error), errUnauthorized error) (zero T, err error) {
	if conn == nil {
		return zero, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "unix_conn"))
	}
	if op == nil {
		return zero, ports.ErrNilCallback
	}
	rawConn, err := conn.SyscallConn()
	if err != nil {
		return zero, domi18n.WrapSentinel(errUnauthorized, domi18n.Wrap(err, domi18n.KeyOSFSSyscallFailed, domi18n.Str("call", "SyscallConn")))
	}
	var out T
	var opErr error
	if ctrlErr := rawConn.Control(func(fd uintptr) { out, opErr = op(fd) }); ctrlErr != nil {
		return zero, domi18n.WrapSentinel(errUnauthorized, domi18n.Wrap(ctrlErr, domi18n.KeyOSFSSyscallFailed, domi18n.Str("call", "RawConn.Control")))
	}
	return out, opErr
}

// CloseUnixListenerSafe 幂等关闭本地 *net.UnixListener，忽略空指针与已关闭（net.ErrClosed）错误。
func CloseUnixListenerSafe(uln *net.UnixListener) error {
	if uln == nil {
		return nil
	}
	if err := uln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	return nil
}

// DialUnixProbe 对本地 AF_UNIX 路径执行一次短生命周期探活拨号，连接成功后立即关闭并返回 nil。
func DialUnixProbe(ctx context.Context, nativePath string) error {
	var dialer net.Dialer
	conn, err := dialer.DialUnix(ctx, "unix", nil, &net.UnixAddr{Net: "unix", Name: nativePath})
	if err == nil {
		_ = conn.Close()
	}
	return err
}

// BorrowedUnixListener 是绑定同步作用域活性哨兵的本地 AF_UNIX 监听器包装器，
// 作用域失效或零值时 Accept/Close 一律 fail-closed 返回 ports.ErrHandleExpired。
type BorrowedUnixListener struct {
	ln         *net.UnixListener
	active     *atomic.Bool
	targetAddr *net.UnixAddr
	acceptFn   func(*net.UnixConn, error) (*net.UnixConn, error)
}

// NewBorrowedUnixListener 构造绑定作用域活性哨兵与对端校验回调的本地 AF_UNIX 借用监听器。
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

// Accept 在作用域活跃期间接受本地 AF_UNIX 连接并执行调用方注入的校验回调。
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

// Close 在作用域活跃期间关闭底层本地 AF_UNIX 监听器；作用域失效时返回 ports.ErrHandleExpired。
func (b *BorrowedUnixListener) Close() error {
	if !b.isActive() {
		return ports.ErrHandleExpired
	}
	return b.ln.Close()
}

// Addr 返回监听器绑定的本地 AF_UNIX 地址。
func (b *BorrowedUnixListener) Addr() net.Addr {
	if b != nil && b.targetAddr != nil {
		return b.targetAddr
	}
	if b == nil || b.ln == nil {
		return &net.UnixAddr{Net: "unix"}
	}
	return b.ln.Addr()
}
