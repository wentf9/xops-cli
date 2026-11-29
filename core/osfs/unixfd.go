package osfs

import (
	"net"
	"os"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/osfs/internal/unixipc"
	"github.com/wentf9/xops-cli/core/ports"
)

// SendUnixFD 经本地 AF_UNIX 套接字以 SCM_RIGHTS 发送单枚 fd（强制 SyscallConn().Control，禁 f.Fd()）。
func SendUnixFD(conn *net.UnixConn, f *os.File) error {
	if unixipc.Supported() && conn == nil {
		return osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "unix_conn")
	}
	_, err := withFileRawFD(f, func(fd int) (struct{}, error) { return struct{}{}, unixipc.SendFD(conn, fd) })
	return err
}

// RecvUnixFD 经本地 AF_UNIX 套接字接收单枚 fd，并返回拥有所有权且已设 FD_CLOEXEC 的 *os.File。
func RecvUnixFD(conn *net.UnixConn) (*os.File, error) {
	fd, err := unixipc.RecvFD(conn)
	if err != nil {
		return nil, err
	}
	if f := os.NewFile(uintptr(fd), "unix-ipc-fd"); f != nil {
		return f, nil
	}
	unixipc.CloseFD(fd)
	return nil, osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "os.NewFile")
}

// TerminalSizeOfFD 经 f.SyscallConn().Control 借用原始 fd 并调用 TIOCGWINSZ 查询终端尺寸。
func TerminalSizeOfFD(f *os.File) (ports.TerminalSize, error) {
	return withFileRawFD(f, unixipc.TerminalSize)
}

//xops:syncclosure
func withFileRawFD[T any](f *os.File, fn func(fd int) (T, error)) (zero T, err error) {
	if !unixipc.Supported() {
		return zero, ports.ErrUnsupported
	}
	if f == nil {
		return zero, osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "file")
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return zero, osfsutil.WrapSyscallErr(err, "SyscallConn")
	}
	var out T
	if ctrlErr := raw.Control(func(fd uintptr) { out, err = fn(int(fd)) }); ctrlErr != nil {
		return zero, osfsutil.WrapSyscallErr(ctrlErr, "RawConn.Control")
	}
	return out, err
}
