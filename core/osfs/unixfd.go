package osfs

import (
	"net"
	"os"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/osfs/internal/unixipc"
	"github.com/wentf9/xops-cli/core/ports"
)

// SendUnixFD sends 1 FD via SCM_RIGHTS using SyscallConn().Control (never f.Fd(), which alters blocking mode).
func SendUnixFD(conn *net.UnixConn, f *os.File) error {
	if unixipc.Supported() && conn == nil {
		return osfsutil.ErrFieldNil(ports.ErrInvalidArgument, "unix_conn")
	}
	_, err := withFileRawFD(f, func(fd int) (struct{}, error) { return struct{}{}, unixipc.SendFD(conn, fd) })
	return err
}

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
