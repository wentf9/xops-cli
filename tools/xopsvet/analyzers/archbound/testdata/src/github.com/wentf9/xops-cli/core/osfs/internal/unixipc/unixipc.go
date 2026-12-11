package unixipc

import (
	"context"
	"net"
	"net/http"      // want "core/osfs/internal/unixipc 禁止导入受限标准库 \"net/http\""
	"os"            // want "core/osfs/internal/unixipc 禁止导入受限标准库 \"os\""
	"path/filepath" // want "core/osfs/internal/unixipc 禁止导入受限标准库 \"path/filepath\""
	"syscall"       // want "core/osfs/internal/unixipc 禁止导入受限标准库 \"syscall\""
	"unsafe"        // want "core/osfs/internal/unixipc 禁止导入受限标准库 \"unsafe\""

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/osfs"                   // want "架构边界违规：当前层禁止导入"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil" // want "架构边界违规：当前层禁止导入"
	"github.com/wentf9/xops-cli/core/osfs/internal/winpipe"  // want "架构边界违规：当前层禁止导入"
	"github.com/wentf9/xops-cli/core/ports"
	"golang.org/x/sys/unix"
	"golang.org/x/sys/windows" // want "当前架构层禁止导入外部第三方包"
)

func ValidAndInvalidUnixIPCNet(ctx context.Context, uc *net.UnixConn, ul *net.UnixListener) error {
	var _ net.Addr
	var _ algebraic.Duration
	var _ ports.ScopedRootFS
	unix.CloseOnExec(0)
	_ = net.ErrClosed
	_ = http.MethodGet
	_ = os.ErrClosed
	_ = filepath.Clean(".")
	_ = syscall.EINVAL
	_ = unsafe.Sizeof(0)
	_ = osfs.LocalFS{}
	_ = osfsutil.Touch
	_ = winpipe.ValidAndInvalidWinPipeNet
	var _ windows.Handle

	addr := &net.UnixAddr{Net: "unix", Name: "/tmp/xops.sock"}
	var d net.Dialer
	if c, err := d.DialUnix(ctx, "unix", nil, addr); err == nil {
		_ = c.Close()
	}
	if uc != nil {
		_, _, _ = uc.WriteMsgUnix(nil, nil, nil)
		_, _, _, _, _ = uc.ReadMsgUnix(nil, nil)
	}
	if ul != nil {
		_, _ = ul.AcceptUnix()
		_ = ul.Close()
	}

	_, _ = d.DialUnix(ctx, "tcp", nil, addr) // want "network 参数必须为对应编译期常量"
	_ = net.Dialer{KeepAlive: 1}             // want "禁止在 net.Dialer 字面量中初始化受禁字段"
	var erased any = &net.Dialer{}           // want "禁止将 net\\.Dialer/net\\.ListenConfig 经接口或泛型实参擦除"
	_ = erased
	_, err := net.Dial("tcp", "127.0.0.1:80") // want "禁止使用 net.Dial"
	return err
}
