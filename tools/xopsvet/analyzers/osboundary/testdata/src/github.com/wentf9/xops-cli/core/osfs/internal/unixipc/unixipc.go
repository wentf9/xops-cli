package unixipc

import (
	"net"
	"os"

	"golang.org/x/sys/unix"
)

func OkUnixIPCPrimitives(uc *net.UnixConn, ul *net.UnixListener) {
	unix.CloseOnExec(0)
	_ = unix.UnixRights(0)
	if uc != nil {
		_, _, _ = uc.WriteMsgUnix(nil, nil, nil)
	}
	if ul != nil {
		_, _ = ul.AcceptUnix()
	}
}

func BadUnixIPCPrimitives() {
	_, _ = os.Open("/dev/null")                     // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
	_ = os.NewFile(0, "fd")                         // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
	_, _ = unix.Open("/dev/null", unix.O_RDONLY, 0) // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
	_ = unix.Fstat(0, &unix.Stat_t{})               // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
	_, _ = net.ListenUnix("unix", nil)              // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
	_, _ = net.Listen("unix", "/tmp/a.sock")        // want "白名单包 core/osfs 之外禁止直接创建 Unix Domain Socket 监听"
}
