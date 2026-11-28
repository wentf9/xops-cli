package winpipe

import (
	"net"
	"os"

	"golang.org/x/sys/windows"
)

func OkWinPipeSentinel() error {
	return os.ErrDeadlineExceeded
}

func BadWinPipePrimitives() {
	_, _ = os.Open("pipe")                             // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
	_, _ = windows.CreateFile(nil, 0, 0, nil, 0, 0, 0) // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
	_, _ = net.ListenUnix("unix", nil)                 // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
}
