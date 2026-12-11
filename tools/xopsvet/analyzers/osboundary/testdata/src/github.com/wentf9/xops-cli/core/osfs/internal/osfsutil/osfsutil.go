package osfsutil

import (
	"net"
	"os"
)

func BadOSFSUtilPrimitives() {
	_, _ = os.OpenRoot("/tmp")               // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
	_, _ = os.Open("secret.txt")             // want "白名单包 core/osfs 之外禁止直接调用裸 OS 文件/锁/ACL/Socket API"
	_, _ = net.Listen("unix", "/tmp/a.sock") // want "白名单包 core/osfs 之外禁止直接创建 Unix Domain Socket 监听"
}
