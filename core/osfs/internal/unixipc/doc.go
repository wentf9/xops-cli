// Package unixipc 为 core/osfs 提供私有本地 AF_UNIX 套接字控制、借用监听、SCM_RIGHTS 单 FD 传递与 TIOCGWINSZ 终端尺寸查询原语（ADR-019）。
//
// 本包属于 core/osfs 四层最小特权隔离架构中的 LayerCoreOSFSUnixIPC，与 winpipe 镜像对称：
// 仅对 core/osfs 内部可见，严格限定受控 "net"（通过 osfs_net_spec 四道 fail-closed 符号防线）
// 与 "golang.org/x/sys/unix"，零 "os"、零 unsafe/syscall/filepath/windows、零 nolint 豁免、零反向依赖。
package unixipc
