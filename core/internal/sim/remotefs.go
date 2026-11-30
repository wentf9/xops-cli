package sim

import (
	"github.com/wentf9/xops-cli/core/internal/sim/simports"
	"github.com/wentf9/xops-cli/core/ports"
)

// SimRemoteFS 复用 simports.RemoteFS 纯内存远端 POSIX/SFTP 文件系统仿真器定义
// （//xops:opaque 与 //xops:failclosed 契约唯一归属 simports 原定义，不在别名处重复标注）。
type SimRemoteFS = simports.RemoteFS

// NewSimRemoteFS 创建预置根目录 "/" 的远端 POSIX 文件系统仿真器。
func NewSimRemoteFS(clk ports.Clock) *SimRemoteFS { return simports.NewRemoteFS(clk) }
