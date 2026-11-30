package sys

import (
	"context"

	"github.com/wentf9/xops-cli/internal/host/sys/internal/detachrt"
)

// 本文件通过精确类型别名与薄构造转发器对外统一暴露跨进程后台守护派生、一次性 AF_UNIX 握手与子进程脱离控制契约（ADR-019 D1），
// 具体平台实现隔离于无环内部包 internal/host/sys/internal/detachrt，保持主包体量稳控于 3,000 行上限以内。
// 注：//xops:opaque 与 //xops:failclosed 标注仅保留在 detachrt 原定义处，不在类型别名上重复标注。
type (
	// DetachedMuxSpawnerSpec 是构造 DetachedMuxSpawner 的显式入参规格。
	DetachedMuxSpawnerSpec = detachrt.SpawnerSpec
	// DetachedSpawnRequest 描述单次跨进程后台化派生的非机密参数与 JSON 载荷。
	DetachedSpawnRequest = detachrt.SpawnRequest
	// DetachedSpawnResult 描述后台守护子进程完成一次性握手后的只读结果（PID、JSON 回执与对端凭据）。
	DetachedSpawnResult = detachrt.SpawnResult
	// DetachedMuxSpawner 管理一次性 Owner-Only AF_UNIX 握手派生与防僵尸子进程回收。
	DetachedMuxSpawner = detachrt.Spawner
	// DetachedHandshakeConn 封装子进程经 osfs.DialUnixVerified 回连父进程后的受验握手连接。
	DetachedHandshakeConn = detachrt.HandshakeConn
	// DetachController 封装子进程两阶段脱离控制原语（PrepareInteractiveDetach / CompleteDetach）。
	DetachController = detachrt.DetachController
)

// NewDetachedMuxSpawner 校验运行目录与可选参数并构造跨进程后台守护派生器。
func NewDetachedMuxSpawner(spec DetachedMuxSpawnerSpec) (*DetachedMuxSpawner, error) {
	return detachrt.NewSpawner(spec)
}

// ConnectDetachedHandshake 校验一次性握手套接字路径并经 core/osfs.DialUnixVerified（强制同 UID/同 SID 核验）连接父进程。
func ConnectDetachedHandshake(ctx context.Context, socketPath string) (*DetachedHandshakeConn, error) {
	return detachrt.ConnectHandshake(ctx, socketPath)
}

// NewDetachController 构造子进程侧脱离控制器（所有 Windows LazyProc 均存于实例字段，零包级 var）。
func NewDetachController() *DetachController {
	return detachrt.NewDetachController()
}

// DetachSelf 执行一次性子进程终态脱离（stdio 重定向至 osfs.OpenNullDevice + Unix Setsid / Windows FreeConsole）。
func DetachSelf() error {
	return detachrt.DetachSelf()
}
