// Package osfs 提供 XOps v2 句柄安全的三平台本地文件系统、旁路文件锁、空设备、Windows DACL/超长路径
// 与受控本地 AF_UNIX 套接字及 SCM_RIGHTS 单 FD 传递原语（公开契约 4，ADR-007 / ADR-019 / INV-A1..A5）。
package osfs

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

const (
	defaultFilePerm = osfsutil.DefaultFilePerm
	defaultDirPerm  = osfsutil.DefaultDirPerm
)

// rootLeafOp 标识沙箱根内打开常规叶文件的跨平台操作意图（供各平台 openLeafInRootOS 统一分发）。
type rootLeafOp uint8

const (
	leafOpRead, leafOpCreateExcl, leafOpAppend, leafOpWriteChunk rootLeafOp = iota, 1, 2, 3
	leafOpLockRO, leafOpLockRW, leafOpLockCreate                 rootLeafOp = 4, 5, 6
)

// 本包导出的规范化哨兵错误（供调用方以 errors.Is 精确判定）。
var (
	ErrSlotOccupied        = domi18n.Sentinel(domi18n.KeyOSFSSlotOccupied)
	ErrNotSocket           = domi18n.Sentinel(domi18n.KeyOSFSNotSocket)
	ErrInvalidControlPath  = domi18n.Sentinel(domi18n.KeyOSFSInvalidControlPath)
	ErrControlPathTooLong  = domi18n.Sentinel(domi18n.KeyOSFSControlPathTooLong)
	ErrUnauthorizedPeer    = domi18n.Sentinel(domi18n.KeyOSFSUnauthorizedPeer)
	ErrUnsupportedPeerCred = domi18n.Sentinel(domi18n.KeyOSFSUnsupportedPeerCred)
	ErrInsecurePermissions = domi18n.Sentinel(domi18n.KeyOSFSInsecurePermissions)
	ErrSameFileMismatch    = domi18n.Sentinel(domi18n.KeyOSFSSameFileMismatch)
)
