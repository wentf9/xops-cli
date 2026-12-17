// Package osfs 提供句柄安全的三平台本地文件系统、旁路锁、空设备、DACL 与私有 IPC 原语。
package osfs

import (
	"errors"

	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
)

const (
	defaultFilePerm = osfsutil.DefaultFilePerm
	defaultDirPerm  = osfsutil.DefaultDirPerm
)

type rootLeafOp uint8

const (
	leafOpRead, leafOpCreateExcl, leafOpAppend, leafOpAppendExisting, leafOpWriteChunk rootLeafOp = iota, 1, 2, 3, 4
	leafOpLockRO, leafOpLockRW, leafOpLockCreate                                       rootLeafOp = 5, 6, 7
)

var (
	ErrSlotOccupied        = errors.New("osfs: control socket slot is already occupied")
	ErrNotSocket           = errors.New("osfs: target path is not a local AF_UNIX socket")
	ErrInvalidControlPath  = errors.New("osfs: invalid control socket path")
	ErrControlPathTooLong  = errors.New("osfs: control socket path exceeds platform sun_path limit")
	ErrUnauthorizedPeer    = errors.New("osfs: local AF_UNIX peer identity verification failed")
	ErrUnsupportedPeerCred = errors.New("osfs: peer credential query is not supported on this platform")
	ErrInsecurePermissions = errors.New("osfs: object permissions or DACL violate security invariants")
	ErrSameFileMismatch    = errors.New("osfs: handle and path SameFile anchor mismatch")
	ErrPostRenameSync      = osfsutil.ErrPostRenameSync
)
