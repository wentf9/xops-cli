package osfsutil

import (
	"context"
	"io/fs"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

// CheckSocketSlotEntry 统一校验 WithSocketSlot 入口的回调非空、上下文与控制路径有效性。
func CheckSocketSlotEntry(ctx context.Context, pathValid, fnNil bool, errInvalid error) error {
	if fnNil {
		return ports.ErrNilCallback
	}
	return ValidateSocketCtxPath(ctx, pathValid, errInvalid)
}

// ResolveSocketSlotConfig 统一校验并归一套接字权限位、对端策略与可选内核沙箱根目录（零 OS 原语依赖）。
func ResolveSocketSlotConfig(
	filePerm fs.FileMode,
	peerPolicy uint8,
	confineOpt algebraic.Option[pathalg.LocalDir],
	toNative func(pathalg.LocalPathKind, string) (string, error),
	errInvalid, errInsecure error,
) (fs.FileMode, uint8, string, error) {
	perm, effPolicy, err := ResolveSocketSlotOptions(filePerm, peerPolicy, errInsecure)
	if err != nil {
		return 0, SocketPeerPolicyUnsetCode, "", err
	}
	dir, ok := confineOpt.Get()
	if !ok {
		return perm, effPolicy, "", nil
	}
	if err := ValidateConfineRootDir(dir, errInvalid); err != nil {
		return 0, SocketPeerPolicyUnsetCode, "", err
	}
	nativeRoot, err := toNative(dir.Kind(), dir.String())
	if err != nil {
		return 0, SocketPeerPolicyUnsetCode, "", err
	}
	return perm, effPolicy, nativeRoot, nil
}

// ErrSocketPathTooLong 构造本地套接字路径超出 sun_path 上限的结构化错误。
func ErrSocketPathTooLong(errTooLong error, size, limit int) error {
	return domi18n.EF(errTooLong, domi18n.KeyCommonSizeLimit,
		domi18n.Str("kind", "socket_path"), domi18n.Int("size", size), domi18n.Int("limit", limit))
}

// ErrStageDirAccessDenied 构造私有暂存目录属主/权限核验失败错误。
func ErrStageDirAccessDenied(errInsecure error, stageDir string) error {
	return domi18n.WrapS(ports.ErrPermissionDenied, errInsecure, domi18n.KeyOSFSRootAccessDenied, domi18n.BoundStr("path", stageDir))
}

// MapSocketLinkErr 映射原子 linkat 发布套接字时的冲突或 OS 错误。
func MapSocketLinkErr(target string, err error, isExist bool, errSlotOccupied error) error {
	if isExist {
		return domi18n.EF(errSlotOccupied, domi18n.KeyOSFSSlotOccupiedAt, domi18n.BoundStr("path", target))
	}
	return MapOSError(err)
}

// CheckSocketWithinRoot 核验物理路径包含判定结果，越界时 fail-closed 返回同时匹配 ErrPermissionDenied 与 ErrSymlinkRejected 的错误。
func CheckSocketWithinRoot(within bool, err error, target string) error {
	if err != nil {
		return err
	}
	if !within {
		return domi18n.WrapS(ports.ErrPermissionDenied, ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", target))
	}
	return nil
}

// CheckSocketDialTarget 核验拨号前对本地 AF_UNIX 目标路径的探测分类，缺失或非套接字一律失败关闭。
func CheckSocketDialTarget(nativePath string, status uint8, inspectErr, errNotSocket error) error {
	switch {
	case inspectErr != nil:
		return inspectErr
	case status == SocketProbeMissingCode:
		return MapOSError(fs.ErrNotExist)
	case status == SocketProbeNotSocketCode:
		return domi18n.EF(errNotSocket, domi18n.KeyOSFSNotUnixSocket, domi18n.BoundStr("path", nativePath))
	default:
		return nil
	}
}

// PrepareSocketSlot 在目录锁内校验目标路径已有条目并按 replaceStale 策略探活清理陈旧套接字（零 OS 原语依赖）。
//
//xops:syncclosure
func PrepareSocketSlot[ID any](
	nativePath string,
	replaceStale bool,
	inspect func() (ID, uint8, error),
	probe func() (uint8, error),
	unlink func(ID) error,
	errNotSocket, errSlotOccupied error,
) error {
	origID, status, err := inspect()
	if err != nil || status == SocketProbeMissingCode {
		return err
	}
	if err := CheckPrepareSocketStatus(nativePath, status, replaceStale, errNotSocket, errSlotOccupied); err != nil {
		return err
	}
	probed, pErr := probe()
	if err := CheckStaleProbeOutcome(nativePath, probed, pErr, errSlotOccupied); err != nil {
		return err
	}
	return unlink(origID)
}
