package xfrcore

import (
	"crypto/sha256"
	"errors"
	"io"
	"io/fs"
	"slices"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

// 以下为 SCP / 流式下载共享的本地 ScopedRootFS 原子落盘与软链覆写辅助函数。

// HashLocalStagedFile 以有界只读句柄全量计算本地暂存文件 SHA-256，并校验实际大小与预期一致。
func HashLocalStagedFile(
	//xops:borrowed
	root ports.RootHandle,
	stageDest pathalg.LocalRootedDest,
	expectedSize int64,
) (security.Digest, error) {
	limits, err := ports.NewReadLimits(max(expectedSize, 1))
	h := sha256.New()
	if err == nil {
		err = root.WithReadRegular(stageDest, limits, func(r ports.BoundedReadHandle, size int64) error {
			if size != expectedSize {
				return domi18n.EF(io.ErrUnexpectedEOF, domi18n.KeyCommonMismatch, domi18n.Str("field", "local_stage_size"), domi18n.Int64("expected", expectedSize), domi18n.Int64("actual", size))
			}
			_, copyErr := io.Copy(h, r)
			return copyErr
		})
	}
	return PickIf(err == nil, DigestFromHash(h), ZeroVal[security.Digest]()), err
}

// EnsureParentLocalDir 确保本地目标的父目录存在（根级目标为空操作）。
func EnsureParentLocalDir(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
) error {
	if parent, ok := dest.Parent(); ok {
		return root.MkdirAll(parent, DefaultDirPerm)
	}
	return nil
}

// CheckLocalNoClobber 在 noClobber 开启时拒绝覆写已存在的本地目标。
func CheckLocalNoClobber(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	noClobber bool,
) error {
	if !noClobber {
		return nil
	}
	_, err := root.Lstat(dest)
	return PickIf[error](err == nil, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", dest.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonAlreadyExist))), PickIf[error](errors.Is(err, ports.ErrNotFound), nil, err))
}

// CreateLocalSymlink 在本地根内创建软链：noClobber 或目标为目录时拒绝，否则先删除既有非目录项再创建。
func CreateLocalSymlink(
	//xops:borrowed
	root ports.RootHandle,
	dest pathalg.LocalRootedDest,
	target string,
	noClobber bool,
) error {
	if st, err := root.Lstat(dest); err == nil {
		if noClobber || st.IsDir() {
			return PickIf(noClobber, domi18n.EF(ports.ErrAlreadyExists, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", dest.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonAlreadyExist))), domi18n.EF(ports.ErrRemoteIsDir, domi18n.KeyCommonPathForbidden, domi18n.BoundStr("path", dest.String()), domi18n.Msg("reason", domi18n.NewMessage(domi18n.KeyUCTransferReasonLinkOverDir))))
		}
		if rmErr := root.Remove(dest); rmErr != nil {
			return rmErr
		}
	} else if !errors.Is(err, ports.ErrNotFound) {
		return err
	}
	return root.CreateSymlink(dest, target)
}

// SanitizeLocalDownloadPerm 将远端权限位收敛为属主至少可读写的本地暂存权限（无权限位时回落默认值）。
func SanitizeLocalDownloadPerm(remotePerm fs.FileMode) fs.FileMode {
	return PickIf(remotePerm.Perm() != 0, remotePerm.Perm()|0o600, DefaultLocalStagePerm)
}

// MakeLocalStageDest 在最终目标同目录下派生 .xops-stage-<token>.part 本地暂存路径。
func MakeLocalStageDest(finalDest pathalg.LocalRootedDest, token string) (pathalg.LocalRootedDest, error) {
	if parent, ok := finalDest.Parent(); ok {
		return parent.JoinComponent(".xops-stage-" + token + ".part")
	}
	return pathalg.ParseLocalRootedDest(".xops-stage-" + token + ".part")
}

// RemoveLocalIf 在 cond 成立时尽力删除本地路径。
func RemoveLocalIf(
	//xops:borrowed
	root ports.RootHandle,
	p pathalg.LocalRootedDest,
	cond bool,
) {
	if cond {
		_ = root.Remove(p)
	}
}

// CalcResumeOffset 计算按分片对齐的续传起点：暂存缺失返回 0，暂存非常规文件或超长则删除后从 0 重传。
//
//xops:syncclosure
func CalcResumeOffset(totalSize, chunkSize int64, resume bool, statFn func() (int64, bool, error), rmFn func() error) (int64, error) {
	if !resume || totalSize == 0 {
		return 0, nil
	}
	curSize, isReg, err := statFn()
	if err != nil {
		return 0, PickIf[error](errors.Is(err, ports.ErrNotFound), nil, err)
	}
	if isReg && curSize >= 0 && curSize <= totalSize {
		return (curSize / chunkSize) * chunkSize, nil
	}
	rmErr := rmFn()
	return 0, PickIf[error](rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound), rmErr, nil)
}

// ApplyDirTimesOrdered 通用自底向上目录时间戳回填（供递归上传与下载共享，确保父目录 mtime 不被子项写入冲刷）。
//
//xops:syncclosure
func ApplyDirTimesOrdered[T any](dirs []T, cmpFn func(a, b T) int, modTimeFn func(T) time.Time, setTime func(T, time.Time) error, preserved *bool) error {
	ordered := slices.Clone(dirs)
	slices.SortFunc(ordered, cmpFn)
	for _, d := range ordered {
		if mt := modTimeFn(d); ValidRFC3339(mt) {
			if err := setTime(d, mt); err != nil {
				return err
			}
			*preserved = true
		}
	}
	return nil
}
