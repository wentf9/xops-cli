// Package osfsutil 提供 core/osfs 使用的平台无关纯辅助、错误归一化、路径与目录项校验工具。
// 本包属于 core/osfs 四层最小特权隔离架构中的零特权辅助层（LayerCoreOSFSInternal），
// 严禁持有裸 OS 句柄、文件锁、Windows ACL 系统调用或 net 原语（受控原语分别严格收口于 core/osfs、winpipe 与 unixipc）。
package osfsutil

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"math"
	"slices"
	"strings"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

// DefaultFilePerm 与 DefaultDirPerm 为跨平台默认文件与目录权限掩码。
const (
	DefaultFilePerm fs.FileMode = 0o600
	DefaultDirPerm  fs.FileMode = 0o700
)

// ErrMapPair 将底层系统错误映射至目标 ports 哨兵错误。
type ErrMapPair struct {
	Src error
	Out error
}

// WrapS 以哨兵 s 包装底层错误 c。
func WrapS(s, c error) error { return domi18n.WrapSentinel(s, c) }

// ErrField 构造绑定哨兵 s 与字段名 f 的非法字段值错误。
func ErrField(s error, f string) error {
	return domi18n.WrapSentinel(s, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", f)))
}

// ErrFieldNil 构造绑定哨兵 s 与字段名 f 的空字段错误。
func ErrFieldNil(s error, f string) error {
	return domi18n.EF(s, domi18n.KeyCommonFieldNil, domi18n.Str("field", f))
}

// WrapOp 以哨兵 s 包装系统调用名 op 对应的底层错误 c。
func WrapOp(s, c error, op string) error {
	return domi18n.WrapSentinel(s, domi18n.Wrap(c, domi18n.KeyOSFSSyscallFailed, domi18n.Str("call", op)))
}

// ErrWrongKind 构造非目录或非常规文件错误。
func ErrWrongKind(p string, wantDir bool) error {
	if wantDir {
		return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotDirectory, domi18n.BoundStr("path", p))
	}
	return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotRegularFile, domi18n.BoundStr("path", p))
}

// ErrNullDeviceTypeMismatch 构造平台空设备非字符设备类型校验失败的结构化错误。
func ErrNullDeviceTypeMismatch(sentinel error, expected string, actual uint64) error {
	return domi18n.EF(sentinel, domi18n.KeyCommonMismatch,
		domi18n.Str("field", "null_device_type"), domi18n.Str("expected", expected), domi18n.Uint64("actual", actual))
}

// WrapSyscallErr 以 osfs.syscall_failed 包装系统调用错误，并按 MapOSError 归一常见 OS 哨兵。
func WrapSyscallErr(err error, call string) error {
	return MapOSError(domi18n.Wrap(err, domi18n.KeyOSFSSyscallFailed, domi18n.Str("call", call)))
}

// Zero 返回类型 T 的零值。
func Zero[T any]() (z T) { return z }

// PickIf 按布尔条件返回 yes 或 no。
func PickIf[T any](ok bool, yes, no T) T {
	if ok {
		return yes
	}
	return no
}

// OrZero 当 ok 为 true 时返回 v，否则返回 T 的零值。
func OrZero[T any](ok bool, v T) T { return PickIf(ok, v, Zero[T]()) }

// MapOSError 将标准库 OS/FS 错误归一化包装为 ports 规范哨兵错误并保留底层错误链。
func MapOSError(err error) error {
	if err == nil || IsAlreadyNormalizedError(err) {
		return err
	}
	for _, m := range [4]struct{ osErr, portErr error }{
		{fs.ErrNotExist, ports.ErrNotFound}, {fs.ErrExist, ports.ErrAlreadyExists},
		{fs.ErrPermission, ports.ErrPermissionDenied}, {fs.ErrClosed, ports.ErrClosed},
	} {
		if errors.Is(err, m.osErr) {
			return WrapS(m.portErr, err)
		}
	}
	return err
}

// IsAlreadyNormalizedError 报告 err 是否已携带规范 ports 或 context 哨兵错误。
func IsAlreadyNormalizedError(err error) bool {
	return slices.ContainsFunc([]error{
		ports.ErrNotFound, ports.ErrAlreadyExists, ports.ErrPermissionDenied, ports.ErrNotRegularFile,
		ports.ErrSymlinkRejected, ports.ErrLimitExceeded, ports.ErrLockBusy, ports.ErrHandleExpired,
		ports.ErrInvalidArgument, ports.ErrUnsupported, context.Canceled, context.DeadlineExceeded,
	}, func(t error) bool { return errors.Is(err, t) })
}

// WrapOpenTarget 以哨兵 s 包装目标路径 tgt 打开失败的错误。
func WrapOpenTarget(s, c error, tgt string) error {
	return domi18n.WrapSentinel(s, domi18n.Wrap(c, domi18n.KeyOSFSOpenFailed, domi18n.BoundStr("path", tgt)))
}

// MapErrTable 按错误映射表将 err 映射为带路径上下文的 ports 哨兵错误，未命中返回 nil。
func MapErrTable(path string, err error, tbl []ErrMapPair) error {
	for _, m := range tbl {
		if errors.Is(err, m.Src) {
			return WrapOpenTarget(m.Out, err, path)
		}
	}
	return nil
}

// SanitizeFilePerm 剥离特殊权限位，若权限位为零则回退至 fb。
func SanitizeFilePerm(p, fb fs.FileMode) fs.FileMode { return PickIf(p.Perm() != 0, p.Perm(), fb) }

// FileInfoToLocalFileInfo 将 fs.FileInfo 转换为不可变 ports.LocalFileInfo。
func FileInfoToLocalFileInfo(name string, fi fs.FileInfo) (ports.LocalFileInfo, error) {
	if fi == nil {
		return Zero[ports.LocalFileInfo](), ErrFieldNil(ports.ErrInvalidArgument, "file_info")
	}
	return ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: name, Size: fi.Size(), Mode: fi.Mode(), ModTime: fi.ModTime()})
}

// SiblingDest 在 dest 同级父目录下拼接新文件名分量 name。
func SiblingDest(dest pathalg.LocalRootedDest, name string) (pathalg.LocalRootedDest, error) {
	if parent, ok := dest.Parent(); ok {
		return parent.JoinComponent(name)
	}
	return pathalg.ParseLocalRootedDest(name)
}

// RandomHexToken 生成 n 字节随机数据的 2n 位小写十六进制令牌。
func RandomHexToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", domi18n.Wrap(err, domi18n.KeyOSFSRandomHexFailed)
	}
	return hex.EncodeToString(buf), nil
}

// MakeTempDestInSameDir 在 dest 同级目录下构造带随机后缀的临时文件路径。
func MakeTempDestInSameDir(dest pathalg.LocalRootedDest) (pathalg.LocalRootedDest, error) {
	tok, err := RandomHexToken(8)
	if err != nil {
		return Zero[pathalg.LocalRootedDest](), err
	}
	return SiblingDest(dest, ".xops-tmp-"+tok)
}

// IsValidRFC3339Time 校验时间戳非零且 UTC 年份落在 [1, 9999] 内。
func IsValidRFC3339Time(t time.Time) bool {
	return !t.IsZero() && t.UTC().Year() >= 1 && t.UTC().Year() <= 9999
}

// ValidateChtimesArgs 校验 Chtimes 时间参数合法性（拒绝零值与越界年份）。
func ValidateChtimesArgs(atime, mtime time.Time) error {
	if !IsValidRFC3339Time(atime) || !IsValidRFC3339Time(mtime) {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyPortsModTimeOutOfRange)
	}
	return nil
}

// ValidateWriteChunkArgs 校验 WriteChunk 的输入流、偏移量、长度防溢出与标准权限位。
func ValidateWriteChunkArgs(r io.Reader, offset, length int64, perm fs.FileMode) error {
	if r == nil || offset < 0 || length < 0 || offset > math.MaxInt64-length || perm == 0 || perm != perm.Perm() {
		return ErrField(ports.ErrInvalidArgument, "write_chunk")
	}
	return nil
}

// BuildAppendFrame 校验追加行不含内嵌 '\r'/'\n' 并复制追加结尾 '\n'。
func BuildAppendFrame(line []byte) ([]byte, error) {
	if bytes.ContainsAny(line, "\r\n") {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyOSFSAppendNewline)
	}
	return append(bytes.Clone(line), '\n'), nil
}

// CheckReadSizeLimit 校验文件大小不超过 ReadLimits 上限。
func CheckReadSizeLimit(dest string, size, maxBytes int64) error {
	if size > maxBytes {
		return domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonSizeLimit, domi18n.BoundStr("kind", dest), domi18n.Int64("size", size), domi18n.Int64("limit", maxBytes))
	}
	return nil
}

// CheckLstatInfo 校验已获取的 Lstat 元信息非符号链接且与期望对象类型一致。
func CheckLstatInfo(rel string, lst fs.FileInfo, wantDir bool) error {
	if lst.Mode()&fs.ModeSymlink != 0 {
		return domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", rel))
	}
	if wantDir != lst.IsDir() || (!wantDir && !lst.Mode().IsRegular()) {
		return ErrWrongKind(rel, wantDir)
	}
	return nil
}

// CheckChtimesLstatInfo 校验 Chtimes 目标非符号链接且为常规文件或目录。
func CheckChtimesLstatInfo(rel string, lst fs.FileInfo) error {
	if lst.Mode()&fs.ModeSymlink != 0 {
		return domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", rel))
	}
	if !lst.Mode().IsRegular() && !lst.IsDir() {
		return domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotRegularFile, domi18n.BoundStr("path", rel))
	}
	return nil
}

// ValidateCreateSymlinkTarget 校验相对符号链接目标不逃逸沙箱深度。
func ValidateCreateSymlinkTarget(link pathalg.LocalRootedDest, target string) error {
	if err := pathalg.ValidateContainedSymlink(target, link.Depth()-1); err != nil {
		return WrapS(ports.ErrInvalidArgument, err)
	}
	return nil
}

// NeedsDualParentSync 判断重命名源与目标是否位于不同父目录从而需要双向同步父目录。
func NeedsDualParentSync(oldDest, newDest pathalg.LocalRootedDest) bool {
	oldP, hasOld := oldDest.Parent()
	newP, hasNew := newDest.Parent()
	return hasOld != hasNew || (hasOld && !oldP.Equal(newP))
}

// CollectDirEntries 将目录项切片校验并按名称升序排序，自动跳过并发消失条目。
func CollectDirEntries(raw []fs.DirEntry) ([]ports.LocalDirEntry, error) {
	out := make([]ports.LocalDirEntry, 0, len(raw))
	for _, de := range raw {
		info, iErr := de.Info()
		if errors.Is(iErr, fs.ErrNotExist) {
			continue
		}
		if iErr != nil {
			return nil, MapOSError(iErr)
		}
		entry, eErr := ports.NewLocalDirEntry(de.Name(), info.Mode(), info.Size())
		if eErr != nil {
			return nil, eErr
		}
		out = append(out, entry)
	}
	slices.SortFunc(out, func(a, b ports.LocalDirEntry) int { return cmp.Compare(a.Name(), b.Name()) })
	return out, nil
}

// IsValidWindowsLeaf 校验单层 Windows 叶文件名不含路径分隔符、冒号或父目录穿越段。
func IsValidWindowsLeaf(leaf string) bool {
	return leaf != "" && leaf != ".." && !strings.ContainsAny(leaf, `\/:`)
}
