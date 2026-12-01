package osfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// 编译期接口断言：*ScopedFS 实现渐进可选权限收敛端口 ports.PermissionTightener。
var _ ports.PermissionTightener = (*ScopedFS)(nil)

// ScopedFS 是基于 Go *os.Root 的沙箱本地文件系统适配器，实现 ports.ScopedRootFS 与 ports.PermissionTightener（零值失败关闭）。
//
//xops:opaque
//xops:failclosed
type ScopedFS struct{ valid bool }

// NewScopedRootFS 构造可用的沙箱本地文件系统实例（ports.ScopedRootFS 生产实现）。
func NewScopedRootFS() *ScopedFS { return &ScopedFS{valid: true} }

// EnsureRoot 实现 ports.ScopedRootFS.EnsureRoot，在 WithRoot 前安全引导沙箱根目录存在。
func (s *ScopedFS) EnsureRoot(dir pathalg.LocalDir, perm fs.FileMode) error {
	if s == nil || !s.valid {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "ScopedFS"))
	}
	return EnsureDir(dir, perm)
}

// TightenOwnerOnly 实现 ports.PermissionTightener，无跟随软链/重解析点地收敛目录(0700)或常规文件(0600)为仅所有者可访问。
func (s *ScopedFS) TightenOwnerOnly(rootDir pathalg.LocalDir, dest algebraic.Option[pathalg.LocalRootedDest]) error {
	if s == nil || !s.valid {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "ScopedFS"))
	}
	if d, ok := dest.Get(); !rootDir.IsValid() || (ok && !d.IsValid()) {
		return osfsutil.ErrField(ports.ErrInvalidArgument, osfsutil.PickIf(rootDir.IsValid(), "dest", "root_dir"))
	}
	nativeDir, err := localPathToNativeOS(rootDir.Kind(), rootDir.String())
	if err != nil {
		return err
	}
	return tightenOwnerOnlyOS(nativeDir, dest)
}

// WithRoot 打开绑定至 dir 的 *os.Root 沙箱句柄并在同步闭包 fn 内借出；退出前无条件失效并关闭。
//
//xops:syncclosure
//xops:borrowed
func (s *ScopedFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) (retErr error) {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if s == nil || !s.valid || !dir.IsValid() {
		return osfsutil.ErrField(ports.ErrInvalidArgument, "root_dir")
	}
	nativeDir, err := localPathToNativeOS(dir.Kind(), dir.String())
	if err != nil {
		return err
	}
	osRoot, err := os.OpenRoot(nativeDir)
	if err != nil {
		return osfsutil.MapOSError(err)
	}
	handle := &rootHandle{root: osRoot}
	handle.active.Store(true)
	defer func() {
		handle.active.Store(false)
		if closeErr := osRoot.Close(); closeErr != nil && !errors.Is(closeErr, os.ErrClosed) {
			retErr = errors.Join(retErr, osfsutil.MapOSError(closeErr))
		}
	}()
	return fn(handle)
}

type rootHandle struct {
	root   *os.Root
	active atomic.Bool
}

func (h *rootHandle) checkActive() error {
	return osfsutil.PickIf[error](h != nil && h.active.Load() && h.root != nil, nil, ports.ErrHandleExpired)
}
func (h *rootHandle) checkActiveDest(dest pathalg.LocalRootedDest) error {
	if err := h.checkActive(); err != nil {
		return err
	}
	return osfsutil.PickIf[error](dest.IsValid(), nil, osfsutil.ErrField(ports.ErrInvalidArgument, "dest"))
}
func (h *rootHandle) prepareDest(dest pathalg.LocalRootedDest) error {
	return osfsutil.PrepareDest(h.root, h.checkActiveDest(dest), dest)
}

// ReadAllBounded 在 limits 上限内无跟随读取沙箱常规文件的全部字节。
func (h *rootHandle) ReadAllBounded(dest pathalg.LocalRootedDest, limits ports.ReadLimits) (data []byte, err error) {
	err = h.WithReadRegular(dest, limits, func(r ports.BoundedReadHandle, _ int64) (rErr error) {
		data, rErr = io.ReadAll(r)
		return osfsutil.MapOSError(rErr)
	})
	return data, err
}
func (h *rootHandle) checkDestCB(d pathalg.LocalRootedDest, fnNil bool) error {
	return osfsutil.PickIf[error](fnNil, ports.ErrNilCallback, h.checkActiveDest(d))
}

// WithReadRegular 以有界随机只读句柄在同步回调内借出沙箱常规文件（支持顺序读与并发安全 ReadAt），退出即失效关闭。
//
//xops:syncclosure
//xops:borrowed
func (h *rootHandle) WithReadRegular(dest pathalg.LocalRootedDest, limits ports.ReadLimits, fn func(r ports.BoundedReadHandle, size int64) error) error {
	if err := h.checkDestCB(dest, fn == nil); err != nil {
		return err
	}
	if !limits.IsValid() {
		return ports.ErrInvalidReadLimits
	}
	f, err := openLeafInRootOS(h.root, dest, leafOpRead, 0)
	if err != nil {
		return err
	}
	return osfsutil.RunWithReadRegular(f, dest.String(), limits.MaxBytes(), func(r ports.BoundedReadHandle, size int64) error { return fn(r, size) })
}

// CreateExclusive 以 O_CREAT|O_EXCL|O_NOFOLLOW（Windows 含根锚定 Owner-Only DACL）独占创建新文件，失败自动回滚。
//
//xops:syncclosure
//xops:borrowed
func (h *rootHandle) CreateExclusive(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	if err := h.checkDestCB(dest, fn == nil); err != nil {
		return err
	}
	f, err := openLeafInRootOS(h.root, dest, leafOpCreateExcl, osfsutil.SanitizeFilePerm(perm, defaultFilePerm))
	if err != nil {
		return err
	}
	return h.writeScopedFile(f, dest, osfsutil.Zero[pathalg.LocalRootedDest](), func(w io.Writer) error { return fn(w) })
}

// AtomicReplace 在同目录下经随机临时文件刷盘后原子替换目标文件（绝不锁目标文件本身）。
//
//xops:syncclosure
//xops:borrowed
func (h *rootHandle) AtomicReplace(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if err := h.prepareDest(dest); err != nil {
		return err
	}
	if _, err := osfsutil.CheckLstatKind(h.root, dest.String(), false, true); err != nil {
		return err
	}
	tmpDest, err := osfsutil.MakeTempDestInSameDir(dest)
	if err != nil {
		return err
	}
	f, err := openLeafInRootOS(h.root, tmpDest, leafOpCreateExcl, osfsutil.SanitizeFilePerm(perm, defaultFilePerm))
	if err != nil {
		return err
	}
	return h.writeScopedFile(f, tmpDest, dest, func(w io.Writer) error { return fn(w) })
}

// WriteChunk 向沙箱常规暂存文件 dest 的 offset 处非截断写入精确 length 字节并刷盘（不跟随软链）。
func (h *rootHandle) WriteChunk(dest pathalg.LocalRootedDest, offset int64, r io.Reader, length int64, perm fs.FileMode) (int64, error) {
	if err := h.checkActiveDest(dest); err != nil {
		return 0, err
	}
	if err := osfsutil.ValidateWriteChunkArgs(r, offset, length, perm); err != nil {
		return 0, err
	}
	f, err := openLeafInRootOS(h.root, dest, leafOpWriteChunk, perm)
	if err != nil {
		return 0, err
	}
	return osfsutil.WriteChunkSyncClose(f, offset, r, length)
}

// Rename 在沙箱根内原子重命名 oldDest -> newDest（非软链校验 + os.Root.Rename + 父目录同步）。
func (h *rootHandle) Rename(oldDest, newDest pathalg.LocalRootedDest) error {
	return osfsutil.RenameInRoot(h.root, h.prepareDest(oldDest), h.prepareDest(newDest), oldDest, newDest, func(d pathalg.LocalRootedDest) error {
		return syncRootParentDirOS(h.root, d)
	})
}

//xops:syncclosure
//xops:borrowed
func (h *rootHandle) writeScopedFile(f *os.File, writeDest, renameTarget pathalg.LocalRootedDest, fn func(w io.Writer) error) error {
	return osfsutil.WriteScopedFile(h.root, f, writeDest, renameTarget, func(d pathalg.LocalRootedDest) error {
		return syncRootParentDirOS(h.root, d)
	}, func(w io.Writer) error { return fn(w) })
}

// AppendLine 以只追加语义向常规文件末尾单次写入 line + '\n'，严格拒绝内嵌 '\r' 或 '\n'。
func (h *rootHandle) AppendLine(dest pathalg.LocalRootedDest, perm fs.FileMode, line []byte) error {
	frame, err := osfsutil.BuildAppendFrame(line)
	if err != nil {
		return err
	}
	if err := h.checkActiveDest(dest); err != nil {
		return err
	}
	f, err := openLeafInRootOS(h.root, dest, leafOpAppend, osfsutil.SanitizeFilePerm(perm, defaultFilePerm))
	if err != nil {
		return err
	}
	return osfsutil.WriteAndSyncClose(f, frame)
}
func (h *rootHandle) Stat(d pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	return osfsutil.StatDestInRoot(h.root, h.checkActiveDest(d), d, false)
}
func (h *rootHandle) Lstat(d pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	return osfsutil.StatDestInRoot(h.root, h.checkActiveDest(d), d, true)
}

// ReadDir 按名称升序确定性列举沙箱目录内容；dir 为 None 时列举根目录自身，并发消失条目自动跳过。
func (h *rootHandle) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	if err := h.checkActive(); err != nil {
		return nil, err
	}
	rel := "."
	if d, ok := dir.Get(); ok {
		if err := h.prepareDest(d); err != nil {
			return nil, err
		}
		if _, err := osfsutil.CheckLstatKind(h.root, d.String(), true, false); err != nil {
			return nil, err
		}
		rel = d.String()
	}
	f, err := h.root.Open(rel)
	if err != nil {
		return nil, osfsutil.MapOSError(err)
	}
	defer func() { _ = f.Close() }()
	raw, err := f.ReadDir(-1)
	if err != nil {
		return nil, osfsutil.MapOSError(err)
	}
	return osfsutil.CollectDirEntries(raw)
}

// MkdirAll 在沙箱根内逐段安全创建子目录树，拒绝穿透符号链接。
func (h *rootHandle) MkdirAll(dir pathalg.LocalRootedDest, perm fs.FileMode) error {
	return osfsutil.MkdirAllInRoot(h.root, h.checkActiveDest(dir), dir, perm, func(parentSegs []string, leaf string, mode fs.FileMode) error {
		return mkdirSegmentInRootOS(h.root, parentSegs, leaf, mode)
	})
}

// CreateSymlink 在沙箱根内创建经策略 (b) 校验的相对 POSIX 符号链接（绝不允许绝对或逃逸目标）。
func (h *rootHandle) CreateSymlink(link pathalg.LocalRootedDest, target string) error {
	return osfsutil.CreateSymlinkInRoot(h.root, h.prepareDest(link), link, target)
}

// Chtimes 修改沙箱内常规文件或目录的访问与修改时间（拒绝零值、越界年份与符号链接，支撑 scp -p）。
func (h *rootHandle) Chtimes(dest pathalg.LocalRootedDest, atime, mtime time.Time) error {
	return osfsutil.ChtimesInRoot(h.root, h.prepareDest(dest), dest, atime, mtime)
}

// Remove 删除沙箱内单个文件或空目录；目标不存在时返回 ports.ErrNotFound。
func (h *rootHandle) Remove(dest pathalg.LocalRootedDest) error {
	if err := h.prepareDest(dest); err != nil {
		return err
	}
	return osfsutil.MapOSError(h.root.Remove(dest.String()))
}
