package osfs

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

// ScopedFS 是基于 Go *os.Root 的沙箱本地文件系统适配器，仅实现 ports.ScopedRootFS（零值失败关闭）。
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
	if err := h.checkActiveDest(dest); err != nil {
		return err
	}
	segs := dest.Segments()
	for i := range len(segs) - 1 {
		if _, err := checkLstatKind(h.root, strings.Join(segs[:i+1], "/"), true, false); err != nil {
			return err
		}
	}
	return nil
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
	var active atomic.Bool
	defer func() { active.Store(false); _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return osfsutil.MapOSError(err)
	}
	if err := osfsutil.CheckReadSizeLimit(dest.String(), st.Size(), limits.MaxBytes()); err != nil {
		return err
	}
	active.Store(true)
	return fn(&borrowedReader{r: f, remaining: limits.MaxBytes(), maxBytes: limits.MaxBytes(), limited: true, active: &active}, st.Size())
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
	return h.writeScopedFile(f, dest, osfsutil.Zero[pathalg.LocalRootedDest](), fn)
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
	if _, err := checkLstatKind(h.root, dest.String(), false, true); err != nil {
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
	return h.writeScopedFile(f, tmpDest, dest, fn)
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
	if err := errors.Join(h.prepareDest(oldDest), h.prepareDest(newDest)); err != nil {
		return err
	}
	srcInfo, err := h.root.Lstat(oldDest.String())
	if err != nil {
		return osfsutil.MapOSError(err)
	}
	if srcInfo.Mode()&fs.ModeSymlink != 0 {
		return domi18n.EF(ports.ErrSymlinkRejected, domi18n.KeyOSFSSymlinkDetected, domi18n.BoundStr("path", oldDest.String()))
	}
	if _, err := checkLstatKind(h.root, newDest.String(), srcInfo.IsDir(), true); err != nil {
		return err
	}
	if err := h.root.Rename(oldDest.String(), newDest.String()); err != nil {
		return osfsutil.MapOSError(err)
	}
	err = syncRootParentDirOS(h.root, newDest)
	if osfsutil.NeedsDualParentSync(oldDest, newDest) {
		err = errors.Join(err, syncRootParentDirOS(h.root, oldDest))
	}
	return err
}

//xops:syncclosure
func (h *rootHandle) writeScopedFile(f *os.File, writeDest, renameTarget pathalg.LocalRootedDest, fn func(w io.Writer) error) error {
	var active atomic.Bool
	active.Store(true)
	openFile, committed := f, false
	defer func() {
		active.Store(false)
		if openFile != nil {
			_ = openFile.Close()
		}
		if !committed {
			_ = h.root.Remove(writeDest.String())
		}
	}()
	if err := fn(&borrowedWriter{w: f, active: &active}); err != nil {
		return err
	}
	active.Store(false)
	syncErr := f.Sync()
	openFile = nil
	if err := errors.Join(syncErr, f.Close()); err != nil {
		return osfsutil.MapOSError(err)
	}
	syncDest := writeDest
	if renameTarget.IsValid() {
		if err := h.root.Rename(writeDest.String(), renameTarget.String()); err != nil {
			return osfsutil.MapOSError(err)
		}
		syncDest = renameTarget
	}
	committed = true
	return syncRootParentDirOS(h.root, syncDest)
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
	return h.statDest(d, false)
}
func (h *rootHandle) Lstat(d pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	return h.statDest(d, true)
}
func (h *rootHandle) statDest(dest pathalg.LocalRootedDest, lstat bool) (ports.LocalFileInfo, error) {
	if err := h.checkActiveDest(dest); err != nil {
		return osfsutil.Zero[ports.LocalFileInfo](), err
	}
	fi, err := osfsutil.PickIf(lstat, h.root.Lstat, h.root.Stat)(dest.String())
	if err != nil {
		return osfsutil.Zero[ports.LocalFileInfo](), osfsutil.MapOSError(err)
	}
	return osfsutil.FileInfoToLocalFileInfo(dest.Base(), fi)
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
		if _, err := checkLstatKind(h.root, d.String(), true, false); err != nil {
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
	if err := h.checkActiveDest(dir); err != nil {
		return err
	}
	mode, segs := osfsutil.SanitizeFilePerm(perm, defaultDirPerm), dir.Segments()
	for i := range segs {
		if err := mkdirSegmentInRootOS(h.root, segs[:i], segs[i], mode); err == nil {
			continue
		} else if !errors.Is(err, os.ErrExist) && !errors.Is(err, ports.ErrAlreadyExists) {
			return osfsutil.MapOSError(err)
		}
		if _, err := checkLstatKind(h.root, strings.Join(segs[:i+1], "/"), true, false); err != nil {
			return err
		}
	}
	return nil
}

// CreateSymlink 在沙箱根内创建经策略 (b) 校验的相对 POSIX 符号链接（绝不允许绝对或逃逸目标）。
func (h *rootHandle) CreateSymlink(link pathalg.LocalRootedDest, target string) error {
	if err := h.prepareDest(link); err != nil {
		return err
	}
	if err := osfsutil.ValidateCreateSymlinkTarget(link, target); err != nil {
		return err
	}
	return osfsutil.MapOSError(h.root.Symlink(target, link.String()))
}

// Chtimes 修改沙箱内常规文件或目录的访问与修改时间（拒绝零值、越界年份与符号链接，支撑 scp -p）。
func (h *rootHandle) Chtimes(dest pathalg.LocalRootedDest, atime, mtime time.Time) error {
	if err := h.prepareDest(dest); err != nil {
		return err
	}
	if err := osfsutil.ValidateChtimesArgs(atime, mtime); err != nil {
		return err
	}
	lst, err := h.root.Lstat(dest.String())
	if err != nil {
		return osfsutil.MapOSError(err)
	}
	if err := osfsutil.CheckChtimesLstatInfo(dest.String(), lst); err != nil {
		return err
	}
	return osfsutil.MapOSError(h.root.Chtimes(dest.String(), atime, mtime))
}

// Remove 删除沙箱内单个文件或空目录；目标不存在时返回 ports.ErrNotFound。
func (h *rootHandle) Remove(dest pathalg.LocalRootedDest) error {
	if err := h.prepareDest(dest); err != nil {
		return err
	}
	return osfsutil.MapOSError(h.root.Remove(dest.String()))
}
func checkLstatKind(root *os.Root, rel string, wantDir, allowMissing bool) (os.FileInfo, error) {
	lst, err := root.Lstat(rel)
	if err != nil {
		return nil, osfsutil.PickIf[error](allowMissing && errors.Is(err, os.ErrNotExist), nil, osfsutil.MapOSError(err))
	}
	if err := osfsutil.CheckLstatInfo(rel, lst, wantDir); err != nil {
		return nil, err
	}
	return lst, nil
}
func verifyRegularSameFile(root *os.Root, rel string, f *os.File, allowMissing bool) (bool, error) {
	openSt, err := f.Stat()
	if err != nil {
		return false, osfsutil.MapOSError(err)
	}
	if !openSt.Mode().IsRegular() {
		return false, domi18n.EF(ports.ErrNotRegularFile, domi18n.KeyOSFSNotRegularFile, domi18n.BoundStr("path", rel))
	}
	pathSt, err := checkLstatKind(root, rel, false, allowMissing)
	if err != nil || pathSt == nil {
		return false, err
	}
	return os.SameFile(openSt, pathSt), nil
}
