package osfsutil

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"math"
	"sync/atomic"
	"time"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	initialLockBackoff = time.Millisecond
	maxLockBackoff     = 25 * time.Millisecond
)

// SyncTruncateStatFile 抽象底层持锁文件所需的最小接口，使 LockedFile 适配器与具体 *os.File 解耦。
type SyncTruncateStatFile interface {
	io.ReadWriteSeeker
	Sync() error
	Truncate(size int64) error
	Stat() (fs.FileInfo, error)
}

// LockedFile 为同步作用域内借出的持锁文件句柄实现 ports.LockedFile，并在作用域结束后拒绝一切读写。
type LockedFile struct {
	file   SyncTruncateStatFile
	name   string
	active *atomic.Bool
}

// NewLockedFile 构造绑定活性哨兵的持锁文件句柄适配器。
func NewLockedFile(f SyncTruncateStatFile, name string, active *atomic.Bool) *LockedFile {
	return &LockedFile{file: f, name: name, active: active}
}

func (l *LockedFile) checkActive() error {
	return PickIf[error](l != nil && l.active != nil && l.active.Load() && l.file != nil, nil, ports.ErrHandleExpired)
}
func lockedIO[T any](l *LockedFile, fn func(SyncTruncateStatFile) (T, error)) (T, error) {
	if err := l.checkActive(); err != nil {
		return Zero[T](), err
	}
	return fn(l.file)
}
func (l *LockedFile) Read(p []byte) (int, error) {
	return lockedIO(l, func(f SyncTruncateStatFile) (int, error) { return f.Read(p) })
}
func (l *LockedFile) Write(p []byte) (int, error) {
	return lockedIO(l, func(f SyncTruncateStatFile) (int, error) { return f.Write(p) })
}
func (l *LockedFile) Seek(off int64, w int) (int64, error) {
	return lockedIO(l, func(f SyncTruncateStatFile) (int64, error) { return f.Seek(off, w) })
}
func (l *LockedFile) Sync() error {
	_, err := lockedIO(l, func(f SyncTruncateStatFile) (int, error) { return 0, MapOSError(f.Sync()) })
	return err
}
func (l *LockedFile) Truncate(size int64) error {
	if err := l.checkActive(); err != nil {
		return err
	}
	if err := ValidateTruncateSize(size); err != nil {
		return err
	}
	return MapOSError(l.file.Truncate(size))
}
func (l *LockedFile) Stat() (ports.LocalFileInfo, error) {
	return lockedIO(l, func(f SyncTruncateStatFile) (ports.LocalFileInfo, error) {
		fi, err := f.Stat()
		if err != nil {
			return Zero[ports.LocalFileInfo](), MapOSError(err)
		}
		return FileInfoToLocalFileInfo(l.name, fi)
	})
}

// CheckOperatorReadArgs 校验 WithOperatorRead 的上下文、回调、有效性与路径/软链策略。
func CheckOperatorReadArgs(ctx context.Context, valid bool, path pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, fnNil bool) error {
	switch {
	case ctx == nil:
		return ports.ErrNilContext
	case fnNil:
		return ports.ErrNilCallback
	case !valid || !path.IsValid() || !policy.IsValid():
		return ErrField(ports.ErrInvalidArgument, "operator_read")
	default:
		return ctx.Err()
	}
}

// ShouldRejectOperatorSymlink 按 SymlinkPolicy 判定只读操作是否必须拒绝跟随符号链接/重解析点。
func ShouldRejectOperatorSymlink(policy pathalg.SymlinkPolicy) (bool, error) {
	switch policy {
	case pathalg.SymlinkReject, pathalg.SymlinkContainedRelative:
		return true, nil
	case pathalg.SymlinkFollowOperatorSource:
		return false, nil
	default:
		return false, ErrField(ports.ErrInvalidArgument, "symlink_policy")
	}
}

// IsActiveHandle 判断受借用句柄的原子活性哨兵是否处于有效态。
func IsActiveHandle(active *atomic.Bool, nonNil bool) bool {
	return nonNil && active != nil && active.Load()
}

// ReadBounded 在作用域活性与字节上限约束下执行顺序有界读取，越限探测返回 ports.ErrLimitExceeded。
func ReadBounded(r ports.BoundedReadHandle, p []byte, remaining *int64, limited bool, active *atomic.Bool) (int, error) {
	if !IsActiveHandle(active, r != nil) {
		return 0, ports.ErrHandleExpired
	}
	if !limited {
		return r.Read(p)
	}
	if *remaining <= 0 {
		var probe [1]byte
		return 0, MapProbeEOF(r.Read(probe[:]))
	}
	if int64(len(p)) > *remaining {
		p = p[:*remaining]
	}
	n, err := r.Read(p)
	*remaining -= int64(n)
	return n, err
}

// ReadAtBounded 在作用域活性与字节上限约束下执行并发安全随机偏移读。
func ReadAtBounded(r ports.BoundedReadHandle, p []byte, off, maxBytes int64, limited bool, active *atomic.Bool) (int, error) {
	if !IsActiveHandle(active, r != nil) {
		return 0, ports.ErrHandleExpired
	}
	if off < 0 {
		return 0, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "offset"))
	}
	if len(p) == 0 {
		return 0, nil
	}
	if !limited {
		return r.ReadAt(p, off)
	}
	if off >= maxBytes {
		var probe [1]byte
		return 0, MapProbeEOF(r.ReadAt(probe[:], off))
	}
	if avail := maxBytes - off; int64(len(p)) > avail {
		n, err := r.ReadAt(p[:avail], off)
		if err != nil || int64(n) < avail {
			return n, err
		}
		var probe [1]byte
		return n, MapProbeEOF(r.ReadAt(probe[:], maxBytes))
	}
	return r.ReadAt(p, off)
}

// MapProbeEOF 将上限边界外 1 字节探测结果映射为 ErrLimitExceeded、底层错误或 io.EOF。
func MapProbeEOF(n int, err error) error {
	if n > 0 {
		return ports.ErrLimitExceeded
	}
	return PickIf[error](err != nil && !errors.Is(err, io.EOF), err, io.EOF)
}

// WriteBorrowed 在作用域活性哨兵保护下执行受借用写入。
func WriteBorrowed(w io.Writer, p []byte, active *atomic.Bool) (int, error) {
	if !IsActiveHandle(active, w != nil) {
		return 0, ports.ErrHandleExpired
	}
	return w.Write(p)
}

// SyncCloseWriter 抽象支持写入、刷盘与关闭的文件流。
type SyncCloseWriter interface {
	io.Writer
	Sync() error
	Close() error
}

// CopyChunkAt 在 offset 处向目标可寻址文件写入精确 length 字节，遇流提前结束返回 io.ErrUnexpectedEOF。
func CopyChunkAt(w io.WriteSeeker, offset int64, r io.Reader, length int64) (int64, error) {
	if length == 0 {
		return 0, nil
	}
	if _, err := w.Seek(offset, io.SeekStart); err != nil {
		return 0, err
	}
	written, err := io.CopyN(w, r, length)
	if errors.Is(err, io.EOF) {
		return written, io.ErrUnexpectedEOF
	}
	return written, err
}

// WriteAndSyncClose 向流写入完整帧、执行 Sync 与 Close 并归一化返回错误。
func WriteAndSyncClose(w SyncCloseWriter, frame []byte) error {
	var err error
	if n, wErr := w.Write(frame); wErr != nil {
		err = wErr
	} else if n != len(frame) {
		err = io.ErrShortWrite
	} else {
		err = w.Sync()
	}
	return MapOSError(errors.Join(err, w.Close()))
}

// CheckLockArgs 校验文件加锁操作的目标路径活性、回调与锁模式。
func CheckLockArgs(activeDestErr error, mode ports.LockMode, fnNil bool) error {
	if activeDestErr != nil {
		return activeDestErr
	}
	return PickIf[error](fnNil, ports.ErrNilCallback, PickIf[error](!mode.IsValid(), ports.ErrInvalidLockMode, nil))
}

// CheckRootCB 校验包级原语传入的 RootHandle 与回调函数均非 nil。
func CheckRootCB(root ports.RootHandle, fnNil bool) error {
	return PickIf[error](root == nil, ErrFieldNil(ports.ErrInvalidArgument, "root"), PickIf[error](fnNil, ports.ErrNilCallback, nil))
}

// ValidateTruncateSize 校验 Truncate 目标长度非负。
func ValidateTruncateSize(size int64) error {
	if size < 0 {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "size"))
	}
	return nil
}

// RetryLockBackoff 在 ctx 取消控制下以有界指数退避同步重试非阻塞加锁回调（零后台协程）。
//
//xops:syncclosure
func RetryLockBackoff(ctx context.Context, tryFn func() (bool, error)) error {
	for backoff := initialLockBackoff; ; backoff = min(backoff*2, maxLockBackoff) {
		if err := ctx.Err(); err != nil {
			return err
		}
		if ok, err := tryFn(); err != nil || ok {
			return err
		}
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

// SidecarLockDest 为目标文件构造同目录旁路锁路径 <name>.lock（ADR-007）。
func SidecarLockDest(dest pathalg.LocalRootedDest) (pathalg.LocalRootedDest, error) {
	if !dest.IsValid() {
		return Zero[pathalg.LocalRootedDest](), ErrField(ports.ErrInvalidArgument, "dest")
	}
	return SiblingDest(dest, dest.Base()+".lock")
}

// RemoveLockedFileSafely 按三平台安全删锁协议清理已退役的单进程实例锁文件：
// 持独占锁截断清空刷盘 -> 解锁关句柄 -> Remove（忽略 ErrNotFound），消除 Windows 共享冲突。
func RemoveLockedFileSafely(root ports.RootHandle, lockDest pathalg.LocalRootedDest) (bool, error) {
	if root == nil || !lockDest.IsValid() {
		return false, ErrField(ports.ErrInvalidArgument, "root/lock_dest")
	}
	acquired, err := root.TryWithLockedFile(lockDest, ports.LockExclusive, false, 0, func(lf ports.LockedFile) error {
		return errors.Join(lf.Truncate(0), lf.Sync())
	})
	if errors.Is(err, ports.ErrNotFound) || (err == nil && !acquired) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if rmErr := root.Remove(lockDest); rmErr != nil && !errors.Is(rmErr, ports.ErrNotFound) {
		return false, rmErr
	}
	return true, nil
}

// LockedFileFunc / WriteFileFunc 定义旁路锁与原子替换辅助函数的借用回调契约。
//
//xops:syncclosure
//xops:borrowed
type LockedFileFunc func(f ports.LockedFile) error

//xops:syncclosure
//xops:borrowed
type WriteFileFunc func(w io.Writer) error

// WithSidecarLock 锁定 target 同目录旁路锁文件 <target>.lock 并同步执行回调（ADR-007）。
//
//xops:syncclosure
//xops:borrowed
func WithSidecarLock(ctx context.Context, root ports.RootHandle, target pathalg.LocalRootedDest, mode ports.LockMode, perm fs.FileMode, fn LockedFileFunc) error {
	if err := CheckRootCB(root, fn == nil); err != nil {
		return err
	}
	lockDest, err := SidecarLockDest(target)
	if err != nil {
		return err
	}
	return root.WithLockedFile(ctx, lockDest, mode, true, SanitizeFilePerm(perm, DefaultFilePerm), fn)
}

// AtomicReplaceWithSidecarLock 持有同目录旁路独占锁 <dest>.lock（绝不锁目标文件）并原子替换 dest（ADR-007）。
//
//xops:syncclosure
//xops:borrowed
func AtomicReplaceWithSidecarLock(ctx context.Context, root ports.RootHandle, dest pathalg.LocalRootedDest, perm fs.FileMode, fn WriteFileFunc) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := CheckRootCB(root, fn == nil); err != nil {
		return err
	}
	if !dest.IsValid() {
		return ErrField(ports.ErrInvalidArgument, "dest")
	}
	mode := SanitizeFilePerm(perm, DefaultFilePerm)
	return WithSidecarLock(ctx, root, dest, ports.LockExclusive, mode, func(ports.LockedFile) error {
		return root.AtomicReplace(dest, mode, func(w io.Writer) error { return fn(w) })
	})
}

// SyncCloseWriteSeeker 抽象支持定位写入、刷盘与关闭的分片写入文件流。
type SyncCloseWriteSeeker interface {
	io.WriteSeeker
	Sync() error
	Close() error
}

// WriteChunkSyncClose 执行定长分片写入、Sync 刷盘与关闭，并优先返回写入故障或合并的刷盘/关闭错误。
func WriteChunkSyncClose(f SyncCloseWriteSeeker, offset int64, r io.Reader, length int64) (int64, error) {
	written, err := CopyChunkAt(f, offset, r, length)
	syncErr, closeErr := f.Sync(), f.Close()
	if err != nil {
		return written, MapOSError(err)
	}
	return written, MapOSError(errors.Join(syncErr, closeErr))
}

// CollectMissingDirChain 沿父目录逐级向上探测直至遇到已存在目录，返回基准祖先目录与待创建子路径/分量序列。
//
//xops:syncclosure
func CollectMissingDirChain(
	target string,
	checkExisting func(cur string) (exists bool, err error),
	splitParent func(cur string) (parent, item string),
	onRootMissing func(cur string) error,
) (string, []string, error) {
	var missing []string
	for cur := target; ; {
		exists, err := checkExisting(cur)
		if err != nil {
			return "", nil, err
		}
		if exists {
			return cur, missing, nil
		}
		parent, item := splitParent(cur)
		if parent == cur {
			return "", nil, onRootMissing(cur)
		}
		missing, cur = append(missing, item), parent
	}
}

// ReadAllBoundedZeroing 在 maxBytes 字节上限内读取私密流 r 的全部内容；
// 在切片扩容、超限或发生任意读取错误时均对所有中间缓冲执行 clear() 零化，防止机密字节残余堆内存。
func ReadAllBoundedZeroing(r io.Reader, sizeHint, maxBytes int64, dest string) ([]byte, error) {
	if r == nil {
		return nil, ErrFieldNil(ports.ErrInvalidArgument, "reader")
	}
	if maxBytes <= 0 {
		return nil, ports.ErrInvalidReadLimits
	}
	const maxPrealloc int64 = 1 << 20
	initCap := min(max(sizeHint, 0), maxBytes, maxPrealloc)
	out := make([]byte, 0, int(initCap))
	var chunk [4096]byte
	defer clear(chunk[:])
	for {
		n, err := r.Read(chunk[:])
		if n > 0 {
			if int64(len(out)) > maxBytes-int64(n) {
				clear(out)
				over := PickIf(maxBytes < math.MaxInt64, maxBytes+1, math.MaxInt64)
				return nil, domi18n.EF(ports.ErrLimitExceeded, domi18n.KeyCommonSizeLimit, domi18n.BoundStr("kind", dest), domi18n.Int64("size", over), domi18n.Int64("limit", maxBytes))
			}
			out = appendZeroingOld(out, chunk[:n])
		}
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			clear(out)
			return nil, MapOSError(err)
		}
	}
}

func appendZeroingOld(dst, src []byte) []byte {
	if len(dst)+len(src) <= cap(dst) {
		return append(dst, src...)
	}
	nextCap := max(len(dst)+len(src), cap(dst)*2)
	grown := make([]byte, len(dst)+len(src), nextCap)
	copy(grown, dst)
	copy(grown[len(dst):], src)
	clear(dst)
	return grown
}
