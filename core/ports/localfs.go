package ports

import (
	"cmp"
	"context"
	"io"
	"io/fs"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

//xops:opaque
//xops:failclosed
type LockMode uint8

const (
	LockModeInvalid LockMode = iota
	LockShared
	LockExclusive
)

//xops:opaque
//xops:failclosed
type ReadLimits struct {
	maxBytes int64
	valid    bool
}

func NewReadLimits(maxBytes int64) (ReadLimits, error) {
	if maxBytes <= 0 {
		return ReadLimits{}, domi18n.EF(ErrInvalidReadLimits, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "max_bytes"))
	}
	return ReadLimits{maxBytes: maxBytes, valid: true}, nil
}
func (l ReadLimits) IsValid() bool   { return l.valid && l.maxBytes > 0 }
func (l ReadLimits) IsZero() bool    { return !l.IsValid() }
func (l ReadLimits) MaxBytes() int64 { return algebraic.OrZero(l.IsValid(), l.maxBytes) }
func (l ReadLimits) Equal(o ReadLimits) bool {
	return l.IsValid() && o.IsValid() && l.maxBytes == o.maxBytes
}

type LocalFileInfoSpec struct {
	Name    string
	Size    int64
	Mode    fs.FileMode
	ModTime time.Time
}

//xops:opaque
//xops:failclosed
type LocalFileInfo struct {
	meta    localMeta
	modTime time.Time
}

func NewLocalFileInfo(spec LocalFileInfoSpec) (LocalFileInfo, error) {
	return NewLocalFileInfoWithFlavor(spec, pathalg.LocalPathFlavorWindows)
}

func NewLocalFileInfoWithFlavor(spec LocalFileInfoSpec, flavor pathalg.LocalPathFlavor) (LocalFileInfo, error) {
	modUTC, e2 := normalizeOptionalModTime(spec.ModTime, ErrInvalidArgument)
	err := cmp.Or(validateLocalNameSizeFor(spec.Name, spec.Size, flavor), e2)
	if err != nil {
		return LocalFileInfo{}, err
	}
	return LocalFileInfo{localMeta{name: spec.Name, size: spec.Size, mode: spec.Mode, valid: true}, modUTC}, nil
}
func (i LocalFileInfo) IsValid() bool      { return i.meta.ok() }
func (i LocalFileInfo) IsZero() bool       { return !i.IsValid() }
func (i LocalFileInfo) Name() string       { return i.meta.name }
func (i LocalFileInfo) Size() int64        { return algebraic.OrZero(i.IsValid(), i.meta.size) }
func (i LocalFileInfo) Mode() fs.FileMode  { return algebraic.OrZero(i.IsValid(), i.meta.mode) }
func (i LocalFileInfo) Perm() fs.FileMode  { return algebraic.OrZero(i.IsValid(), i.meta.mode.Perm()) }
func (i LocalFileInfo) ModTime() time.Time { return i.modTime }
func (i LocalFileInfo) IsRegular() bool    { return i.IsValid() && i.meta.mode.IsRegular() }
func (i LocalFileInfo) IsDir() bool        { return i.IsValid() && i.meta.mode.IsDir() }
func (i LocalFileInfo) IsSymlink() bool    { return i.IsValid() && i.meta.mode&fs.ModeSymlink != 0 }
func (i LocalFileInfo) Equal(o LocalFileInfo) bool {
	return i.meta.equal(o.meta) && i.modTime.Equal(o.modTime)
}

//xops:opaque
//xops:failclosed
type LocalDirEntry struct {
	meta    localMeta
	modTime time.Time
}

func NewLocalDirEntry(name string, mode fs.FileMode, size int64, modTime time.Time) (LocalDirEntry, error) {
	return NewLocalDirEntryWithFlavor(name, mode, size, modTime, pathalg.LocalPathFlavorWindows)
}

func NewLocalDirEntryWithFlavor(name string, mode fs.FileMode, size int64, modTime time.Time, flavor pathalg.LocalPathFlavor) (LocalDirEntry, error) {
	modUTC, e2 := normalizeOptionalModTime(modTime, ErrInvalidArgument)
	err := cmp.Or(validateLocalNameSizeFor(name, size, flavor), e2)
	if err != nil {
		return LocalDirEntry{}, err
	}
	return LocalDirEntry{meta: localMeta{name: name, size: size, mode: mode, valid: true}, modTime: modUTC}, nil
}
func (e LocalDirEntry) IsValid() bool      { return e.meta.ok() }
func (e LocalDirEntry) IsZero() bool       { return !e.IsValid() }
func (e LocalDirEntry) Name() string       { return e.meta.name }
func (e LocalDirEntry) Mode() fs.FileMode  { return algebraic.OrZero(e.IsValid(), e.meta.mode) }
func (e LocalDirEntry) Size() int64        { return algebraic.OrZero(e.IsValid(), e.meta.size) }
func (e LocalDirEntry) ModTime() time.Time { return algebraic.OrZero(e.IsValid(), e.modTime) }
func (e LocalDirEntry) IsRegular() bool    { return e.IsValid() && e.meta.mode.IsRegular() }
func (e LocalDirEntry) IsDir() bool        { return e.IsValid() && e.meta.mode.IsDir() }
func (e LocalDirEntry) IsSymlink() bool    { return e.IsValid() && e.meta.mode&fs.ModeSymlink != 0 }
func (e LocalDirEntry) Equal(o LocalDirEntry) bool {
	return e.meta.equal(o.meta) && e.modTime.Equal(o.modTime)
}

type BoundedReadHandle interface {
	io.Reader
	io.ReaderAt
}

type LockedFile interface {
	io.Reader
	io.Writer
	io.Seeker
	// 注意：Truncate(0) 不重置内核文件偏移，后续写入前须显式 Seek(0, io.SeekStart)。
	Truncate(size int64) error
	Sync() error
	Stat() (LocalFileInfo, error)
}

// 写锁一律加在同根旁路锁 <name>.lock，绝不对数据文件本身加锁后再 Rename。
type RootHandle interface {
	ReadAllBounded(dest pathalg.LocalRootedDest, limits ReadLimits) ([]byte, error)
	//xops:syncclosure
	//xops:borrowed
	WithReadRegular(dest pathalg.LocalRootedDest, limits ReadLimits, fn func(r BoundedReadHandle, size int64) error) error
	//xops:syncclosure
	//xops:borrowed
	CreateExclusive(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error
	//xops:syncclosure
	//xops:borrowed
	AtomicReplace(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error
	// 向 offset 非截断写入精确 length 字节并刷盘；流提前结束返回 (已写字节数, io.ErrUnexpectedEOF)。
	WriteChunk(dest pathalg.LocalRootedDest, offset int64, r io.Reader, length int64, perm fs.FileMode) (int64, error)
	Rename(oldDest, newDest pathalg.LocalRootedDest) error
	//xops:syncclosure
	//xops:borrowed
	WithLockedFile(ctx context.Context, dest pathalg.LocalRootedDest, mode LockMode, create bool, perm fs.FileMode, fn func(f LockedFile) error) error
	// 非阻塞抢锁：锁忙立即返回 (false, nil)，成功则同步执行 fn。
	//xops:syncclosure
	//xops:borrowed
	TryWithLockedFile(dest pathalg.LocalRootedDest, mode LockMode, create bool, perm fs.FileMode, fn func(f LockedFile) error) (acquired bool, err error)
	AppendLine(dest pathalg.LocalRootedDest, perm fs.FileMode, line []byte) error
	Stat(dest pathalg.LocalRootedDest) (LocalFileInfo, error)
	Lstat(dest pathalg.LocalRootedDest) (LocalFileInfo, error)
	ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]LocalDirEntry, error)
	MkdirAll(dir pathalg.LocalRootedDest, perm fs.FileMode) error
	CreateSymlink(link pathalg.LocalRootedDest, target string) error
	// Chtimes 拒绝符号链接、零值及超出 RFC 3339 年份 [1,9999] 的时间戳。
	Chtimes(dest pathalg.LocalRootedDest, atime, mtime time.Time) error
	Remove(dest pathalg.LocalRootedDest) error
}

type PrivateFileReader interface {
	//xops:syncclosure
	//xops:borrowed
	ReadVerifiedPrivateFile(dest pathalg.LocalRootedDest, limits ReadLimits, fn func(box *secret.SecretBox) error) error
}

type LocalPathFlavorProvider interface {
	LocalPathFlavor() pathalg.LocalPathFlavor
}

func LocalPathFlavorOf(fsPort ScopedRootFS) pathalg.LocalPathFlavor {
	if p, ok := fsPort.(LocalPathFlavorProvider); ok && p != nil {
		if fl := p.LocalPathFlavor(); fl.IsValid() {
			return fl
		}
	}
	return pathalg.LocalPathFlavorWindows
}

type ScopedRootFS interface {
	// 确保根目录存在且末段非软链（Unix 按 perm/0700，Windows 0700 附 Owner-Only DACL）。
	EnsureRoot(dir pathalg.LocalDir, perm fs.FileMode) error
	//xops:syncclosure
	//xops:borrowed
	WithRoot(dir pathalg.LocalDir, fn func(root RootHandle) error) error
}

type PermissionTightener interface {
	TightenOwnerOnly(rootDir pathalg.LocalDir, dest algebraic.Option[pathalg.LocalRootedDest]) error
}

type OperatorReadFS interface {
	//xops:syncclosure
	//xops:borrowed
	WithOperatorRead(ctx context.Context, path pathalg.LocalSourcePath, policy pathalg.SymlinkPolicy, fn func(r BoundedReadHandle, size int64) error) error
}
