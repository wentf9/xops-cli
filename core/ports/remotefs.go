package ports

import (
	"context"
	"io"
	"io/fs"
	"math"
	"math/bits"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
)

const statVFSFlagReadOnly uint64 = 0x1

// BlockSize 为 f_frsize（服务端报 0 时回退 f_bsize），须严格大于 0。
type RemoteStatVFSSpec struct {
	BlockSize       uint64 `json:"block_size"`
	TotalBlocks     uint64 `json:"total_blocks,omitzero"`
	FreeBlocks      uint64 `json:"free_blocks,omitzero"`
	AvailableBlocks uint64 `json:"available_blocks,omitzero"`
	TotalInodes     uint64 `json:"total_inodes,omitzero"`
	FreeInodes      uint64 `json:"free_inodes,omitzero"`
	AvailableInodes uint64 `json:"available_inodes,omitzero"`
	Flags           uint64 `json:"flags,omitzero"`
	NameMax         uint64 `json:"name_max,omitzero"`
}

//xops:opaque
//xops:failclosed
type RemoteStatVFS struct {
	s     RemoteStatVFSSpec
	valid bool
}

func NewRemoteStatVFS(spec RemoteStatVFSSpec) (RemoteStatVFS, error) {
	if spec.BlockSize == 0 {
		return RemoteStatVFS{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "block_size"))
	}
	return RemoteStatVFS{s: spec, valid: true}, nil
}

func saturatingMulUint64(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	if hi != 0 {
		return math.MaxUint64
	}
	return lo
}

func (s RemoteStatVFS) IsValid() bool       { return s.valid && s.s.BlockSize > 0 }
func (s RemoteStatVFS) IsZero() bool        { return !s.IsValid() }
func (s RemoteStatVFS) BlockSize() uint64   { return algebraic.OrZero(s.IsValid(), s.s.BlockSize) }
func (s RemoteStatVFS) TotalBlocks() uint64 { return algebraic.OrZero(s.IsValid(), s.s.TotalBlocks) }
func (s RemoteStatVFS) FreeBlocks() uint64  { return algebraic.OrZero(s.IsValid(), s.s.FreeBlocks) }
func (s RemoteStatVFS) AvailableBlocks() uint64 {
	return algebraic.OrZero(s.IsValid(), s.s.AvailableBlocks)
}
func (s RemoteStatVFS) TotalInodes() uint64 { return algebraic.OrZero(s.IsValid(), s.s.TotalInodes) }
func (s RemoteStatVFS) FreeInodes() uint64  { return algebraic.OrZero(s.IsValid(), s.s.FreeInodes) }
func (s RemoteStatVFS) AvailableInodes() uint64 {
	return algebraic.OrZero(s.IsValid(), s.s.AvailableInodes)
}
func (s RemoteStatVFS) Flags() uint64   { return algebraic.OrZero(s.IsValid(), s.s.Flags) }
func (s RemoteStatVFS) NameMax() uint64 { return algebraic.OrZero(s.IsValid(), s.s.NameMax) }
func (s RemoteStatVFS) ReadOnly() bool  { return s.IsValid() && s.s.Flags&statVFSFlagReadOnly != 0 }

func (s RemoteStatVFS) TotalBytes() uint64 {
	if !s.IsValid() {
		return 0
	}
	return saturatingMulUint64(s.s.TotalBlocks, s.s.BlockSize)
}

func (s RemoteStatVFS) FreeBytes() uint64 {
	if !s.IsValid() {
		return 0
	}
	return saturatingMulUint64(s.s.FreeBlocks, s.s.BlockSize)
}

func (s RemoteStatVFS) AvailableBytes() uint64 {
	if !s.IsValid() {
		return 0
	}
	return saturatingMulUint64(s.s.AvailableBlocks, s.s.BlockSize)
}

func (s RemoteStatVFS) Equal(o RemoteStatVFS) bool {
	return s.IsValid() && o.IsValid() && s.s == o.s
}
func (s RemoteStatVFS) MarshalJSONTo(e jEnc) error      { return enc(e, s.IsValid(), s.s) }
func (s *RemoteStatVFS) UnmarshalJSONFrom(c jDec) error { return dec(s, c, NewRemoteStatVFS) }

//xops:opaque
//xops:failclosed
type RemoteFileType uint8

const (
	RemoteFileTypeInvalid RemoteFileType = iota
	RemoteFileRegular
	RemoteFileDir
	RemoteFileSymlink
	RemoteFileOther
)

//xops:opaque
//xops:failclosed
type RemoteFileAnchor struct {
	fileType         RemoteFileType
	dev, ino         uint64
	hasDevIno, valid bool
}

func NewRemoteFileAnchor(fileType RemoteFileType, hasDevIno bool, dev, ino uint64) (RemoteFileAnchor, error) {
	err := validateRemoteAnchorFields(fileType.IsValid(), hasDevIno, dev, ino)
	if err != nil {
		return RemoteFileAnchor{}, err
	}
	return RemoteFileAnchor{fileType: fileType, hasDevIno: hasDevIno, dev: dev, ino: ino, valid: true}, nil
}
func (a RemoteFileAnchor) IsValid() bool            { return a.valid && a.fileType.IsValid() }
func (a RemoteFileAnchor) IsZero() bool             { return !a.IsValid() }
func (a RemoteFileAnchor) FileType() RemoteFileType { return algebraic.OrZero(a.IsValid(), a.fileType) }
func (a RemoteFileAnchor) HasDevIno() bool          { return a.IsValid() && a.hasDevIno }
func (a RemoteFileAnchor) Dev() uint64              { return algebraic.OrZero(a.HasDevIno(), a.dev) }
func (a RemoteFileAnchor) Ino() uint64              { return algebraic.OrZero(a.HasDevIno(), a.ino) }
func (a RemoteFileAnchor) Matches(o RemoteFileAnchor) bool {
	return a.IsValid() && o.IsValid() && a.fileType == o.fileType && (!a.hasDevIno || (o.hasDevIno && a.dev == o.dev && a.ino == o.ino))
}
func (a RemoteFileAnchor) Equal(o RemoteFileAnchor) bool {
	return a.IsValid() && o.IsValid() && a.fileType == o.fileType && a.hasDevIno == o.hasDevIno && a.dev == o.dev && a.ino == o.ino
}

type RemoteFileStatSpec struct {
	Path    pathalg.RemotePath
	Size    int64
	Mode    fs.FileMode
	ModTime time.Time
	Anchor  RemoteFileAnchor
}

//xops:opaque
//xops:failclosed
type RemoteFileStat struct {
	s     RemoteFileStatSpec
	valid bool
}

func NewRemoteFileStat(spec RemoteFileStatSpec) (RemoteFileStat, error) {
	modUTC, err := validateRemoteStatBase(spec.Path.IsValid(), spec.Anchor.IsValid(), spec.Size, spec.ModTime, "remote_file_stat")
	spec.ModTime = modUTC
	if err != nil {
		return RemoteFileStat{}, err
	}
	return RemoteFileStat{s: spec, valid: true}, nil
}
func (s RemoteFileStat) IsValid() bool {
	return s.valid && s.s.Path.IsValid() && s.s.Size >= 0 && s.s.Anchor.IsValid()
}
func (s RemoteFileStat) IsZero() bool             { return !s.IsValid() }
func (s RemoteFileStat) Path() pathalg.RemotePath { return s.s.Path }
func (s RemoteFileStat) Size() int64              { return algebraic.OrZero(s.IsValid(), s.s.Size) }
func (s RemoteFileStat) Mode() fs.FileMode        { return algebraic.OrZero(s.IsValid(), s.s.Mode) }
func (s RemoteFileStat) Perm() fs.FileMode        { return algebraic.OrZero(s.IsValid(), s.s.Mode.Perm()) }
func (s RemoteFileStat) ModTime() time.Time       { return s.s.ModTime }
func (s RemoteFileStat) Anchor() RemoteFileAnchor { return s.s.Anchor }
func (s RemoteFileStat) FileType() RemoteFileType { return s.s.Anchor.FileType() }
func (s RemoteFileStat) IsRegular() bool          { return s.IsValid() && s.FileType() == RemoteFileRegular }
func (s RemoteFileStat) IsDir() bool              { return s.IsValid() && s.FileType() == RemoteFileDir }
func (s RemoteFileStat) IsSymlink() bool          { return s.IsValid() && s.FileType() == RemoteFileSymlink }
func (s RemoteFileStat) Equal(o RemoteFileStat) bool {
	return s.IsValid() && o.IsValid() && s.s.Path.Equal(o.s.Path) && s.s.Size == o.s.Size && s.s.Mode == o.s.Mode && s.s.ModTime.Equal(o.s.ModTime) && s.s.Anchor.Equal(o.s.Anchor)
}

type RemoteDirEntrySpec struct {
	Name     pathalg.RemoteName
	FileType RemoteFileType
	Size     int64
	Mode     fs.FileMode
	ModTime  time.Time
}

//xops:opaque
//xops:failclosed
type RemoteDirEntry struct {
	s     RemoteDirEntrySpec
	valid bool
}

func NewRemoteDirEntry(spec RemoteDirEntrySpec) (RemoteDirEntry, error) {
	modUTC, err := validateRemoteStatBase(spec.Name.IsValid(), spec.FileType.IsValid(), spec.Size, spec.ModTime, "remote_dir_entry")
	spec.ModTime = modUTC
	if err != nil {
		return RemoteDirEntry{}, err
	}
	return RemoteDirEntry{s: spec, valid: true}, nil
}
func (e RemoteDirEntry) IsValid() bool {
	return e.valid && e.s.Name.IsValid() && e.s.FileType.IsValid() && e.s.Size >= 0
}
func (e RemoteDirEntry) IsZero() bool             { return !e.IsValid() }
func (e RemoteDirEntry) Name() pathalg.RemoteName { return e.s.Name }
func (e RemoteDirEntry) FileType() RemoteFileType { return algebraic.OrZero(e.IsValid(), e.s.FileType) }
func (e RemoteDirEntry) Size() int64              { return algebraic.OrZero(e.IsValid(), e.s.Size) }
func (e RemoteDirEntry) Mode() fs.FileMode        { return algebraic.OrZero(e.IsValid(), e.s.Mode) }
func (e RemoteDirEntry) Perm() fs.FileMode        { return algebraic.OrZero(e.IsValid(), e.s.Mode.Perm()) }
func (e RemoteDirEntry) ModTime() time.Time       { return e.s.ModTime }
func (e RemoteDirEntry) Equal(o RemoteDirEntry) bool {
	return e.IsValid() && o.IsValid() && e.s.Name.Equal(o.s.Name) && e.s.FileType == o.s.FileType && e.s.Size == o.s.Size && e.s.Mode == o.s.Mode && e.s.ModTime.Equal(o.s.ModTime)
}

type RemoteWriteSpecInput struct {
	Perm           fs.FileMode                        `json:"perm"`
	ExpectedAnchor algebraic.Option[RemoteFileAnchor] `json:"expected_anchor,omitzero"`
	NoClobber      bool                               `json:"no_clobber,omitzero"`
	AtomicRename   bool                               `json:"atomic_rename,omitzero"`
}

//xops:opaque
//xops:failclosed
type RemoteWriteSpec struct {
	in    RemoteWriteSpecInput
	valid bool
}

func NewRemoteWriteSpec(in RemoteWriteSpecInput) (RemoteWriteSpec, error) {
	if in.Perm == 0 || in.Perm != in.Perm.Perm() || !validateRemotePrecond(in.NoClobber, in.ExpectedAnchor) {
		return RemoteWriteSpec{}, fieldErr(ErrInvalidArgument, "remote_write_spec")
	}
	return RemoteWriteSpec{in: in, valid: true}, nil
}
func (s RemoteWriteSpec) IsValid() bool {
	return s.valid && s.in.Perm != 0 && s.in.Perm == s.in.Perm.Perm()
}
func (s RemoteWriteSpec) IsZero() bool       { return !s.IsValid() }
func (s RemoteWriteSpec) Perm() fs.FileMode  { return algebraic.OrZero(s.IsValid(), s.in.Perm) }
func (s RemoteWriteSpec) NoClobber() bool    { return s.IsValid() && s.in.NoClobber }
func (s RemoteWriteSpec) AtomicRename() bool { return s.IsValid() && s.in.AtomicRename }
func (s RemoteWriteSpec) ExpectedAnchor() algebraic.Option[RemoteFileAnchor] {
	return s.in.ExpectedAnchor
}
func (s RemoteWriteSpec) Equal(o RemoteWriteSpec) bool {
	return s.IsValid() && o.IsValid() && s.in.Perm == o.in.Perm && s.in.NoClobber == o.in.NoClobber && s.in.AtomicRename == o.in.AtomicRename && optEqualFunc(
		s.in.ExpectedAnchor,
		o.in.ExpectedAnchor,
		RemoteFileAnchor.Equal,
	)
}

type RemoteRenameSpecInput struct {
	ExpectedAnchor algebraic.Option[RemoteFileAnchor]
	NoClobber      bool
}

//xops:opaque
//xops:failclosed
type RemoteRenameSpec struct {
	in    RemoteRenameSpecInput
	valid bool
}

func NewRemoteRenameSpec(in RemoteRenameSpecInput) (RemoteRenameSpec, error) {
	if !validateRemotePrecond(in.NoClobber, in.ExpectedAnchor) {
		return RemoteRenameSpec{}, fieldErr(ErrInvalidArgument, "remote_rename_spec")
	}
	return RemoteRenameSpec{in: in, valid: true}, nil
}
func (s RemoteRenameSpec) IsValid() bool {
	return s.valid && validateRemotePrecond(s.in.NoClobber, s.in.ExpectedAnchor)
}
func (s RemoteRenameSpec) IsZero() bool    { return !s.IsValid() }
func (s RemoteRenameSpec) NoClobber() bool { return s.IsValid() && s.in.NoClobber }
func (s RemoteRenameSpec) ExpectedAnchor() algebraic.Option[RemoteFileAnchor] {
	return s.in.ExpectedAnchor
}
func (s RemoteRenameSpec) Equal(o RemoteRenameSpec) bool {
	return s.IsValid() && o.IsValid() && s.in.NoClobber == o.in.NoClobber && optEqualFunc(s.in.ExpectedAnchor, o.in.ExpectedAnchor, RemoteFileAnchor.Equal)
}

type RemoteFSPort interface {
	RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error)
	Stat(ctx context.Context, p pathalg.RemotePath) (RemoteFileStat, error)
	Lstat(ctx context.Context, p pathalg.RemotePath) (RemoteFileStat, error)
	ReadLink(ctx context.Context, p pathalg.RemotePath) (string, error)
	ReadDir(ctx context.Context, dir pathalg.RemotePath) ([]RemoteDirEntry, error)
	// 经 statvfs@openssh.com v2 查询远端空间统计；不支持时须返回 ErrUnsupported。
	StatVFS(ctx context.Context, p pathalg.RemotePath) (RemoteStatVFS, error)
	//xops:syncclosure
	//xops:borrowed
	WithReadFile(ctx context.Context, p pathalg.RemotePath, limits ReadLimits, fn func(r io.Reader, size int64) error) error
	// 读满返回 (length, nil)，遇 EOF 返回 (实际字节数, io.EOF)。
	ReadChunk(ctx context.Context, p pathalg.RemotePath, offset int64, dst io.Writer, length int64) (int64, error)
	WriteFileAtomic(ctx context.Context, p pathalg.RemotePath, spec RemoteWriteSpec, r io.Reader) (RemoteFileStat, error)
	WriteChunk(ctx context.Context, p pathalg.RemotePath, offset int64, r io.Reader, length int64) error
	RenameAtomic(ctx context.Context, oldPath, newPath pathalg.RemotePath, spec RemoteRenameSpec) error
	Chmod(ctx context.Context, p pathalg.RemotePath, perm fs.FileMode) error
	// 拒绝零值及超出 RFC 3339 年份 [1,9999] 的时间戳。
	Chtimes(ctx context.Context, p pathalg.RemotePath, atime, mtime time.Time) error
	MkdirAll(ctx context.Context, dir pathalg.RemotePath, perm fs.FileMode) error
	// 仅删除常规文件或软链（SSH_FXP_REMOVE）；目标为目录须返回 ErrRemoteIsDir。
	Remove(ctx context.Context, p pathalg.RemotePath) error
	// 仅删除空目录（SSH_FXP_RMDIR）；非目录或非空返回 ErrInvalidArgument，不存在返回 ErrNotFound。
	RemoveDir(ctx context.Context, dir pathalg.RemotePath) error
	Close() error
}

type PrivilegedRemoteFSPort interface {
	//xops:syncclosure
	WithPrivilegedRemoteFS(
		ctx context.Context,
		//xops:borrowed
		opener SessionOpener,
		req PrivilegeStreamRequest,
		//xops:borrowed
		password *secret.SecretBox,
		fn func(ctx context.Context, rfs RemoteFSPort) error,
	) error
	OpenPrivilegedRemoteFS(
		ctx context.Context,
		//xops:borrowed
		opener SessionOpener,
		req PrivilegeStreamRequest,
		//xops:borrowed
		password *secret.SecretBox,
	) (RemoteFSPort, error)
}

type PrivilegedRemoteFSReadyPort interface {
	//xops:syncclosure
	WithPrivilegedRemoteFSOnReady(
		ctx context.Context,
		//xops:borrowed
		opener SessionOpener,
		req PrivilegeStreamRequest,
		//xops:borrowed
		password *secret.SecretBox,
		onReady func(secretSubmitted bool),
		fn func(ctx context.Context, rfs RemoteFSPort) error,
	) error
	OpenPrivilegedRemoteFSOnReady(
		ctx context.Context,
		//xops:borrowed
		opener SessionOpener,
		req PrivilegeStreamRequest,
		//xops:borrowed
		password *secret.SecretBox,
		onReady func(secretSubmitted bool),
	) (RemoteFSPort, error)
}
