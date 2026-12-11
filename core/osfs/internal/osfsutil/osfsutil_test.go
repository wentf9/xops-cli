package osfsutil_test

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubFileInfo struct {
	name string
	size int64
	mode fs.FileMode
}

func (s stubFileInfo) Name() string       { return s.name }
func (s stubFileInfo) Size() int64        { return s.size }
func (s stubFileInfo) Mode() fs.FileMode  { return s.mode }
func (s stubFileInfo) ModTime() time.Time { return time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC) }
func (s stubFileInfo) IsDir() bool        { return s.mode.IsDir() }
func (s stubFileInfo) Sys() any           { return nil }

type stubDirEntry struct{ info stubFileInfo }

func (d stubDirEntry) Name() string               { return d.info.name }
func (d stubDirEntry) IsDir() bool                { return d.info.IsDir() }
func (d stubDirEntry) Type() fs.FileMode          { return d.info.mode.Type() }
func (d stubDirEntry) Info() (fs.FileInfo, error) { return d.info, nil }

type stubLockedFileBackend struct {
	buf  *bytes.Reader
	info stubFileInfo
}

func (b *stubLockedFileBackend) Read(p []byte) (int, error)           { return b.buf.Read(p) }
func (b *stubLockedFileBackend) Write(p []byte) (int, error)          { return len(p), nil }
func (b *stubLockedFileBackend) Seek(off int64, w int) (int64, error) { return b.buf.Seek(off, w) }
func (b *stubLockedFileBackend) Sync() error                          { return nil }
func (b *stubLockedFileBackend) Truncate(int64) error                 { return nil }
func (b *stubLockedFileBackend) Stat() (fs.FileInfo, error)           { return b.info, nil }

var _ io.ReadWriteSeeker = (*stubLockedFileBackend)(nil)

func TestCollectDirEntriesFor_InvalidFlavorFailClosed(t *testing.T) {
	raw := []fs.DirEntry{
		stubDirEntry{info: stubFileInfo{name: "alpha.txt", size: 5, mode: 0o600}},
	}
	var zeroFlavor pathalg.LocalPathFlavor
	entries, err := osfsutil.CollectDirEntriesFor(raw, zeroFlavor)
	if !errors.Is(err, ports.ErrInvalidArgument) || len(entries) != 0 {
		t.Fatalf("CollectDirEntriesFor(zeroFlavor) = (%v, %v), want ErrInvalidArgument", entries, err)
	}
}

func TestFlavorAwareSiblingSidecarAndLockedFileStat(t *testing.T) {
	colonDest, err := pathalg.ParseLocalRootedDestFor("sub/sddm-:0", pathalg.LocalPathFlavorPOSIX)
	if err != nil {
		t.Fatalf("ParseLocalRootedDestFor: %v", err)
	}
	if _, err := osfsutil.SidecarLockDest(colonDest); !errors.Is(err, pathalg.ErrInvalidLocalDest) {
		t.Fatalf("默认 Windows 规则 SidecarLockDest(colon) 期望拒绝，实际=%v", err)
	}
	lockPOSIX, err := osfsutil.SidecarLockDestFor(colonDest, pathalg.LocalPathFlavorPOSIX)
	if err != nil || lockPOSIX.String() != "sub/sddm-:0.lock" {
		t.Fatalf("SidecarLockDestFor(POSIX) = (%v, %v), want sub/sddm-:0.lock", lockPOSIX, err)
	}
	sibPOSIX, err := osfsutil.SiblingDestFor(colonDest, "peer:1", pathalg.LocalPathFlavorPOSIX)
	if err != nil || sibPOSIX.String() != "sub/peer:1" {
		t.Fatalf("SiblingDestFor(POSIX) = (%v, %v), want sub/peer:1", sibPOSIX, err)
	}

	var active atomic.Bool
	active.Store(true)
	backend := &stubLockedFileBackend{
		buf:  bytes.NewReader([]byte("ok")),
		info: stubFileInfo{name: "sddm-:0.lock", size: 2, mode: 0o600},
	}
	lfWin := osfsutil.NewLockedFile(backend, "sddm-:0.lock", &active)
	if _, err := lfWin.Stat(); !errors.Is(err, pathalg.ErrInvalidComponent) {
		t.Fatalf("默认 Windows LockedFile.Stat(colon) 期望 ErrInvalidComponent，实际=%v", err)
	}
	lfPOSIX := osfsutil.NewLockedFileFor(backend, "sddm-:0.lock", pathalg.LocalPathFlavorPOSIX, &active)
	info, err := lfPOSIX.Stat()
	if err != nil || info.Name() != "sddm-:0.lock" || info.Size() != 2 {
		t.Fatalf("POSIX LockedFile.Stat(colon) = (%+v, %v)", info, err)
	}
}
