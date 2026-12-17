package osfs

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs/internal/osfsutil"
	"github.com/wentf9/xops-cli/core/ports"
)

func assertHandleExpired(t *testing.T, label string, err error) {
	t.Helper()
	if !errors.Is(err, ports.ErrHandleExpired) {
		t.Fatalf("过期 %s = %v, 期望 ErrHandleExpired", label, err)
	}
}

func TestBorrowedHandleExpirySentinels(t *testing.T) {
	dest, err := pathalg.ParseLocalRootedDest("sample.txt")
	if err != nil {
		t.Fatal(err)
	}
	lim, err := ports.NewReadLimits(64)
	if err != nil {
		t.Fatal(err)
	}
	r := &rootHandle{}
	_, err = r.ReadAllBounded(dest, lim)
	assertHandleExpired(t, "rootHandle.ReadAllBounded", err)
	assertHandleExpired(t, "rootHandle.WithReadRegular", r.WithReadRegular(dest, lim, func(ports.BoundedReadHandle, int64) error { return nil }))
	assertHandleExpired(t, "rootHandle.CreateExclusive", r.CreateExclusive(dest, 0o600, func(io.Writer) error { return nil }))
	assertHandleExpired(t, "rootHandle.AtomicReplace", r.AtomicReplace(dest, 0o600, func(io.Writer) error { return nil }))
	_, err = r.WriteChunk(dest, 0, bytes.NewReader([]byte("x")), 1, 0o600)
	assertHandleExpired(t, "rootHandle.WriteChunk", err)
	assertHandleExpired(t, "rootHandle.Rename", r.Rename(dest, dest))
	assertHandleExpired(t, "rootHandle.AppendLine", r.AppendLine(dest, 0o600, []byte("x")))
	assertHandleExpired(t, "rootHandle.AppendLineExisting", r.AppendLineExisting(dest, 0o600, []byte("x")))
	_, err = r.Stat(dest)
	assertHandleExpired(t, "rootHandle.Stat", err)
	_, err = r.Lstat(dest)
	assertHandleExpired(t, "rootHandle.Lstat", err)
	_, err = r.ReadDir(algebraic.None[pathalg.LocalRootedDest]())
	assertHandleExpired(t, "rootHandle.ReadDir", err)
	assertHandleExpired(t, "rootHandle.MkdirAll", r.MkdirAll(dest, 0o700))
	assertHandleExpired(t, "rootHandle.CreateSymlink", r.CreateSymlink(dest, "target"))
	ts := time.Unix(1700000000, 0).UTC()
	assertHandleExpired(t, "rootHandle.Chtimes", r.Chtimes(dest, ts, ts))
	assertHandleExpired(t, "rootHandle.Remove", r.Remove(dest))

	var buf [4]byte
	lf := &lockedFile{}
	_, err = lf.Read(buf[:])
	assertHandleExpired(t, "lockedFile.Read", err)
	_, err = lf.Write(buf[:])
	assertHandleExpired(t, "lockedFile.Write", err)
	_, err = lf.Seek(0, io.SeekStart)
	assertHandleExpired(t, "lockedFile.Seek", err)
	assertHandleExpired(t, "lockedFile.Truncate", lf.Truncate(0))
	assertHandleExpired(t, "lockedFile.Sync", lf.Sync())
	_, err = lf.Stat()
	assertHandleExpired(t, "lockedFile.Stat", err)

	var off atomic.Bool
	_, err = osfsutil.NewBorrowedReader(bytes.NewReader([]byte("hi")), 0, false, &off).Read(buf[:])
	assertHandleExpired(t, "borrowedReader.Read", err)
	_, err = osfsutil.NewBorrowedReader(bytes.NewReader([]byte("hi")), 0, false, &off).ReadAt(buf[:], 0)
	assertHandleExpired(t, "borrowedReader.ReadAt", err)
	_, err = osfsutil.NewBorrowedWriter(io.Discard, &off).Write([]byte("hi"))
	assertHandleExpired(t, "borrowedWriter.Write", err)

	slot := &SocketSlot{}
	_, _, err = slot.AcceptVerified()
	assertHandleExpired(t, "SocketSlot.AcceptVerified", err)
	_, err = slot.Listener().Accept()
	assertHandleExpired(t, "Listener.Accept", err)
	assertHandleExpired(t, "Listener.Close", slot.Listener().Close())
}

func TestBorrowedReaderDetectsRuntimeGrowthPastLimit(t *testing.T) {
	var on atomic.Bool
	on.Store(true)
	br := osfsutil.NewBorrowedReader(bytes.NewReader([]byte("12345")), 4, true, &on)
	_, err := io.ReadAll(br)
	if !errors.Is(err, ports.ErrLimitExceeded) {
		t.Fatalf("超限增长读取 = %v, 期望 ErrLimitExceeded", err)
	}
	var chunk [6]byte
	if _, raErr := br.ReadAt(chunk[:], 0); !errors.Is(raErr, ports.ErrLimitExceeded) {
		t.Fatalf("超限增长 ReadAt(0..6) = %v, 期望 ErrLimitExceeded", raErr)
	}
	if _, raErr := br.ReadAt(chunk[:2], 4); !errors.Is(raErr, ports.ErrLimitExceeded) {
		t.Fatalf("超限增长 ReadAt(4..6) = %v, 期望 ErrLimitExceeded", raErr)
	}
	exact := osfsutil.NewBorrowedReader(bytes.NewReader([]byte("1234")), 4, true, &on)
	if n, raErr := exact.ReadAt(chunk[:], 0); !errors.Is(raErr, io.EOF) || n != 4 || string(chunk[:4]) != "1234" {
		t.Fatalf("边界内 ReadAt = (%d, %q, %v), 期望 (4, 1234, EOF)", n, string(chunk[:n]), raErr)
	}
}

func TestNormalizeWin32LongPathDeterministic(t *testing.T) {
	longSeg := strings.Repeat("x", 240)
	fullResolver := func(p string) (string, error) {
		if strings.HasPrefix(p, "C:") && !strings.HasPrefix(p, `C:\`) {
			return `C:\base\` + p[2:], nil
		}
		if strings.HasPrefix(p, `\\`) || strings.HasPrefix(p, `C:\`) {
			return p, nil
		}
		return `C:\wd\` + p, nil
	}
	wd := func() (string, error) { return `C:\wd`, nil }

	if got := normalizeWin32LongPathWithResolver(`C:\short.txt`, fullResolver, wd); got != `C:\short.txt` {
		t.Fatalf("短路径被误改写: %q", got)
	}
	longDrive := `C:\dir\` + longSeg + `\file.txt`
	if got := normalizeWin32LongPathWithResolver(longDrive, fullResolver, wd); got != `\\?\`+longDrive {
		t.Fatalf("超长盘符路径 = %q, 期望 \\\\?\\%s", got, longDrive)
	}
	longUNC := `\\server\share\` + longSeg + `\file.txt`
	if got := normalizeWin32LongPathWithResolver(longUNC, fullResolver, wd); got != `\\?\UNC\server\share\`+longSeg+`\file.txt` {
		t.Fatalf("超长 UNC 路径 = %q", got)
	}
	if got := normalizeWin32LongPathWithResolver(`sub\`+longSeg+`\a.txt`, fullResolver, wd); !strings.HasPrefix(got, `\\?\C:\wd\`) {
		t.Fatalf("超长相对路径 = %q, 期望 \\\\?\\C:\\wd\\...", got)
	}
	if got := normalizeWin32LongPathWithResolver(`C:`+longSeg+`\a.txt`, fullResolver, wd); !strings.HasPrefix(got, `\\?\C:\base\`) {
		t.Fatalf("超长盘符相对路径 = %q", got)
	}
	surrogatePath := `C:\` + strings.Repeat("\U0001F512", 123)
	if got := normalizeWin32LongPathWithResolver(surrogatePath, fullResolver, wd); got != `\\?\`+surrogatePath {
		t.Fatalf("UTF-16 代理对超长路径 = %q", got)
	}
}

func TestUnknownSocketPeerPolicyFailsClosed(t *testing.T) {
	badPolicy := osfsutil.SocketPeerPolicyFromCode(99)
	if badPolicy.IsValid() || badPolicy.String() != "invalid" || badPolicy.Effective() != SocketPeerOwnerOnly {
		t.Fatalf("未知 SocketPeerPolicy 必须 fail-closed: valid=%v str=%q eff=%v", badPolicy.IsValid(), badPolicy.String(), badPolicy.Effective())
	}
	sockPath, err := ValidateControlSocketPath(filepath.Join(t.TempDir(), "u.sock"))
	if err != nil {
		sockPath = osfsutil.AssembleControlSocketPath(".", "u.sock", "u.sock")
	}
	called := false
	if err := WithSocketSlot(context.Background(), sockPath, SocketSlotOptions{PeerPolicy: badPolicy}, func(*SocketSlot) error {
		called = true
		return nil
	}); !errors.Is(err, ports.ErrInvalidArgument) || called {
		t.Fatalf("未知 PeerPolicy 须返回 ErrInvalidArgument 且禁执行回调: err=%v called=%v", err, called)
	}
}

type failFirstSyncOSFile struct {
	*os.File
	failed bool
}

func (f *failFirstSyncOSFile) Sync() error {
	if !f.failed {
		f.failed = true
		return errors.New("simulated EIO on fsync")
	}
	return f.File.Sync()
}

func TestAppendLineRealOSFileRollbackOnSyncError(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows FILE_APPEND_DATA without FILE_WRITE_DATA forbids SetEndOfFile on append handle")
	}
	dir := t.TempDir()
	rootDir, err := pathalg.ParseLocalDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	dest, err := pathalg.ParseLocalRootedDest("wal.log")
	if err != nil {
		t.Fatal(err)
	}
	if err := NewScopedRootFS().WithRoot(rootDir, func(root ports.RootHandle) error {
		return root.AppendLine(dest, 0o600, []byte(`{"seq":1}`))
	}); err != nil {
		t.Fatalf("initial AppendLine: %v", err)
	}
	osRoot, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = osRoot.Close() }()
	f, err := openLeafInRootOS(osRoot, dest, leafOpAppend, 0o600)
	if err != nil {
		t.Fatalf("openLeafInRootOS(append): %v", err)
	}
	w := &failFirstSyncOSFile{File: f}
	if err := osfsutil.WriteAndSyncClose(w, []byte("{\"seq\":2}\n"), nil); err == nil {
		t.Fatal("expected sync failure")
	}
	got, err := os.ReadFile(filepath.Join(dir, "wal.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{\"seq\":1}\n" {
		t.Fatalf("real OS append fd rollback failed: got=%q, want %q", string(got), "{\"seq\":1}\n")
	}
}

type failSyncAndTruncateOSFile struct {
	*os.File
}

func (f *failSyncAndTruncateOSFile) Sync() error { return errors.New("simulated EIO on fsync") }
func (f *failSyncAndTruncateOSFile) Truncate(int64) error {
	return os.ErrPermission
}

func TestAppendLineExistingAndFallbackRollbackTruncate(t *testing.T) {
	dir := t.TempDir()
	rootDir, err := pathalg.ParseLocalDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	dest, err := pathalg.ParseLocalRootedDest("wal.log")
	if err != nil {
		t.Fatal(err)
	}
	sfs := NewScopedRootFS()
	if err := sfs.WithRoot(rootDir, func(root ports.RootHandle) error {
		if aErr := AppendLineExisting(root, dest, 0o600, []byte(`{"seq":2}`)); !errors.Is(aErr, ports.ErrNotFound) {
			t.Fatalf("AppendLineExisting(missing) = %v, want ErrNotFound", aErr)
		}
		if _, stErr := os.Stat(filepath.Join(dir, "wal.log")); !errors.Is(stErr, os.ErrNotExist) {
			t.Fatalf("AppendLineExisting(missing) must NOT create file: %v", stErr)
		}
		if aErr := root.AppendLine(dest, 0o600, []byte(`{"seq":1}`)); aErr != nil {
			t.Fatalf("AppendLine(create): %v", aErr)
		}
		if aErr := AppendLineExisting(root, dest, 0o600, []byte(`{"seq":2}`)); aErr != nil {
			t.Fatalf("AppendLineExisting(existing): %v", aErr)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, "wal.log"))
	if err != nil {
		t.Fatal(err)
	}
	want := "{\"seq\":1}\n{\"seq\":2}\n"
	if string(raw) != want {
		t.Fatalf("AppendLineExisting content = %q, want %q", string(raw), want)
	}

	// Simulate Windows append-only handle where Truncate returns ErrPermission, verifying fallback RW rollback.
	osRoot, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = osRoot.Close() }()
	rh := &rootHandle{root: osRoot}
	rh.active.Store(true)
	f, err := openLeafInRootOS(osRoot, dest, leafOpAppendExisting, 0o600)
	if err != nil {
		t.Fatalf("openLeafInRootOS(appendExisting): %v", err)
	}
	w := &failSyncAndTruncateOSFile{File: f}
	if err := osfsutil.WriteAndSyncCloseWithRollback(w, []byte("{\"seq\":3}\n"), nil, func(origSize int64) {
		rh.rollbackAppendTruncate(dest, origSize)
	}); err == nil {
		t.Fatal("expected sync failure")
	}
	after, err := os.ReadFile(filepath.Join(dir, "wal.log"))
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != want {
		t.Fatalf("fallback RW rollback failed: got=%q, want %q", string(after), want)
	}
}
