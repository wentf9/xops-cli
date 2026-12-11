package xfrlocal

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

type memLocalEntry struct {
	exactPath string
	isDir     bool
	data      []byte
}

type caseAwareScopedFS struct {
	caseInsensitive bool
	entries         map[string]*memLocalEntry
	renames         [][2]string
}

func newCaseAwareScopedFS(caseInsensitive bool) *caseAwareScopedFS {
	return &caseAwareScopedFS{
		caseInsensitive: caseInsensitive,
		entries:         make(map[string]*memLocalEntry),
	}
}

func (f *caseAwareScopedFS) key(rel string) string {
	if f.caseInsensitive {
		return strings.ToLower(rel)
	}
	return rel
}

func (f *caseAwareScopedFS) seedDir(rel string) {
	f.entries[f.key(rel)] = &memLocalEntry{exactPath: rel, isDir: true}
}

func (f *caseAwareScopedFS) seedFile(rel, body string) {
	f.entries[f.key(rel)] = &memLocalEntry{exactPath: rel, data: []byte(body)}
}

func (f *caseAwareScopedFS) hasExact(rel string) bool {
	ent, ok := f.entries[f.key(rel)]
	return ok && ent.exactPath == rel
}

func (f *caseAwareScopedFS) EnsureRoot(pathalg.LocalDir, fs.FileMode) error { return nil }

func (f *caseAwareScopedFS) WithRoot(_ pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	return fn(&caseAwareRootHandle{fs: f})
}

type caseAwareRootHandle struct {
	fs *caseAwareScopedFS
}

func (h *caseAwareRootHandle) infoFor(ent *memLocalEntry) (ports.LocalFileInfo, error) {
	mode := fs.FileMode(0o644)
	if ent.isDir {
		mode = fs.ModeDir | 0o755
	}
	name := ent.exactPath
	if idx := strings.LastIndex(name, "/"); idx >= 0 {
		name = name[idx+1:]
	}
	return ports.NewLocalFileInfo(ports.LocalFileInfoSpec{
		Name: name, Size: int64(len(ent.data)), Mode: mode, ModTime: time.Unix(1700000000, 0).UTC(),
	})
}

func (h *caseAwareRootHandle) Stat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	return h.Lstat(dest)
}

func (h *caseAwareRootHandle) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	ent, ok := h.fs.entries[h.fs.key(dest.String())]
	if !ok {
		return algebraic.Zero[ports.LocalFileInfo](), ports.ErrNotFound
	}
	return h.infoFor(ent)
}

func (h *caseAwareRootHandle) ReadDir(rel algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	prefix := ""
	if d, ok := rel.Get(); ok {
		prefix = d.String() + "/"
	}
	var out []ports.LocalDirEntry
	for _, ent := range h.fs.entries {
		if !strings.HasPrefix(ent.exactPath, prefix) {
			continue
		}
		rest := strings.TrimPrefix(ent.exactPath, prefix)
		if rest == "" || strings.Contains(rest, "/") {
			continue
		}
		mode := fs.FileMode(0o644)
		if ent.isDir {
			mode = fs.ModeDir | 0o755
		}
		de, err := ports.NewLocalDirEntry(rest, mode, int64(len(ent.data)), time.Unix(1700000000, 0).UTC())
		if err != nil {
			return nil, err
		}
		out = append(out, de)
	}
	return out, nil
}

func (h *caseAwareRootHandle) WithReadRegular(dest pathalg.LocalRootedDest, _ ports.ReadLimits, fn func(ports.BoundedReadHandle, int64) error) error {
	ent, ok := h.fs.entries[h.fs.key(dest.String())]
	if !ok {
		return ports.ErrNotFound
	}
	return fn(&memBoundedRead{r: strings.NewReader(string(ent.data))}, int64(len(ent.data)))
}

func (h *caseAwareRootHandle) AtomicReplace(dest pathalg.LocalRootedDest, _ fs.FileMode, writeFn func(io.Writer) error) error {
	var buf strings.Builder
	if err := writeFn(&buf); err != nil {
		return err
	}
	h.fs.seedFile(dest.String(), buf.String())
	return nil
}

func (h *caseAwareRootHandle) MkdirAll(dest pathalg.LocalRootedDest, _ fs.FileMode) error {
	h.fs.seedDir(dest.String())
	return nil
}

func (h *caseAwareRootHandle) Rename(oldDest, newDest pathalg.LocalRootedDest) error {
	oldKey := h.fs.key(oldDest.String())
	ent, ok := h.fs.entries[oldKey]
	if !ok {
		return ports.ErrNotFound
	}
	delete(h.fs.entries, oldKey)
	ent.exactPath = newDest.String()
	h.fs.entries[h.fs.key(newDest.String())] = ent
	h.fs.renames = append(h.fs.renames, [2]string{oldDest.String(), newDest.String()})
	return nil
}

func (h *caseAwareRootHandle) Remove(dest pathalg.LocalRootedDest) error {
	delete(h.fs.entries, h.fs.key(dest.String()))
	return nil
}

func (h *caseAwareRootHandle) ReadAllBounded(pathalg.LocalRootedDest, ports.ReadLimits) ([]byte, error) {
	return nil, ports.ErrUnsupported
}
func (h *caseAwareRootHandle) CreateExclusive(pathalg.LocalRootedDest, fs.FileMode, func(io.Writer) error) error {
	return ports.ErrUnsupported
}
func (h *caseAwareRootHandle) WriteChunk(pathalg.LocalRootedDest, int64, io.Reader, int64, fs.FileMode) (int64, error) {
	return 0, ports.ErrUnsupported
}
func (h *caseAwareRootHandle) WithLockedFile(context.Context, pathalg.LocalRootedDest, ports.LockMode, bool, fs.FileMode, func(ports.LockedFile) error) error {
	return ports.ErrUnsupported
}
func (h *caseAwareRootHandle) TryWithLockedFile(pathalg.LocalRootedDest, ports.LockMode, bool, fs.FileMode, func(ports.LockedFile) error) (bool, error) {
	return false, ports.ErrUnsupported
}
func (h *caseAwareRootHandle) AppendLine(pathalg.LocalRootedDest, fs.FileMode, []byte) error {
	return ports.ErrUnsupported
}
func (h *caseAwareRootHandle) Chtimes(pathalg.LocalRootedDest, time.Time, time.Time) error {
	return nil
}
func (h *caseAwareRootHandle) CreateSymlink(pathalg.LocalRootedDest, string) error {
	return ports.ErrUnsupported
}

type memBoundedRead struct {
	r *strings.Reader
}

func (m *memBoundedRead) Read(p []byte) (int, error)              { return m.r.Read(p) }
func (m *memBoundedRead) ReadAt(p []byte, off int64) (int, error) { return m.r.ReadAt(p, off) }

func mustDest(t *testing.T, raw string, flavor pathalg.LocalPathFlavor) pathalg.LocalRootedDest {
	t.Helper()
	d, err := pathalg.ParseLocalRootedDestFor(raw, flavor)
	if err != nil {
		t.Fatalf("ParseLocalRootedDestFor(%q): %v", raw, err)
	}
	return d
}

func TestLocalSelfOrOverlap_WindowsCaseFoldingAndCaseOnlyMove(t *testing.T) {
	ctx := context.Background()
	assertWindowsLocalCopyAndMoveRelations(t, ctx)
	assertPOSIXLocalCopyAndMoveRelations(t, ctx)
}

func assertWindowsLocalCopyAndMoveRelations(t *testing.T, ctx context.Context) {
	t.Helper()
	anchor, err := pathalg.ParseLocalDirFor("C:/work", pathalg.LocalPathFlavorWindows)
	if err != nil {
		t.Fatalf("ParseLocalDirFor: %v", err)
	}
	winFS := newCaseAwareScopedFS(true)
	winFS.seedDir("Dir")
	winFS.seedDir("Sub")
	winFS.seedFile("Foo.txt", "hello")
	winFS.seedFile("Dir/Item.txt", "inside")

	assertWinLocalBlockedCopyAndMove(t, ctx, winFS, anchor)
	assertWinLocalCaseOnlyMove(t, ctx, winFS, anchor)
}

func assertWinLocalBlockedCopyAndMove(t *testing.T, ctx context.Context, winFS *caseAwareScopedFS, anchor pathalg.LocalDir) {
	t.Helper()
	if _, err := ExecuteLocalFsOp(ctx, winFS, nil, anchor, LocalFsOpRequest{
		ExplicitCLI: true, Kind: LocalFsOpCopy,
		Target: mustDest(t, "Foo.txt", pathalg.LocalPathFlavorWindows),
		Dest:   algebraic.Some(mustDest(t, "foo.txt", pathalg.LocalPathFlavorWindows)),
	}, xfrcore.OverwriteForce, 0o755, pathalg.LocalPathFlavorWindows); !errors.Is(err, xfrcore.ErrInvalidRequest) || !domi18n.HasErrorID(err, domi18n.KeyUCTransferSelfCopyForbidden) {
		t.Fatalf("Windows lcp Foo.txt -> foo.txt 期望 SelfCopyForbidden，实际=%v", err)
	}
	if _, err := ExecuteLocalFsOp(ctx, winFS, nil, anchor, LocalFsOpRequest{
		ExplicitCLI: true, Kind: LocalFsOpCopy, Recursive: true,
		Target: mustDest(t, "Dir", pathalg.LocalPathFlavorWindows),
		Dest:   algebraic.Some(mustDest(t, "dir/sub", pathalg.LocalPathFlavorWindows)),
	}, xfrcore.OverwriteForce, 0o755, pathalg.LocalPathFlavorWindows); !errors.Is(err, xfrcore.ErrInvalidRequest) || !domi18n.HasErrorID(err, domi18n.KeyUCTransferSubtreeOverlap) {
		t.Fatalf("Windows lcp -r Dir -> dir/sub 期望 SubtreeOverlap，实际=%v", err)
	}
	if _, err := ExecuteLocalFsOp(ctx, winFS, nil, anchor, LocalFsOpRequest{
		ExplicitCLI: true, Kind: LocalFsOpMove,
		Target: mustDest(t, "Dir/Item.txt", pathalg.LocalPathFlavorWindows),
		Dest:   algebraic.Some(mustDest(t, "dir/Item.txt", pathalg.LocalPathFlavorWindows)),
	}, xfrcore.OverwriteNoClobber, 0o755, pathalg.LocalPathFlavorWindows); !errors.Is(err, xfrcore.ErrInvalidRequest) || !domi18n.HasErrorID(err, domi18n.KeyUCTransferSelfCopyForbidden) {
		t.Fatalf("Windows lmv 同叶期望 SelfCopyForbidden，实际=%v", err)
	}
	if _, err := ExecuteLocalFsOp(ctx, winFS, nil, anchor, LocalFsOpRequest{
		ExplicitCLI: true, Kind: LocalFsOpMove,
		Target: mustDest(t, "Dir", pathalg.LocalPathFlavorWindows),
		Dest:   algebraic.Some(mustDest(t, "dir/sub", pathalg.LocalPathFlavorWindows)),
	}, xfrcore.OverwriteNoClobber, 0o755, pathalg.LocalPathFlavorWindows); !errors.Is(err, xfrcore.ErrInvalidRequest) || !domi18n.HasErrorID(err, domi18n.KeyUCTransferSubtreeOverlap) {
		t.Fatalf("Windows lmv 子树重叠期望 SubtreeOverlap，实际=%v", err)
	}
}

func assertWinLocalCaseOnlyMove(t *testing.T, ctx context.Context, winFS *caseAwareScopedFS, anchor pathalg.LocalDir) {
	t.Helper()
	promptCalls := 0
	promptFn := func(context.Context, string, bool) (xfrcore.OverwriteDecision, error) {
		promptCalls++
		return xfrcore.OverwriteDecisionAbort, nil
	}
	resNC, err := ExecuteLocalFsOp(ctx, winFS, nil, anchor, LocalFsOpRequest{
		ExplicitCLI: true, Kind: LocalFsOpMove, NoClobber: true,
		Target: mustDest(t, "Foo.txt", pathalg.LocalPathFlavorWindows),
		Dest:   algebraic.Some(mustDest(t, "foo.txt", pathalg.LocalPathFlavorWindows)),
	}, xfrcore.OverwriteNoClobber, 0o755, pathalg.LocalPathFlavorWindows)
	if err != nil || resNC.FilesSkipped != 0 || !winFS.hasExact("foo.txt") {
		t.Fatalf("Windows lmv -n Foo.txt -> foo.txt 失败: res=%+v err=%v", resNC, err)
	}
	resAsk, err := ExecuteLocalFsOp(ctx, winFS, nil, anchor, LocalFsOpRequest{
		ExplicitCLI: true, Kind: LocalFsOpMove, OverwritePrompt: promptFn,
		Target: mustDest(t, "Sub", pathalg.LocalPathFlavorWindows),
		Dest:   algebraic.Some(mustDest(t, "sub", pathalg.LocalPathFlavorWindows)),
	}, xfrcore.OverwriteAsk, 0o755, pathalg.LocalPathFlavorWindows)
	if err != nil || resAsk.FilesSkipped != 0 || promptCalls != 0 || !winFS.hasExact("sub") {
		t.Fatalf("Windows lmv Ask Sub -> sub 失败: res=%+v prompts=%d err=%v", resAsk, promptCalls, err)
	}
}

func assertPOSIXLocalCopyAndMoveRelations(t *testing.T, ctx context.Context) {
	t.Helper()
	posixAnchor, _ := pathalg.ParseLocalDirFor("/work", pathalg.LocalPathFlavorPOSIX)
	posixFS := newCaseAwareScopedFS(false)
	posixFS.seedFile("Foo.txt", "upper")
	resCopy, err := ExecuteLocalFsOp(ctx, posixFS, nil, posixAnchor, LocalFsOpRequest{
		ExplicitCLI: true, Kind: LocalFsOpCopy,
		Target: mustDest(t, "Foo.txt", pathalg.LocalPathFlavorPOSIX),
		Dest:   algebraic.Some(mustDest(t, "foo.txt", pathalg.LocalPathFlavorPOSIX)),
	}, xfrcore.OverwriteForce, 0o755, pathalg.LocalPathFlavorPOSIX)
	if err != nil || resCopy.ItemsCopied != 1 || !posixFS.hasExact("foo.txt") {
		t.Fatalf("POSIX lcp Foo.txt -> foo.txt 期望成功: res=%+v err=%v", resCopy, err)
	}
	if _, err := ExecuteLocalFsOp(ctx, posixFS, nil, posixAnchor, LocalFsOpRequest{
		ExplicitCLI: true, Kind: LocalFsOpMove, NoClobber: true,
		Target: mustDest(t, "Foo.txt", pathalg.LocalPathFlavorPOSIX),
		Dest:   algebraic.Some(mustDest(t, "foo.txt", pathalg.LocalPathFlavorPOSIX)),
	}, xfrcore.OverwriteNoClobber, 0o755, pathalg.LocalPathFlavorPOSIX); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("POSIX lmv -n Foo.txt -> foo.txt 期望 ErrAlreadyExists，实际=%v", err)
	}
}
