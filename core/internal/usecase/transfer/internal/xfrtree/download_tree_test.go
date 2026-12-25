package xfrtree

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestDownloadDirectoryTree_SymlinkOverwriteOrderingAndNoClobber(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rfs, srcDir, rootStat, localRoot, destDir := setupOrderedSymlinkDownloadFixture(t, ctx)

	t.Run("no_clobber_with_overwrite_unset_never_leaves_escape_link", func(t *testing.T) {
		assertNoClobberNeverLeavesEscapeLink(t, ctx, rfs, srcDir, rootStat, localRoot, destDir)
	})
	t.Run("overwrite_mode_removes_old_symlinks_before_creating_new_ones", func(t *testing.T) {
		assertOverwriteRemovesOldSymlinksFirst(t, ctx, rfs, srcDir, rootStat, localRoot, destDir)
	})
	t.Run("overwrite_mode_remove_failure_prevents_creating_escape_link", func(t *testing.T) {
		assertOverwriteRemoveFailureBlocksEscapeLink(t, ctx, rfs, srcDir, rootStat, localRoot, destDir)
	})
}

func setupOrderedSymlinkDownloadFixture(
	t *testing.T,
	ctx context.Context,
) (*sim.SimRemoteFS, pathalg.RemotePath, ports.RemoteFileStat, pathalg.LocalDir, pathalg.LocalRootedDest) {
	t.Helper()
	mustRemote := func(raw string) pathalg.RemotePath {
		p, err := pathalg.ParseRemotePath(raw)
		if err != nil {
			t.Fatalf("ParseRemotePath(%q): %v", raw, err)
		}
		return p
	}
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	srcDir := mustRemote("/rtree")
	if err := rfs.MkdirAll(ctx, srcDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	// Alphabetical order places a/escape before a/sub in pl.Symlinks!
	if err := rfs.PutSymlink(mustRemote("/rtree/escape"), "sub/../etc/passwd"); err != nil {
		t.Fatalf("PutSymlink escape: %v", err)
	}
	if err := rfs.PutSymlink(mustRemote("/rtree/sub"), "safe.txt"); err != nil {
		t.Fatalf("PutSymlink sub: %v", err)
	}
	rootStat, err := rfs.Lstat(ctx, srcDir)
	if err != nil {
		t.Fatalf("Lstat: %v", err)
	}
	localRoot, err := pathalg.ParseLocalDir("/work")
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	destDir, err := pathalg.ParseLocalRootedDest("a")
	if err != nil {
		t.Fatalf("ParseLocalRootedDest: %v", err)
	}
	return rfs, srcDir, rootStat, localRoot, destDir
}

func assertNoClobberNeverLeavesEscapeLink(
	t *testing.T,
	ctx context.Context,
	rfs *sim.SimRemoteFS,
	srcDir pathalg.RemotePath,
	rootStat ports.RemoteFileStat,
	localRoot pathalg.LocalDir,
	destDir pathalg.LocalRootedDest,
) {
	t.Helper()
	fsDouble := newOrderedSymlinkScopedFS()
	fsDouble.seedSymlink("a/sub", "..")

	_, err := DownloadDirectoryTree(ctx, fsDouble, rfs, nil, rootStat, DirDownloadParams{
		RemoteSource: srcDir, LocalRoot: localRoot, LocalDest: destDir,
		NoClobber: true, OverwritePolicy: xfrcore.OverwriteUnset,
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
		ChunkSize:     4096, Concurrency: 2, MaxFiles: 64, MaxBytes: 1 << 20,
		LocalFlavor: pathalg.LocalPathFlavorPOSIX, Entropy: sim.NewSeededRand(1),
	})
	if !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("DownloadDirectoryTree(NoClobber=true, OverwriteUnset) = %v, want ErrAlreadyExists", err)
	}
	if fsDouble.exists("a/escape") {
		t.Fatalf("a/escape must NOT be created or left behind on disk under NoClobber=true")
	}
	if got := fsDouble.symlinkTarget("a/sub"); got != ".." {
		t.Fatalf("pre-existing a/sub target = %q, want %q", got, "..")
	}
}

func assertOverwriteRemovesOldSymlinksFirst(
	t *testing.T,
	ctx context.Context,
	rfs *sim.SimRemoteFS,
	srcDir pathalg.RemotePath,
	rootStat ports.RemoteFileStat,
	localRoot pathalg.LocalDir,
	destDir pathalg.LocalRootedDest,
) {
	t.Helper()
	fsDouble := newOrderedSymlinkScopedFS()
	fsDouble.seedSymlink("a/sub", "..")

	var intermediateEscapeErr error
	fsDouble.onCreateSymlink = func(live map[string]string) {
		if vErr := validateLiveSymlinkMap(live); vErr != nil {
			intermediateEscapeErr = vErr
		}
	}

	sum, err := DownloadDirectoryTree(ctx, fsDouble, rfs, nil, rootStat, DirDownloadParams{
		RemoteSource: srcDir, LocalRoot: localRoot, LocalDest: destDir,
		NoClobber: false, OverwritePolicy: xfrcore.OverwriteForce,
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
		ChunkSize:     4096, Concurrency: 2, MaxFiles: 64, MaxBytes: 1 << 20,
		LocalFlavor: pathalg.LocalPathFlavorPOSIX, Entropy: sim.NewSeededRand(2),
	})
	if err != nil {
		t.Fatalf("DownloadDirectoryTree(OverwriteForce): %v", err)
	}
	if sum.SymlinksCreated != 2 {
		t.Fatalf("SymlinksCreated = %d, want 2", sum.SymlinksCreated)
	}
	if intermediateEscapeErr != nil {
		t.Fatalf("intermediate symlink graph escaped containment during creation: %v", intermediateEscapeErr)
	}
	if got := fsDouble.symlinkTarget("a/sub"); got != "safe.txt" {
		t.Fatalf("a/sub target = %q, want safe.txt", got)
	}
	if got := fsDouble.symlinkTarget("a/escape"); got != "sub/../etc/passwd" {
		t.Fatalf("a/escape target = %q, want sub/../etc/passwd", got)
	}
}

func validateLiveSymlinkMap(live map[string]string) error {
	bindings := make([]pathalg.SymlinkBinding, 0, len(live))
	for rel, tgt := range live {
		d, err := pathalg.ParseLocalRootedDest(rel)
		if err != nil {
			return err
		}
		b, err := pathalg.NewSymlinkBinding(d, tgt)
		if err != nil {
			return err
		}
		bindings = append(bindings, b)
	}
	return pathalg.ValidateContainedSymlinkSet(bindings)
}

func assertOverwriteRemoveFailureBlocksEscapeLink(
	t *testing.T,
	ctx context.Context,
	rfs *sim.SimRemoteFS,
	srcDir pathalg.RemotePath,
	rootStat ports.RemoteFileStat,
	localRoot pathalg.LocalDir,
	destDir pathalg.LocalRootedDest,
) {
	t.Helper()
	fsDouble := newOrderedSymlinkScopedFS()
	fsDouble.seedSymlink("a/sub", "..")
	fsDouble.failRemove = "a/sub"

	_, err := DownloadDirectoryTree(ctx, fsDouble, rfs, nil, rootStat, DirDownloadParams{
		RemoteSource: srcDir, LocalRoot: localRoot, LocalDest: destDir,
		NoClobber: false, OverwritePolicy: xfrcore.OverwriteForce,
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
		ChunkSize:     4096, Concurrency: 2, MaxFiles: 64, MaxBytes: 1 << 20,
		LocalFlavor: pathalg.LocalPathFlavorPOSIX, Entropy: sim.NewSeededRand(3),
	})
	if !errors.Is(err, ports.ErrPermissionDenied) {
		t.Fatalf("DownloadDirectoryTree(failRemove=a/sub) = %v, want ErrPermissionDenied", err)
	}
	if fsDouble.exists("a/escape") {
		t.Fatalf("a/escape must NOT be created when removing pre-existing a/sub fails")
	}
}

type orderedSymlinkNode struct {
	mode   fs.FileMode
	data   []byte
	target string
	mod    time.Time
}

type orderedSymlinkScopedFS struct {
	mu              sync.Mutex
	nodes           map[string]*orderedSymlinkNode
	onCreateSymlink func(live map[string]string)
	failRemove      string
}

func newOrderedSymlinkScopedFS() *orderedSymlinkScopedFS {
	return &orderedSymlinkScopedFS{
		nodes: map[string]*orderedSymlinkNode{
			"": {mode: fs.ModeDir | 0o700, mod: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)},
		},
	}
}

func (f *orderedSymlinkScopedFS) seedSymlink(rel, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	segs := strings.Split(rel, "/")
	for i := range len(segs) - 1 {
		cur := strings.Join(segs[:i+1], "/")
		if _, ok := f.nodes[cur]; !ok {
			f.nodes[cur] = &orderedSymlinkNode{mode: fs.ModeDir | 0o755, mod: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
		}
	}
	f.nodes[rel] = &orderedSymlinkNode{mode: fs.ModeSymlink | 0o777, target: target, mod: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
}

func (f *orderedSymlinkScopedFS) exists(rel string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.nodes[rel]
	return ok
}

func (f *orderedSymlinkScopedFS) symlinkTarget(rel string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if nd := f.nodes[rel]; nd != nil {
		return nd.target
	}
	return ""
}

func (f *orderedSymlinkScopedFS) EnsureRoot(pathalg.LocalDir, fs.FileMode) error { return nil }

//xops:syncclosure
//xops:borrowed
func (f *orderedSymlinkScopedFS) WithRoot(_ pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	return fn(&orderedSymlinkRootHandle{fs: f})
}

type orderedSymlinkRootHandle struct{ fs *orderedSymlinkScopedFS }

func (h *orderedSymlinkRootHandle) ReadLink(dest pathalg.LocalRootedDest) (string, error) {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	nd, ok := h.fs.nodes[dest.String()]
	if !ok {
		return "", ports.ErrNotFound
	}
	if nd.mode&fs.ModeSymlink == 0 {
		return "", ports.ErrInvalidArgument
	}
	return nd.target, nil
}
func (h *orderedSymlinkRootHandle) ReadAllBounded(pathalg.LocalRootedDest, ports.ReadLimits) ([]byte, error) {
	return nil, ports.ErrUnsupported
}
func (h *orderedSymlinkRootHandle) WithReadRegular(pathalg.LocalRootedDest, ports.ReadLimits, func(ports.BoundedReadHandle, int64) error) error {
	return ports.ErrUnsupported
}
func (h *orderedSymlinkRootHandle) CreateExclusive(pathalg.LocalRootedDest, fs.FileMode, func(io.Writer) error) error {
	return ports.ErrUnsupported
}
func (h *orderedSymlinkRootHandle) AtomicReplace(pathalg.LocalRootedDest, fs.FileMode, func(io.Writer) error) error {
	return ports.ErrUnsupported
}
func (h *orderedSymlinkRootHandle) WriteChunk(pathalg.LocalRootedDest, int64, io.Reader, int64, fs.FileMode) (int64, error) {
	return 0, ports.ErrUnsupported
}
func (h *orderedSymlinkRootHandle) Rename(pathalg.LocalRootedDest, pathalg.LocalRootedDest) error {
	return ports.ErrUnsupported
}
func (h *orderedSymlinkRootHandle) WithLockedFile(context.Context, pathalg.LocalRootedDest, ports.LockMode, bool, fs.FileMode, func(ports.LockedFile) error) error {
	return ports.ErrUnsupported
}
func (h *orderedSymlinkRootHandle) TryWithLockedFile(pathalg.LocalRootedDest, ports.LockMode, bool, fs.FileMode, func(ports.LockedFile) error) (bool, error) {
	return false, ports.ErrUnsupported
}
func (h *orderedSymlinkRootHandle) AppendLine(pathalg.LocalRootedDest, fs.FileMode, []byte) error {
	return ports.ErrUnsupported
}
func (h *orderedSymlinkRootHandle) Stat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	return h.Lstat(dest)
}
func (h *orderedSymlinkRootHandle) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	nd, ok := h.fs.nodes[dest.String()]
	if !ok {
		return algebraic.Zero[ports.LocalFileInfo](), ports.ErrNotFound
	}
	return ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: dest.Base(), Size: int64(len(nd.data)), Mode: nd.mode, ModTime: nd.mod})
}
func (h *orderedSymlinkRootHandle) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	prefix := ""
	if d, ok := dir.Get(); ok {
		prefix = d.String()
	}
	var out []ports.LocalDirEntry
	for k, nd := range h.fs.nodes {
		if k == "" || k == prefix {
			continue
		}
		parent := path.Dir(k)
		if parent == "." {
			parent = ""
		}
		if parent != prefix {
			continue
		}
		ent, err := ports.NewLocalDirEntry(path.Base(k), nd.mode, int64(len(nd.data)), nd.mod)
		if err != nil {
			return nil, err
		}
		out = append(out, ent)
	}
	slices.SortFunc(out, func(a, b ports.LocalDirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}
func (h *orderedSymlinkRootHandle) MkdirAll(dir pathalg.LocalRootedDest, perm fs.FileMode) error {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	segs := dir.Segments()
	for i := range segs {
		cur := strings.Join(segs[:i+1], "/")
		if _, ok := h.fs.nodes[cur]; !ok {
			h.fs.nodes[cur] = &orderedSymlinkNode{mode: fs.ModeDir | perm.Perm(), mod: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
		}
	}
	return nil
}
func (h *orderedSymlinkRootHandle) CreateSymlink(link pathalg.LocalRootedDest, target string) error {
	h.fs.mu.Lock()
	if _, exists := h.fs.nodes[link.String()]; exists {
		h.fs.mu.Unlock()
		return ports.ErrAlreadyExists
	}
	h.fs.nodes[link.String()] = &orderedSymlinkNode{mode: fs.ModeSymlink | 0o777, target: target, mod: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
	live := make(map[string]string)
	for k, nd := range h.fs.nodes {
		if nd.mode&fs.ModeSymlink != 0 {
			live[k] = nd.target
		}
	}
	cb := h.fs.onCreateSymlink
	h.fs.mu.Unlock()
	if cb != nil {
		cb(live)
	}
	return nil
}
func (h *orderedSymlinkRootHandle) Chtimes(pathalg.LocalRootedDest, time.Time, time.Time) error {
	return nil
}
func (h *orderedSymlinkRootHandle) Remove(dest pathalg.LocalRootedDest) error {
	h.fs.mu.Lock()
	defer h.fs.mu.Unlock()
	if h.fs.failRemove == dest.String() {
		return ports.ErrPermissionDenied
	}
	if _, ok := h.fs.nodes[dest.String()]; !ok {
		return ports.ErrNotFound
	}
	delete(h.fs.nodes, dest.String())
	return nil
}
