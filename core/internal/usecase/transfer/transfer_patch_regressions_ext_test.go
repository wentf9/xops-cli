package transfer_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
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
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestPrecheckRemoteRename_OverwriteForceEnforcesAllRelations(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("win_case_variant_subtree_overlap_under_force", func(t *testing.T) {
		winFS := newCaseInsensitiveWinRemoteFS("/C:/Users/alice")
		winFS.seedDir("/C:/App")
		winFS.seedDir("/C:/App/Sub")
		svc, callBase, cleanup := newCustomRemoteFSRig(t, winFS)
		defer cleanup()

		_, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
			CallBase: callBase, OldPath: mustRemotePath(t, "/C:/App"), NewPath: mustRemotePath(t, "/C:/app/sub"),
			OverwritePolicy: transfer.OverwriteForce,
		})
		if !errors.Is(err, ports.ErrInvalidArgument) || !domi18n.HasErrorID(err, domi18n.KeyUCTransferSubtreeOverlap) {
			t.Fatalf("OverwriteForce Win32 case-variant subtree overlap = %v, want ErrInvalidArgument+SubtreeOverlap", err)
		}
	})

	t.Run("posix_canonical_root_alias_and_symlink_parent_under_force", func(t *testing.T) {
		rig := newTransferRig(t, rigOptions{})
		defer rig.close()
		requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/real/dir"), 0o755), "MkdirAll /real/dir")
		mustWriteRemote(t, rig.remoteFS, "/real/file.txt", []byte("orig"))
		requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/alias"), "/real"), "PutSymlink /alias")
		requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/alias_root"), 0o755), "MkdirAll /alias_root")

		rig.dialer.mu.Lock()
		rig.dialer.onRealPath = func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, bool, error) {
			if p.String() == "/alias_root" {
				return mustRemotePath(t, "/"), true, nil
			}
			var z pathalg.RemotePath
			return z, false, nil
		}
		rig.dialer.mu.Unlock()

		// 1. Canonical root alias rejected under OverwriteForce.
		_, err := rig.svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
			CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/alias_root"), NewPath: mustRemotePath(t, "/tmp/x"),
			OverwritePolicy: transfer.OverwriteForce,
		})
		requireErrIs(t, err, ports.ErrPermissionDenied, "OverwriteForce canonical root alias must fail closed")

		// 2. Symlinked-parent subtree overlap rejected under OverwriteForce.
		_, err = rig.svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
			CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/real/dir"), NewPath: mustRemotePath(t, "/alias/dir/sub"),
			OverwritePolicy: transfer.OverwriteForce,
		})
		if !errors.Is(err, ports.ErrInvalidArgument) || !domi18n.HasErrorID(err, domi18n.KeyUCTransferSubtreeOverlap) {
			t.Fatalf("OverwriteForce symlink-parent subtree overlap = %v, want ErrInvalidArgument+SubtreeOverlap", err)
		}
	})
}

func TestDownloadSymlink_PersistentGraphBlocksTwoStepEscape(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	rawFS := newRawSymlinkScopedFS(true)
	localRoot := rig.localRoot
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: rig.gate, Pool: rig.pool, Clock: rig.clock, Entropy: rig.rng,
		ScopedFS: rawFS, OperatorReadFS: rig.opReadFS, Journals: rig.journals,
		SystemBus: rig.bus, DefaultChunkSize: 4096, DefaultConcurrency: 2,
	})
	requireNoErr(t, err, "NewService(rawSymlinkScopedFS)")

	// Step 1: download safe contained symlink a/sub -> ..
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/r/sub"), ".."), "PutSymlink sub")
	_, err = svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/r/sub"),
		LocalRoot: localRoot, LocalDest: mustLocalDest(t, "a/sub"),
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireNoErr(t, err, "step 1 safe symlink a/sub -> ..")

	// Step 2a (single symlink): a/escape -> sub/../etc/passwd must be rejected against persistent a/sub -> ..
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/r/escape"), "sub/../etc/passwd"), "PutSymlink escape")
	_, err = svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/r/escape"),
		LocalRoot: localRoot, LocalDest: mustLocalDest(t, "a/escape"),
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "2-step single symlink escape must be rejected by xfrtree")

	// Step 2b (recursive DownloadDirectoryTree): tree containing a/escape + sibling file must fail before writing files.
	mustWriteRemote(t, rig.remoteFS, "/rtree/clean.txt", []byte("must-not-write"))
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/rtree/escape"), "sub/../etc/passwd"), "PutSymlink rtree/escape")
	_, err = svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/rtree"),
		LocalRoot: localRoot, LocalDest: mustLocalDest(t, "a"),
		Recursive: true, SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "2-step recursive symlink escape must be rejected by xfrtree")
	if lErr := rawFS.WithRoot(localRoot, func(root ports.RootHandle) error {
		_, sErr := root.Lstat(mustLocalDest(t, "a/clean.txt"))
		return sErr
	}); !errors.Is(lErr, ports.ErrNotFound) {
		t.Fatalf("rejected recursive symlink escape must not create a/clean.txt, lstat=%v", lErr)
	}

	// Safe multi-call symlinks in same localRoot must still succeed.
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/r/safe2"), "other.txt"), "PutSymlink safe2")
	_, err = svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/r/safe2"),
		LocalRoot: localRoot, LocalDest: mustLocalDest(t, "a/safe2"),
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireNoErr(t, err, "legitimate second contained symlink must succeed")

	// Step 2c (reverse order): create b/escape -> sub/../etc/passwd first (safe alone), then b/sub -> .. must fail.
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/r/rev_escape"), "sub/../etc/passwd"), "PutSymlink rev_escape")
	_, err = svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/r/rev_escape"),
		LocalRoot: localRoot, LocalDest: mustLocalDest(t, "b/escape"),
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireNoErr(t, err, "reverse step 1 safe symlink b/escape")
	_, err = svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/r/sub"),
		LocalRoot: localRoot, LocalDest: mustLocalDest(t, "b/sub"),
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "reverse-order 2-step symlink escape must be rejected")

	// Step 2d (overwrite-skip hazard): pre-existing c/sub -> .., remote tree replaces c/sub -> safe.txt AND adds c/escape -> sub/../etc/passwd.
	// Under OverwriteSkip, c/sub is NOT overwritten so c/escape must be rejected before creating c/clean.txt!
	_, err = svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/r/sub"),
		LocalRoot: localRoot, LocalDest: mustLocalDest(t, "c/sub"),
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireNoErr(t, err, "seed c/sub -> ..")
	mustWriteRemote(t, rig.remoteFS, "/rskip/clean.txt", []byte("must-not-write-skip"))
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/rskip/sub"), "safe.txt"), "PutSymlink rskip/sub")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/rskip/escape"), "sub/../etc/passwd"), "PutSymlink rskip/escape")
	_, err = svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/rskip"),
		LocalRoot: localRoot, LocalDest: mustLocalDest(t, "c"),
		Recursive: true, SymlinkPolicy: pathalg.SymlinkContainedRelative,
		OverwritePolicy: transfer.OverwriteSkip,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "overwrite-skip keeping pre-existing symlink must reject escape")
	if lErr := rawFS.WithRoot(localRoot, func(root ports.RootHandle) error {
		_, sErr := root.Lstat(mustLocalDest(t, "c/clean.txt"))
		return sErr
	}); !errors.Is(lErr, ports.ErrNotFound) {
		t.Fatalf("overwrite-skip rejected tree must not create c/clean.txt, lstat=%v", lErr)
	}

	// Step 2e (fail-closed without ReadLink): RootHandle without ReadLink must fail closed
	// whenever another pre-existing symlink exists in localRoot.
	noRL := &rawSymlinkScopedFS{store: rawFS.store, exposeReadLink: false}
	svcNoRL, err := transfer.NewService(transfer.ServiceConfig{
		Gate: rig.gate, Pool: rig.pool, Clock: rig.clock, Entropy: rig.rng,
		ScopedFS: noRL, OperatorReadFS: rig.opReadFS, Journals: rig.journals,
		SystemBus: rig.bus, DefaultChunkSize: 4096, DefaultConcurrency: 2,
	})
	requireNoErr(t, err, "NewService(noReadLinkScopedFS)")
	_, err = svcNoRL.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/r/safe2"),
		LocalRoot: localRoot, LocalDest: mustLocalDest(t, "a/safe3"),
		SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "RootHandle without ReadLink must fail closed when existing symlink present")
}

type rawSymlinkNode struct {
	mode   fs.FileMode
	data   []byte
	target string
	mod    time.Time
}

type rawSymlinkStore struct {
	mu    sync.Mutex
	nodes map[string]*rawSymlinkNode
}

// rawSymlinkScopedFS faithfully models osfs.ScopedFS (CreateSymlink does not scan the tree itself),
// isolating xfrtree's persistent local symlink graph enforcement without importing core/osfs.
type rawSymlinkScopedFS struct {
	store          *rawSymlinkStore
	exposeReadLink bool
}

func newRawSymlinkScopedFS(exposeReadLink bool) *rawSymlinkScopedFS {
	return &rawSymlinkScopedFS{
		store: &rawSymlinkStore{
			nodes: map[string]*rawSymlinkNode{"": {mode: fs.ModeDir | 0o700, mod: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}},
		},
		exposeReadLink: exposeReadLink,
	}
}

func (f *rawSymlinkScopedFS) EnsureRoot(pathalg.LocalDir, fs.FileMode) error { return nil }

//xops:syncclosure
//xops:borrowed
func (f *rawSymlinkScopedFS) WithRoot(_ pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	base := rawSymlinkBaseHandle{store: f.store}
	if f.exposeReadLink {
		return fn(&rawSymlinkReadLinkHandle{rawSymlinkBaseHandle: base})
	}
	return fn(&base)
}

type rawSymlinkBaseHandle struct {
	store *rawSymlinkStore
}

type rawSymlinkReadLinkHandle struct {
	rawSymlinkBaseHandle
}

func (h *rawSymlinkReadLinkHandle) ReadLink(dest pathalg.LocalRootedDest) (string, error) {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	nd, ok := h.store.nodes[dest.String()]
	if !ok {
		return "", ports.ErrNotFound
	}
	if nd.mode&fs.ModeSymlink == 0 {
		return "", ports.ErrInvalidArgument
	}
	return nd.target, nil
}

func (h *rawSymlinkBaseHandle) ReadAllBounded(pathalg.LocalRootedDest, ports.ReadLimits) ([]byte, error) {
	return nil, ports.ErrUnsupported
}
func (h *rawSymlinkBaseHandle) WithReadRegular(pathalg.LocalRootedDest, ports.ReadLimits, func(ports.BoundedReadHandle, int64) error) error {
	return ports.ErrUnsupported
}
func (h *rawSymlinkBaseHandle) CreateExclusive(pathalg.LocalRootedDest, fs.FileMode, func(io.Writer) error) error {
	return ports.ErrUnsupported
}
func (h *rawSymlinkBaseHandle) AtomicReplace(pathalg.LocalRootedDest, fs.FileMode, func(io.Writer) error) error {
	return ports.ErrUnsupported
}
func (h *rawSymlinkBaseHandle) WriteChunk(dest pathalg.LocalRootedDest, off int64, r io.Reader, length int64, perm fs.FileMode) (int64, error) {
	buf := make([]byte, length)
	n, err := io.ReadFull(r, buf)
	if err != nil {
		return int64(n), err
	}
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	nd := h.store.nodes[dest.String()]
	if nd == nil {
		nd = &rawSymlinkNode{mode: perm.Perm(), mod: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
		h.store.nodes[dest.String()] = nd
	}
	if int64(len(nd.data)) < off+int64(n) {
		grown := make([]byte, off+int64(n))
		copy(grown, nd.data)
		nd.data = grown
	}
	copy(nd.data[off:], buf[:n])
	return int64(n), nil
}
func (h *rawSymlinkBaseHandle) Rename(oldDest, newDest pathalg.LocalRootedDest) error {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	nd, ok := h.store.nodes[oldDest.String()]
	if !ok {
		return ports.ErrNotFound
	}
	delete(h.store.nodes, oldDest.String())
	h.store.nodes[newDest.String()] = nd
	return nil
}
func (h *rawSymlinkBaseHandle) WithLockedFile(context.Context, pathalg.LocalRootedDest, ports.LockMode, bool, fs.FileMode, func(ports.LockedFile) error) error {
	return ports.ErrUnsupported
}
func (h *rawSymlinkBaseHandle) TryWithLockedFile(pathalg.LocalRootedDest, ports.LockMode, bool, fs.FileMode, func(ports.LockedFile) error) (bool, error) {
	return false, ports.ErrUnsupported
}
func (h *rawSymlinkBaseHandle) AppendLine(pathalg.LocalRootedDest, fs.FileMode, []byte) error {
	return ports.ErrUnsupported
}
func (h *rawSymlinkBaseHandle) Stat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	return h.Lstat(dest)
}
func (h *rawSymlinkBaseHandle) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	nd, ok := h.store.nodes[dest.String()]
	if !ok {
		return algebraic.Zero[ports.LocalFileInfo](), ports.ErrNotFound
	}
	return ports.NewLocalFileInfo(ports.LocalFileInfoSpec{Name: dest.Base(), Size: int64(len(nd.data)), Mode: nd.mode, ModTime: nd.mod})
}
func (h *rawSymlinkBaseHandle) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	prefix := ""
	if d, ok := dir.Get(); ok {
		prefix = d.String()
	}
	var out []ports.LocalDirEntry
	for k, nd := range h.store.nodes {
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
func (h *rawSymlinkBaseHandle) MkdirAll(dir pathalg.LocalRootedDest, perm fs.FileMode) error {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	segs := dir.Segments()
	for i := range segs {
		cur := strings.Join(segs[:i+1], "/")
		if _, ok := h.store.nodes[cur]; !ok {
			h.store.nodes[cur] = &rawSymlinkNode{mode: fs.ModeDir | perm.Perm(), mod: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
		}
	}
	return nil
}
func (h *rawSymlinkBaseHandle) CreateSymlink(link pathalg.LocalRootedDest, target string) error {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	if _, exists := h.store.nodes[link.String()]; exists {
		return ports.ErrAlreadyExists
	}
	h.store.nodes[link.String()] = &rawSymlinkNode{mode: fs.ModeSymlink | 0o777, target: target, mod: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
	return nil
}
func (h *rawSymlinkBaseHandle) Chtimes(pathalg.LocalRootedDest, time.Time, time.Time) error {
	return nil
}
func (h *rawSymlinkBaseHandle) Remove(dest pathalg.LocalRootedDest) error {
	h.store.mu.Lock()
	defer h.store.mu.Unlock()
	if _, ok := h.store.nodes[dest.String()]; !ok {
		return ports.ErrNotFound
	}
	delete(h.store.nodes, dest.String())
	return nil
}

func TestDownloadResume_WithoutExpectedDigestVerifiesLocalPartPrefix(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()

	const chunkSz = 4096
	payload := makePatternPayload(2 * chunkSz)
	remPath := mustRemotePath(t, "/dl/verified.bin")
	st := mustWriteRemote(t, rig.remoteFS, remPath.String(), payload)
	localDest := mustLocalDest(t, "res/verified.bin")

	// Compute exact deterministic stage name used by resolveDownloadStageDest(Resume=true).
	key := fmt.Sprintf("%s|%s|%d|%d|%d|%d", localDest, remPath, st.Size(), st.ModTime().UTC().UnixNano(), st.Anchor().Dev(), st.Anchor().Ino())
	sum := sha256.Sum256([]byte("xops.scp.download.v2\x00" + key))
	stageDest := mustLocalDest(t, "res/.xops-stage-"+hex.EncodeToString(sum[:12])+".part")

	// Seed corrupted first chunk [0, chunkSz) in local .part file!
	corruptChunk := bytes.Repeat([]byte{0xff}, chunkSz)
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		if err := root.MkdirAll(mustLocalDest(t, "res"), 0o755); err != nil {
			return err
		}
		_, err := root.WriteChunk(stageDest, 0, bytes.NewReader(corruptChunk), chunkSz, 0o600)
		return err
	}), "seed corrupt local .part")

	res, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: remPath,
		LocalRoot: rig.localRoot, LocalDest: localDest,
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: chunkSz, Concurrency: 2, Resume: true,
	})
	requireNoErr(t, err, "SCPDownload(Resume=true, no ExpectedDigest)")
	got := mustReadLocal(t, rig.scopedFS, rig.localRoot, "res/verified.bin")
	if !bytes.Equal(got, payload) {
		t.Fatalf("SCPDownload resumed from unverified corrupted local .part prefix! first 8 bytes=%x want=%x", got[:8], payload[:8])
	}
	if res.ResumedBytes != 0 {
		t.Fatalf("corrupted local prefix must report ResumedBytes=0, got %d", res.ResumedBytes)
	}

	// Partial valid prefix: 3-chunk file with valid chunk 0 and corrupted chunk 1 -> resumes exactly chunk 0.
	payload3 := makePatternPayload(3 * chunkSz)
	remPath3 := mustRemotePath(t, "/dl/partial.bin")
	st3 := mustWriteRemote(t, rig.remoteFS, remPath3.String(), payload3)
	localDest3 := mustLocalDest(t, "res/partial.bin")
	key3 := fmt.Sprintf("%s|%s|%d|%d|%d|%d", localDest3, remPath3, st3.Size(), st3.ModTime().UTC().UnixNano(), st3.Anchor().Dev(), st3.Anchor().Ino())
	sum3 := sha256.Sum256([]byte("xops.scp.download.v2\x00" + key3))
	stageDest3 := mustLocalDest(t, "res/.xops-stage-"+hex.EncodeToString(sum3[:12])+".part")
	partialStage := append(append([]byte(nil), payload3[:chunkSz]...), bytes.Repeat([]byte{0xee}, chunkSz)...)
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		_, wErr := root.WriteChunk(stageDest3, 0, bytes.NewReader(partialStage), int64(len(partialStage)), 0o600)
		return wErr
	}), "seed partial corrupt local .part")

	res3, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: remPath3,
		LocalRoot: rig.localRoot, LocalDest: localDest3,
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: chunkSz, Concurrency: 2, Resume: true,
	})
	requireNoErr(t, err, "SCPDownload(partial valid prefix)")
	got3 := mustReadLocal(t, rig.scopedFS, rig.localRoot, "res/partial.bin")
	if !bytes.Equal(got3, payload3) {
		t.Fatalf("partial valid resume corrupted output")
	}
	if res3.ResumedBytes != chunkSz {
		t.Fatalf("partial valid prefix must report ResumedBytes=%d, got %d", chunkSz, res3.ResumedBytes)
	}
}

func TestUploadTree_FilterOverwriteConflictsAuthorizesFilesBeforeInspect(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newTransferRig(t, rigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous,
		protectedPats: []string{"/etc/**"},
	})
	defer rig.close()
	inter := &scriptedInteraction{interactive: true, replies: []string{"y"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)

	writeLocalFixture(t, rig, "up_auth/evil.txt", "overwrite-etc")
	writeLocalFixture(t, rig, "up_auth/sub/ok.txt", "ok")
	mustWriteRemote(t, rig.remoteFS, "/etc/shadow", []byte("root:secret"))
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp/up_dst"), 0o755), "MkdirAll /tmp/up_dst")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/up_dst/evil.txt"), "/etc/shadow"), "PutSymlink evil.txt")

	src, err := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "up_auth"))
	requireNoErr(t, err, "NewScopedUploadSource")
	_, err = svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: src, RemoteDest: mustRemotePath(t, "/tmp/up_dst"),
		Recursive: true, OverwritePolicy: transfer.OverwriteAsk,
	})
	requireErrIs(t, err, gate.ErrScopeEscalated, "unauthorized symlink file target must fail with ErrScopeEscalated")
	if inter.callCount() != 0 {
		t.Fatalf("unauthorized file target must fail BEFORE overwrite prompt, got prompts=%d", inter.callCount())
	}
	if _, sErr := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/tmp/up_dst/sub")); !errors.Is(sErr, ports.ErrNotFound) {
		t.Fatalf("unauthorized file target must fail BEFORE createRemoteUploadDirs, lstat(sub)=%v", sErr)
	}
}

type chtimesOrderRemoteFS struct {
	ports.RemoteFSPort
	mu    sync.Mutex
	order []string
}

func (c *chtimesOrderRemoteFS) Chtimes(ctx context.Context, p pathalg.RemotePath, atime, mtime time.Time) error {
	c.mu.Lock()
	c.order = append(c.order, p.String())
	c.mu.Unlock()
	return c.RemoteFSPort.Chtimes(ctx, p, atime, mtime)
}

func TestChtimesBottomUp_RootAndChildOrder(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	spy := &chtimesOrderRemoteFS{RemoteFSPort: rig.remoteFS}
	svc, callBase, cleanup := newCustomRemoteFSRig(t, spy)
	defer cleanup()

	ts := time.Date(2025, time.May, 1, 12, 0, 0, 0, time.UTC)
	mustWriteRemote(t, rig.remoteFS, "/src/a/f.txt", []byte("x"))
	requireNoErr(t, rig.remoteFS.Chtimes(ctx, mustRemotePath(t, "/src"), ts, ts), "Chtimes /src")
	requireNoErr(t, rig.remoteFS.Chtimes(ctx, mustRemotePath(t, "/src/a"), ts, ts), "Chtimes /src/a")

	// Copy /src into "/" so planned dirs include "/" and "/a"!
	_, err := svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: callBase, SrcPath: mustRemotePath(t, "/src"), DstPath: mustRemotePath(t, "/"),
		PreserveTimes: true, OverwritePolicy: transfer.OverwriteForce,
	})
	// Note: CopyTree checks overlap when src is inside dst ("/src" inside "/"), wait: "/" is NOT inside "/src",
	// IsRemoteSubtreeOverlapWithNS(src="/src", dst="/") is false -> CopyTree succeeds!
	requireNoErr(t, err, "CopyTree(/src -> /)")
	spy.mu.Lock()
	got := slices.Clone(spy.order)
	spy.mu.Unlock()
	idxChild := slices.Index(got, "/a")
	idxRoot := slices.Index(got, "/")
	if idxChild < 0 || idxRoot < 0 || idxChild > idxRoot {
		t.Fatalf("Chtimes bottom-up order violated: /a must precede /, got order=%v", got)
	}
}
