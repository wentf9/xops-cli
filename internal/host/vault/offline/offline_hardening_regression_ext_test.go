package offline_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/agent"
	"github.com/wentf9/xops-cli/internal/host/vault/helper"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
	"go.uber.org/goleak"
)

func stripDEKKeyIDFromDiskMeta(t *testing.T, vaultDir string) {
	t.Helper()
	metaPath := filepath.Join(vaultDir, "vault.meta.json")
	metaMap := readMetaMap(t, vaultDir)
	delete(metaMap, "dek_key_id")
	raw, err := jsonv2.Marshal(metaMap)
	if err != nil {
		t.Fatalf("marshal legacy meta: %v", err)
	}
	if err := os.WriteFile(metaPath, raw, 0o600); err != nil {
		t.Fatalf("write legacy meta: %v", err)
	}
}

func TestOfflineVault_LegacyEmptyDEKKeyIDFencingAndItemsDirABA(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("LegacyEmptyDEKKeyIDDoubleRestoreABAFenced", testLegacyEmptyDEKKeyIDDoubleRestoreABA)
	t.Run("LegacyEmptyToModernDEKKeyIDABAFenced", testLegacyEmptyToModernDEKKeyIDABA)
	t.Run("AgentCacheLegacyEmptyDEKKeyIDAndItemsDirFenced", testAgentCacheLegacyAndItemsDirFencing)
}

func testLegacyEmptyDEKKeyIDDoubleRestoreABA(t *testing.T) {
	ctx := context.Background()
	ref := tck.MustRef(t, "offline", "aba-secret")

	liveDir := newFreshVaultDir(t)
	bakBStr := newFreshVaultDir(t)
	bakCStr := newFreshVaultDir(t)
	bakBDir, _ := pathalg.ParseLocalDir(bakBStr)
	bakCDir, _ := pathalg.ParseLocalDir(bakCStr)

	// Vault A, Backup B, Backup C are all legacy gen-0 vaults with dek_key_id == "" and distinct DEKs.
	vLive := newTestOfflineVault(t, liveDir, false)
	mustInitVault(t, vLive, "legacy-pass-A!")
	putSecret(t, vLive, ref, "val-A")
	stripDEKKeyIDFromDiskMeta(t, liveDir)

	vBakB := newTestOfflineVault(t, bakBStr, false)
	mustInitVault(t, vBakB, "legacy-pass-B!")
	putSecret(t, vBakB, ref, "val-B")
	stripDEKKeyIDFromDiskMeta(t, bakBStr)

	vBakC := newTestOfflineVault(t, bakCStr, false)
	mustInitVault(t, vBakC, "legacy-pass-C!")
	putSecret(t, vBakC, ref, "val-C")
	stripDEKKeyIDFromDiskMeta(t, bakCStr)

	// Peer unlocks Vault A with gen=0, dek_key_id="", items_dir="items".
	vPeer := newTestOfflineVault(t, liveDir, false)
	mustUnlockVault(t, vPeer, "legacy-pass-A!")
	assertSecretEquals(t, vPeer, ref, "val-A")

	// Restore #1: moves active items dir to items-gen-0-<hex> and cleans up items/.
	restB, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakBDir, Force: true})
	if _, err := vLive.Restore(ctx, restB); err != nil {
		t.Fatalf("Restore(B): %v", err)
	}
	assertPathNotExist(t, filepath.Join(liveDir, "items"))

	// Restore #2: items/ is absent so canUseDefaultSnapshotDir reuses items/ (ABA: items -> slot -> items)!
	restC, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakCDir, Force: true})
	if _, err := vLive.Restore(ctx, restC); err != nil {
		t.Fatalf("Restore(C): %v", err)
	}
	if _, err := os.Stat(filepath.Join(liveDir, "items")); err != nil {
		t.Fatalf("expected ABA restore to reuse canonical items/: %v", err)
	}

	// Stale peer MUST be fenced despite matching (gen=0, dek_key_id="", items_dir="items")!
	err := secret.WithBytes([]byte("corrupt-write-with-DEK-A"), func(box *secret.SecretBox) error {
		return vPeer.PutAndVerify(ctx, ref, box)
	})
	if !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("stale legacy peer PutAndVerify = %v, want ErrVaultLocked", err)
	}
	if err := vPeer.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("stale legacy peer WithSecret = %v, want ErrVaultLocked", err)
	}

	// Vault C must remain intact and decryptable under Backup C's passphrase.
	vCheck := newTestOfflineVault(t, liveDir, false)
	mustUnlockVault(t, vCheck, "legacy-pass-C!")
	assertSecretEquals(t, vCheck, ref, "val-C")
}

func testLegacyEmptyToModernDEKKeyIDABA(t *testing.T) {
	ctx := context.Background()
	ref := tck.MustRef(t, "offline", "modern-aba")

	liveDir := newFreshVaultDir(t)
	bakBStr := newFreshVaultDir(t)
	bakCStr := newFreshVaultDir(t)
	bakBDir, _ := pathalg.ParseLocalDir(bakBStr)
	bakCDir, _ := pathalg.ParseLocalDir(bakCStr)

	vLive := newTestOfflineVault(t, liveDir, false)
	mustInitVault(t, vLive, "legacy-pass-A!")
	putSecret(t, vLive, ref, "val-A")
	stripDEKKeyIDFromDiskMeta(t, liveDir)

	vBakB := newTestOfflineVault(t, bakBStr, false)
	mustInitVault(t, vBakB, "modern-pass-B!")
	putSecret(t, vBakB, ref, "val-B")

	vBakC := newTestOfflineVault(t, bakCStr, false)
	mustInitVault(t, vBakC, "modern-pass-C!")
	putSecret(t, vBakC, ref, "val-C")

	vPeer := newTestOfflineVault(t, liveDir, false)
	mustUnlockVault(t, vPeer, "legacy-pass-A!")

	restB, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakBDir, Force: true})
	if _, err := vLive.Restore(ctx, restB); err != nil {
		t.Fatalf("Restore(B): %v", err)
	}
	restC, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakCDir, Force: true})
	if _, err := vLive.Restore(ctx, restC); err != nil {
		t.Fatalf("Restore(C): %v", err)
	}

	// Even though sess.dekKeyID == "" and items/ was reused, meta.dekKeyID != "" must fence immediately.
	err := secret.WithBytes([]byte("wrong-dek-write"), func(box *secret.SecretBox) error {
		return vPeer.PutAndVerify(ctx, ref, box)
	})
	if !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("legacy peer PutAndVerify against modern vault = %v, want ErrVaultLocked", err)
	}

	vCheck := newTestOfflineVault(t, liveDir, false)
	mustUnlockVault(t, vCheck, "modern-pass-C!")
	assertSecretEquals(t, vCheck, ref, "val-C")
}

func testAgentCacheLegacyAndItemsDirFencing(t *testing.T) {
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 15, 11, 0, 0, 0, time.UTC))
	ttl := 10 * time.Minute

	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newInMemAgentDialer(t, srv)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	ref := tck.MustRef(t, "offline", "cache-fence")
	liveDir := newFreshVaultDir(t)
	bakBStr := newFreshVaultDir(t)
	bakCStr := newFreshVaultDir(t)
	bakBDir, _ := pathalg.ParseLocalDir(bakBStr)
	bakCDir, _ := pathalg.ParseLocalDir(bakCStr)

	vSeed := newTestOfflineVault(t, liveDir, false)
	mustInitVault(t, vSeed, "agent-legacy-A!")
	putSecret(t, vSeed, ref, "secret-A")
	stripDEKKeyIDFromDiskMeta(t, liveDir)

	vBakB := newTestOfflineVault(t, bakBStr, false)
	mustInitVault(t, vBakB, "agent-legacy-B!")
	putSecret(t, vBakB, ref, "secret-B")
	stripDEKKeyIDFromDiskMeta(t, bakBStr)

	vBakC := newTestOfflineVault(t, bakCStr, false)
	mustInitVault(t, vBakC, "agent-legacy-C!")
	putSecret(t, vBakC, ref, "secret-C")
	stripDEKKeyIDFromDiskMeta(t, bakCStr)

	// Unlock Vault A with agent cache enabled (caches DEK_A for legacy gen=0, dek_key_id="", items/).
	vAgentA := newAgentVault(t, liveDir, clk, ttl, cli)
	mustUnlockVault(t, vAgentA, "agent-legacy-A!")
	_ = vAgentA.Close()

	// External instance without agent performs double restore (B then C) -> ABA back to items/ without evicting agent!
	vExt := newTestOfflineVault(t, liveDir, false)
	restB, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakBDir, Force: true})
	if _, err := vExt.Restore(ctx, restB); err != nil {
		t.Fatalf("ext Restore(B): %v", err)
	}
	restC, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakCDir, Force: true})
	if _, err := vExt.Restore(ctx, restC); err != nil {
		t.Fatalf("ext Restore(C): %v", err)
	}

	// Cold vault using agent cache MUST miss (not reuse stale DEK_A!).
	vCold := newAgentVault(t, liveDir, clk, ttl, cli)
	assertVaultState(t, ctx, vCold, ports.VaultStateLocked, "legacy-aba-agent-cold")
	if err := vCold.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("legacy ABA agent WithSecret = %v, want ErrVaultLocked", err)
	}

	// Also verify same-DEK restore changing items_dir misses agent cache when external process skips eviction.
	mustUnlockVault(t, vCold, "agent-legacy-C!")
	_ = vCold.Close()
	cloneDirStr := filepath.Join(t.TempDir(), "clone-c")
	cloneDir, _ := pathalg.ParseLocalDir(cloneDirStr)
	cloneReq, _ := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: cloneDir, Overwrite: false})
	if _, err := vExt.Clone(ctx, cloneReq); err != nil {
		t.Fatalf("Clone(C): %v", err)
	}
	restClone, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: cloneDir, Force: true})
	if _, err := vExt.Restore(ctx, restClone); err != nil {
		t.Fatalf("ext Restore(clone-c): %v", err)
	}

	vColdAfterDirSwap := newAgentVault(t, liveDir, clk, ttl, cli)
	assertVaultState(t, ctx, vColdAfterDirSwap, ports.VaultStateLocked, "same-dek-items-dir-swap-agent")
	if err := vColdAfterDirSwap.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("items_dir change agent WithSecret = %v, want ErrVaultLocked", err)
	}
}

type postRenameFaultState struct {
	syncParentErr       error
	failMetaReadAfter   bool
	readErrAfter        error
	failMetaBeforeWrite bool
	hitMetaReplace      atomic.Bool
	metaCommitted       atomic.Bool
}

type postRenameFaultFS struct {
	base   ports.ScopedRootFS
	target pathalg.LocalDir
	state  *postRenameFaultState
}

func (f *postRenameFaultFS) EnsureRoot(dir pathalg.LocalDir, perm fs.FileMode) error {
	return f.base.EnsureRoot(dir, perm)
}

//xops:syncclosure
//xops:borrowed
func (f *postRenameFaultFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	if dir.Equal(f.target) && f.state != nil {
		return fn(&postRenameFaultRoot{fs: f.base, dir: dir, state: f.state})
	}
	return f.base.WithRoot(dir, func(root ports.RootHandle) error { return fn(root) })
}

type postRenameFaultRoot struct {
	ports.RootHandle
	fs    ports.ScopedRootFS
	dir   pathalg.LocalDir
	state *postRenameFaultState
}

//xops:syncclosure
//xops:borrowed
func (h *postRenameFaultRoot) AtomicReplace(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	if dest.String() == "vault.meta.json" {
		h.state.hitMetaReplace.Store(true)
		if h.state.failMetaBeforeWrite {
			return h.state.syncParentErr
		}
		err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
			return r.AtomicReplace(dest, perm, func(w io.Writer) error { return fn(w) })
		})
		if err != nil {
			return err
		}
		h.state.metaCommitted.Store(true)
		return h.state.syncParentErr
	}
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		return r.AtomicReplace(dest, perm, func(w io.Writer) error { return fn(w) })
	})
}

func (h *postRenameFaultRoot) ReadAllBounded(dest pathalg.LocalRootedDest, limits ports.ReadLimits) ([]byte, error) {
	if dest.String() == "vault.meta.json" && h.state.failMetaReadAfter && h.state.metaCommitted.Load() {
		return nil, h.state.readErrAfter
	}
	var out []byte
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var rErr error
		out, rErr = r.ReadAllBounded(dest, limits)
		return rErr
	})
	return out, err
}

func (h *postRenameFaultRoot) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	var out []ports.LocalDirEntry
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var rErr error
		out, rErr = r.ReadDir(dir)
		return rErr
	})
	return out, err
}

func (h *postRenameFaultRoot) Stat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	var out ports.LocalFileInfo
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var sErr error
		out, sErr = r.Stat(dest)
		return sErr
	})
	return out, err
}

func (h *postRenameFaultRoot) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	var out ports.LocalFileInfo
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var sErr error
		out, sErr = r.Lstat(dest)
		return sErr
	})
	return out, err
}

func (h *postRenameFaultRoot) MkdirAll(dir pathalg.LocalRootedDest, perm fs.FileMode) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error { return r.MkdirAll(dir, perm) })
}

func (h *postRenameFaultRoot) Rename(oldDest, newDest pathalg.LocalRootedDest) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error { return r.Rename(oldDest, newDest) })
}

func (h *postRenameFaultRoot) Remove(dest pathalg.LocalRootedDest) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error { return r.Remove(dest) })
}

//xops:syncclosure
//xops:borrowed
func (h *postRenameFaultRoot) WithLockedFile(ctx context.Context, dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		return r.WithLockedFile(ctx, dest, mode, create, perm, func(lf ports.LockedFile) error { return fn(lf) })
	})
}

//xops:syncclosure
//xops:borrowed
func (h *postRenameFaultRoot) TryWithLockedFile(dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) (bool, error) {
	var ok bool
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var tErr error
		ok, tErr = r.TryWithLockedFile(dest, mode, create, perm, func(lf ports.LockedFile) error { return fn(lf) })
		return tErr
	})
	return ok, err
}

func TestOfflineVault_PostRenameSyncParentErrorNeverDestroysCommittedData(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("ReencryptPreservesCommittedNextGenDir", testReencryptPostRenameSyncParentError)
	t.Run("RewrapToKeyFilePreservesCommittedKeyFile", testRewrapPostRenameSyncParentError)
	t.Run("RestoreRollbackFailSafeOnReadError", testRestoreRollbackFailSafeOnReadError)
	t.Run("BrandNewClonePreRenameFailCleansOrphanItemsDir", testBrandNewClonePreRenameFailCleansOrphanItemsDir)
	t.Run("BrandNewClonePostRenameSyncParentErrRetainsItemsDir", testBrandNewClonePostRenameSyncParentErrRetainsItemsDir)
}

func testReencryptPostRenameSyncParentError(t *testing.T) {
	ctx := context.Background()
	const pass = "reenc-syncparent-pass!"
	ref := tck.MustRef(t, "offline", "reenc-item")

	for _, failRead := range []bool{false, true} {
		dirStr := newFreshVaultDir(t)
		dir, _ := pathalg.ParseLocalDir(dirStr)
		vSeed := newTestOfflineVault(t, dirStr, false)
		mustInitVault(t, vSeed, pass)
		putSecret(t, vSeed, ref, "survive-syncparent-err")

		wantErr := errors.New("injected syncParent EIO after meta rename")
		st := &postRenameFaultState{
			syncParentErr:     wantErr,
			failMetaReadAfter: failRead,
			readErrAfter:      errors.New("injected rollback meta read EIO"),
		}
		vFault := newVaultWithFS(t, dirStr, &postRenameFaultFS{base: osfs.NewScopedRootFS(), target: dir, state: st}, false)
		reencReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
		err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
			_, rErr := vFault.Reencrypt(ctx, reencReq, p)
			return rErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("failRead=%v: Reencrypt = %v, want %v", failRead, err, wantErr)
		}
		if !st.metaCommitted.Load() {
			t.Fatalf("failRead=%v: expected vault.meta.json to have been committed before syncParent error", failRead)
		}

		// items-gen-1 MUST still exist and be readable under gen 1!
		vAfter := newTestOfflineVault(t, dirStr, false)
		ins, iErr := vAfter.Inspect(ctx)
		if iErr != nil || ins.Generation() != 1 || ins.ItemCount() != 1 || ins.CorruptItems() != 0 {
			t.Fatalf("failRead=%v: post-commit Inspect = (%+v, %v), want gen=1 items=1 corrupt=0", failRead, ins, iErr)
		}
		mustUnlockVault(t, vAfter, pass)
		assertSecretEquals(t, vAfter, ref, "survive-syncparent-err")
	}
}

func testRewrapPostRenameSyncParentError(t *testing.T) {
	ctx := context.Background()
	const pass = "rewrap-syncparent-pass!"
	ref := tck.MustRef(t, "offline", "rewrap-item")

	for _, failRead := range []bool{false, true} {
		dirStr := newFreshVaultDir(t)
		dir, _ := pathalg.ParseLocalDir(dirStr)
		vSeed := newTestOfflineVault(t, dirStr, false)
		mustInitVault(t, vSeed, pass)
		putSecret(t, vSeed, ref, "keyfile-must-survive")

		keyDirStr := t.TempDir()
		keyDir, _ := pathalg.ParseLocalDir(keyDirStr)
		keyDest, _ := pathalg.ParseLocalRootedDest("committed.key")

		wantErr := errors.New("injected syncParent EIO after rewrap meta rename")
		st := &postRenameFaultState{
			syncParentErr:     wantErr,
			failMetaReadAfter: failRead,
			readErrAfter:      errors.New("injected rollback meta read EIO"),
		}
		vFault := newVaultWithFS(t, dirStr, &postRenameFaultFS{base: osfs.NewScopedRootFS(), target: dir, state: st}, false)
		rewrapReq, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
			TargetUnlockMode: ports.VaultUnlockModeKeyFile,
			NewKeyFileDir:    algebraic.Some(keyDir),
			NewKeyFileDest:   algebraic.Some(keyDest),
		})
		err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
			_, rErr := vFault.Rewrap(ctx, rewrapReq, p, nil)
			return rErr
		})
		if !errors.Is(err, wantErr) {
			t.Fatalf("failRead=%v: Rewrap = %v, want %v", failRead, err, wantErr)
		}
		// Newly created keyfile MUST NOT be deleted because vault.meta.json already committed!
		if _, statErr := os.Stat(filepath.Join(keyDirStr, "committed.key")); statErr != nil {
			t.Fatalf("failRead=%v: committed keyfile was destroyed: %v", failRead, statErr)
		}
		vKF := newKeyFileVault(t, dirStr, keyDir, keyDest, nil, 0, false)
		if uErr := vKF.UnlockWithKeyFile(ctx); uErr != nil {
			t.Fatalf("failRead=%v: UnlockWithKeyFile after post-rename syncParent error: %v", failRead, uErr)
		}
		assertSecretEquals(t, vKF, ref, "keyfile-must-survive")
	}

	// Pre-rename failure MUST still clean up the unused newly created keyfile.
	dirPre := newFreshVaultDir(t)
	dirPrePath, _ := pathalg.ParseLocalDir(dirPre)
	vPre := newTestOfflineVault(t, dirPre, false)
	mustInitVault(t, vPre, pass)
	putSecret(t, vPre, ref, "still-passphrase")

	keyDirPreStr := t.TempDir()
	keyDirPre, _ := pathalg.ParseLocalDir(keyDirPreStr)
	keyDestPre, _ := pathalg.ParseLocalRootedDest("uncommitted.key")
	preErr := errors.New("injected pre-rename ENOSPC")
	stPre := &postRenameFaultState{syncParentErr: preErr, failMetaBeforeWrite: true}
	vFaultPre := newVaultWithFS(t, dirPre, &postRenameFaultFS{base: osfs.NewScopedRootFS(), target: dirPrePath, state: stPre}, false)
	reqPre, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
		TargetUnlockMode: ports.VaultUnlockModeKeyFile,
		NewKeyFileDir:    algebraic.Some(keyDirPre),
		NewKeyFileDest:   algebraic.Some(keyDestPre),
	})
	err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
		_, rErr := vFaultPre.Rewrap(ctx, reqPre, p, nil)
		return rErr
	})
	if !errors.Is(err, preErr) {
		t.Fatalf("pre-rename Rewrap = %v, want %v", err, preErr)
	}
	assertPathNotExist(t, filepath.Join(keyDirPreStr, "uncommitted.key"))
}

func testRestoreRollbackFailSafeOnReadError(t *testing.T) {
	ctx := context.Background()
	const livePass, bakPass = "restore-fs-live!", "restore-fs-bak!"
	ref := tck.MustRef(t, "offline", "restore-fs-item")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	liveDir, _ := pathalg.ParseLocalDir(liveDirStr)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	vLive := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vLive, livePass)
	putSecret(t, vLive, ref, "live-before")

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref, "bak-must-survive")

	wantErr := errors.New("injected syncParent EIO on restore meta")
	st := &postRenameFaultState{
		syncParentErr:     wantErr,
		failMetaReadAfter: true,
		readErrAfter:      errors.New("injected EIO on rollback readMeta"),
	}
	vFault := newVaultWithFS(t, liveDirStr, &postRenameFaultFS{base: osfs.NewScopedRootFS(), target: liveDir, state: st}, false)
	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	if _, err := vFault.Restore(ctx, restReq); !errors.Is(err, wantErr) {
		t.Fatalf("Restore = %v, want %v", err, wantErr)
	}

	// rollbackStagedTargetIfUncommitted must retain committed dirDest on read error!
	vAfter := newTestOfflineVault(t, liveDirStr, false)
	mustUnlockVault(t, vAfter, bakPass)
	assertSecretEquals(t, vAfter, ref, "bak-must-survive")
}

func testBrandNewClonePreRenameFailCleansOrphanItemsDir(t *testing.T) {
	ctx := context.Background()
	const pass = "clone-orphan-pass!"
	ref := tck.MustRef(t, "offline", "clone-orphan-item")

	srcDirStr := newFreshVaultDir(t)
	vSrc := newTestOfflineVault(t, srcDirStr, false)
	mustInitVault(t, vSrc, pass)
	putSecret(t, vSrc, ref, "src-val")

	dstDirStr := filepath.Join(t.TempDir(), "brand-new-clone-dst")
	dstDir, _ := pathalg.ParseLocalDir(dstDirStr)
	wantErr := errors.New("injected ENOSPC before vault.meta.json write on brand-new Clone")
	st := &postRenameFaultState{syncParentErr: wantErr, failMetaBeforeWrite: true}
	vFault := newVaultWithFS(t, srcDirStr, &postRenameFaultFS{base: osfs.NewScopedRootFS(), target: dstDir, state: st}, false)

	cloneReq, _ := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: dstDir, Overwrite: false})
	if _, err := vFault.Clone(ctx, cloneReq); !errors.Is(err, wantErr) {
		t.Fatalf("brand-new Clone pre-rename fail = %v, want %v", err, wantErr)
	}
	if !st.hitMetaReplace.Load() {
		t.Fatal("expected vault.meta.json AtomicReplace to be reached")
	}
	// Disk has no vault.meta.json (ErrNotFound): rollbackStagedTargetIfUncommitted MUST remove orphan items/!
	assertPathNotExist(t, filepath.Join(dstDirStr, "items"))
	assertPathNotExist(t, filepath.Join(dstDirStr, "vault.meta.json"))
}

func testBrandNewClonePostRenameSyncParentErrRetainsItemsDir(t *testing.T) {
	ctx := context.Background()
	const pass = "clone-syncparent-pass!"
	ref := tck.MustRef(t, "offline", "clone-syncparent-item")

	srcDirStr := newFreshVaultDir(t)
	vSrc := newTestOfflineVault(t, srcDirStr, false)
	mustInitVault(t, vSrc, pass)
	putSecret(t, vSrc, ref, "clone-must-survive")

	for _, failRead := range []bool{false, true} {
		dstDirStr := filepath.Join(t.TempDir(), fmt.Sprintf("clone-post-rename-%v", failRead))
		dstDir, _ := pathalg.ParseLocalDir(dstDirStr)
		wantErr := errors.New("injected syncParent EIO after brand-new Clone meta commit")
		st := &postRenameFaultState{
			syncParentErr:     wantErr,
			failMetaReadAfter: failRead,
			readErrAfter:      errors.New("injected EIO on rollback readMeta"),
		}
		vFault := newVaultWithFS(t, srcDirStr, &postRenameFaultFS{base: osfs.NewScopedRootFS(), target: dstDir, state: st}, false)
		cloneReq, _ := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: dstDir, Overwrite: false})
		if _, err := vFault.Clone(ctx, cloneReq); !errors.Is(err, wantErr) {
			t.Fatalf("failRead=%v: Clone = %v, want %v", failRead, err, wantErr)
		}
		vDst := newTestOfflineVault(t, dstDirStr, false)
		mustUnlockVault(t, vDst, pass)
		assertSecretEquals(t, vDst, ref, "clone-must-survive")
	}
}

func TestOfflineVault_RestoreSharedLocksSourceDirAndSupportsReadOnlyBackup(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	const livePass, bakPass = "lock-src-live!", "lock-src-bak!"
	ref := tck.MustRef(t, "offline", "src-lock-item")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	vLive := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vLive, livePass)
	putSecret(t, vLive, ref, "live-v0")

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref, "bak-v0")

	// Hold LockExclusive on SourceDir's vault.meta.json.lock and verify Restore waits for LockShared.
	lockHeld := make(chan struct{})
	releaseLock := make(chan struct{})
	fsPort := osfs.NewScopedRootFS()
	md, _ := pathalg.ParseLocalRootedDest("vault.meta.json")

	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(gCtx context.Context) error {
		return fsPort.WithRoot(bakDir, func(root ports.RootHandle) error {
			return osfs.WithSidecarLock(gCtx, root, md, ports.LockExclusive, 0o600, func(ports.LockedFile) error {
				close(lockHeld)
				<-releaseLock
				return nil
			})
		})
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	<-lockHeld

	shortCtx, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	defer cancel()
	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	if _, err := vLive.Restore(shortCtx, restReq); !errors.Is(err, context.DeadlineExceeded) {
		close(releaseLock)
		_ = n.Wait()
		t.Fatalf("Restore while SourceDir LockExclusive held = %v, want context.DeadlineExceeded", err)
	}
	close(releaseLock)
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	if _, err := vLive.Restore(ctx, restReq); err != nil {
		t.Fatalf("Restore after SourceDir lock released: %v", err)
	}
	mustUnlockVault(t, vLive, bakPass)
	assertSecretEquals(t, vLive, ref, "bak-v0")

	// Read-only backup directories (both with and without .lock) must still restore cleanly on Unix (non-root).
	if runtime.GOOS != "windows" && os.Geteuid() != 0 {
		assertRestoreFromReadOnlyBackupDir(t, ctx, bakDirStr, bakPass, ref, true)
		assertRestoreFromReadOnlyBackupDir(t, ctx, bakDirStr, bakPass, ref, false)
	}
}

func assertRestoreFromReadOnlyBackupDir(t *testing.T, ctx context.Context, srcVaultDir, bakPass string, ref secret.Ref, removeLockFile bool) {
	t.Helper()
	roBakStr := filepath.Join(t.TempDir(), "ro-backup")
	roBakDir, _ := pathalg.ParseLocalDir(roBakStr)
	vSrc := newTestOfflineVault(t, srcVaultDir, false)
	cloneReq, _ := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: roBakDir, Overwrite: false})
	if _, err := vSrc.Clone(ctx, cloneReq); err != nil {
		t.Fatalf("Clone to ro-backup: %v", err)
	}
	if removeLockFile {
		_ = os.Remove(filepath.Join(roBakStr, "vault.meta.json.lock"))
	}
	if err := os.Chmod(roBakStr, 0o500); err != nil {
		t.Fatalf("chmod 0500 ro-backup: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(roBakStr, 0o700) })

	targetDir := newFreshVaultDir(t)
	vTarget := newTestOfflineVault(t, targetDir, false)
	mustInitVault(t, vTarget, "target-live-pass!")
	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: roBakDir, Force: true})
	if _, err := vTarget.Restore(ctx, restReq); err != nil {
		t.Fatalf("removeLockFile=%v: Restore from read-only backup dir failed: %v", removeLockFile, err)
	}
	mustUnlockVault(t, vTarget, bakPass)
	assertSecretEquals(t, vTarget, ref, "bak-v0")
}

type blockingKDFProcess struct {
	ports.ProcessPort
	entered chan struct{}
	release chan struct{}
}

func (p *blockingKDFProcess) Run(ctx context.Context, spec ports.ProcessSpec, stdin io.Reader) (ports.ProcessResult, error) {
	close(p.entered)
	select {
	case <-p.release:
	case <-ctx.Done():
		return algebraic.Zero[ports.ProcessResult](), ctx.Err()
	}
	return p.ProcessPort.Run(ctx, spec, stdin)
}

func TestOfflineVault_SlowUnlockDuringConcurrentReencryptDoesNotPoisonAgentCache(t *testing.T) {
	defer goleak.VerifyNone(t)
	t.Run("AgentEmptyStaysEmpty", func(t *testing.T) {
		runSlowUnlockReencryptRace(t, false)
	})
	t.Run("AgentNewGenPreserved", func(t *testing.T) {
		runSlowUnlockReencryptRace(t, true)
	})
}

func runSlowUnlockReencryptRace(t *testing.T, cacheNewGenBeforeResume bool) {
	t.Helper()
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC))
	ttl := 10 * time.Minute
	const pass = "slow-kdf-race-pass!"
	ref := tck.MustRef(t, "offline", "kdf-race")

	srv, err := agent.NewServer(agent.ServerSpec{Clock: clk})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer func() { _ = srv.Close() }()
	dialer := newInMemAgentDialer(t, srv)
	defer dialer.Wait()
	cli, err := agent.NewClient(dialer, 2*time.Second)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	dir := newFreshVaultDir(t)
	vSeed := newTestOfflineVault(t, dir, false)
	mustInitVault(t, vSeed, pass)
	putSecret(t, vSeed, ref, "v0-secret")

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	kdfSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command:        exe,
		Args:           []string{"-test.run=^TestOfflineVaultKDFWorker$"},
		Env:            map[string]string{offlineKDFWorkerEnv: "1"},
		MaxOutputBytes: algebraic.Some(uint64(256)),
	})
	if err != nil {
		t.Fatalf("NewProcessSpec: %v", err)
	}
	blocker := &blockingKDFProcess{
		ProcessPort: sys.NewSystemProcess(),
		entered:     make(chan struct{}),
		release:     make(chan struct{}),
	}
	rootDir, _ := pathalg.ParseLocalDir(dir)
	params, _ := helper.NewArgon2idParams(1, 1024, 1)
	vSlow, err := offline.NewVault(offline.Spec{
		ScopedFS:      osfs.NewScopedRootFS(),
		RootDir:       rootDir,
		Entropy:       sys.NewCryptoEntropy(),
		Clock:         clk,
		KDFParams:     params,
		KDFProcess:    blocker,
		KDFSpec:       kdfSpec,
		UnlockIdleTTL: ttl,
		SessionCache:  cli,
	})
	if err != nil {
		t.Fatalf("NewVault(vSlow): %v", err)
	}

	unlockErrCh := make(chan error, 1)
	n, err := conc.NewNursery(context.Background())
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(gCtx context.Context) error {
		unlockErrCh <- secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
			return vSlow.Unlock(gCtx, p)
		})
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}

	// Wait until vSlow has loaded gen=0 meta and is paused inside KDF.
	<-blocker.entered

	// Concurrent Reencrypt rotates vault to gen=1 (and evicts agent).
	vRot := newAgentVault(t, dir, clk, ttl, cli)
	reencReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
	_ = mustReencryptWithPass(t, ctx, vRot, reencReq, pass)
	if cacheNewGenBeforeResume {
		vFresh := newAgentVault(t, dir, clk, ttl, cli)
		mustUnlockVault(t, vFresh, pass)
		_ = vFresh.Close()
		if srv.EntryCount() != 1 {
			t.Fatalf("expected gen=1 DEK in agent before slow unlock resumes, got %d", srv.EntryCount())
		}
	}

	// Let slow gen=0 Unlock finish KDF.
	close(blocker.release)
	if err := n.Wait(); err != nil {
		t.Fatalf("Nursery.Wait: %v", err)
	}
	unlockErr := <-unlockErrCh
	if !errors.Is(unlockErr, ports.ErrVaultLocked) || !errors.Is(unlockErr, ports.ErrRevisionConflict) {
		t.Fatalf("slow Unlock after concurrent Reencrypt = %v, want ErrVaultLocked+ErrRevisionConflict", unlockErr)
	}

	if !cacheNewGenBeforeResume {
		if srv.EntryCount() != 0 {
			t.Fatalf("aborted slow Unlock must not store stale gen=0 DEK in agent, got entries=%d", srv.EntryCount())
		}
		if err := vSlow.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
			t.Fatalf("vSlow WithSecret after aborted Unlock = %v, want ErrVaultLocked", err)
		}
		return
	}
	// The gen=1 DEK in the agent MUST NOT have been overwritten by gen=0!
	vColdGen1 := newAgentVault(t, dir, clk, ttl, cli)
	assertVaultState(t, ctx, vColdGen1, ports.VaultStateUnlocked, "gen1-agent-preserved")
	assertSecretEquals(t, vColdGen1, ref, "v0-secret")
}

func TestOfflineVault_DyingAgentEOFDegradesCleanlyWithoutCrashingOps(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 15, 13, 0, 0, 0, time.UTC))
	ttl := 10 * time.Minute
	const pass = "dying-agent-pass!"
	ref := tck.MustRef(t, "offline", "dying-item")

	dir := newFreshVaultDir(t)
	vSeed := newTestOfflineVault(t, dir, false)
	mustInitVault(t, vSeed, pass)
	putSecret(t, vSeed, ref, "still-safe")

	reencReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
	eofCache := &errSessionCache{}
	for _, tc := range []struct {
		name string
		err  error
	}{
		{name: "eof", err: io.EOF},
		{name: "unexpected_eof", err: io.ErrUnexpectedEOF},
		{name: "closed", err: ports.ErrClosed},
	} {
		eofCache.storeErr, eofCache.fetchErr, eofCache.statusErr, eofCache.evictErr = tc.err, tc.err, tc.err, tc.err
		v := newAgentVault(t, dir, clk, ttl, eofCache)
		assertVaultState(t, ctx, v, ports.VaultStateLocked, tc.name+"-status")
		if err := v.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
			t.Fatalf("%s cache WithSecret = %v, want ErrVaultLocked", tc.name, err)
		}
		if err := v.Lock(ctx); !errors.Is(err, tc.err) {
			t.Fatalf("%s cache Lock = %v, want %v", tc.name, err, tc.err)
		}
		if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
			_, rErr := v.Reencrypt(ctx, reencReq, p)
			return rErr
		}); !errors.Is(err, tc.err) {
			t.Fatalf("%s cache Reencrypt = %v, want %v", tc.name, err, tc.err)
		}
		assertSecretEquals(t, v, ref, "still-safe")
		if err := v.Lock(ctx); !errors.Is(err, tc.err) {
			t.Fatalf("%s cache Lock after Reencrypt = %v, want %v", tc.name, err, tc.err)
		}
		if err := v.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
			t.Fatalf("%s cache WithSecret after Lock = %v, want ErrVaultLocked", tc.name, err)
		}
	}

	absentCache := &errSessionCache{
		storeErr:  ports.ErrNotFound,
		fetchErr:  ports.ErrNotFound,
		statusErr: ports.ErrNotFound,
		evictErr:  ports.ErrNotFound,
	}
	vAbsent := newAgentVault(t, dir, clk, ttl, absentCache)
	assertVaultState(t, ctx, vAbsent, ports.VaultStateLocked, "notfound-status")
	if err := vAbsent.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("notfound cache WithSecret = %v, want ErrVaultLocked", err)
	}
	if err := vAbsent.Lock(ctx); err != nil {
		t.Fatalf("notfound cache Lock = %v, want nil", err)
	}
	_ = mustReencryptWithPass(t, ctx, vAbsent, reencReq, pass)
	assertSecretEquals(t, vAbsent, ref, "still-safe")
	if err := vAbsent.Lock(ctx); err != nil {
		t.Fatalf("notfound cache Lock after Reencrypt = %v, want nil", err)
	}
}

type snapshotLockFaultState struct {
	noCreateLockErr   error
	createLockErr     error
	itemReadErr       error
	lockNoCreateCalls atomic.Int32
	lockCreateCalls   atomic.Int32
	itemReadCalls     atomic.Int32
}

type snapshotLockFaultFS struct {
	base   ports.ScopedRootFS
	target pathalg.LocalDir
	state  *snapshotLockFaultState
}

func (f *snapshotLockFaultFS) EnsureRoot(dir pathalg.LocalDir, perm fs.FileMode) error {
	return f.base.EnsureRoot(dir, perm)
}

//xops:syncclosure
//xops:borrowed
func (f *snapshotLockFaultFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	if dir.Equal(f.target) && f.state != nil {
		return fn(&snapshotLockFaultRoot{fs: f.base, dir: dir, state: f.state})
	}
	return f.base.WithRoot(dir, func(root ports.RootHandle) error { return fn(root) })
}

type snapshotLockFaultRoot struct {
	ports.RootHandle
	fs    ports.ScopedRootFS
	dir   pathalg.LocalDir
	state *snapshotLockFaultState
}

func (h *snapshotLockFaultRoot) ReadAllBounded(dest pathalg.LocalRootedDest, limits ports.ReadLimits) ([]byte, error) {
	if strings.HasSuffix(dest.String(), ".enc") {
		h.state.itemReadCalls.Add(1)
		if h.state.itemReadErr != nil {
			return nil, h.state.itemReadErr
		}
	}
	var out []byte
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var rErr error
		out, rErr = r.ReadAllBounded(dest, limits)
		return rErr
	})
	return out, err
}

func (h *snapshotLockFaultRoot) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	var out []ports.LocalDirEntry
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var rErr error
		out, rErr = r.ReadDir(dir)
		return rErr
	})
	return out, err
}

func (h *snapshotLockFaultRoot) Stat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	var out ports.LocalFileInfo
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var sErr error
		out, sErr = r.Stat(dest)
		return sErr
	})
	return out, err
}

func (h *snapshotLockFaultRoot) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	var out ports.LocalFileInfo
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var sErr error
		out, sErr = r.Lstat(dest)
		return sErr
	})
	return out, err
}

//xops:syncclosure
//xops:borrowed
func (h *snapshotLockFaultRoot) WithLockedFile(ctx context.Context, dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) error {
	if create {
		h.state.lockCreateCalls.Add(1)
		if h.state.createLockErr != nil {
			return h.state.createLockErr
		}
	} else {
		h.state.lockNoCreateCalls.Add(1)
		if h.state.noCreateLockErr != nil {
			return h.state.noCreateLockErr
		}
	}
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		return r.WithLockedFile(ctx, dest, mode, create, perm, func(lf ports.LockedFile) error { return fn(lf) })
	})
}

func TestOfflineVault_ReadSnapshotSidecarLockEnteredSentinelAndEROFS(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	const livePass, bakPass = "ro-sent-live!", "ro-sent-bak!"
	ref := tck.MustRef(t, "offline", "ro-sent-item")

	t.Run("CallbackErrNotFoundNeverFallsThroughToCreateLock", func(t *testing.T) {
		liveDirStr := newFreshVaultDir(t)
		bakDirStr := newFreshVaultDir(t)
		bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

		vLive := newTestOfflineVault(t, liveDirStr, false)
		mustInitVault(t, vLive, livePass)
		vBak := newTestOfflineVault(t, bakDirStr, false)
		mustInitVault(t, vBak, bakPass)
		putSecret(t, vBak, ref, "bak-val")

		st := &snapshotLockFaultState{itemReadErr: ports.ErrNotFound}
		vFault := newVaultWithFS(t, liveDirStr, &snapshotLockFaultFS{base: osfs.NewScopedRootFS(), target: bakDir, state: st}, false)
		restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
		if _, err := vFault.Restore(ctx, restReq); !errors.Is(err, ports.ErrNotFound) {
			t.Fatalf("Restore callback ErrNotFound = %v, want ErrNotFound", err)
		}
		if st.lockNoCreateCalls.Load() != 1 || st.lockCreateCalls.Load() != 0 || st.itemReadCalls.Load() != 1 {
			t.Fatalf("callback ErrNotFound must not fall through: noCreate=%d create=%d itemReads=%d",
				st.lockNoCreateCalls.Load(), st.lockCreateCalls.Load(), st.itemReadCalls.Load())
		}
	})

	t.Run("CallbackErrPermissionDeniedAndEROFSNeverRunUnlocked", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "perm_denied", err: ports.ErrPermissionDenied},
			{name: "fs_perm", err: fs.ErrPermission},
			{name: "ro_fs_err", err: fmt.Errorf("read item: %w", sys.ReadOnlyFSErr())},
		} {
			t.Run(tc.name, func(t *testing.T) {
				liveDirStr := newFreshVaultDir(t)
				bakDirStr := newFreshVaultDir(t)
				bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

				vLive := newTestOfflineVault(t, liveDirStr, false)
				mustInitVault(t, vLive, livePass)
				vBak := newTestOfflineVault(t, bakDirStr, false)
				mustInitVault(t, vBak, bakPass)
				putSecret(t, vBak, ref, "bak-val")
				// Remove sidecar lock file so readSnapshotWithSharedSidecarLock takes the osfs.WithSidecarLock(create=true) branch.
				_ = os.Remove(filepath.Join(bakDirStr, "vault.meta.json.lock"))

				st := &snapshotLockFaultState{itemReadErr: tc.err}
				vFault := newVaultWithFS(t, liveDirStr, &snapshotLockFaultFS{base: osfs.NewScopedRootFS(), target: bakDir, state: st}, false)
				restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
				if _, err := vFault.Restore(ctx, restReq); !errors.Is(err, tc.err) {
					t.Fatalf("Restore callback %s = %v, want %v", tc.name, err, tc.err)
				}
				if st.lockCreateCalls.Load() != 1 || st.itemReadCalls.Load() != 1 {
					t.Fatalf("%s callback error must never fall back to unlocked read: create=%d itemReads=%d",
						tc.name, st.lockCreateCalls.Load(), st.itemReadCalls.Load())
				}
			})
		}
	})

	t.Run("ReadOnlyMountEROFSFallsBackUnlockedWhenNoLockFile", func(t *testing.T) {
		liveDirStr := newFreshVaultDir(t)
		bakDirStr := newFreshVaultDir(t)
		bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

		vLive := newTestOfflineVault(t, liveDirStr, false)
		mustInitVault(t, vLive, livePass)
		vBak := newTestOfflineVault(t, bakDirStr, false)
		mustInitVault(t, vBak, bakPass)
		putSecret(t, vBak, ref, "ro-mount-secret")
		_ = os.Remove(filepath.Join(bakDirStr, "vault.meta.json.lock"))

		roErr := fmt.Errorf("openat vault.meta.json.lock: %w", sys.ReadOnlyFSErr())
		if errors.Is(roErr, fs.ErrPermission) || errors.Is(roErr, ports.ErrPermissionDenied) {
			t.Fatalf("expected OS read-only mount error (%v) not to match fs.ErrPermission", roErr)
		}
		st := &snapshotLockFaultState{createLockErr: roErr}
		vFault := newVaultWithFS(t, liveDirStr, &snapshotLockFaultFS{base: osfs.NewScopedRootFS(), target: bakDir, state: st}, false)
		restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
		if _, err := vFault.Restore(ctx, restReq); err != nil {
			t.Fatalf("Restore from EROFS read-only mount without lock file failed: %v", err)
		}
		if st.lockNoCreateCalls.Load() != 1 || st.lockCreateCalls.Load() != 1 || st.itemReadCalls.Load() != 1 {
			t.Fatalf("unexpected lock/read counts on EROFS fallback: noCreate=%d create=%d itemReads=%d",
				st.lockNoCreateCalls.Load(), st.lockCreateCalls.Load(), st.itemReadCalls.Load())
		}
		vCheck := newTestOfflineVault(t, liveDirStr, false)
		mustUnlockVault(t, vCheck, bakPass)
		assertSecretEquals(t, vCheck, ref, "ro-mount-secret")
	})
}

func TestOfflineVault_ReadSnapshotExistingSidecarLockEROFSvsPermissionDenied(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	const livePass, bakPass = "ro-exist-live!", "ro-exist-bak!"
	ref := tck.MustRef(t, "offline", "ro-exist-item")

	t.Run("ExistingLockFileEROFSFallsBackUnlocked", func(t *testing.T) {
		liveDirStr, bakDirStr, bakDir := setupLiveAndBackupVaultDirs(t, livePass, bakPass, ref, "ro-existing-lock-secret")
		if _, err := os.Stat(filepath.Join(bakDirStr, "vault.meta.json.lock")); err != nil {
			t.Fatalf("expected existing sidecar lock file in backup dir: %v", err)
		}

		roErr := fmt.Errorf("flock vault.meta.json.lock: %w", sys.ReadOnlyFSErr())
		st := &snapshotLockFaultState{noCreateLockErr: roErr}
		vFault := newVaultWithFS(t, liveDirStr, &snapshotLockFaultFS{base: osfs.NewScopedRootFS(), target: bakDir, state: st}, false)
		restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
		if _, err := vFault.Restore(ctx, restReq); err != nil {
			t.Fatalf("Restore from exotic RO mount with existing lock file failed: %v", err)
		}
		if st.lockNoCreateCalls.Load() != 1 || st.lockCreateCalls.Load() != 0 || st.itemReadCalls.Load() != 1 {
			t.Fatalf("unexpected lock/read counts on existing-lock EROFS fallback: noCreate=%d create=%d itemReads=%d",
				st.lockNoCreateCalls.Load(), st.lockCreateCalls.Load(), st.itemReadCalls.Load())
		}
		vCheck := newTestOfflineVault(t, liveDirStr, false)
		mustUnlockVault(t, vCheck, bakPass)
		assertSecretEquals(t, vCheck, ref, "ro-existing-lock-secret")
	})

	t.Run("ExistingLockFilePermissionDeniedNeverFallsBackUnlocked", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{name: "perm_denied", err: ports.ErrPermissionDenied},
			{name: "fs_perm", err: fs.ErrPermission},
		} {
			t.Run(tc.name, func(t *testing.T) {
				liveDirStr, bakDirStr, bakDir := setupLiveAndBackupVaultDirs(t, livePass, bakPass, ref, "bak-val")
				if _, err := os.Stat(filepath.Join(bakDirStr, "vault.meta.json.lock")); err != nil {
					t.Fatalf("expected existing sidecar lock file in backup dir: %v", err)
				}

				st := &snapshotLockFaultState{noCreateLockErr: tc.err}
				vFault := newVaultWithFS(t, liveDirStr, &snapshotLockFaultFS{base: osfs.NewScopedRootFS(), target: bakDir, state: st}, false)
				restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
				if _, err := vFault.Restore(ctx, restReq); !errors.Is(err, tc.err) {
					t.Fatalf("Restore existing-lock %s = %v, want %v", tc.name, err, tc.err)
				}
				if st.lockNoCreateCalls.Load() != 1 || st.lockCreateCalls.Load() != 0 || st.itemReadCalls.Load() != 0 {
					t.Fatalf("existing-lock %s must not fall back unlocked or retry create: noCreate=%d create=%d itemReads=%d",
						tc.name, st.lockNoCreateCalls.Load(), st.lockCreateCalls.Load(), st.itemReadCalls.Load())
				}
			})
		}
	})
}

func setupLiveAndBackupVaultDirs(t *testing.T, livePass, bakPass string, ref secret.Ref, bakVal string) (string, string, pathalg.LocalDir) {
	t.Helper()
	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	vLive := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vLive, livePass)
	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref, bakVal)
	return liveDirStr, bakDirStr, bakDir
}
