package offline_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

type simulatedCrashSignal struct{ stage string }

type restoreFaultKind uint8

const (
	restoreFaultNone restoreFaultKind = iota
	restoreFaultCrashBeforeMetaReplace
	restoreFaultErrBeforeMetaReplace
	restoreFaultCrashBeforeCleanupReadDir
	restoreFaultErrOnPostCommitReadback
)

type restoreFaultState struct {
	kind       restoreFaultKind
	crashStage string
	injectErr  error
	hitAtomic  atomic.Bool
	committed  atomic.Bool
}

type faultScopedFS struct {
	base   ports.ScopedRootFS
	target pathalg.LocalDir
	state  *restoreFaultState
}

func (f *faultScopedFS) EnsureRoot(dir pathalg.LocalDir, perm fs.FileMode) error {
	return f.base.EnsureRoot(dir, perm)
}

//xops:syncclosure
//xops:borrowed
func (f *faultScopedFS) WithRoot(dir pathalg.LocalDir, fn func(root ports.RootHandle) error) error {
	if dir.Equal(f.target) && f.state != nil {
		return fn(&faultRootHandle{fs: f.base, dir: dir, state: f.state})
	}
	return f.base.WithRoot(dir, func(root ports.RootHandle) error {
		return fn(root)
	})
}

type faultRootHandle struct {
	ports.RootHandle
	fs    ports.ScopedRootFS
	dir   pathalg.LocalDir
	state *restoreFaultState
}

//xops:syncclosure
//xops:borrowed
func (h *faultRootHandle) AtomicReplace(dest pathalg.LocalRootedDest, perm fs.FileMode, fn func(w io.Writer) error) error {
	if dest.String() == "vault.meta.json" {
		h.state.hitAtomic.Store(true)
		switch h.state.kind {
		case restoreFaultCrashBeforeMetaReplace:
			panic(simulatedCrashSignal{stage: h.state.crashStage})
		case restoreFaultErrBeforeMetaReplace:
			return h.state.injectErr
		case restoreFaultNone, restoreFaultCrashBeforeCleanupReadDir, restoreFaultErrOnPostCommitReadback:
		}
	}
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		return r.AtomicReplace(dest, perm, func(w io.Writer) error { return fn(w) })
	})
	if err == nil && dest.String() == "vault.meta.json" {
		h.state.committed.Store(true)
	}
	return err
}

func (h *faultRootHandle) ReadAllBounded(dest pathalg.LocalRootedDest, limits ports.ReadLimits) ([]byte, error) {
	if h.state.kind == restoreFaultErrOnPostCommitReadback && h.state.committed.Load() && dest.String() == "vault.meta.json" {
		return nil, h.state.injectErr
	}
	var out []byte
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var rErr error
		out, rErr = r.ReadAllBounded(dest, limits)
		return rErr
	})
	return out, err
}

func (h *faultRootHandle) ReadDir(dir algebraic.Option[pathalg.LocalRootedDest]) ([]ports.LocalDirEntry, error) {
	if h.state.kind == restoreFaultCrashBeforeCleanupReadDir && h.state.committed.Load() && dir.IsNone() {
		panic(simulatedCrashSignal{stage: h.state.crashStage})
	}
	var out []ports.LocalDirEntry
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var rErr error
		out, rErr = r.ReadDir(dir)
		return rErr
	})
	return out, err
}

func (h *faultRootHandle) Stat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	var out ports.LocalFileInfo
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var sErr error
		out, sErr = r.Stat(dest)
		return sErr
	})
	return out, err
}

func (h *faultRootHandle) Lstat(dest pathalg.LocalRootedDest) (ports.LocalFileInfo, error) {
	var out ports.LocalFileInfo
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var sErr error
		out, sErr = r.Lstat(dest)
		return sErr
	})
	return out, err
}

func (h *faultRootHandle) MkdirAll(dir pathalg.LocalRootedDest, perm fs.FileMode) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error { return r.MkdirAll(dir, perm) })
}

func (h *faultRootHandle) Rename(oldDest, newDest pathalg.LocalRootedDest) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error { return r.Rename(oldDest, newDest) })
}

func (h *faultRootHandle) Remove(dest pathalg.LocalRootedDest) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error { return r.Remove(dest) })
}

//xops:syncclosure
//xops:borrowed
func (h *faultRootHandle) WithLockedFile(ctx context.Context, dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) error {
	return h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		return r.WithLockedFile(ctx, dest, mode, create, perm, func(lf ports.LockedFile) error { return fn(lf) })
	})
}

//xops:syncclosure
//xops:borrowed
func (h *faultRootHandle) TryWithLockedFile(dest pathalg.LocalRootedDest, mode ports.LockMode, create bool, perm fs.FileMode, fn func(f ports.LockedFile) error) (bool, error) {
	var ok bool
	err := h.fs.WithRoot(h.dir, func(r ports.RootHandle) error {
		var tErr error
		ok, tErr = r.TryWithLockedFile(dest, mode, create, perm, func(lf ports.LockedFile) error { return fn(lf) })
		return tErr
	})
	return ok, err
}

func newVaultWithFS(t *testing.T, dir string, fsPort ports.ScopedRootFS, readOnly bool) *offline.Vault {
	t.Helper()
	rootDir, err := pathalg.ParseLocalDir(dir)
	if err != nil {
		t.Fatalf("ParseLocalDir: %v", err)
	}
	params, err := helper.NewArgon2idParams(1, 1024, 1)
	if err != nil {
		t.Fatalf("NewArgon2idParams: %v", err)
	}
	v, err := offline.NewVault(offline.Spec{
		ScopedFS:  fsPort,
		RootDir:   rootDir,
		Entropy:   sys.NewCryptoEntropy(),
		KDFParams: params,
		ReadOnly:  readOnly,
	})
	if err != nil {
		t.Fatalf("NewVault: %v", err)
	}
	return v
}

func runRestoreExpectingSimulatedCrash(t *testing.T, ctx context.Context, v *offline.Vault, req ports.VaultRestoreRequest, wantStage string) {
	t.Helper()
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_, _ = v.Restore(ctx, req)
	}()
	sig, ok := recovered.(simulatedCrashSignal)
	if !ok || sig.stage != wantStage {
		t.Fatalf("期望捕获模拟崩溃 %q，实际 recover=%#v", wantStage, recovered)
	}
}

func readMetaMap(t *testing.T, dir string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "vault.meta.json"))
	if err != nil {
		t.Fatalf("read vault.meta.json: %v", err)
	}
	var m map[string]any
	if err := jsonv2.Unmarshal(raw, &m); err != nil {
		t.Fatalf("unmarshal vault.meta.json: %v", err)
	}
	return m
}

func TestOfflineVault_RestoreSameGenCrashWindows(t *testing.T) {
	defer goleak.VerifyNone(t)

	t.Run("PreCommitSIGKILLLeavesExistingVaultIntact", testRestorePreCommitSIGKILL)
	t.Run("PreCommitSIGKILLOnEmptyLiveVaultLeavesVaultClean", testRestorePreCommitSIGKILLEmptyLive)
	t.Run("PreCommitMetaWriteErrorRollsBackStagedDir", testRestorePreCommitMetaWriteError)
	t.Run("PostCommitSIGKILLBeforeCleanupLeavesRestoredVaultIntact", testRestorePostCommitSIGKILL)
	t.Run("PostCommitReadbackErrorPreservesCommittedItemsDir", testRestorePostCommitReadbackError)
	t.Run("SameGenNonZeroPreCommitSIGKILL", testRestoreSameGenNonZeroCrashAndCommit)
}

func testRestorePreCommitSIGKILL(t *testing.T) {
	ctx := context.Background()
	const livePass, bakPass = "live-same-gen-pass!", "backup-same-gen-pass!"
	ref1 := tck.MustRef(t, "offline", "db-secret")
	ref2 := tck.MustRef(t, "offline", "api-secret")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	liveDir, _ := pathalg.ParseLocalDir(liveDirStr)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	vSeed := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vSeed, livePass)
	putSecret(t, vSeed, ref1, "live-db-v0")
	putSecret(t, vSeed, ref2, "live-api-v0")

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref1, "bak-db-v0")

	state := &restoreFaultState{kind: restoreFaultCrashBeforeMetaReplace, crashStage: "pre-commit-meta"}
	vCrash := newVaultWithFS(t, liveDirStr, &faultScopedFS{base: osfs.NewScopedRootFS(), target: liveDir, state: state}, false)
	mustUnlockVault(t, vCrash, livePass)

	restReq, err := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	if err != nil {
		t.Fatalf("NewVaultRestoreRequest: %v", err)
	}
	runRestoreExpectingSimulatedCrash(t, ctx, vCrash, restReq, "pre-commit-meta")
	if !state.hitAtomic.Load() {
		t.Fatal("未触发 vault.meta.json 原子替换前崩溃注入点")
	}

	// 崩溃瞬间：不执行任何恢复脚本，只读与读写新实例必须均可凭旧口令完整解密原库。
	vRO := newVaultWithFS(t, liveDirStr, osfs.NewScopedRootFS(), true)
	mustUnlockVault(t, vRO, livePass)
	assertSecretEquals(t, vRO, ref1, "live-db-v0")
	assertSecretEquals(t, vRO, ref2, "live-api-v0")

	vRestart := newTestOfflineVault(t, liveDirStr, false)
	ins, err := vRestart.Inspect(ctx)
	if err != nil || ins.Generation() != 0 || ins.ItemCount() != 2 || ins.CorruptItems() != 0 || ins.StaleReencryptDirs() != 1 {
		t.Fatalf("预提交崩溃后 Inspect 异常: rep=%+v err=%v", ins, err)
	}
	if err := secret.WithBytes([]byte(bakPass), func(p *secret.SecretBox) error {
		return vRestart.Unlock(ctx, p)
	}); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("预提交崩溃后备份口令不得解锁原库，实际=%v", err)
	}
	mustUnlockVault(t, vRestart, livePass)
	assertSecretEquals(t, vRestart, ref1, "live-db-v0")
	assertSecretEquals(t, vRestart, ref2, "live-api-v0")

	// Prune 清理崩溃遗留的未提交目录，原库完好无损。
	pruneReq, _ := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: false})
	pruneRep, err := vRestart.Prune(ctx, pruneReq)
	if err != nil || pruneRep.RemovedReencryptDirs() != 1 {
		t.Fatalf("Prune 应清理 1 个未提交目录: rep=%+v err=%v", pruneRep, err)
	}
	assertSecretEquals(t, vRestart, ref1, "live-db-v0")
	assertSecretEquals(t, vRestart, ref2, "live-api-v0")

	// 随后正常重试 Restore 必须成功并完整切换为备份内容。
	restRep, err := vRestart.Restore(ctx, restReq)
	if err != nil || restRep.Generation() != 0 || restRep.RestoredItems() != 1 || restRep.VerifiedFiles() != 2 {
		t.Fatalf("重试 Restore 失败: rep=%+v err=%v", restRep, err)
	}
	mustUnlockVault(t, vRestart, bakPass)
	assertSecretEquals(t, vRestart, ref1, "bak-db-v0")
	if err := vRestart.WithSecret(ctx, ref2, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("恢复后已不存在的条目应返回 ErrSecretNotFound，实际=%v", err)
	}
}

func testRestorePreCommitSIGKILLEmptyLive(t *testing.T) {
	ctx := context.Background()
	const livePass, bakPass = "empty-live-pass!", "nonempty-bak-pass!"
	ref := tck.MustRef(t, "offline", "only-in-bak")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	liveDir, _ := pathalg.ParseLocalDir(liveDirStr)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	// live 库刚 Init，尚未创建 items/ 目录。
	vSeed := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vSeed, livePass)

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref, "bak-secret")

	state := &restoreFaultState{kind: restoreFaultCrashBeforeMetaReplace, crashStage: "pre-commit-empty"}
	vCrash := newVaultWithFS(t, liveDirStr, &faultScopedFS{base: osfs.NewScopedRootFS(), target: liveDir, state: state}, false)
	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	runRestoreExpectingSimulatedCrash(t, ctx, vCrash, restReq, "pre-commit-empty")

	// 即使原库为空，崩溃前也绝不能把备份密文写进默认 items/ 污染原库。
	if _, err := os.Stat(filepath.Join(liveDirStr, "items")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("空库预提交崩溃后不应创建 items/ 目录: %v", err)
	}
	vCheck := newTestOfflineVault(t, liveDirStr, false)
	ins, err := vCheck.Inspect(ctx)
	if err != nil || ins.ItemCount() != 0 || ins.CorruptItems() != 0 || ins.StaleReencryptDirs() != 1 {
		t.Fatalf("空库预提交崩溃后 Inspect 异常: rep=%+v err=%v", ins, err)
	}
	mustUnlockVault(t, vCheck, livePass)
	if err := vCheck.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("空库崩溃后读取备份键应返回 ErrSecretNotFound（而非 ErrCorruptData），实际=%v", err)
	}
}

func testRestorePreCommitMetaWriteError(t *testing.T) {
	ctx := context.Background()
	const livePass, bakPass = "io-err-live-pass!", "io-err-bak-pass!"
	ref := tck.MustRef(t, "offline", "k-io")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	liveDir, _ := pathalg.ParseLocalDir(liveDirStr)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	vLive := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vLive, livePass)
	putSecret(t, vLive, ref, "live-original")

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref, "bak-replacement")

	wantErr := errors.New("injected ENOSPC on vault.meta.json")
	state := &restoreFaultState{kind: restoreFaultErrBeforeMetaReplace, injectErr: wantErr}
	vFault := newVaultWithFS(t, liveDirStr, &faultScopedFS{base: osfs.NewScopedRootFS(), target: liveDir, state: state}, false)
	mustUnlockVault(t, vFault, livePass)

	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	if _, err := vFault.Restore(ctx, restReq); !errors.Is(err, wantErr) {
		t.Fatalf("Restore = %v, 期望 %v", err, wantErr)
	}
	if st, err := vFault.Status(ctx); err != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("失败后实例应处于 Locked 态: st=%+v err=%v", st, err)
	}
	vCheck := newTestOfflineVault(t, liveDirStr, false)
	ins, err := vCheck.Inspect(ctx)
	if err != nil || ins.ItemCount() != 1 || ins.CorruptItems() != 0 || ins.StaleReencryptDirs() != 0 {
		t.Fatalf("回滚后不应残留暂存或新槽目录: rep=%+v err=%v", ins, err)
	}
	mustUnlockVault(t, vCheck, livePass)
	assertSecretEquals(t, vCheck, ref, "live-original")
}

func testRestorePostCommitSIGKILL(t *testing.T) {
	ctx := context.Background()
	const livePass, bakPass = "post-commit-live!", "post-commit-bak!"
	ref := tck.MustRef(t, "offline", "k-post")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	liveDir, _ := pathalg.ParseLocalDir(liveDirStr)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	vLive := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vLive, livePass)
	putSecret(t, vLive, ref, "live-old")

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref, "bak-new")

	state := &restoreFaultState{kind: restoreFaultCrashBeforeCleanupReadDir, crashStage: "post-commit-cleanup"}
	vCrash := newVaultWithFS(t, liveDirStr, &faultScopedFS{base: osfs.NewScopedRootFS(), target: liveDir, state: state}, false)
	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	runRestoreExpectingSimulatedCrash(t, ctx, vCrash, restReq, "post-commit-cleanup")

	// 提交点后清理前崩溃：新库应立即可用且解密备份密文，旧 items/ 被标记为 stale 并由 Prune 清理。
	vAfter := newTestOfflineVault(t, liveDirStr, false)
	ins, err := vAfter.Inspect(ctx)
	if err != nil || ins.ItemCount() != 1 || ins.CorruptItems() != 0 || ins.StaleReencryptDirs() != 1 {
		t.Fatalf("提交后崩溃 Inspect 异常: rep=%+v err=%v", ins, err)
	}
	mustUnlockVault(t, vAfter, bakPass)
	assertSecretEquals(t, vAfter, ref, "bak-new")

	pruneReq, _ := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: false})
	pruneRep, err := vAfter.Prune(ctx, pruneReq)
	if err != nil || pruneRep.RemovedReencryptDirs() != 1 {
		t.Fatalf("Prune 应清理旧 items/: rep=%+v err=%v", pruneRep, err)
	}
	assertPathNotExist(t, filepath.Join(liveDirStr, "items"))
	assertSecretEquals(t, vAfter, ref, "bak-new")
}

func testRestorePostCommitReadbackError(t *testing.T) {
	ctx := context.Background()
	const livePass, bakPass = "readback-live!", "readback-bak!"
	ref := tck.MustRef(t, "offline", "k-readback")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	liveDir, _ := pathalg.ParseLocalDir(liveDirStr)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	vLive := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vLive, livePass)
	putSecret(t, vLive, ref, "live-before")

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref, "bak-committed")

	wantErr := errors.New("injected readback EIO after commit")
	state := &restoreFaultState{kind: restoreFaultErrOnPostCommitReadback, injectErr: wantErr}
	vFault := newVaultWithFS(t, liveDirStr, &faultScopedFS{base: osfs.NewScopedRootFS(), target: liveDir, state: state}, false)
	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	if _, err := vFault.Restore(ctx, restReq); !errors.Is(err, wantErr) {
		t.Fatalf("Restore = %v, 期望 %v", err, wantErr)
	}
	// vault.meta.json 已提交，不得误删新激活目录，重新打开后必须可用备份口令解密。
	vAfter := newTestOfflineVault(t, liveDirStr, false)
	mustUnlockVault(t, vAfter, bakPass)
	assertSecretEquals(t, vAfter, ref, "bak-committed")
}

func testRestoreSameGenNonZeroCrashAndCommit(t *testing.T) {
	ctx := context.Background()
	const livePass, bakPass = "gen1-live-pass!", "gen1-bak-pass!"
	ref := tck.MustRef(t, "offline", "k-gen1")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	liveDir, _ := pathalg.ParseLocalDir(liveDirStr)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	reencReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})

	vLive := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vLive, livePass)
	putSecret(t, vLive, ref, "live-gen1-secret")
	_ = mustReencryptWithPass(t, ctx, vLive, reencReq, livePass)

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref, "bak-gen1-secret")
	_ = mustReencryptWithPass(t, ctx, vBak, reencReq, bakPass)

	state := &restoreFaultState{kind: restoreFaultCrashBeforeMetaReplace, crashStage: "pre-commit-gen1"}
	vCrash := newVaultWithFS(t, liveDirStr, &faultScopedFS{base: osfs.NewScopedRootFS(), target: liveDir, state: state}, false)
	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	runRestoreExpectingSimulatedCrash(t, ctx, vCrash, restReq, "pre-commit-gen1")

	vCheck := newTestOfflineVault(t, liveDirStr, false)
	mustUnlockVault(t, vCheck, livePass)
	assertSecretEquals(t, vCheck, ref, "live-gen1-secret")

	restRep, err := vCheck.Restore(ctx, restReq)
	if err != nil || restRep.Generation() != 1 || restRep.RestoredItems() != 1 {
		t.Fatalf("gen1 Restore 失败: rep=%+v err=%v", restRep, err)
	}
	mustUnlockVault(t, vCheck, bakPass)
	assertSecretEquals(t, vCheck, ref, "bak-gen1-secret")
	reRep := mustReencryptWithPass(t, ctx, vCheck, reencReq, bakPass)
	if reRep.PreviousGeneration() != 1 || reRep.NewGeneration() != 2 {
		t.Fatalf("恢复后 Reencrypt 代际异常: %+v", reRep)
	}
	metaMap := readMetaMap(t, liveDirStr)
	if _, hasItemsDir := metaMap["items_dir"]; hasItemsDir {
		t.Fatalf("Reencrypt 后应回归规范目录并省略 items_dir: %+v", metaMap)
	}
	assertSecretEquals(t, vCheck, ref, "bak-gen1-secret")
}

func TestOfflineVault_PostRestoreFullLifecycleAndSameDEKPeerFencing(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	const livePass, bakPass, rewrappedPass = "cycle-live-pass!", "cycle-bak-pass!", "cycle-rewrapped-pass!"
	refA := tck.MustRef(t, "offline", "alpha")
	refB := tck.MustRef(t, "offline", "beta")
	refC := tck.MustRef(t, "offline", "gamma")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	vLive := newTestOfflineVault(t, liveDirStr, false)
	mustInitVault(t, vLive, livePass)
	putSecret(t, vLive, refA, "live-alpha")

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, refA, "bak-alpha")
	putSecret(t, vBak, refB, "bak-beta")

	// 1. 同代际恢复 -> 使用非冲突槽目录 items-gen-0-<16hex>，并移除旧 items/。
	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	if _, err := vLive.Restore(ctx, restReq); err != nil {
		t.Fatalf("Restore #1: %v", err)
	}
	metaAfterRestore := readMetaMap(t, liveDirStr)
	slotDir, ok := metaAfterRestore["items_dir"].(string)
	if !ok || !strings.HasPrefix(slotDir, "items-gen-0-") || len(slotDir) != len("items-gen-0-")+16 {
		t.Fatalf("同代际恢复后 items_dir 格式异常: %q", slotDir)
	}
	assertPathNotExist(t, filepath.Join(liveDirStr, "items"))

	// 2. 恢复后 Put / Get / Delete / Rewrap / Prune 全链路验证。
	mustUnlockVault(t, vLive, bakPass)
	assertSecretEquals(t, vLive, refA, "bak-alpha")
	assertSecretEquals(t, vLive, refB, "bak-beta")
	putSecret(t, vLive, refC, "post-restore-gamma")
	assertSecretEquals(t, vLive, refC, "post-restore-gamma")
	if err := vLive.Delete(ctx, refB); err != nil {
		t.Fatalf("Delete(refB): %v", err)
	}
	assertPostRestoreRewrapAndPrune(t, ctx, liveDirStr, vLive, slotDir, bakPass, rewrappedPass, refA, refC)

	// 3. Backup -> Restore -> Backup -> Restore 往返：新克隆自动规范回 items/ 且省略 items_dir。
	backup2Str := filepath.Join(t.TempDir(), "backup-2")
	backup2Dir, _ := pathalg.ParseLocalDir(backup2Str)
	cloneReq, _ := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: backup2Dir, Overwrite: false})
	cloneRep, err := vLive.Clone(ctx, cloneReq)
	if err != nil || cloneRep.CopiedItems() != 2 || cloneRep.Generation() != 0 {
		t.Fatalf("Clone #2 异常: rep=%+v err=%v", cloneRep, err)
	}
	if _, err := os.Stat(filepath.Join(backup2Str, "items")); err != nil {
		t.Fatalf("新备份应使用规范 items/ 目录: %v", err)
	}
	if _, hasItemsDir := readMetaMap(t, backup2Str)["items_dir"]; hasItemsDir {
		t.Fatal("新备份 vault.meta.json 不应包含 items_dir")
	}

	// 同 DEK 同代际从自身备份恢复时，已打开的 peer 必须因 items_dir 切换而被围栏拦截返回 ErrVaultLocked。
	vPeer := newTestOfflineVault(t, liveDirStr, false)
	mustUnlockVault(t, vPeer, rewrappedPass)
	if err := vLive.Delete(ctx, refA); err != nil {
		t.Fatalf("Delete(refA) before restore #2: %v", err)
	}
	restReq2, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: backup2Dir, Force: true})
	if _, err := vLive.Restore(ctx, restReq2); err != nil {
		t.Fatalf("Restore #2: %v", err)
	}
	if err := vPeer.WithSecret(ctx, refC, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("同 DEK 恢复切换目录后旧 peer WithSecret = %v, 期望 ErrVaultLocked", err)
	}
	mustUnlockVault(t, vPeer, rewrappedPass)
	assertSecretEquals(t, vPeer, refA, "bak-alpha")
	assertSecretEquals(t, vPeer, refC, "post-restore-gamma")
	assertPathNotExist(t, filepath.Join(liveDirStr, slotDir))
}

func assertPostRestoreRewrapAndPrune(
	t *testing.T,
	ctx context.Context,
	liveDirStr string,
	vLive *offline.Vault,
	slotDir, bakPass, rewrappedPass string,
	refA, refC secret.Ref,
) {
	t.Helper()
	rewrapReq, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{TargetUnlockMode: ports.VaultUnlockModePassphrase})
	if err := secret.WithBytes([]byte(bakPass), func(cur *secret.SecretBox) error {
		return secret.WithBytes([]byte(rewrappedPass), func(next *secret.SecretBox) error {
			_, rErr := vLive.Rewrap(ctx, rewrapReq, cur, next)
			return rErr
		})
	}); err != nil {
		t.Fatalf("Rewrap after restore: %v", err)
	}
	if got := readMetaMap(t, liveDirStr)["items_dir"]; got != slotDir {
		t.Fatalf("Rewrap 必须保留 items_dir=%q，实际=%v", slotDir, got)
	}
	if err := vLive.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	mustUnlockVault(t, vLive, rewrappedPass)
	assertSecretEquals(t, vLive, refA, "bak-alpha")
	assertSecretEquals(t, vLive, refC, "post-restore-gamma")

	// 植入旧 items/ 与残留 .restore-stage-*，验证 Prune 精确清理且绝不误删活跃槽目录。
	for _, stale := range []string{"items", ".restore-stage-0123456789abcdef"} {
		stalePath := filepath.Join(liveDirStr, stale)
		if err := os.MkdirAll(stalePath, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", stale, err)
		}
		if err := os.WriteFile(filepath.Join(stalePath, "leftover.enc"), []byte("junk"), 0o600); err != nil {
			t.Fatalf("write %s/leftover.enc: %v", stale, err)
		}
	}
	pruneReq, _ := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: false})
	pruneRep, err := vLive.Prune(ctx, pruneReq)
	if err != nil || pruneRep.RemovedReencryptDirs() != 2 {
		t.Fatalf("Prune 应清理 2 个陈旧目录: rep=%+v err=%v", pruneRep, err)
	}
	if _, err := os.Stat(filepath.Join(liveDirStr, slotDir)); err != nil {
		t.Fatalf("Prune 绝不可删除活跃槽目录 %s: %v", slotDir, err)
	}
	assertSecretEquals(t, vLive, refA, "bak-alpha")
	assertSecretEquals(t, vLive, refC, "post-restore-gamma")
}

func TestOfflineVault_RestoreWithAgentSessionCacheAndCustomItemsDir(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := newFakeClock(time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC))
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

	const livePass, bakPass = "agent-live-pass!", "agent-bak-pass!"
	ref := tck.MustRef(t, "offline", "agent-k")
	refNew := tck.MustRef(t, "offline", "agent-k2")
	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	bakDir, _ := pathalg.ParseLocalDir(bakDirStr)

	vLive := newAgentVault(t, liveDirStr, clk, ttl, cli)
	mustInitVault(t, vLive, livePass)
	putSecret(t, vLive, ref, "live-agent-v0")

	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vBak, bakPass)
	putSecret(t, vBak, ref, "bak-agent-v0")

	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	if _, err := vLive.Restore(ctx, restReq); err != nil {
		t.Fatalf("Restore: %v", err)
	}
	if srv.EntryCount() != 0 {
		t.Fatalf("Restore 后必须驱逐代理缓存，实际=%d", srv.EntryCount())
	}

	// 以备份口令解锁并缓存 DEK 到代理后，冷启动实例通过代理自动解锁必须命中 items_dir。
	vUnlock := newAgentVault(t, liveDirStr, clk, ttl, cli)
	mustUnlockVault(t, vUnlock, bakPass)
	_ = vUnlock.Close()

	vCold := newAgentVault(t, liveDirStr, clk, ttl, cli)
	assertVaultState(t, ctx, vCold, ports.VaultStateUnlocked, "cold-post-restore")
	assertSecretEquals(t, vCold, ref, "bak-agent-v0")
	putSecret(t, vCold, refNew, "via-agent-in-slot-dir")
	assertSecretEquals(t, vCold, refNew, "via-agent-in-slot-dir")
}

func TestOfflineVault_InvalidItemsDirMetaRejectedFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	const pass = "meta-items-dir-check!"

	cases := []struct {
		name     string
		itemsDir string
	}{
		{name: "traversal", itemsDir: "../escape"},
		{name: "canonical_items", itemsDir: "items"},
		{name: "missing_hex", itemsDir: "items-gen-0"},
		{name: "gen_mismatch", itemsDir: "items-gen-1-0123456789abcdef"},
		{name: "uppercase_hex", itemsDir: "items-gen-0-0123456789ABCDEF"},
		{name: "short_hex", itemsDir: "items-gen-0-0123456789abcde"},
		{name: "long_hex", itemsDir: "items-gen-0-0123456789abcdef0"},
		{name: "slash_subpath", itemsDir: "items-gen-0-0123456789abcdef/sub"},
		{name: "non_hex_char", itemsDir: "items-gen-0-0123456789abcdeg"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := newFreshVaultDir(t)
			v := newTestOfflineVault(t, dir, false)
			mustInitVault(t, v, pass)

			metaMap := readMetaMap(t, dir)
			metaMap["items_dir"] = tc.itemsDir
			raw, err := jsonv2.Marshal(metaMap)
			if err != nil {
				t.Fatalf("marshal tampered meta: %v", err)
			}
			if err := os.WriteFile(filepath.Join(dir, "vault.meta.json"), raw, 0o600); err != nil {
				t.Fatalf("write tampered meta: %v", err)
			}

			vBad := newTestOfflineVault(t, dir, false)
			if _, err := vBad.Inspect(ctx); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("items_dir=%q Inspect = %v, 期望 ErrCorruptData", tc.itemsDir, err)
			}
			if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
				return vBad.Unlock(ctx, p)
			}); !errors.Is(err, ports.ErrCorruptData) {
				t.Fatalf("items_dir=%q Unlock = %v, 期望 ErrCorruptData", tc.itemsDir, err)
			}
		})
	}
}
