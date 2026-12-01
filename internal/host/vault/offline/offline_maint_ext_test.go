package offline_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/host/vault/offline"
)

func mustUnlockVault(t *testing.T, v *offline.Vault, master string) {
	t.Helper()
	err := secret.WithBytes([]byte(master), func(pass *secret.SecretBox) error {
		return v.Unlock(context.Background(), pass)
	})
	if err != nil {
		t.Fatalf("Unlock 失败: %v", err)
	}
}

func mustReencryptWithPass(t *testing.T, ctx context.Context, v *offline.Vault, req ports.VaultReencryptRequest, pass string) ports.VaultReencryptReport {
	t.Helper()
	var rep ports.VaultReencryptReport
	if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
		var rErr error
		rep, rErr = v.Reencrypt(ctx, req, p)
		return rErr
	}); err != nil {
		t.Fatalf("Reencrypt 失败: %v", err)
	}
	return rep
}

func TestOfflineVault_TCKMaintenanceSuite(t *testing.T) {
	tck.RunVaultMaintenanceSuite(t, tck.VaultMaintenanceFixture{
		NewVault: func(t *testing.T) (ports.SecretVault, ports.VaultControlPort, ports.VaultMaintenancePort, string, pathalg.LocalDir) {
			t.Helper()
			dir := newFreshVaultDir(t)
			v := newTestOfflineVault(t, dir, false)
			const pass = "tck-maint-initial-passphrase!"
			mustInitVault(t, v, pass)
			backupDir, err := pathalg.ParseLocalDir(filepath.Join(t.TempDir(), "backup"))
			if err != nil {
				t.Fatalf("ParseLocalDir(backup): %v", err)
			}
			return v, v, v, pass, backupDir
		},
	})
}

func TestOfflineVault_Generation0UpgradeAndExternalRotationStaleness(t *testing.T) {
	ctx := context.Background()
	dir := newFreshVaultDir(t)
	v1, v2 := newTestOfflineVault(t, dir, false), newTestOfflineVault(t, dir, false)
	const pass = "gen0-master-passphrase!"
	mustInitVault(t, v1, pass)
	mustUnlockVault(t, v2, pass)

	ref := tck.MustRef(t, "offline", "legacy-gen0-secret")
	putSecret(t, v1, ref, "secret-value-gen0")
	assertGen0InspectAndGuards(t, ctx, dir, v1, v2, pass)

	liveReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{ExpectedGeneration: algebraic.Some(uint64(0))})
	rep1 := mustReencryptWithPass(t, ctx, v2, liveReq, pass)
	if rep1.PreviousGeneration() != 0 || rep1.NewGeneration() != 1 || rep1.ReencryptedItems() != 1 || rep1.DEKKeyID() == "" {
		t.Fatalf("Reencrypt 报告异常: prev=%d next=%d items=%d dekID=%q", rep1.PreviousGeneration(), rep1.NewGeneration(), rep1.ReencryptedItems(), rep1.DEKKeyID())
	}
	if _, err := os.Stat(filepath.Join(dir, "items-gen-1")); err != nil {
		t.Fatalf("gen1 应落位 items-gen-1/: %v", err)
	}
	if err := v1.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("外部轮换后旧实例 WithSecret = %v, 期望 ErrVaultLocked", err)
	}
	mustUnlockVault(t, v1, pass)
	assertSecretEquals(t, v1, ref, "secret-value-gen0")
}

func assertGen0InspectAndGuards(t *testing.T, ctx context.Context, dir string, v1, v2 *offline.Vault, pass string) {
	t.Helper()
	rep0, err := v1.Inspect(ctx)
	if err != nil {
		t.Fatalf("Inspect(gen0): %v", err)
	}
	if rep0.Generation() != 0 || rep0.ItemCount() != 1 || rep0.CorruptItems() != 0 {
		t.Fatalf("gen0 Inspect 不符预期: gen=%d items=%d corrupt=%d", rep0.Generation(), rep0.ItemCount(), rep0.CorruptItems())
	}
	if _, err := os.Stat(filepath.Join(dir, "items")); err != nil {
		t.Fatalf("gen0 应使用平铺 items/ 目录: %v", err)
	}
	badGenReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{ExpectedGeneration: algebraic.Some(uint64(99))})
	_ = secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
		if _, rErr := v2.Reencrypt(ctx, badGenReq, p); !errors.Is(rErr, ports.ErrRevisionConflict) {
			t.Fatalf("期望 ErrRevisionConflict，实际=%v", rErr)
		}
		return nil
	})
	dryReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{DryRun: true})
	dRep := mustReencryptWithPass(t, ctx, v2, dryReq, pass)
	if !dRep.DryRun() || dRep.PreviousGeneration() != 0 || dRep.NewGeneration() != 0 || dRep.ReencryptedItems() != 1 {
		t.Fatalf("DryRun 报告异常: %+v", dRep)
	}
}

func TestOfflineVault_RewrapPassphraseKeyFileRoundTripAndSubprocessKDF(t *testing.T) {
	ctx := context.Background()
	dir := newFreshVaultDir(t)
	v := newTestOfflineVault(t, dir, true)
	const pass1, pass2 = "initial-pass-rewrap!", "second-pass-rewrap!"
	mustInitVault(t, v, pass1)
	ref := tck.MustRef(t, "offline", "rewrap-secret")
	putSecret(t, v, ref, "rewrap-payload")

	ins, err := v.Inspect(ctx)
	if err != nil || ins.KDFIsolation() != "subprocess" {
		t.Fatalf("Inspect kdf_isolation=%q err=%v", ins.KDFIsolation(), err)
	}
	keyDirRaw := t.TempDir()
	keyDir, _ := pathalg.ParseLocalDir(keyDirRaw)
	keyDest1, _ := pathalg.ParseLocalRootedDest("vault-v1.key")
	rewrapPassphraseToKeyFile(t, ctx, v, pass1, keyDirRaw, keyDir, keyDest1)

	vKF := newKeyFileVaultWithSubprocessKDF(t, dir, keyDir, keyDest1)
	if err := vKF.UnlockWithKeyFile(ctx); err != nil {
		t.Fatalf("UnlockWithKeyFile: %v", err)
	}
	rotateKeyFileAndSwitchBackToPassphrase(t, ctx, vKF, keyDir, pass2)
	if err := vKF.Lock(ctx); err != nil {
		t.Fatalf("Lock: %v", err)
	}
	mustUnlockVault(t, vKF, pass2)
	assertSecretEquals(t, vKF, ref, "rewrap-payload")
}

func rewrapPassphraseToKeyFile(t *testing.T, ctx context.Context, v *offline.Vault, pass1, keyDirRaw string, keyDir pathalg.LocalDir, keyDest1 pathalg.LocalRootedDest) {
	t.Helper()
	toKFReq, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
		TargetUnlockMode: ports.VaultUnlockModeKeyFile,
		NewKeyFileDir:    algebraic.Some(keyDir),
		NewKeyFileDest:   algebraic.Some(keyDest1),
	})
	if err := secret.WithBytes([]byte(pass1), func(cur *secret.SecretBox) error {
		rep, rErr := v.Rewrap(ctx, toKFReq, cur, nil)
		if rErr != nil {
			return rErr
		}
		if rep.PreviousUnlockMode() != ports.VaultUnlockModePassphrase || rep.UnlockMode() != ports.VaultUnlockModeKeyFile || rep.KeyFilePath() == "" {
			t.Fatalf("Rewrap(toKF) 报告异常: prev=%s next=%s keyPath=%q", rep.PreviousUnlockMode(), rep.UnlockMode(), rep.KeyFilePath())
		}
		return nil
	}); err != nil {
		t.Fatalf("Rewrap(passphrase->key_file): %v", err)
	}
	info, err := os.Stat(filepath.Join(keyDirRaw, "vault-v1.key"))
	if err != nil || info.Size() != offline.KeyFileBytes {
		t.Fatalf("新建 key_file 异常: info=%v err=%v", info, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("key_file 权限过宽: %o", info.Mode().Perm())
	}
}

func newKeyFileVaultWithSubprocessKDF(t *testing.T, dir string, keyDir pathalg.LocalDir, keyDest pathalg.LocalRootedDest) *offline.Vault {
	t.Helper()
	vDir, _ := pathalg.ParseLocalDir(dir)
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	kdfSpec, err := ports.NewProcessSpec(ports.ProcessSpecInput{
		Command: exe, Args: []string{"-test.run=^TestOfflineVaultKDFWorker$"},
		Env: map[string]string{offlineKDFWorkerEnv: "1"}, MaxOutputBytes: algebraic.Some(uint64(256)),
	})
	if err != nil {
		t.Fatalf("NewProcessSpec: %v", err)
	}
	vKF, err := offline.NewVault(offline.Spec{
		ScopedFS: osfs.NewScopedRootFS(), RootDir: vDir, Entropy: sys.NewCryptoEntropy(),
		UnlockMode: offline.UnlockModeKeyFile, KeyFile: offline.KeyFileSpec{RootDir: keyDir, FileName: keyDest},
		KDFProcess: sys.NewSystemProcess(), KDFSpec: kdfSpec,
	})
	if err != nil {
		t.Fatalf("NewVault(key_file+KDFProcess): %v", err)
	}
	return vKF
}

func rotateKeyFileAndSwitchBackToPassphrase(t *testing.T, ctx context.Context, vKF *offline.Vault, keyDir pathalg.LocalDir, pass2 string) {
	t.Helper()
	keyDest2, _ := pathalg.ParseLocalRootedDest("vault-v2.key")
	rotKFReq, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
		TargetUnlockMode: ports.VaultUnlockModeKeyFile,
		NewKeyFileDir:    algebraic.Some(keyDir),
		NewKeyFileDest:   algebraic.Some(keyDest2),
	})
	rotRep, err := vKF.Rewrap(ctx, rotKFReq, nil, nil)
	if err != nil || !strings.HasSuffix(rotRep.KeyFilePath(), "vault-v2.key") {
		t.Fatalf("Rewrap(key_file->key_file): path=%q err=%v", rotRep.KeyFilePath(), err)
	}
	lowKDF, _ := ports.NewVaultKDFParams(ports.VaultKDFParamsSpec{Time: 1, MemoryKiB: 1024, Threads: 1})
	toPassReq, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
		TargetUnlockMode: ports.VaultUnlockModePassphrase, KDFParams: algebraic.Some(lowKDF),
	})
	if err := secret.WithBytes([]byte(pass2), func(np *secret.SecretBox) error {
		rep, rErr := vKF.Rewrap(ctx, toPassReq, nil, np)
		if rErr != nil {
			return rErr
		}
		if rep.PreviousUnlockMode() != ports.VaultUnlockModeKeyFile || rep.UnlockMode() != ports.VaultUnlockModePassphrase || rep.KeyFilePath() != "" {
			t.Fatalf("Rewrap(toPass) 报告异常: %+v", rep)
		}
		return nil
	}); err != nil {
		t.Fatalf("Rewrap(key_file->passphrase): %v", err)
	}
}

func TestOfflineVault_PrunePreservesLocksAndCleansStaleArtifacts(t *testing.T) {
	ctx := context.Background()
	dir := newFreshVaultDir(t)
	v := newTestOfflineVault(t, dir, false)
	mustInitVault(t, v, "prune-master-pass!")
	ref := tck.MustRef(t, "offline", "prune-secret")
	putSecret(t, v, ref, "keep-me")

	orphanRoot, staleDir := seedPruneOrphans(t, dir)
	ins, err := v.Inspect(ctx)
	if err != nil || ins.OrphanTempFiles() != 2 || ins.StaleReencryptDirs() != 1 {
		t.Fatalf("Inspect 应识别 2 孤儿与 1 残余目录: orphan=%d stale=%d err=%v", ins.OrphanTempFiles(), ins.StaleReencryptDirs(), err)
	}

	dryReq, _ := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: true})
	dryRep, err := v.Prune(ctx, dryReq)
	if err != nil || dryRep.RemovedTempFiles() != 2 || dryRep.RemovedReencryptDirs() != 1 || dryRep.SkippedActiveLocks() < 1 {
		t.Fatalf("Prune(dry) 异常: rep=%+v err=%v", dryRep, err)
	}
	if _, err := os.Stat(staleDir); err != nil {
		t.Fatalf("DryRun 不得删除残余目录: %v", err)
	}

	realReq, _ := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: false})
	realRep, err := v.Prune(ctx, realReq)
	if err != nil || realRep.RemovedTempFiles() != 2 || realRep.RemovedReencryptDirs() != 1 || realRep.SkippedActiveLocks() < 1 || realRep.ReclaimedBytes() == 0 {
		t.Fatalf("Prune(real) 异常: rep=%+v err=%v", realRep, err)
	}
	assertPathNotExist(t, orphanRoot)
	assertPathNotExist(t, staleDir)
	if _, err := os.Stat(filepath.Join(dir, "vault.meta.json.lock")); err != nil {
		t.Fatalf("活跃旁路锁 vault.meta.json.lock 绝不可被 Prune 删除: %v", err)
	}
	assertSecretEquals(t, v, ref, "keep-me")
}

func seedPruneOrphans(t *testing.T, dir string) (string, string) {
	t.Helper()
	orphanRoot := filepath.Join(dir, ".xops-tmp-deadbeef")
	orphanItem := filepath.Join(dir, "items", "orphan.tmp")
	staleDir := filepath.Join(dir, ".reencrypt-12345678")
	for _, f := range [][2]string{{orphanRoot, "orphan-root"}, {orphanItem, "orphan-item"}} {
		if err := os.WriteFile(f[0], []byte(f[1]), 0o600); err != nil {
			t.Fatalf("write %s: %v", f[0], err)
		}
	}
	if err := os.MkdirAll(staleDir, 0o700); err != nil {
		t.Fatalf("mkdir staleDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleDir, "partial.enc"), []byte("partial"), 0o600); err != nil {
		t.Fatalf("write partial: %v", err)
	}
	return orphanRoot, staleDir
}

func assertPathNotExist(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s 应已删除: %v", p, err)
	}
}

func TestOfflineVault_CloneNoLocksAndRestoreRejectsCorruptSource(t *testing.T) {
	ctx := context.Background()
	dir := newFreshVaultDir(t)
	v := newTestOfflineVault(t, dir, false)
	mustInitVault(t, v, "clone-restore-pass!")
	ref := tck.MustRef(t, "offline", "item-a")
	putSecret(t, v, ref, "alpha")

	backupRaw := filepath.Join(t.TempDir(), "snap")
	backupDir, _ := pathalg.ParseLocalDir(backupRaw)
	cloneReq, _ := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: backupDir, Overwrite: false})
	if _, err := v.Clone(ctx, cloneReq); err != nil {
		t.Fatalf("Clone: %v", err)
	}
	if _, err := v.Clone(ctx, cloneReq); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("Clone(Overwrite=false) 期望 ErrAlreadyExists，实际=%v", err)
	}
	corruptClonedItemsAndCheckNoLocks(t, filepath.Join(backupRaw, "items"))

	restoreReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: backupDir, Force: true})
	if _, err := v.Restore(ctx, restoreReq); !errors.Is(err, ports.ErrCorruptData) {
		t.Fatalf("损坏备份 Restore = %v, 期望 ErrCorruptData", err)
	}
	assertSecretEquals(t, v, ref, "alpha")
}

func corruptClonedItemsAndCheckNoLocks(t *testing.T, itemsDir string) {
	t.Helper()
	entries, err := os.ReadDir(itemsDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", itemsDir, err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".lock") {
			t.Fatalf("Clone 严禁拷贝 .lock 文件: %s", e.Name())
		}
		if strings.HasSuffix(e.Name(), ".enc") {
			if err := os.WriteFile(filepath.Join(itemsDir, e.Name()), []byte("{corrupt"), 0o600); err != nil {
				t.Fatalf("corrupt backup item: %v", err)
			}
		}
	}
}

func TestOfflineVault_ConcurrentReadWriteAndMaintenanceRace(t *testing.T) {
	ctx := context.Background()
	dir := newFreshVaultDir(t)
	v := newTestOfflineVault(t, dir, false)
	const pass = "concurrent-maint-pass!"
	mustInitVault(t, v, pass)

	ref := tck.MustRef(t, "offline", "shared-ref")
	churnRef := tck.MustRef(t, "offline", "churn-ref")
	putSecret(t, v, ref, "v0")

	cloneDir, err := pathalg.ParseLocalDir(newFreshVaultDir(t))
	if err != nil {
		t.Fatalf("ParseLocalDir(cloneDir): %v", err)
	}
	reencReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
	pruneReq, _ := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: true})
	cloneReq, _ := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: cloneDir, Overwrite: true})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(c context.Context) error { return concurrentReadLoop(c, v, ref) }); err != nil {
			return err
		}
		if err := n.Go(func(c context.Context) error { return concurrentWriteDeleteLoop(c, v, churnRef) }); err != nil {
			return err
		}
		if err := n.Go(func(c context.Context) error { return concurrentInspectPruneCloneLoop(c, v, pruneReq, cloneReq) }); err != nil {
			return err
		}
		return n.Go(func(c context.Context) error { return concurrentReencryptLoop(c, v, reencReq, pass) })
	})
	if err != nil {
		t.Fatalf("并发读写与维护测试失败: %v", err)
	}
	assertSecretEquals(t, v, ref, "v0")
}

func concurrentReadLoop(ctx context.Context, v *offline.Vault, ref secret.Ref) error {
	for range 12 {
		err := v.WithSecret(ctx, ref, func(box *secret.SecretBox) error {
			if !box.IsValid() {
				return errors.New("invalid box")
			}
			return nil
		})
		if err != nil && !errors.Is(err, ports.ErrVaultLocked) {
			return err
		}
	}
	return nil
}

func concurrentWriteDeleteLoop(ctx context.Context, v *offline.Vault, ref secret.Ref) error {
	for range 10 {
		err := secret.WithBytes([]byte("churn-val"), func(box *secret.SecretBox) error {
			return v.PutAndVerify(ctx, ref, box)
		})
		if err != nil && !errors.Is(err, ports.ErrVaultLocked) {
			return err
		}
		if dErr := v.Delete(ctx, ref); dErr != nil && !errors.Is(dErr, ports.ErrVaultLocked) && !errors.Is(dErr, ports.ErrSecretNotFound) {
			return dErr
		}
	}
	return nil
}

func concurrentInspectPruneCloneLoop(ctx context.Context, v *offline.Vault, pruneReq ports.VaultPruneRequest, cloneReq ports.VaultCloneRequest) error {
	for range 6 {
		rep, err := v.Inspect(ctx)
		if err != nil {
			return err
		}
		if rep.CorruptItems() != 0 {
			return errors.New("inspect reported corrupt item during concurrent delete")
		}
		if _, err := v.Prune(ctx, pruneReq); err != nil {
			return err
		}
		if _, err := v.Clone(ctx, cloneReq); err != nil {
			return err
		}
	}
	return nil
}

func concurrentReencryptLoop(ctx context.Context, v *offline.Vault, reencReq ports.VaultReencryptRequest, pass string) error {
	for range 3 {
		if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
			_, e := v.Reencrypt(ctx, reencReq, p)
			return e
		}); err != nil {
			return err
		}
	}
	return nil
}

// TestOfflineVault_P3Fix_PreCommitRecoveryRestoreDEKKeyIDAndRewrapExists 验证 P3-sec/spec 修复：
//  1. Reencrypt 遇到中断遗留的残余 items-gen-1/ 目录时自动覆盖恢复；
//  2. 同代际（gen 0 -> gen 0）Restore 换 DEK 后，peer 解锁实例经 dekKeyID 失配检测到 ErrVaultLocked；
//  3. Restore 写 vault.meta.json 失败时自动回滚目录切换、保留旧库可读，且内存实例仍强制进入 Locked 态；
//  4. Rewrap 目标密钥文件已存在时拒绝覆盖并返回 ports.ErrAlreadyExists。
func TestOfflineVault_P3Fix_PreCommitRecoveryRestoreDEKKeyIDAndRewrapExists(t *testing.T) {
	assertReencryptRecoversLeftoverNextGenDir(t)
	assertRestoreSameGenInvalidatesPeerAndRewrapRejectsExisting(t)
	assertRestoreMetaWriteFailureRollsBackAndLocks(t)
}

func assertReencryptRecoversLeftoverNextGenDir(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	const pass = "p3-fix-vault-pass!"
	dir := newFreshVaultDir(t)
	v := newTestOfflineVault(t, dir, false)
	mustInitVault(t, v, pass)
	ref := tck.MustRef(t, "offline", "k1")
	putSecret(t, v, ref, "val-k1")
	if err := os.MkdirAll(filepath.Join(dir, "items-gen-1"), 0o700); err != nil {
		t.Fatalf("seed leftover items-gen-1: %v", err)
	}
	reencReq, _ := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
	if err := secret.WithBytes([]byte(pass), func(p *secret.SecretBox) error {
		rep, rErr := v.Reencrypt(ctx, reencReq, p)
		if rErr != nil {
			return rErr
		}
		if rep.NewGeneration() != 1 {
			return errors.New("expected generation 1")
		}
		return nil
	}); err != nil {
		t.Fatalf("遗留 items-gen-1 下 Reencrypt 失败: %v", err)
	}
	assertSecretEquals(t, v, ref, "val-k1")
}

func assertRestoreSameGenInvalidatesPeerAndRewrapRejectsExisting(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	const pass = "p3-fix-vault-pass!"
	ref := tck.MustRef(t, "offline", "k1")

	liveDir := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	bakDir, err := pathalg.ParseLocalDir(bakDirStr)
	if err != nil {
		t.Fatalf("ParseLocalDir(bakDir): %v", err)
	}
	vLive := newTestOfflineVault(t, liveDir, false)
	vPeer := newTestOfflineVault(t, liveDir, false)
	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vLive, pass)
	putSecret(t, vLive, ref, "live-v0")
	mustUnlockVault(t, vPeer, pass)
	mustInitVault(t, vBak, "backup-pass-0!")
	putSecret(t, vBak, ref, "bak-v0")

	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	if _, err := vLive.Restore(ctx, restReq); err != nil {
		t.Fatalf("same-gen Restore 失败: %v", err)
	}
	if st, err := vLive.Status(ctx); err != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("Restore 后必须进入 Locked 态: st=%+v err=%v", st, err)
	}
	if err := vPeer.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("同代际 Restore 换 DEK 后 peer 必须返回 ErrVaultLocked，实际=%v", err)
	}
	mustUnlockVault(t, vLive, "backup-pass-0!")
	assertSecretEquals(t, vLive, ref, "bak-v0")

	kfDirStr := newFreshVaultDir(t)
	if err := os.MkdirAll(kfDirStr, 0o700); err != nil {
		t.Fatalf("mkdir kfDir: %v", err)
	}
	kfDir, err := pathalg.ParseLocalDir(kfDirStr)
	if err != nil {
		t.Fatalf("ParseLocalDir(kfDir): %v", err)
	}
	kfDest, _ := pathalg.ParseLocalRootedDest("existing.key")
	origKey := bytes.Repeat([]byte{0xAB}, offline.KeyFileBytes)
	if err := os.WriteFile(filepath.Join(kfDirStr, "existing.key"), origKey, 0o600); err != nil {
		t.Fatalf("seed existing keyfile: %v", err)
	}
	rewrapReq, _ := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
		TargetUnlockMode: ports.VaultUnlockModeKeyFile,
		NewKeyFileDir:    algebraic.Some(kfDir),
		NewKeyFileDest:   algebraic.Some(kfDest),
	})
	err = secret.WithBytes([]byte("backup-pass-0!"), func(p *secret.SecretBox) error {
		_, rErr := vLive.Rewrap(ctx, rewrapReq, p, nil)
		return rErr
	})
	if !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("Rewrap 指向已存在密钥文件必须返回 ErrAlreadyExists，实际=%v", err)
	}
	gotKey, _ := os.ReadFile(filepath.Join(kfDirStr, "existing.key"))
	if !bytes.Equal(gotKey, origKey) {
		t.Fatal("Rewrap 失败不得破坏已有密钥文件内容")
	}
}

func assertRestoreMetaWriteFailureRollsBackAndLocks(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	const pass = "rollback-live-pass!"
	ref := tck.MustRef(t, "offline", "k1")

	liveDirStr := newFreshVaultDir(t)
	bakDirStr := newFreshVaultDir(t)
	bakDir, err := pathalg.ParseLocalDir(bakDirStr)
	if err != nil {
		t.Fatalf("ParseLocalDir(bakDir): %v", err)
	}
	vLive := newTestOfflineVault(t, liveDirStr, false)
	vBak := newTestOfflineVault(t, bakDirStr, false)
	mustInitVault(t, vLive, pass)
	putSecret(t, vLive, ref, "live-intact")
	mustInitVault(t, vBak, "backup-fail-pass!")
	putSecret(t, vBak, ref, "bak-val")

	// 以非空目录占位 vault.meta.json，迫使真实 osfs 在目录切换后写 vault.meta.json 失败，验证目录自动回滚与 fail-closed 锁定。
	metaPath := filepath.Join(liveDirStr, "vault.meta.json")
	origMeta, err := os.ReadFile(metaPath)
	if err != nil {
		t.Fatalf("read orig vault.meta.json: %v", err)
	}
	if err := os.Remove(metaPath); err != nil {
		t.Fatalf("remove orig vault.meta.json: %v", err)
	}
	if err := os.MkdirAll(metaPath, 0o700); err != nil {
		t.Fatalf("mkdir blocker vault.meta.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(metaPath, "blocker"), []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker file: %v", err)
	}

	restReq, _ := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: bakDir, Force: true})
	if _, rErr := vLive.Restore(ctx, restReq); rErr == nil {
		t.Fatal("vault.meta.json 写失败时 Restore 必须返回错误")
	}
	entries, err := os.ReadDir(liveDirStr)
	if err != nil {
		t.Fatalf("ReadDir(liveDir): %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".restore-") {
			t.Fatalf("Restore 回滚后不得残留暂存目录: %q", e.Name())
		}
	}
	if err := os.RemoveAll(metaPath); err != nil {
		t.Fatalf("remove blocker dir: %v", err)
	}
	if err := os.WriteFile(metaPath, origMeta, 0o600); err != nil {
		t.Fatalf("restore orig vault.meta.json: %v", err)
	}
	if st, sErr := vLive.Status(ctx); sErr != nil || st.State() != ports.VaultStateLocked {
		t.Fatalf("Restore 写失败后内存实例必须保持 fail-closed Locked 态: st=%+v err=%v", st, sErr)
	}
	if err := vLive.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("Restore 写失败后必须拒绝读取旧 DEK 并返回 ErrVaultLocked，实际=%v", err)
	}
	mustUnlockVault(t, vLive, pass)
	assertSecretEquals(t, vLive, ref, "live-intact")
}
