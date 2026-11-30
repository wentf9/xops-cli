package tck

import (
	"context"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// VaultMaintenanceFixture 描述 VaultMaintenancePort 离线凭据库全生命周期维护契约测试夹具（ADR-020）。
type VaultMaintenanceFixture struct {
	// NewVault 返回已初始化且已解锁的被测凭据库三接口视图、当前主口令（passphrase 模式）及用于 Clone/Restore 的目标目录。
	NewVault func(t *testing.T) (
		vault ports.SecretVault,
		ctrl ports.VaultControlPort,
		maint ports.VaultMaintenancePort,
		passphrase string,
		backupDir pathalg.LocalDir,
	)
}

// RunVaultMaintenanceSuite 验证 VaultMaintenancePort 的 6 项运维（Inspect/Rewrap/Reencrypt/Clone/Restore/Prune）
// 参数守卫、密码学闭环、代际推进、快照恢复与零明文破坏契约（0 box.Use）。
func RunVaultMaintenanceSuite(t *testing.T, fx VaultMaintenanceFixture) {
	t.Helper()
	requireTrue(t, fx.NewVault != nil, "VaultMaintenanceFixture.NewVault 不能为 nil")

	t.Run("NilContextAndZeroRequestGuards", func(t *testing.T) {
		_, _, maint, _, _ := fx.NewVault(t)
		var nilCtx context.Context
		ctx := context.Background()
		var zeroRewrap ports.VaultRewrapRequest
		var zeroReenc ports.VaultReencryptRequest
		var zeroClone ports.VaultCloneRequest
		var zeroRestore ports.VaultRestoreRequest
		var zeroPrune ports.VaultPruneRequest

		_, err := maint.Inspect(nilCtx)
		requireErrIs(t, err, ports.ErrNilContext, "Inspect(nil ctx)")
		_, err = maint.Rewrap(nilCtx, zeroRewrap, nil, nil)
		requireErrIs(t, err, ports.ErrNilContext, "Rewrap(nil ctx)")
		_, err = maint.Reencrypt(nilCtx, zeroReenc, nil)
		requireErrIs(t, err, ports.ErrNilContext, "Reencrypt(nil ctx)")
		_, err = maint.Clone(nilCtx, zeroClone)
		requireErrIs(t, err, ports.ErrNilContext, "Clone(nil ctx)")
		_, err = maint.Restore(nilCtx, zeroRestore)
		requireErrIs(t, err, ports.ErrNilContext, "Restore(nil ctx)")
		_, err = maint.Prune(nilCtx, zeroPrune)
		requireErrIs(t, err, ports.ErrNilContext, "Prune(nil ctx)")

		_, err = maint.Rewrap(ctx, zeroRewrap, nil, nil)
		requireErrIs(t, err, ports.ErrInvalidArgument, "Rewrap(zero req)")
		_, err = maint.Reencrypt(ctx, zeroReenc, nil)
		requireErrIs(t, err, ports.ErrInvalidArgument, "Reencrypt(zero req)")
		_, err = maint.Clone(ctx, zeroClone)
		requireErrIs(t, err, ports.ErrInvalidArgument, "Clone(zero req)")
		_, err = maint.Restore(ctx, zeroRestore)
		requireErrIs(t, err, ports.ErrInvalidArgument, "Restore(zero req)")
		_, err = maint.Prune(ctx, zeroPrune)
		requireErrIs(t, err, ports.ErrInvalidArgument, "Prune(zero req)")
	})

	t.Run("InspectRewrapReencryptCloneRestorePrune", func(t *testing.T) {
		ctx := context.Background()
		vault, ctrl, maint, initialPass, backupDir := fx.NewVault(t)
		ref := MustRef(t, "tck-maint", "db-password")
		requireNoErr(t, secret.WithBytes([]byte(TestSecretTokenA), func(box *secret.SecretBox) error {
			return vault.PutAndVerify(ctx, ref, box)
		}), "seed secret")

		inspectRep, err := maint.Inspect(ctx)
		requireNoErr(t, err, "Inspect")
		requireTrue(t, inspectRep.IsValid() && inspectRep.FormatVersion() > 0 && inspectRep.ItemCount() >= 1, "Inspect 须返回有效报告")

		// Rewrap：验证错口令拒载 -> 正确改密 -> 旧口令解锁失败 -> 新口令解锁成功且密文无损。
		kdf, err := ports.NewVaultKDFParams(ports.VaultKDFParamsSpec{Time: 2, MemoryKiB: 32768, Threads: 2})
		requireNoErr(t, err, "NewVaultKDFParams")
		rewrapReq, err := ports.NewVaultRewrapRequest(ports.VaultRewrapRequestSpec{
			TargetUnlockMode: ports.VaultUnlockModePassphrase,
			KDFParams:        algebraic.Some(kdf),
		})
		requireNoErr(t, err, "NewVaultRewrapRequest")
		const rotatedPass = "tck-rotated-master-passphrase!"
		requireNoErr(t, secret.WithBytes([]byte("wrong-master-pass"), func(wrong *secret.SecretBox) error {
			return secret.WithBytes([]byte(rotatedPass), func(next *secret.SecretBox) error {
				_, wErr := maint.Rewrap(ctx, rewrapReq, wrong, next)
				requireErrIs(t, wErr, ports.ErrAuthFailed, "Rewrap 错误原口令须返回 ErrAuthFailed")
				return nil
			})
		}), "Rewrap(wrong)")
		requireNoErr(t, secret.WithBytes([]byte(initialPass), func(cur *secret.SecretBox) error {
			return secret.WithBytes([]byte(rotatedPass), func(next *secret.SecretBox) error {
				rep, rErr := maint.Rewrap(ctx, rewrapReq, cur, next)
				requireNoErr(t, rErr, "Rewrap(valid)")
				requireTrue(t, rep.IsValid() && rep.UnlockMode() == ports.VaultUnlockModePassphrase, "RewrapReport 须有效")
				return nil
			})
		}), "Rewrap(valid)")

		requireNoErr(t, ctrl.Lock(ctx), "Lock after rewrap")
		requireNoErr(t, secret.WithBytes([]byte(initialPass), func(old *secret.SecretBox) error {
			requireErrIs(t, ctrl.Unlock(ctx, old), ports.ErrAuthFailed, "改密后旧口令解锁须失败")
			return nil
		}), "Unlock(old)")
		requireNoErr(t, secret.WithBytes([]byte(rotatedPass), func(next *secret.SecretBox) error {
			requireNoErr(t, ctrl.Unlock(ctx, next), "改密后新口令解锁须成功")
			return nil
		}), "Unlock(new)")
		assertVaultSecretEquals(t, ctx, vault, ref, TestSecretTokenA)

		// Reencrypt：全量轮换 DEK 并验证代际递增与条目无损。
		reencReq, err := ports.NewVaultReencryptRequest(ports.VaultReencryptRequestSpec{})
		requireNoErr(t, err, "NewVaultReencryptRequest")
		requireNoErr(t, secret.WithBytes([]byte(rotatedPass), func(pass *secret.SecretBox) error {
			rep, rErr := maint.Reencrypt(ctx, reencReq, pass)
			requireNoErr(t, rErr, "Reencrypt")
			requireTrue(t, rep.IsValid() && rep.NewGeneration() > rep.PreviousGeneration() && rep.ReencryptedItems() >= 1, "ReencryptReport 须推进代际")
			return nil
		}), "Reencrypt")
		assertVaultSecretEquals(t, ctx, vault, ref, TestSecretTokenA)

		// Clone + Delete + Restore：验证备份快照与恢复。
		cloneReq, err := ports.NewVaultCloneRequest(ports.VaultCloneRequestSpec{DestDir: backupDir, Overwrite: true})
		requireNoErr(t, err, "NewVaultCloneRequest")
		cloneRep, err := maint.Clone(ctx, cloneReq)
		requireNoErr(t, err, "Clone")
		requireTrue(t, cloneRep.IsValid() && cloneRep.CopiedItems() >= 1, "CloneReport 须有效")

		requireNoErr(t, vault.Delete(ctx, ref), "Delete before restore")
		restoreReq, err := ports.NewVaultRestoreRequest(ports.VaultRestoreRequestSpec{SourceDir: backupDir, Force: true})
		requireNoErr(t, err, "NewVaultRestoreRequest")
		restoreRep, err := maint.Restore(ctx, restoreReq)
		requireNoErr(t, err, "Restore")
		requireTrue(t, restoreRep.IsValid() && restoreRep.RestoredItems() >= 1, "RestoreReport 须有效")
		// Restore 后须处于 fail-closed 锁定态，显式以备份时口令解锁后再校验明文恢复无损。
		requireErrIs(t, vault.WithSecret(ctx, ref, func(*secret.SecretBox) error { return nil }), ports.ErrVaultLocked, "Restore 后凭据库须处于锁定状态")
		requireNoErr(t, secret.WithBytes([]byte(rotatedPass), func(next *secret.SecretBox) error {
			requireNoErr(t, ctrl.Unlock(ctx, next), "Restore 后以备份口令解锁须成功")
			return nil
		}), "Unlock after restore")
		assertVaultSecretEquals(t, ctx, vault, ref, TestSecretTokenA)

		// Prune：DryRun 与实际清理均返回有效报告且不损毁有效条目。
		dryPrune, err := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: true})
		requireNoErr(t, err, "NewVaultPruneRequest(dry)")
		dryRep, err := maint.Prune(ctx, dryPrune)
		requireNoErr(t, err, "Prune(dry)")
		requireTrue(t, dryRep.IsValid() && dryRep.DryRun(), "Prune(dry) 须有效")

		realPrune, err := ports.NewVaultPruneRequest(ports.VaultPruneRequestSpec{DryRun: false})
		requireNoErr(t, err, "NewVaultPruneRequest(real)")
		realRep, err := maint.Prune(ctx, realPrune)
		requireNoErr(t, err, "Prune(real)")
		requireTrue(t, realRep.IsValid() && !realRep.DryRun(), "Prune(real) 须有效")
		assertVaultSecretEquals(t, ctx, vault, ref, TestSecretTokenA)
	})
}

func assertVaultSecretEquals(t *testing.T, ctx context.Context, vault ports.SecretVault, ref secret.Ref, want string) {
	t.Helper()
	requireNoErr(t, secret.WithBytes([]byte(want), func(expected *secret.SecretBox) error {
		return vault.WithSecret(ctx, ref, func(got *secret.SecretBox) error {
			requireTrue(t, got.IsValid() && got.Equal(expected), "维护操作后凭据明文内容必须保持一致")
			return nil
		})
	}), "verify secret")
}
