package sim

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

var _ ports.VaultMaintenancePort = (*SimVault)(nil)

// SetMaintenanceArtifacts 注入仿真孤儿暂存文件、中断重加密残余目录与活跃锁计数（供 Prune/Inspect 测试使用）。
func (v *SimVault) SetMaintenanceArtifacts(orphanTemps, staleReencDirs, activeLocks uint64) {
	v.withLock(func() {
		v.orphanTempFiles = orphanTemps
		v.staleReencryptDirs = staleReencDirs
		v.activeLocks = activeLocks
	})
}

// Inspect 实现 ports.VaultMaintenancePort.Inspect，只读返回仿真凭据库元数据、代际与完整性计数。
func (v *SimVault) Inspect(ctx context.Context) (out ports.VaultInspectReport, err error) {
	if err = v.check(ctx, "vault.inspect"); err != nil {
		return out, err
	}
	var spec ports.VaultInspectReportSpec
	if err = withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if !v.vaultInited {
			return ports.ErrNotFound
		}
		mode := v.effectiveUnlockModeLocked()
		kdfName := "argon2id"
		if mode == ports.VaultUnlockModeKeyFile {
			kdfName = ""
		}
		spec = ports.VaultInspectReportSpec{
			FormatVersion:      1,
			UnlockMode:         mode,
			KDF:                kdfName,
			KDFParams:          v.kdfParams,
			KDFIsolation:       "in_process",
			Generation:         v.generation,
			DEKKeyID:           fmt.Sprintf("sim-dek-%d", v.generation),
			ItemCount:          uint64(len(v.entries)),
			OrphanTempFiles:    v.orphanTempFiles,
			StaleReencryptDirs: v.staleReencryptDirs,
			KnownStores:        []string{"sim-aes256gcm"},
		}
		return nil
	}); err != nil {
		return out, err
	}
	return ports.NewVaultInspectReport(spec)
}

// Rewrap 实现 ports.VaultMaintenancePort.Rewrap，支持改密、passphrase <-> key_file 互切与 KDF 参数更新。
func (v *SimVault) Rewrap(
	ctx context.Context,
	req ports.VaultRewrapRequest,
	//xops:borrowed
	currentPass *secret.SecretBox,
	//xops:borrowed
	newPass *secret.SecretBox,
) (out ports.VaultRewrapReport, err error) {
	if err = v.check(ctx, "vault.rewrap", req.IsValid()); err != nil {
		return out, err
	}
	curMode := withLockRet(&v.simBase, ports.VaultUnlockModeInvalid, v.effectiveUnlockModeLocked)
	curHash, err := hashRequiredVaultPass(curMode, currentPass)
	if err != nil {
		return out, err
	}
	nextHash, err := hashRequiredVaultPass(req.TargetUnlockMode(), newPass)
	if err != nil {
		return out, err
	}
	var spec ports.VaultRewrapReportSpec
	if err = withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if vErr := v.verifyMaintAuthLocked(curMode, curHash, false); vErr != nil {
			return vErr
		}
		v.unlockMode = algebraic.Some(req.TargetUnlockMode())
		v.masterHash = nextHash
		v.kdfParams = req.KDFParams()
		kdfName, keyPath := rewrapReportMeta(req)
		spec = ports.VaultRewrapReportSpec{
			PreviousUnlockMode: curMode,
			UnlockMode:         req.TargetUnlockMode(),
			KDF:                kdfName,
			KDFParams:          v.kdfParams,
			Generation:         v.generation,
			KeyFilePath:        keyPath,
		}
		return nil
	}); err != nil {
		return out, err
	}
	return ports.NewVaultRewrapReport(spec)
}

func (v *SimVault) verifyMaintAuthLocked(curMode ports.VaultUnlockMode, passHash [32]byte, requireUnlocked bool) error {
	if !v.vaultInited {
		return ports.ErrNotFound
	}
	if requireUnlocked && v.locked {
		return ports.ErrVaultLocked
	}
	if v.effectiveUnlockModeLocked() != curMode {
		return ports.ErrRevisionConflict
	}
	if curMode == ports.VaultUnlockModePassphrase && subtle.ConstantTimeCompare(v.masterHash[:], passHash[:]) != 1 {
		return ports.ErrAuthFailed
	}
	return nil
}

func rewrapReportMeta(req ports.VaultRewrapRequest) (kdfName, keyPath string) {
	if req.TargetUnlockMode() != ports.VaultUnlockModeKeyFile {
		return "argon2id", ""
	}
	dir, hasDir := req.NewKeyFileDir().Get()
	dest, hasDest := req.NewKeyFileDest().Get()
	if hasDir && hasDest {
		return "", dir.String() + "/" + dest.String()
	}
	return "", ""
}

// Reencrypt 实现 ports.VaultMaintenancePort.Reencrypt，在内存原子轮换 32B AES 密钥并推进代际。
func (v *SimVault) Reencrypt(
	ctx context.Context,
	req ports.VaultReencryptRequest,
	//xops:borrowed
	pass *secret.SecretBox,
) (out ports.VaultReencryptReport, err error) {
	if err = v.check(ctx, "vault.reencrypt", req.IsValid()); err != nil {
		return out, err
	}
	curMode := withLockRet(&v.simBase, ports.VaultUnlockModeInvalid, v.effectiveUnlockModeLocked)
	passHash, err := hashRequiredVaultPass(curMode, pass)
	if err != nil {
		return out, err
	}
	var spec ports.VaultReencryptReportSpec
	if err = withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if vErr := v.verifyMaintAuthLocked(curMode, passHash, true); vErr != nil {
			return vErr
		}
		if exp, ok := req.ExpectedGeneration().Get(); ok && exp != v.generation {
			return ports.ErrRevisionConflict
		}
		if req.DryRun() {
			spec = ports.VaultReencryptReportSpec{
				PreviousGeneration: v.generation,
				NewGeneration:      v.generation,
				DEKKeyID:           fmt.Sprintf("sim-dek-%d", v.generation),
				ReencryptedItems:   uint64(len(v.entries)),
				DryRun:             true,
			}
			return nil
		}
		return v.rotateKeyLocked(&spec)
	}); err != nil {
		return out, err
	}
	return ports.NewVaultReencryptReport(spec)
}

func (v *SimVault) rotateKeyLocked(spec *ports.VaultReencryptReportSpec) error {
	var newKey [32]byte
	if _, err := io.ReadFull(v.rng, newKey[:]); err != nil {
		return err
	}
	nextEntries := make(map[secret.Ref]vaultCipherRecord, len(v.entries))
	for ref, rec := range v.entries {
		reRec, err := reencryptSingleRecord(v.key, newKey, v.rng, []byte(ref.String()), rec)
		if err != nil {
			return err
		}
		nextEntries[ref] = reRec
	}
	prevGen := v.generation
	v.generation++
	v.key = newKey
	v.wrappedKey = newKey
	v.entries = nextEntries
	*spec = ports.VaultReencryptReportSpec{
		PreviousGeneration: prevGen,
		NewGeneration:      v.generation,
		DEKKeyID:           fmt.Sprintf("sim-dek-%d", v.generation),
		ReencryptedItems:   uint64(len(nextEntries)),
	}
	return nil
}

func reencryptSingleRecord(oldKey, newKey [32]byte, rng io.Reader, aad []byte, rec vaultCipherRecord) (vaultCipherRecord, error) {
	plain, err := openAESGCM(oldKey, rec, aad)
	if err != nil {
		return vaultCipherRecord{}, fmt.Errorf("%w: %w", ports.ErrCorruptData, err)
	}
	defer clear(plain)
	block, err := aes.NewCipher(newKey[:])
	if err != nil {
		return vaultCipherRecord{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return vaultCipherRecord{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rng, nonce); err != nil {
		return vaultCipherRecord{}, err
	}
	return vaultCipherRecord{nonce: nonce, ciphertext: aead.Seal(nil, nonce, plain, aad)}, nil
}

// Clone 实现 ports.VaultMaintenancePort.Clone，在内存快照表按 DestDir 保存深度克隆的密文快照。
func (v *SimVault) Clone(ctx context.Context, req ports.VaultCloneRequest) (out ports.VaultCloneReport, err error) {
	if err = v.check(ctx, "vault.clone", req.IsValid()); err != nil {
		return out, err
	}
	var spec ports.VaultCloneReportSpec
	if err = withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if !v.vaultInited {
			return ports.ErrNotFound
		}
		key := req.DestDir().String()
		if _, exists := v.clones[key]; exists && !req.Overwrite() {
			return ports.ErrAlreadyExists
		}
		cloned := make(map[secret.Ref]vaultCipherRecord, len(v.entries))
		for ref, rec := range v.entries {
			cloned[ref] = cloneVaultRecord(rec)
		}
		v.clones[key] = simVaultSnapshot{
			generation: v.generation,
			unlockMode: v.unlockMode,
			masterHash: v.masterHash,
			key:        v.wrappedKey,
			entries:    cloned,
		}
		spec = ports.VaultCloneReportSpec{
			DestDir:       req.DestDir(),
			Generation:    v.generation,
			CopiedItems:   uint64(len(cloned)),
			VerifiedFiles: uint64(len(cloned)) + 1,
		}
		return nil
	}); err != nil {
		return out, err
	}
	return ports.NewVaultCloneReport(spec)
}

// Restore 实现 ports.VaultMaintenancePort.Restore，从经校验的内存快照恢复凭据库密文与代际。
func (v *SimVault) Restore(ctx context.Context, req ports.VaultRestoreRequest) (out ports.VaultRestoreReport, err error) {
	if err = v.check(ctx, "vault.restore", req.IsValid()); err != nil {
		return out, err
	}
	var spec ports.VaultRestoreReportSpec
	if err = withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		snap, ok := v.clones[req.SourceDir().String()]
		if !ok {
			return ports.ErrNotFound
		}
		if v.vaultInited && !req.Force() {
			return ports.ErrAlreadyExists
		}
		restored := make(map[secret.Ref]vaultCipherRecord, len(snap.entries))
		for ref, rec := range snap.entries {
			restored[ref] = cloneVaultRecord(rec)
		}
		v.vaultInited = true
		v.locked = true
		v.generation = snap.generation
		v.unlockMode = snap.unlockMode
		v.masterHash = snap.masterHash
		v.wrappedKey = snap.key
		clear(v.key[:])
		v.entries = restored
		spec = ports.VaultRestoreReportSpec{
			SourceDir:     req.SourceDir(),
			Generation:    snap.generation,
			RestoredItems: uint64(len(restored)),
			VerifiedFiles: uint64(len(restored)) + 1,
		}
		return nil
	}); err != nil {
		return out, err
	}
	return ports.NewVaultRestoreReport(spec)
}

// Prune 实现 ports.VaultMaintenancePort.Prune，清理孤儿暂存文件与残余目录并严禁触碰活跃锁或数据条目。
func (v *SimVault) Prune(ctx context.Context, req ports.VaultPruneRequest) (out ports.VaultPruneReport, err error) {
	if err = v.check(ctx, "vault.prune", req.IsValid()); err != nil {
		return out, err
	}
	var spec ports.VaultPruneReportSpec
	if err = withLockRet(&v.simBase, ErrSimNotInitialized, func() error {
		if !v.vaultInited {
			return ports.ErrNotFound
		}
		temps, dirs, locks := v.orphanTempFiles, v.staleReencryptDirs, v.activeLocks
		if !req.DryRun() {
			v.orphanTempFiles = 0
			v.staleReencryptDirs = 0
		}
		spec = ports.VaultPruneReportSpec{
			DryRun:               req.DryRun(),
			RemovedTempFiles:     temps,
			RemovedReencryptDirs: dirs,
			SkippedActiveLocks:   locks,
			ReclaimedBytes:       temps*256 + dirs*1024,
		}
		return nil
	}); err != nil {
		return out, err
	}
	return ports.NewVaultPruneReport(spec)
}

func hashRequiredVaultPass(
	mode ports.VaultUnlockMode,
	//xops:borrowed
	pass *secret.SecretBox,
) ([32]byte, error) {
	if mode == ports.VaultUnlockModeKeyFile {
		if pass != nil {
			return [32]byte{}, ports.ErrInvalidArgument
		}
		return [32]byte{}, nil
	}
	if pass == nil || !pass.IsValid() {
		return [32]byte{}, ports.ErrInvalidArgument
	}
	return hashSecretBox(pass)
}
