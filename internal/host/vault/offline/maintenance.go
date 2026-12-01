package offline

import (
	"context"
	"crypto/cipher"
	"errors"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// 编译期契约断言：*Vault 完整实现渐进可选离线库运维端口 ports.VaultMaintenancePort（ADR-020）。
var _ ports.VaultMaintenancePort = (*Vault)(nil)

// Inspect 只读检测离线凭据库元数据、解锁模式、KDF 参数/隔离级别、代际、DEK 标识、条目计数、
// 损坏条目、孤儿暂存文件与中断重加密残余目录（全程零明文解密、零写副作用）。
func (v *Vault) Inspect(ctx context.Context) (ports.VaultInspectReport, error) {
	var zero ports.VaultInspectReport
	if err := v.checkControlArgs(ctx, nil, false); err != nil {
		return zero, err
	}
	md, err := metaDest()
	if err != nil {
		return zero, err
	}
	var meta parsedVaultMeta
	var stats inspectScanStats
	err = v.withMetaLocked(ctx, md, ports.LockShared, func(root ports.RootHandle) error {
		var rErr error
		meta, _, rErr = readMetaInRootLocked(root, md)
		if rErr != nil {
			return rErr
		}
		stats, rErr = scanVaultForInspect(root, meta.generation)
		return rErr
	})
	if err != nil {
		return zero, err
	}
	return v.buildInspectReport(meta, stats)
}

// withMetaLocked 校验 vault.meta.json 存在后在指定旁路锁模式下执行同步闭包（消除多处样板锁包装）。
//
//xops:syncclosure
//xops:borrowed
func (v *Vault) withMetaLocked(ctx context.Context, md pathalg.LocalRootedDest, mode ports.LockMode, fn func(root ports.RootHandle) error) error {
	return v.fs.WithRoot(v.rootDir, func(root ports.RootHandle) error {
		if _, sErr := root.Stat(md); errors.Is(sErr, ports.ErrNotFound) {
			return ports.ErrNotFound
		} else if sErr != nil {
			return sErr
		}
		return osfs.WithSidecarLock(ctx, root, md, mode, vaultFilePerm, func(ports.LockedFile) error {
			return fn(root)
		})
	})
}

type inspectScanStats struct {
	itemCount, corruptItems, orphanTempFiles, staleReencryptDirs uint64
}

func scanVaultForInspect(root ports.RootHandle, gen uint64) (inspectScanStats, error) {
	var stats inspectScanStats
	activeDir := itemsDirNameForGen(gen)
	entries, err := root.ReadDir(algebraic.None[pathalg.LocalRootedDest]())
	if err != nil {
		return stats, err
	}
	for _, e := range entries {
		if e.IsRegular() && isOrphanTempFileName(e.Name()) {
			stats.orphanTempFiles++
		} else if e.IsDir() && isStaleReencryptDirName(e.Name(), activeDir) {
			stats.staleReencryptDirs++
		}
	}
	return stats, scanActiveItemsForInspect(root, activeDir, &stats)
}

func scanActiveItemsForInspect(root ports.RootHandle, activeDir string, stats *inspectScanStats) error {
	dirDest, err := pathalg.ParseLocalRootedDest(activeDir)
	if err != nil {
		return err
	}
	entries, err := root.ReadDir(algebraic.Some(dirDest))
	if errors.Is(err, ports.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	limits, err := ports.NewReadLimits(vaultItemMaxBytes)
	if err != nil {
		return err
	}
	for _, e := range entries {
		inspectActiveItemEntry(root, dirDest, e.Name(), e.IsRegular(), limits, stats)
	}
	return nil
}

func inspectActiveItemEntry(root ports.RootHandle, dirDest pathalg.LocalRootedDest, name string, isRegular bool, limits ports.ReadLimits, stats *inspectScanStats) {
	if !isRegular || isLockFileName(name) {
		return
	}
	if isOrphanTempFileName(name) {
		stats.orphanTempFiles++
		return
	}
	if !strings.HasSuffix(name, ".enc") {
		return
	}
	cErr := checkVaultItemFile(root, dirDest, name, limits)
	if errors.Is(cErr, ports.ErrNotFound) {
		return
	}
	stats.itemCount++
	if cErr != nil {
		stats.corruptItems++
	}
}

func checkVaultItemFile(root ports.RootHandle, dirDest pathalg.LocalRootedDest, fileName string, limits ports.ReadLimits) error {
	itemDest, err := dirDest.JoinComponent(fileName)
	if err != nil {
		return err
	}
	raw, err := root.ReadAllBounded(itemDest, limits)
	if err != nil {
		return err
	}
	ref, _, err := decodeVaultItemAnyRef(raw)
	if err != nil {
		return err
	}
	if itemFileNameForRef(ref) != fileName {
		return i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineCorruptField, i18n.Str("field", "ref"))
	}
	return nil
}

func (v *Vault) buildInspectReport(meta parsedVaultMeta, stats inspectScanStats) (ports.VaultInspectReport, error) {
	var zero ports.VaultInspectReport
	var kdfParamsOpt algebraic.Option[ports.VaultKDFParams]
	if meta.kdf == kdfArgon2id && meta.params.IsValid() {
		kp, err := ports.NewVaultKDFParams(ports.VaultKDFParamsSpec{
			Time: meta.params.TimeCost(), MemoryKiB: meta.params.MemoryKiB(), Threads: meta.params.Threads(),
		})
		if err != nil {
			return zero, err
		}
		kdfParamsOpt = algebraic.Some(kp)
	}
	isolation := "in_process"
	if meta.kdf == kdfArgon2id && v.kdfProc != nil && v.kdfSpec.IsValid() {
		isolation = "subprocess"
	}
	return ports.NewVaultInspectReport(ports.VaultInspectReportSpec{
		FormatVersion: vaultFormatVersion, UnlockMode: kdfToPortUnlockMode(meta.kdf),
		KDF: meta.kdf, KDFParams: kdfParamsOpt, KDFIsolation: isolation,
		Generation: meta.generation, DEKKeyID: meta.dekKeyID,
		ItemCount: stats.itemCount, CorruptItems: stats.corruptItems,
		OrphanTempFiles: stats.orphanTempFiles, StaleReencryptDirs: stats.staleReencryptDirs,
		KnownStores: meta.stores,
	})
}

func (v *Vault) deriveCurrentKEKAEAD(
	ctx context.Context,
	meta parsedVaultMeta,
	//xops:borrowed
	pass *secret.SecretBox,
) (cipher.AEAD, error) {
	switch meta.kdf {
	case kdfArgon2id:
		if !pass.IsValid() {
			return nil, i18n.EF(ports.ErrInvalidArgument, i18n.KeyHostInvalidSecretBox)
		}
		var salt16 [vaultSaltBytes]byte
		copy(salt16[:], meta.salt)
		return v.deriveKEKAEAD(ctx, meta.params, salt16, pass)
	case kdfHKDFSHA256:
		if pass != nil {
			return nil, errPassphraseKeyFileMix()
		}
		var kekAEAD cipher.AEAD
		err := v.withVerifiedKeyFile(func(keyBox *secret.SecretBox) error {
			var dErr error
			kekAEAD, dErr = deriveHKDFKEKAEAD(meta.salt, keyBox)
			return dErr
		})
		return kekAEAD, err
	default:
		return nil, i18n.EF(ports.ErrCorruptData, i18n.KeyHostVaultOfflineUnsupportedFmt)
	}
}

func isLockFileName(name string) bool { return strings.HasSuffix(name, ".lock") }

func isOrphanTempFileName(name string) bool {
	return !isLockFileName(name) && (strings.HasPrefix(name, ".xops-tmp-") || strings.HasSuffix(name, ".tmp"))
}

const restoreStagePrefix = ".restore-"

func isStaleReencryptDirName(name, activeDir string) bool {
	return strings.HasPrefix(name, reencryptStagePrefix) ||
		strings.HasPrefix(name, restoreStagePrefix) ||
		(name != activeDir && (name == vaultItemsDirName || strings.HasPrefix(name, genItemsDirPrefix)))
}

func joinOptionalParent(parent algebraic.Option[pathalg.LocalRootedDest], name string) (pathalg.LocalRootedDest, error) {
	if p, ok := parent.Get(); ok {
		return p.JoinComponent(name)
	}
	return pathalg.ParseLocalRootedDest(name)
}

func joinLocalDirDestString(dir pathalg.LocalDir, dest pathalg.LocalRootedDest) string {
	base := strings.TrimRight(dir.String(), `/\`)
	if base == "" {
		return "/" + dest.String()
	}
	return base + "/" + dest.String()
}

func zeroVal[T any]() (z T) { return z }
