//go:build unix

package updater

import (
	"context"
	"path/filepath"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func defaultSystemRootOS() string {
	return "/"
}

func replaceBinaryOS(
	ctx context.Context,
	scopedFS ports.ScopedRootFS,
	entropy ports.Entropy,
	installDir pathalg.LocalDir,
	targetName string,
	data []byte,
	expectedVersion string,
	verify BinaryVerifier,
) error {
	flavor := ports.LocalPathFlavorOf(scopedFS)
	targetDest, err := pathalg.ParseLocalRootedDestFor(targetName, flavor)
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", targetName))
	}
	stagedName, err := makeStagedFileName(entropy, ".tmp")
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", targetName))
	}
	stagedDest, err := pathalg.ParseLocalRootedDestFor(stagedName, flavor)
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", targetName))
	}
	fullTarget := filepath.Join(filepath.FromSlash(installDir.String()), targetName)
	fullStaged := filepath.Join(filepath.FromSlash(installDir.String()), stagedName)

	return scopedFS.WithRoot(installDir, func(root ports.RootHandle) error {
		if err := stageAndVerifyBinary(ctx, root, stagedDest, fullStaged, targetName, data, expectedVersion, verify); err != nil {
			return err
		}
		if err := root.Rename(stagedDest, targetDest); err != nil {
			_ = root.Remove(stagedDest)
			return i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", fullTarget))
		}
		return nil
	})
}
