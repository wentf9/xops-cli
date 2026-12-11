//go:build windows

package updater

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

func defaultSystemRootOS() string {
	return ""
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
	return replaceBinaryTwoPhase(ctx, scopedFS, entropy, installDir, targetName, data, expectedVersion, verify)
}
