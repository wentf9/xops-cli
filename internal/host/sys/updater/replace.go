package updater

import (
	"bytes"
	"context"
	"encoding/hex"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/internal/buildinfo"
	"github.com/wentf9/xops-cli/internal/host/sys"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const (
	upgradeRunDirName      = "run"
	upgradeLockFileName    = "upgrade.lock"
	verifyBinaryTimeout    = 15 * time.Second
	verifyWaitDelay        = 2 * time.Second
	maxVerifyOutputBytes   = 64 << 10
	stagedRandomTokenBytes = 8
)

func (u *Upgrader) withUpgradeLock(fn func() error) error {
	if !u.stateDir.IsValid() {
		return fn()
	}
	if err := u.scopedFS.EnsureRoot(u.stateDir, 0o700); err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterLockFailed, i18n.BoundStr("path", u.stateDir.String()))
	}
	flavor := ports.LocalPathFlavorOf(u.scopedFS)
	runDest, err := pathalg.ParseLocalRootedDestFor(upgradeRunDirName, flavor)
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterLockFailed, i18n.BoundStr("path", upgradeRunDirName))
	}
	lockDest, err := runDest.JoinComponentFor(upgradeLockFileName, flavor)
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterLockFailed, i18n.BoundStr("path", upgradeLockFileName))
	}
	lockDisplay := filepath.Join(filepath.FromSlash(u.stateDir.String()), upgradeRunDirName, upgradeLockFileName)
	return u.scopedFS.WithRoot(u.stateDir, func(root ports.RootHandle) error {
		if err := root.MkdirAll(runDest, 0o700); err != nil {
			return i18n.Wrap(err, i18n.KeyHostUpdaterLockFailed, i18n.BoundStr("path", lockDisplay))
		}
		acquired, runErr := root.TryWithLockedFile(lockDest, ports.LockExclusive, true, 0o600, func(_ ports.LockedFile) error {
			return fn()
		})
		if !acquired {
			if runErr != nil {
				return i18n.Wrap(runErr, i18n.KeyHostUpdaterLockFailed, i18n.BoundStr("path", lockDisplay))
			}
			return ErrUpgradeInProgress
		}
		_, _ = osfs.RemoveLockedFileSafely(root, lockDest)
		return runErr
	})
}

func makeStagedFileName(entropy ports.Entropy, suffix string) (string, error) {
	var raw [stagedRandomTokenBytes]byte
	if _, err := io.ReadFull(entropy, raw[:]); err != nil {
		return "", err
	}
	return ".xops-upgrade-" + hex.EncodeToString(raw[:]) + suffix, nil
}

func makeBackupFileName(entropy ports.Entropy, targetName string) (string, error) {
	var raw [stagedRandomTokenBytes]byte
	if _, err := io.ReadFull(entropy, raw[:]); err != nil {
		return "", err
	}
	return "." + targetName + "." + hex.EncodeToString(raw[:]) + ".old", nil
}

func sweepStaleBackups(root ports.RootHandle, targetName string, flavor pathalg.LocalPathFlavor) {
	entries, err := root.ReadDir(algebraic.None[pathalg.LocalRootedDest]())
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !entry.IsRegular() || !isStaleBackupName(entry.Name(), targetName) {
			continue
		}
		if dest, pErr := pathalg.ParseLocalRootedDestFor(entry.Name(), flavor); pErr == nil {
			_ = root.Remove(dest)
		}
	}
}

func isStaleBackupName(name, targetName string) bool {
	if name == "."+targetName+".old" {
		return true
	}
	prefix := "." + targetName + "."
	return strings.HasPrefix(name, prefix) && strings.HasSuffix(name, ".old") && len(name) > len(prefix)+len(".old")
}

func stageAndVerifyBinary(
	ctx context.Context,
	root ports.RootHandle,
	stagedDest pathalg.LocalRootedDest,
	fullStaged, targetName string,
	data []byte,
	expectedVersion string,
	verify BinaryVerifier,
) error {
	if err := root.CreateExclusive(stagedDest, 0o755, func(w io.Writer) error {
		_, wErr := w.Write(data)
		return wErr
	}); err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", fullStaged))
	}
	if err := verify(ctx, fullStaged, expectedVersion); err != nil {
		_ = root.Remove(stagedDest)
		if errors.Is(err, ErrBinaryVerificationFailed) {
			return err
		}
		return i18n.WrapS(ErrBinaryVerificationFailed, err, i18n.KeyHostUpdaterVerifyExecFailed, i18n.BoundStr("binary", targetName))
	}
	return nil
}

// replaceBinaryTwoPhase 规避 Windows 禁止覆盖运行中 .exe 的限制（改名至唯一 .old 并在失败时回滚）；置于无标签文件以便跨平台单测覆盖。
func replaceBinaryTwoPhase(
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
	backupName, err := makeBackupFileName(entropy, targetName)
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", targetName))
	}
	backupDest, err := pathalg.ParseLocalRootedDestFor(backupName, flavor)
	if err != nil {
		return i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", targetName))
	}
	stagedName, err := makeStagedFileName(entropy, ".tmp.exe")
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
		sweepStaleBackups(root, targetName, flavor)
		if err := stageAndVerifyBinary(ctx, root, stagedDest, fullStaged, targetName, data, expectedVersion, verify); err != nil {
			return err
		}
		return commitTwoPhaseSwap(root, targetDest, backupDest, stagedDest, fullTarget)
	})
}

func commitTwoPhaseSwap(root ports.RootHandle, targetDest, oldDest, stagedDest pathalg.LocalRootedDest, fullTarget string) error {
	_, stErr := root.Lstat(targetDest)
	targetExists := stErr == nil
	if stErr != nil && !errors.Is(stErr, ports.ErrNotFound) {
		_ = root.Remove(stagedDest)
		return i18n.Wrap(stErr, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", fullTarget))
	}
	if targetExists {
		if err := root.Rename(targetDest, oldDest); err != nil {
			_ = root.Remove(stagedDest)
			return i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", fullTarget))
		}
	}
	if err := root.Rename(stagedDest, targetDest); err != nil {
		var rbErr error
		if targetExists {
			rbErr = root.Rename(oldDest, targetDest)
		}
		_ = root.Remove(stagedDest)
		if rbErr != nil {
			err = errors.Join(err, rbErr)
		}
		return i18n.Wrap(err, i18n.KeyHostUpdaterSwapFailed, i18n.BoundStr("path", fullTarget))
	}
	if targetExists {
		_ = root.Remove(oldDest)
	}
	return nil
}

func defaultVerifyStagedBinary(ctx context.Context, stagedPath, expectedVersion string) error {
	verifyCtx, cancel := context.WithTimeout(ctx, verifyBinaryTimeout)
	defer cancel()

	cmd := exec.CommandContext(verifyCtx, stagedPath, "version", "--json")
	cmd.WaitDelay = verifyWaitDelay
	cmd.Env = minimalVerifyEnv()
	var stdout boundedBuffer
	stdout.max = maxVerifyOutputBytes
	cmd.Stdout = &stdout
	cmd.Stderr = io.Discard
	if err := cmd.Run(); err != nil {
		return i18n.WrapS(ErrBinaryVerificationFailed, err, i18n.KeyHostUpdaterVerifyExecFailed, i18n.BoundStr("binary", filepath.Base(stagedPath)))
	}
	var view buildinfo.VersionView
	if err := jsonv2.Unmarshal(stdout.buf.Bytes(), &view); err != nil || strings.TrimSpace(view.Version) == "" {
		return i18n.EF(ErrBinaryVerificationFailed, i18n.KeyHostUpdaterVerifyVersionEmpty, i18n.BoundStr("binary", filepath.Base(stagedPath)))
	}
	if expectedVersion != "" && !exactSemVerMatches(view.Version, expectedVersion) {
		return i18n.EF(
			ErrBinaryVerificationFailed,
			i18n.KeyHostUpdaterVerifyVersionMismatch,
			i18n.BoundStr("binary", filepath.Base(stagedPath)),
			i18n.BoundStr("got", strings.TrimSpace(view.Version)),
			i18n.BoundStr("want", expectedVersion),
		)
	}
	return nil
}

func minimalVerifyEnv() []string {
	env := sys.NewSystemEnv()
	allow := []string{"PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR"}
	out := make([]string, 0, len(allow))
	for _, k := range allow {
		if v, ok := env.LookupEnv(k); ok {
			out = append(out, k+"="+v)
		}
	}
	return out
}

type boundedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	rem := b.max - b.buf.Len()
	if rem > 0 {
		n := min(len(p), rem)
		_, _ = b.buf.Write(p[:n])
	}
	return len(p), nil
}
