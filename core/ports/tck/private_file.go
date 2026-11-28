package tck

import (
	"io"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// verifyPrivateFileReaderContract 在 ScopedRootFS 套件内验证实现 ports.PrivateFileReader 的句柄级私密文件读取契约（0 box.Use）。
func verifyPrivateFileReaderContract(t *testing.T, root ports.RootHandle, checkSymlink bool) {
	t.Helper()
	pfr, ok := root.(ports.PrivateFileReader)
	if !ok {
		return
	}
	subDir, err := pathalg.ParseLocalRootedDest("priv-tck")
	requireNoErr(t, err, "ParseLocalRootedDest(priv-tck)")
	requireNoErr(t, root.MkdirAll(subDir, 0o700), "MkdirAll(priv-tck)")

	privRel, err := pathalg.ParseLocalRootedDest("priv-tck/vault.key")
	requireNoErr(t, err, "ParseLocalRootedDest(vault.key)")
	payload := []byte(TestSecretTokenA)
	requireNoErr(t, root.CreateExclusive(privRel, 0o600, func(w io.Writer) error {
		_, wErr := w.Write(payload)
		return wErr
	}), "CreateExclusive(vault.key)")

	lim, err := ports.NewReadLimits(1024)
	requireNoErr(t, err, "NewReadLimits")
	smallLim, err := ports.NewReadLimits(4)
	requireNoErr(t, err, "NewReadLimits(small)")
	var zeroLim ports.ReadLimits
	var zeroDest pathalg.LocalRootedDest

	requireErrIs(t, pfr.ReadVerifiedPrivateFile(privRel, lim, nil), ports.ErrNilCallback, "ReadVerifiedPrivateFile(nil fn)")
	requireErr(t, pfr.ReadVerifiedPrivateFile(zeroDest, lim, func(*secret.SecretBox) error { return nil }), "ReadVerifiedPrivateFile(zero dest)")
	requireErrIs(t, pfr.ReadVerifiedPrivateFile(privRel, zeroLim, func(*secret.SecretBox) error { return nil }), ports.ErrInvalidReadLimits, "ReadVerifiedPrivateFile(zero limits)")

	missingRel, err := pathalg.ParseLocalRootedDest("priv-tck/missing.key")
	requireNoErr(t, err, "ParseLocalRootedDest(missing.key)")
	requireErrIs(t, pfr.ReadVerifiedPrivateFile(missingRel, lim, func(*secret.SecretBox) error { return nil }), ports.ErrNotFound, "ReadVerifiedPrivateFile(missing)")
	requireErrIs(t, pfr.ReadVerifiedPrivateFile(subDir, lim, func(*secret.SecretBox) error { return nil }), ports.ErrNotRegularFile, "ReadVerifiedPrivateFile(dir)")
	requireErrIs(t, pfr.ReadVerifiedPrivateFile(privRel, smallLim, func(*secret.SecretBox) error { return nil }), ports.ErrLimitExceeded, "ReadVerifiedPrivateFile(oversize)")

	requireNoErr(t, pfr.ReadVerifiedPrivateFile(privRel, lim, func(got *secret.SecretBox) error {
		requireTrue(t, got.IsValid() && got.Len() == len(payload), "ReadVerifiedPrivateFile 借出的 SecretBox 无效或长度不匹配")
		return secret.WithBytes([]byte(TestSecretTokenA), func(want *secret.SecretBox) error {
			requireTrue(t, got.Equal(want), "ReadVerifiedPrivateFile 内容与预期不一致")
			return nil
		})
	}), "ReadVerifiedPrivateFile(0600)")

	verifyPrivateFileWideAndSymlink(t, root, pfr, lim, checkSymlink)
	requireNoErr(t, root.Remove(privRel), "Remove(vault.key)")
}

func verifyPrivateFileWideAndSymlink(t *testing.T, root ports.RootHandle, pfr ports.PrivateFileReader, lim ports.ReadLimits, checkSymlink bool) {
	t.Helper()
	wideRel, err := pathalg.ParseLocalRootedDest("priv-tck/wide.key")
	requireNoErr(t, err, "ParseLocalRootedDest(wide.key)")
	requireNoErr(t, root.CreateExclusive(wideRel, 0o644, func(w io.Writer) error {
		_, wErr := w.Write([]byte(TestSecretTokenB))
		return wErr
	}), "CreateExclusive(wide.key)")
	if st, sErr := root.Stat(wideRel); sErr == nil && st.Perm()&0o077 != 0 {
		requireErrIs(t, pfr.ReadVerifiedPrivateFile(wideRel, lim, func(*secret.SecretBox) error { return nil }), ports.ErrPermissionDenied, "宽权限私密文件须返回 ErrPermissionDenied")
	}
	requireNoErr(t, root.Remove(wideRel), "Remove(wide.key)")

	if checkSymlink {
		symRel, sErr := pathalg.ParseLocalRootedDest("priv-tck/vault.link")
		requireNoErr(t, sErr, "ParseLocalRootedDest(vault.link)")
		requireNoErr(t, root.CreateSymlink(symRel, "vault.key"), "CreateSymlink(vault.link)")
		requireErrIs(t, pfr.ReadVerifiedPrivateFile(symRel, lim, func(*secret.SecretBox) error { return nil }), ports.ErrSymlinkRejected, "符号链接私密文件须返回 ErrSymlinkRejected")
		requireNoErr(t, root.Remove(symRel), "Remove(vault.link)")
	}
}
