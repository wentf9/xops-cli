package tck

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"runtime"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
	"github.com/wentf9/xops-cli/core/ports/tck/internal/tckutil"
)

type ScopedRootFSFixture struct {
	NewRoot func(t *testing.T) (ports.ScopedRootFS, pathalg.LocalDir)
	// 无符号链接权限的 Windows 环境可留 false，避免因 OS 权限导致误报。
	CheckSymlink bool
}

type OperatorReadFSFixture struct {
	NewReader       func(t *testing.T) ports.OperatorReadFS
	RegularFile     pathalg.LocalSourcePath
	ExpectedContent []byte
	MissingFile     pathalg.LocalSourcePath
	SymlinkFile     pathalg.LocalSourcePath
}

type PermissionTightenerFixture struct {
	NewTightener        func(t *testing.T) (ports.PermissionTightener, ports.ScopedRootFS, pathalg.LocalDir)
	CheckSymlink        bool
	VerifyOwnerOnlyPerm func(t *testing.T, rootDir pathalg.LocalDir, dest algebraic.Option[pathalg.LocalRootedDest], wantDir bool)
}

func RunScopedRootFSSuite(t *testing.T, fx ScopedRootFSFixture) {
	t.Helper()
	requireTrue(t, fx.NewRoot != nil, "ScopedRootFSFixture.NewRoot 不能为 nil")
	t.Run("ValidationAndNilGuards", func(t *testing.T) {
		fsPort, dir := fx.NewRoot(t)
		var zeroDir pathalg.LocalDir
		// 在尚不存在的嵌套子目录验证 EnsureRoot，避免已存在且带默认继承 ACL 的 Windows t.TempDir 干扰 fail-closed 断言。
		bootRel, err := pathalg.ParseLocalRootedDest("ensured-root/sub")
		requireNoErr(t, err, "ParseLocalRootedDest(bootRel)")
		bootDir, err := dir.JoinDest(bootRel)
		requireNoErr(t, err, "dir.JoinDest(bootRel)")
		requireErr(t, fsPort.EnsureRoot(zeroDir, 0o700), "EnsureRoot(zero dir)")
		requireErr(t, fsPort.EnsureRoot(bootDir, 0), "EnsureRoot(zero perm)")
		requireErr(t, fsPort.EnsureRoot(bootDir, fs.ModeSetuid|0o700), "EnsureRoot(special perm)")
		requireNoErr(t, fsPort.EnsureRoot(bootDir, 0o700), "EnsureRoot(1, bootstrap missing nested dir)")
		requireNoErr(t, fsPort.EnsureRoot(bootDir, 0o700), "EnsureRoot(2, idempotent)")
		requireNoErr(t, fsPort.WithRoot(bootDir, func(root ports.RootHandle) error {
			entries, rErr := root.ReadDir(algebraic.None[pathalg.LocalRootedDest]())
			requireNoErr(t, rErr, "ReadDir(bootDir)")
			requireTrue(t, len(entries) == 0, "新引导的沙箱根目录应为空")
			return nil
		}), "WithRoot(bootDir)")
		requireErrIs(t, fsPort.WithRoot(dir, nil), ports.ErrNilCallback, "WithRoot(nil fn)")
		requireErr(t, fsPort.WithRoot(zeroDir, func(ports.RootHandle) error { return nil }), "WithRoot(zero dir)")
	})
	t.Run("CreateReadReplaceAppendAndSymlinkOps", func(t *testing.T) {
		fsPort, dir := fx.NewRoot(t)
		err := fsPort.WithRoot(dir, func(root ports.RootHandle) error {
			tckutil.VerifyRootFileLifecycle(t, root, fx.CheckSymlink)
			tckutil.VerifyPrivateFileReaderContract(t, root, fx.CheckSymlink)
			return nil
		})
		requireNoErr(t, err, "WithRoot(CreateReadReplaceAppendAndSymlinkOps)")
	})
	t.Run("LockedFileSharedExclusiveAndCancellation", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		fsPort, dir := fx.NewRoot(t)
		tckutil.VerifyRootLockingContract(t, fsPort, dir)
	})
}

func RunOperatorReadFSSuite(t *testing.T, fx OperatorReadFSFixture) {
	t.Helper()
	requireTrue(t, fx.NewReader != nil && fx.RegularFile.IsValid() && fx.MissingFile.IsValid(), "OperatorReadFSFixture 缺少必需夹具字段")
	t.Run("ValidationAndRegularRead", func(t *testing.T) {
		reader := fx.NewReader(t)
		var nilCtx context.Context
		var zeroPath pathalg.LocalSourcePath
		requireErrIs(t, reader.WithOperatorRead(nilCtx, fx.RegularFile, pathalg.SymlinkReject, func(ports.BoundedReadHandle, int64) error { return nil }), ports.ErrNilContext, "nil ctx")
		requireErrIs(t, reader.WithOperatorRead(context.Background(), fx.RegularFile, pathalg.SymlinkReject, nil), ports.ErrNilCallback, "nil fn")
		requireErr(t, reader.WithOperatorRead(context.Background(), zeroPath, pathalg.SymlinkReject, func(ports.BoundedReadHandle, int64) error { return nil }), "zero path")
		var got []byte
		err := reader.WithOperatorRead(context.Background(), fx.RegularFile, pathalg.SymlinkReject, func(r ports.BoundedReadHandle, size int64) error {
			requireTrue(t, size == int64(len(fx.ExpectedContent)), "文件大小与预期不符")
			if len(fx.ExpectedContent) >= 2 {
				one := make([]byte, 1)
				rn, raErr := r.ReadAt(one, 1)
				requireNoErr(t, raErr, "OperatorRead.ReadAt")
				requireTrue(t, rn == 1 && one[0] == fx.ExpectedContent[1], "OperatorRead.ReadAt 随机偏移字节不匹配")
				_, negErr := r.ReadAt(one, -1)
				requireErr(t, negErr, "OperatorRead.ReadAt(负偏移) 须失败")
			}
			var rErr error
			got, rErr = io.ReadAll(r)
			return rErr
		})
		requireNoErr(t, err, "WithOperatorRead(regular)")
		requireTrue(t, bytes.Equal(got, fx.ExpectedContent), "WithOperatorRead 内容与预期不符")
		err = reader.WithOperatorRead(context.Background(), fx.MissingFile, pathalg.SymlinkReject, func(ports.BoundedReadHandle, int64) error { return nil })
		requireErrIs(t, err, ports.ErrNotFound, "读取不存在文件须返回 ErrNotFound")
	})
	if fx.SymlinkFile.IsValid() {
		t.Run("SymlinkPolicyEnforcement", func(t *testing.T) {
			reader := fx.NewReader(t)
			err := reader.WithOperatorRead(context.Background(), fx.SymlinkFile, pathalg.SymlinkReject, func(ports.BoundedReadHandle, int64) error { return nil })
			requireErrIs(t, err, ports.ErrSymlinkRejected, "SymlinkReject 必须拒绝符号链接")
			var got []byte
			err = reader.WithOperatorRead(context.Background(), fx.SymlinkFile, pathalg.SymlinkFollowOperatorSource, func(r ports.BoundedReadHandle, _ int64) error {
				var rErr error
				got, rErr = io.ReadAll(r)
				return rErr
			})
			requireNoErr(t, err, "SymlinkFollowOperatorSource 应允许读取受控操作员源软链")
			requireTrue(t, bytes.Equal(got, fx.ExpectedContent), "软链读取内容不匹配")
		})
	}
}

func RunPermissionTightenerSuite(t *testing.T, fx PermissionTightenerFixture) {
	t.Helper()
	requireTrue(t, fx.NewTightener != nil, "PermissionTightenerFixture.NewTightener 不能为 nil")
	t.Run("ValidationTightenAndSymlinkReject", func(t *testing.T) {
		tightener, fsPort, dir := fx.NewTightener(t)
		var zeroDir pathalg.LocalDir
		var zeroDest pathalg.LocalRootedDest
		requireErrIs(t, tightener.TightenOwnerOnly(zeroDir, algebraic.None[pathalg.LocalRootedDest]()), ports.ErrInvalidArgument, "zero rootDir")
		requireErrIs(t, tightener.TightenOwnerOnly(dir, algebraic.Some(zeroDest)), ports.ErrInvalidArgument, "zero dest")

		subDest, err := pathalg.ParseLocalRootedDest("sub")
		requireNoErr(t, err, "ParseLocalRootedDest(sub)")
		fileDest, err := pathalg.ParseLocalRootedDest("sub/item.conf")
		requireNoErr(t, err, "ParseLocalRootedDest(sub/item.conf)")
		missingDest, err := pathalg.ParseLocalRootedDest("missing.conf")
		requireNoErr(t, err, "ParseLocalRootedDest(missing.conf)")

		requireNoErr(t, fsPort.EnsureRoot(dir, 0o755), "EnsureRoot")
		requireErrIs(t, tightener.TightenOwnerOnly(dir, algebraic.Some(missingDest)), ports.ErrNotFound, "missing target")

		requireNoErr(t, fsPort.WithRoot(dir, func(root ports.RootHandle) error {
			requireNoErr(t, root.MkdirAll(subDest, 0o755), "MkdirAll(sub)")
			requireNoErr(t, root.CreateExclusive(fileDest, 0o644, func(w io.Writer) error {
				_, wErr := w.Write([]byte("tighten-check\n"))
				return wErr
			}), "CreateExclusive(file)")
			if fx.CheckSymlink {
				linkDest, pErr := pathalg.ParseLocalRootedDest("sub/item.link")
				requireNoErr(t, pErr, "ParseLocalRootedDest(link)")
				requireNoErr(t, root.CreateSymlink(linkDest, "item.conf"), "CreateSymlink")
			}
			return nil
		}), "seed files")

		requireNoErr(t, tightener.TightenOwnerOnly(dir, algebraic.None[pathalg.LocalRootedDest]()), "TightenOwnerOnly(root)")
		requireNoErr(t, tightener.TightenOwnerOnly(dir, algebraic.Some(subDest)), "TightenOwnerOnly(sub)")
		requireNoErr(t, tightener.TightenOwnerOnly(dir, algebraic.Some(fileDest)), "TightenOwnerOnly(file)")

		if fx.VerifyOwnerOnlyPerm != nil {
			fx.VerifyOwnerOnlyPerm(t, dir, algebraic.None[pathalg.LocalRootedDest](), true)
			fx.VerifyOwnerOnlyPerm(t, dir, algebraic.Some(subDest), true)
			fx.VerifyOwnerOnlyPerm(t, dir, algebraic.Some(fileDest), false)
		} else if runtime.GOOS != "windows" {
			requireNoErr(t, fsPort.WithRoot(dir, func(root ports.RootHandle) error {
				subInfo, sErr := root.Lstat(subDest)
				requireNoErr(t, sErr, "Lstat(sub)")
				requireTrue(t, subInfo.Perm() == 0o700, "sub 目录权限须收敛为 0700")
				fileInfo, fErr := root.Lstat(fileDest)
				requireNoErr(t, fErr, "Lstat(file)")
				requireTrue(t, fileInfo.Perm() == 0o600, "file 文件权限须收敛为 0600")
				return nil
			}), "verify tightened perms via RootHandle.Lstat")
		}

		if fx.CheckSymlink {
			linkDest, pErr := pathalg.ParseLocalRootedDest("sub/item.link")
			requireNoErr(t, pErr, "ParseLocalRootedDest(link)")
			requireErrIs(t, tightener.TightenOwnerOnly(dir, algebraic.Some(linkDest)), ports.ErrSymlinkRejected, "symlink target rejected")
		}
	})
}
