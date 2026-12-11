package transfer_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestOverwrite_AlgebraMutualExclusionAndMCPSandboxDefense(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()

	for _, pol := range []transfer.OverwritePolicy{transfer.OverwriteForce, transfer.OverwriteAsk, transfer.OverwriteSkip} {
		_, err := rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
			CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/excl.txt"),
			Content: []byte("x"), NoClobber: true, OverwritePolicy: pol,
		})
		if !errors.Is(err, transfer.ErrInvalidRequest) || !domi18n.HasErrorID(err, domi18n.KeyCommonMutuallyExclusive) {
			t.Fatalf("WriteFile(%v + NoClobber=true) 期望互斥错误，实际=%v", pol, err)
		}
	}

	assertMCPSandboxCoreDefaultNoClobber(t, ctx, rig)
}

func assertMCPSandboxCoreDefaultNoClobber(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	sandbox := rig.svc.WithoutOperatorReadFS()
	mustWriteRemote(t, rig.remoteFS, "/sb/exist.txt", []byte("old"))
	mustWriteRemote(t, rig.remoteFS, "/sb/src.txt", []byte("src"))
	writeLocalFixture(t, rig, "sb_local.txt", "loc-old")

	if _, err := sandbox.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/sb/exist.txt"), Content: []byte("new"),
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("MCP 沙箱 WriteFile 默认期望 ErrAlreadyExists，实际=%v", err)
	}
	if _, err := sandbox.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/sb/src.txt"), NewPath: mustRemotePath(t, "/sb/exist.txt"),
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("MCP 沙箱 RenameFile 默认期望 ErrAlreadyExists，实际=%v", err)
	}
	if _, err := sandbox.CopyRemoteFile(ctx, transfer.CopyRemoteFileRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/sb/src.txt"), DstPath: mustRemotePath(t, "/sb/exist.txt"),
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("MCP 沙箱 CopyRemoteFile 默认期望 ErrAlreadyExists，实际=%v", err)
	}
	if _, err := sandbox.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/sb/src.txt"), DstPath: mustRemotePath(t, "/sb/exist.txt"),
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("MCP 沙箱 CopyTree 默认期望 ErrAlreadyExists，实际=%v", err)
	}
	if _, err := sandbox.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: rig.plan, DstPlan: rig.plan,
		SrcPath: mustRemotePath(t, "/sb/src.txt"), DstPath: mustRemotePath(t, "/sb/exist.txt"),
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("MCP 沙箱 RelayRemoteTransfer 默认期望 ErrAlreadyExists，实际=%v", err)
	}

	srcUp, _ := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "sb_local.txt"))
	if _, err := sandbox.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: srcUp, RemoteDest: mustRemotePath(t, "/sb/exist.txt"),
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("MCP 沙箱 SCPUpload 默认期望 ErrAlreadyExists，实际=%v", err)
	}
	if _, err := sandbox.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/sb/src.txt"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "sb_local.txt"),
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("MCP 沙箱 SCPDownload 默认期望 ErrAlreadyExists，实际=%v", err)
	}
	destUp, _ := fsm.NewUploadDest(mustRemotePath(t, "/sb/exist.txt"))
	hInfo, err := sandbox.StartTransfer(ctx, transfer.StartTransferRequest{
		CallBase: rig.callBase(nil), Dest: destUp, TotalBytes: 3, JournalVersion: fsm.JournalVersionV2,
	})
	requireNoErr(t, err, "sandbox StartTransfer")
	_, err = sandbox.WriteTransferChunk(ctx, transfer.WriteTransferChunkRequest{
		CallBase: rig.callBase(nil), Handle: hInfo.Handle, Offset: 0, Data: []byte("abc"),
	})
	requireNoErr(t, err, "sandbox WriteTransferChunk")
	if _, err := sandbox.CommitTransfer(ctx, transfer.CommitTransferRequest{
		CallBase: rig.callBase(nil), Handle: hInfo.Handle,
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("MCP 沙箱 StartTransfer 默认 Commit 期望 ErrAlreadyExists，实际=%v", err)
	}

	if _, err := sandbox.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/sb/exist.txt"),
		Content: []byte("forced"), OverwritePolicy: transfer.OverwriteForce,
	}); err != nil {
		t.Fatalf("MCP 沙箱显式 OverwriteForce 应成功: %v", err)
	}
}

func TestOverwrite_SinglePrecheckOrderingZeroSpuriousPrompts(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()

	assertWriteAndRenamePhase2ZeroPrompts(t, ctx, rig)
	assertDownloadPhase2ZeroPrompts(t, ctx, rig)
	assertUploadAndRelayTreePrecheckZeroPrompts(t, ctx, rig)
}

func assertWriteAndRenamePhase2ZeroPrompts(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	inter := &scriptedInteraction{interactive: true, replies: []string{"y", "y", "y", "y", "y"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)

	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/p2/dir"), 0o755), "mkdir dir")
	mustWriteRemote(t, rig.remoteFS, "/p2/file.txt", []byte("f"))

	t.Run("write_file_into_dir_fails_without_prompt", func(t *testing.T) {
		if _, err := svc.WriteFile(ctx, transfer.WriteFileRequest{
			CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/p2/dir"), Content: []byte("x"), OverwritePolicy: transfer.OverwriteAsk,
		}); !errors.Is(err, ports.ErrRemoteIsDir) {
			t.Fatalf("WriteFile 目录目标期望 ErrRemoteIsDir，实际=%v", err)
		}
	})
	t.Run("rename_missing_source_fails_without_prompt", func(t *testing.T) {
		if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
			CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/p2/missing"), NewPath: mustRemotePath(t, "/p2/file.txt"), OverwritePolicy: transfer.OverwriteAsk,
		}); !errors.Is(err, ports.ErrNotFound) {
			t.Fatalf("Rename 源缺失期望 ErrNotFound，实际=%v", err)
		}
	})
	t.Run("rename_canonical_self_noop_without_prompt", func(t *testing.T) {
		requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/p2_alias"), "/p2"), "PutSymlink p2_alias")
		if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
			CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/p2/file.txt"), NewPath: mustRemotePath(t, "/p2/file.txt"), OverwritePolicy: transfer.OverwriteAsk,
		}); err != nil {
			t.Fatalf("Rename 同路径自重命名期望无副作用成功，实际=%v", err)
		}
		if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
			CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/p2/file.txt"), NewPath: mustRemotePath(t, "/p2_alias/file.txt"), OverwritePolicy: transfer.OverwriteAsk,
		}); err != nil {
			t.Fatalf("Rename 规范父目录等价自重命名期望无副作用成功，实际=%v", err)
		}
		if got := string(mustReadRemoteBytes(t, ctx, rig, "/p2/file.txt")); got != "f" {
			t.Fatalf("自重命名不得破坏原文件，实际=%q", got)
		}
	})
	t.Run("rename_file_dir_type_mismatch_fails_without_prompt", func(t *testing.T) {
		if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
			CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/p2/file.txt"), NewPath: mustRemotePath(t, "/p2/dir"), OverwritePolicy: transfer.OverwriteAsk,
		}); !errors.Is(err, ports.ErrRemoteIsDir) {
			t.Fatalf("Rename file->dir 期望 ErrRemoteIsDir，实际=%v", err)
		}
		if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
			CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/p2/dir"), NewPath: mustRemotePath(t, "/p2/file.txt"), OverwritePolicy: transfer.OverwriteAsk,
		}); !errors.Is(err, ports.ErrInvalidArgument) {
			t.Fatalf("Rename dir->file 期望 ErrInvalidArgument，实际=%v", err)
		}
	})
	if inter.callCount() != 0 {
		t.Fatalf("Write/Rename 前置失败路径必须 0 弹窗，实际=%d", inter.callCount())
	}
}

func assertDownloadPhase2ZeroPrompts(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	inter := &scriptedInteraction{interactive: true, replies: []string{"y", "y", "y"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)

	t.Run("escaping_single_symlink_fails_before_prompt", func(t *testing.T) {
		requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/dl_p2/esc"), "../escape"), "PutSymlink esc")
		writeLocalFixture(t, rig, "esc_local", "keep")
		if _, err := svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dl_p2/esc"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "esc_local"),
			SymlinkPolicy: pathalg.SymlinkContainedRelative, OverwritePolicy: transfer.OverwriteAsk,
		}); !errors.Is(err, transfer.ErrSymlinkPolicyDenied) {
			t.Fatalf("越界软链下载期望 ErrSymlinkPolicyDenied，实际=%v", err)
		}
	})

	t.Run("regular_download_over_local_symlink_fails_before_prompt", func(t *testing.T) {
		mustWriteRemote(t, rig.remoteFS, "/dl_p2/reg.txt", []byte("remote"))
		if err := rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
			return root.CreateSymlink(mustLocalDest(t, "local_sym"), "esc_local")
		}); err != nil {
			t.Fatalf("CreateSymlink local_sym: %v", err)
		}
		if _, err := svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dl_p2/reg.txt"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "local_sym"),
			OverwritePolicy: transfer.OverwriteAsk,
		}); !errors.Is(err, ports.ErrSymlinkRejected) {
			t.Fatalf("常规下载覆写本地软链期望 ErrSymlinkRejected，实际=%v", err)
		}
	})

	t.Run("recursive_download_dir_file_conflict_fails_before_prompt", func(t *testing.T) {
		mustWriteRemote(t, rig.remoteFS, "/dl_tree/a.txt", []byte("a"))
		mustWriteRemote(t, rig.remoteFS, "/dl_tree/sub/b.txt", []byte("b"))
		writeLocalFixture(t, rig, "dl_conflict/a.txt", "old-a")
		writeLocalFixture(t, rig, "dl_conflict/sub", "blocking-file")
		if _, err := svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dl_tree"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl_conflict"),
			Recursive: true, OverwritePolicy: transfer.OverwriteAsk,
		}); !errors.Is(err, ports.ErrAlreadyExists) {
			t.Fatalf("递归下载目录位被常规文件占用期望 ErrAlreadyExists，实际=%v", err)
		}
	})
	if inter.callCount() != 0 {
		t.Fatalf("Download Phase-2 前置冲突必须 0 弹窗，实际=%d", inter.callCount())
	}
}

func assertUploadAndRelayTreePrecheckZeroPrompts(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	inter := &scriptedInteraction{interactive: true, replies: []string{"y", "y"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)

	t.Run("upload_tree_file_dir_conflict_fails_before_prompt", func(t *testing.T) {
		writeLocalFixture(t, rig, "up_pre/a.txt", "a")
		writeLocalFixture(t, rig, "up_pre/z.txt", "z")
		mustWriteRemote(t, rig.remoteFS, "/up_dst/a.txt", []byte("old-a"))
		requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/up_dst/z.txt"), 0o755), "mkdir z.txt")
		srcDir, _ := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "up_pre"))
		if _, err := svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: srcDir, RemoteDest: mustRemotePath(t, "/up_dst"),
			Recursive: true, ExpandIntoDir: false, OverwritePolicy: transfer.OverwriteAsk,
		}); !errors.Is(err, ports.ErrRemoteIsDir) {
			t.Fatalf("UploadDirectoryTree 文件位被远端目录占用期望 ErrRemoteIsDir，实际=%v", err)
		}
	})

	t.Run("relay_tree_dir_file_conflict_fails_before_prompt", func(t *testing.T) {
		mustWriteRemote(t, rig.remoteFS, "/rel_src/a.txt", []byte("a"))
		mustWriteRemote(t, rig.remoteFS, "/rel_src/sub/b.txt", []byte("b"))
		mustWriteRemote(t, rig.remoteFS, "/rel_dst/a.txt", []byte("old-a"))
		mustWriteRemote(t, rig.remoteFS, "/rel_dst/sub", []byte("file-not-dir"))
		if _, err := svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
			SrcPlan: rig.plan, DstPlan: rig.plan,
			SrcPath: mustRemotePath(t, "/rel_src"), DstPath: mustRemotePath(t, "/rel_dst"),
			Recursive: true, ExpandIntoDir: false, OverwritePolicy: transfer.OverwriteAsk,
		}); !errors.Is(err, ports.ErrAlreadyExists) {
			t.Fatalf("RelayRemoteTransfer 目录位被常规文件占用期望 ErrAlreadyExists，实际=%v", err)
		}
	})
	if inter.callCount() != 0 {
		t.Fatalf("Upload/Relay 全量预检冲突必须 0 弹窗，实际=%d", inter.callCount())
	}
}

func TestOverwrite_CopyTreeAndLocalFsOpRecursivePipeline(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()

	assertCopyTreeOverwriteSkipAndAsk(t, ctx, rig)
	assertLocalFsOpCopyAndMoveOverwritePipeline(t, ctx, rig)
}

func assertCopyTreeOverwriteSkipAndAsk(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	mustWriteRemote(t, rig.remoteFS, "/cp_src/a.txt", []byte("new-a"))
	mustWriteRemote(t, rig.remoteFS, "/cp_src/b.txt", []byte("new-b"))
	mustWriteRemote(t, rig.remoteFS, "/cp_dst_skip/a.txt", []byte("keep-a"))

	t.Run("copy_tree_overwrite_skip", func(t *testing.T) {
		resSkip, err := rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
			CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/cp_src"), DstPath: mustRemotePath(t, "/cp_dst_skip"),
			OverwritePolicy: transfer.OverwriteSkip,
		})
		requireNoErr(t, err, "CopyTree OverwriteSkip")
		if resSkip.FilesSkipped != 1 || resSkip.FilesCopied != 1 {
			t.Fatalf("CopyTree OverwriteSkip 计数失配: %+v", resSkip)
		}
		if got := string(mustReadRemoteBytes(t, ctx, rig, "/cp_dst_skip/a.txt")); got != "keep-a" {
			t.Fatalf("CopyTree OverwriteSkip 不得覆盖既有 a.txt，实际=%q", got)
		}
		if got := string(mustReadRemoteBytes(t, ctx, rig, "/cp_dst_skip/b.txt")); got != "new-b" {
			t.Fatalf("CopyTree OverwriteSkip 应复制新文件 b.txt，实际=%q", got)
		}
	})

	t.Run("copy_tree_overwrite_ask_decline_skips_existing", func(t *testing.T) {
		mustWriteRemote(t, rig.remoteFS, "/cp_dst_ask/a.txt", []byte("orig-a"))
		inter := &scriptedInteraction{interactive: true, replies: []string{"n"}}
		svc := newTransferServiceWithInteraction(t, rig, inter)
		resAsk, err := svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
			CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/cp_src"), DstPath: mustRemotePath(t, "/cp_dst_ask"),
			OverwritePolicy: transfer.OverwriteAsk,
		})
		requireNoErr(t, err, "CopyTree OverwriteAsk(n)")
		if inter.callCount() != 1 || resAsk.FilesSkipped != 1 || resAsk.FilesCopied != 1 {
			t.Fatalf("CopyTree OverwriteAsk(n) 失配: calls=%d res=%+v", inter.callCount(), resAsk)
		}
		if got := string(mustReadRemoteBytes(t, ctx, rig, "/cp_dst_ask/a.txt")); got != "orig-a" {
			t.Fatalf("CopyTree OverwriteAsk(n) 应保留 orig-a，实际=%q", got)
		}
	})
}

func assertLocalFsOpCopyAndMoveOverwritePipeline(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	writeLocalFixture(t, rig, "lsrc/a.txt", "new-a")
	writeLocalFixture(t, rig, "lsrc/b.txt", "new-b")
	writeLocalFixture(t, rig, "ldst_skip/a.txt", "keep-a")

	t.Run("local_copy_recursive_overwrite_skip", func(t *testing.T) {
		assertLocalCopyRecursiveSkip(t, ctx, rig)
	})
	t.Run("local_copy_recursive_overwrite_ask_decline", func(t *testing.T) {
		writeLocalFixture(t, rig, "ldst_ask/a.txt", "orig-a")
		inter := &scriptedInteraction{interactive: true, replies: []string{"n"}}
		svc := newTransferServiceWithInteraction(t, rig, inter)
		resAsk, err := svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
			ExplicitCLI: true, Kind: transfer.LocalFsOpCopy,
			LocalDir: algebraic.Some(rig.localRoot), Target: mustLocalDest(t, "lsrc"),
			Dest: algebraic.Some(mustLocalDest(t, "ldst_ask")), Recursive: true,
			OverwritePolicy: transfer.OverwriteAsk,
		})
		requireNoErr(t, err, "LocalFsOpCopy OverwriteAsk(n)")
		if inter.callCount() != 1 || resAsk.FilesSkipped != 1 || resAsk.ItemsCopied != 1 {
			t.Fatalf("LocalFsOpCopy OverwriteAsk(n) 失配: calls=%d res=%+v", inter.callCount(), resAsk)
		}
	})
	t.Run("local_move_self_error_and_overwrite_ask_decline", func(t *testing.T) {
		assertLocalMoveSelfAndAskDecline(t, ctx, rig)
	})
}

func assertLocalCopyRecursiveSkip(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	resSkip, err := rig.svc.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpCopy,
		LocalDir: algebraic.Some(rig.localRoot), Target: mustLocalDest(t, "lsrc"),
		Dest: algebraic.Some(mustLocalDest(t, "ldst_skip")), Recursive: true,
		OverwritePolicy: transfer.OverwriteSkip,
	})
	requireNoErr(t, err, "LocalFsOpCopy OverwriteSkip")
	if resSkip.FilesSkipped != 1 || resSkip.ItemsCopied != 1 {
		t.Fatalf("LocalFsOpCopy OverwriteSkip 计数失配: %+v", resSkip)
	}
	if got := string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "ldst_skip/a.txt")); got != "keep-a" {
		t.Fatalf("LocalFsOpCopy OverwriteSkip 不得覆盖 keep-a，实际=%q", got)
	}
	if got := string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "ldst_skip/b.txt")); got != "new-b" {
		t.Fatalf("LocalFsOpCopy OverwriteSkip 应复制 new-b，实际=%q", got)
	}
}

func assertLocalMoveSelfAndAskDecline(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	interMv := &scriptedInteraction{interactive: true, replies: []string{"n"}}
	svcMv := newTransferServiceWithInteraction(t, rig, interMv)
	writeLocalFixture(t, rig, "mv_a.txt", "src-mv")
	writeLocalFixture(t, rig, "mv_b.txt", "dst-mv")
	if _, err := svcMv.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpMove,
		LocalDir: algebraic.Some(rig.localRoot), Target: mustLocalDest(t, "mv_a.txt"),
		Dest: algebraic.Some(mustLocalDest(t, "mv_a.txt")), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, transfer.ErrInvalidRequest) || interMv.callCount() != 0 {
		t.Fatalf("LocalFsOpMove 自移动期望 ErrInvalidRequest 且 0 弹窗: err=%v calls=%d", err, interMv.callCount())
	}
	resMvSkip, err := svcMv.LocalFsOp(ctx, transfer.LocalFsOpRequest{
		ExplicitCLI: true, Kind: transfer.LocalFsOpMove,
		LocalDir: algebraic.Some(rig.localRoot), Target: mustLocalDest(t, "mv_a.txt"),
		Dest: algebraic.Some(mustLocalDest(t, "mv_b.txt")), OverwritePolicy: transfer.OverwriteAsk,
	})
	requireNoErr(t, err, "LocalFsOpMove OverwriteAsk(n)")
	if interMv.callCount() != 1 || resMvSkip.FilesSkipped != 1 || string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "mv_b.txt")) != "dst-mv" {
		t.Fatalf("LocalFsOpMove OverwriteAsk(n) 失配: calls=%d res=%+v", interMv.callCount(), resMvSkip)
	}
}

func mustReadRemoteBytes(t *testing.T, ctx context.Context, rig *transferTestRig, rawPath string) []byte {
	t.Helper()
	res, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, rawPath),
	})
	requireNoErr(t, err, "ReadFile "+rawPath)
	return res.Content
}
