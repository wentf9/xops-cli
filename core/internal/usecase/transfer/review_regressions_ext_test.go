package transfer_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestReview_SymlinkDownloadOverwriteAndRenameSkipped(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	assertSingleSymlinkDownloadOverwrite(t, ctx)
	assertRecursiveSymlinkDownloadOverwrite(t, ctx)
	assertRenameFileWithResultSkipped(t, ctx)
}

func assertSingleSymlinkDownloadOverwrite(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/r/link"), "target.txt"), "PutSymlink")
	writeLocalFixture(t, rig, "dest_link", "existing-local")

	baseReq := transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/r/link"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dest_link"),
		SymlinkPolicy: pathalg.SymlinkContainedRelative, OverwritePolicy: transfer.OverwriteAsk,
	}
	if _, err := rig.svc.SCPDownload(ctx, baseReq); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("非 TTY 单软链 OverwriteAsk 期望 ErrAlreadyExists，实际=%v", err)
	}
	ncReq := baseReq
	ncReq.OverwritePolicy = transfer.OverwriteNoClobber
	if _, err := rig.svc.SCPDownload(ctx, ncReq); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("单软链 OverwriteNoClobber 期望 ErrAlreadyExists，实际=%v", err)
	}

	inter := &scriptedInteraction{interactive: true, replies: []string{"n", "y"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)
	resSkip, err := svc.SCPDownload(ctx, baseReq)
	requireNoErr(t, err, "单软链答 n 跳过")
	if resSkip.FilesSkipped != 1 || resSkip.SymlinksCreated != 0 || string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dest_link")) != "existing-local" {
		t.Fatalf("单软链跳过失配: %+v", resSkip)
	}
	resOver, err := svc.SCPDownload(ctx, baseReq)
	requireNoErr(t, err, "单软链答 y 覆盖")
	if resOver.SymlinksCreated != 1 || resOver.FilesSkipped != 0 {
		t.Fatalf("单软链覆盖失配: %+v", resOver)
	}
	assertLocalState(t, rig, "dest_link", true, true, false)
}

func assertRecursiveSymlinkDownloadOverwrite(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	mustWriteRemote(t, rig.remoteFS, "/rtree/f.txt", []byte("rem-f"))
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/rtree/l1"), "f.txt"), "PutSymlink l1")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/rtree/l2"), "f.txt"), "PutSymlink l2")

	writeLocalFixture(t, rig, "out_tree/f.txt", "loc-f")
	writeLocalFixture(t, rig, "out_tree/l1", "loc-l1")

	inter := &scriptedInteraction{interactive: true, replies: []string{"s"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)
	res, err := svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/rtree"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "out_tree"),
		Recursive: true, SymlinkPolicy: pathalg.SymlinkContainedRelative, OverwritePolicy: transfer.OverwriteAsk,
	})
	requireNoErr(t, err, "递归含软链下载 [s]")
	if inter.callCount() != 1 || res.FilesSkipped != 2 || res.SymlinksCreated != 1 || res.FilesDownloaded != 0 {
		t.Fatalf("递归软链碰撞跳过失配: res=%+v calls=%d", res, inter.callCount())
	}
	if string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "out_tree/l1")) != "loc-l1" {
		t.Fatalf("被跳过的碰撞软链 l1 原有本地文件不得被删除")
	}
	assertLocalState(t, rig, "out_tree/l2", true, true, false)
}

func assertRenameFileWithResultSkipped(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	mustWriteRemote(t, rig.remoteFS, "/mv/old.txt", []byte("src-body"))
	mustWriteRemote(t, rig.remoteFS, "/mv/new.txt", []byte("dst-body"))

	inter := &scriptedInteraction{interactive: true, replies: []string{"n", "y"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)
	req := transfer.RenameFileRequest{
		CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/mv/old.txt"), NewPath: mustRemotePath(t, "/mv/new.txt"),
		OverwritePolicy: transfer.OverwriteAsk,
	}
	resSkip, err := svc.RenameFileWithResult(ctx, req)
	requireNoErr(t, err, "RenameFileWithResult skip")
	if !resSkip.Skipped || string(mustReadRemote(t, rig.remoteFS, "/mv/old.txt")) != "src-body" ||
		string(mustReadRemote(t, rig.remoteFS, "/mv/new.txt")) != "dst-body" {
		t.Fatalf("RenameFileWithResult 跳过结果异常: %+v", resSkip)
	}
	resOK, err := svc.RenameFileWithResult(ctx, req)
	requireNoErr(t, err, "RenameFileWithResult overwrite")
	if resOK.Skipped || string(mustReadRemote(t, rig.remoteFS, "/mv/new.txt")) != "src-body" {
		t.Fatalf("RenameFileWithResult 覆写结果异常: %+v", resOK)
	}
	assertRemoteExist(t, rig.remoteFS, "/mv/old.txt", false)
}

func TestReview_BatchRejectsAskAndRelayGuardsAndPrecheckOrder(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	assertBatchRejectsAskAndRelaySymlinkAndOrder(t, ctx)
	assertCoreBatchModeCoercesOverwriteAsk(t, ctx)
	assertCorePrecheckOrderBeforePrompts(t, ctx)
}

func assertBatchRejectsAskAndRelaySymlinkAndOrder(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	writeLocalFixture(t, rig, "b.txt", "data")
	src, err := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "b.txt"))
	requireNoErr(t, err, "NewScopedUploadSource")
	nid, _ := inventory.ParseNodeID("node-1")

	if _, bErr := rig.svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{{NodeID: nid, Plan: rig.plan}},
		Source:  src, RemoteDest: mustRemotePath(t, "/b.txt"), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(bErr, transfer.ErrInvalidRequest) {
		t.Fatalf("BatchSCPUpload(OverwriteAsk) 期望 ErrInvalidRequest，实际=%v", bErr)
	}

	mustWriteRemote(t, rig.remoteFS, "/relay/src.txt", []byte("r-body"))
	for _, tc := range []struct {
		rec bool
		pol pathalg.SymlinkPolicy
	}{
		{false, pathalg.SymlinkSkip},
		{false, pathalg.SymlinkFollow},
		{false, pathalg.SymlinkContainedRelative},
		{false, pathalg.SymlinkFollowOperatorSource},
		{true, pathalg.SymlinkSkip},
		{true, pathalg.SymlinkFollow},
	} {
		_, rErr := rig.svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
			SrcPlan: rig.plan, DstPlan: rig.plan,
			SrcPath: mustRemotePath(t, "/relay/src.txt"), DstPath: mustRemotePath(t, "/relay/dst.txt"),
			Recursive: tc.rec, SymlinkPolicy: tc.pol,
		})
		requireErrIs(t, rErr, transfer.ErrSymlinkPolicyDenied, "Relay 非法/不支持 SymlinkPolicy 必须拒绝")
	}

	inter := &scriptedInteraction{interactive: true, replies: []string{"y"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)
	_, selfErr := svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: rig.plan, DstPlan: rig.plan,
		SrcPath: mustRemotePath(t, "/relay/src.txt"), DstPath: mustRemotePath(t, "/relay/src.txt"),
		OverwritePolicy: transfer.OverwriteAsk,
	})
	requireErrIs(t, selfErr, transfer.ErrInvalidRequest, "同主机自拷贝必须失败")
	if inter.callCount() != 0 {
		t.Fatalf("自拷贝失败前不得触发覆盖提示，实际 prompts=%d", inter.callCount())
	}

	mustWriteRemote(t, rig.remoteFS, "/rdir_src/a.txt", []byte("a"))
	mustWriteRemote(t, rig.remoteFS, "/rdir_dst/existing.txt", []byte("e"))
	_, dirNCErr := svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: rig.plan, DstPlan: rig.plan,
		SrcPath: mustRemotePath(t, "/rdir_src"), DstPath: mustRemotePath(t, "/rdir_dst"),
		Recursive: true, ExpandIntoDir: false, NoClobber: false, OverwritePolicy: transfer.OverwriteNoClobber,
	})
	requireErrIs(t, dirNCErr, ports.ErrAlreadyExists, "递归直转 OverwriteNoClobber 必须阻断既有目标目录")
}

func assertCoreBatchModeCoercesOverwriteAsk(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	inter := &scriptedInteraction{interactive: true, replies: []string{"y", "y", "y", "y", "y"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	batchPlan := mustPlanWithHostAuth(t, "node-batch", "192.0.2.10", agentAuth, true)
	cb := transfer.CallBase{Plan: batchPlan, NodeID: "node-batch"}

	writeLocalFixture(t, rig, "bm.txt", "new")
	mustWriteRemote(t, rig.remoteFS, "/bm/dst.txt", []byte("old"))
	mustWriteRemote(t, rig.remoteFS, "/bm/src.txt", []byte("src"))
	srcUp, _ := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "bm.txt"))

	if _, err := svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: cb, Source: srcUp, RemoteDest: mustRemotePath(t, "/bm/dst.txt"), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("BatchMode SCPUpload(Ask) 期望 ErrAlreadyExists，实际=%v", err)
	}
	if _, err := svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: cb, RemoteSource: mustRemotePath(t, "/bm/src.txt"), LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "bm.txt"), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("BatchMode SCPDownload(Ask) 期望 ErrAlreadyExists，实际=%v", err)
	}
	if _, err := svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: cb, Path: mustRemotePath(t, "/bm/dst.txt"), Content: []byte("x"), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("BatchMode WriteFile(Ask) 期望 ErrAlreadyExists，实际=%v", err)
	}
	if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: cb, OldPath: mustRemotePath(t, "/bm/src.txt"), NewPath: mustRemotePath(t, "/bm/dst.txt"), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("BatchMode RenameFileWithResult(Ask) 期望 ErrAlreadyExists，实际=%v", err)
	}
	if _, err := svc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: batchPlan, DstPlan: batchPlan, SrcPath: mustRemotePath(t, "/bm/src.txt"), DstPath: mustRemotePath(t, "/bm/dst.txt"), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrAlreadyExists) {
		t.Fatalf("BatchMode Relay(Ask) 期望 ErrAlreadyExists，实际=%v", err)
	}
	if inter.callCount() != 0 {
		t.Fatalf("BatchMode=yes 强制降级 OverwriteNoClobber 后必须 0 弹窗，实际=%d", inter.callCount())
	}
}

func assertCorePrecheckOrderBeforePrompts(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	inter := &scriptedInteraction{interactive: true, replies: []string{"y", "y", "y", "y"}}
	svc := newTransferServiceWithInteraction(t, rig, inter)

	mustWriteRemote(t, rig.remoteFS, "/pre/exist.txt", []byte("old"))
	missingSrc, _ := transfer.NewOperatorUploadSource(mustLocalSource(t, "/op/no_such.txt"), pathalg.SymlinkReject)
	if _, err := svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: missingSrc, RemoteDest: mustRemotePath(t, "/pre/exist.txt"), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("缺失本地源期望 ErrNotFound，实际=%v", err)
	}
	requireNoErr(t, rig.opReadFS.PutFile(mustLocalSource(t, "/op/r.txt"), []byte("r")), "PutFile")
	requireNoErr(t, rig.opReadFS.PutSymlink(mustLocalSource(t, "/op/sym.txt"), mustLocalSource(t, "/op/r.txt")), "PutSymlink")
	symSrc, _ := transfer.NewOperatorUploadSource(mustLocalSource(t, "/op/sym.txt"), pathalg.SymlinkReject)
	if _, err := svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: symSrc, RemoteDest: mustRemotePath(t, "/pre/exist.txt"),
		SymlinkPolicy: pathalg.SymlinkReject, OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrSymlinkRejected) {
		t.Fatalf("本地软链 Reject 期望 ErrSymlinkRejected，实际=%v", err)
	}
	skipRes, err := svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: symSrc, RemoteDest: mustRemotePath(t, "/pre/exist.txt"),
		SymlinkPolicy: pathalg.SymlinkSkip, OverwritePolicy: transfer.OverwriteAsk,
	})
	requireNoErr(t, err, "本地软链 Skip")
	if skipRes.SymlinksSkipped != 1 || skipRes.FilesSkipped != 0 {
		t.Fatalf("本地软链 Skip 应返回 SymlinksSkipped=1 且不触发覆盖跳过: %+v", skipRes)
	}

	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		if e := root.MkdirAll(mustLocalDest(t, "local_dir_target"), 0o755); e != nil {
			return e
		}
		return root.MkdirAll(mustLocalDest(t, "tree_dir_conflict/exist.txt"), 0o755)
	}), "seed local dirs")
	if _, err := svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pre/exist.txt"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "local_dir_target"), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrRemoteIsDir) {
		t.Fatalf("单文件下载目标为本地目录期望 ErrRemoteIsDir，实际=%v", err)
	}
	if _, err := svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pre"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "tree_dir_conflict"),
		Recursive: true, OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrRemoteIsDir) {
		t.Fatalf("递归下载子目标为本地目录期望 ErrRemoteIsDir，实际=%v", err)
	}

	if _, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/pre/missing.txt"), NewPath: mustRemotePath(t, "/pre/exist.txt"), OverwritePolicy: transfer.OverwriteAsk,
	}); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("RenameFile OldPath 缺失期望 ErrNotFound，实际=%v", err)
	}
	sameRes, err := svc.RenameFileWithResult(ctx, transfer.RenameFileRequest{
		CallBase: rig.callBase(nil), OldPath: mustRemotePath(t, "/pre/exist.txt"), NewPath: mustRemotePath(t, "/pre/exist.txt"), OverwritePolicy: transfer.OverwriteAsk,
	})
	requireNoErr(t, err, "RenameFile OldPath==NewPath")
	if sameRes.Skipped {
		t.Fatalf("OldPath==NewPath 不应标记 Skipped")
	}
	if inter.callCount() != 0 {
		t.Fatalf("所有前置拦截与原地重命名场景均必须 0 弹窗，实际=%d", inter.callCount())
	}

	strictRig := newTransferRig(t, rigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous, protectedPats: []string{"/etc/**"},
	})
	defer strictRig.close()
	strictInter := &scriptedInteraction{interactive: true, replies: []string{"y"}}
	strictSvc := newTransferServiceWithInteraction(t, strictRig, strictInter)
	mustWriteRemote(t, strictRig.remoteFS, "/pub/s.txt", []byte("s"))
	mustWriteRemote(t, strictRig.remoteFS, "/etc/d.txt", []byte("d"))
	if _, err := strictSvc.RelayRemoteTransfer(ctx, transfer.RelayRemoteTransferRequest{
		SrcPlan: strictRig.plan, DstPlan: strictRig.plan,
		SrcPath: mustRemotePath(t, "/pub/s.txt"), DstPath: mustRemotePath(t, "/etc/d.txt"),
		OverwritePolicy: transfer.OverwriteAsk,
	}); err == nil || strictInter.callCount() != 0 {
		t.Fatalf("StrictPaths relay 越权应在覆盖提示前失败: err=%v prompts=%d", err, strictInter.callCount())
	}
}
