package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"

	"go.uber.org/goleak"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type scriptedInteraction struct {
	mu          sync.Mutex
	interactive bool
	replies     []string
	calls       int
}

var _ ports.InteractionPort = (*scriptedInteraction)(nil)

func (s *scriptedInteraction) CanInteract() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.interactive
}
func (s *scriptedInteraction) Confirm(_ context.Context, _ ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictDeny, ports.ErrInteractionUnavailable
}
func (s *scriptedInteraction) PromptText(_ context.Context, _ ports.TextPromptRequest) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.interactive {
		return "", ports.ErrInteractionUnavailable
	}
	s.calls++
	if len(s.replies) == 0 {
		return "", nil
	}
	ans := s.replies[0]
	s.replies = s.replies[1:]
	return ans, nil
}

//xops:syncclosure
//xops:borrowed
func (s *scriptedInteraction) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, _ func(*secret.SecretBox) error) error {
	return ports.ErrInteractionUnavailable
}
func (s *scriptedInteraction) callCount() int { s.mu.Lock(); defer s.mu.Unlock(); return s.calls }

func newTransferServiceWithInteraction(t *testing.T, rig *transferTestRig, inter ports.InteractionPort) *transfer.Service {
	t.Helper()
	svc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: rig.gate, Pool: rig.pool, Clock: rig.clock, Entropy: rig.rng,
		ScopedFS: rig.scopedFS, OperatorReadFS: rig.opReadFS, Journals: rig.journals,
		Interaction: inter, SystemBus: rig.bus, DefaultChunkSize: 4096, DefaultConcurrency: 4,
	})
	requireNoErr(t, err, "NewService(with interaction)")
	return svc
}

func writeLocalFixture(t *testing.T, rig *transferTestRig, rel, content string) {
	t.Helper()
	dest := mustLocalDest(t, rel)
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		if parent, ok := dest.Parent(); ok {
			if err := root.MkdirAll(parent, 0o755); err != nil {
				return err
			}
		}
		_, err := root.WriteChunk(dest, 0, bytes.NewReader([]byte(content)), int64(len(content)), 0o644)
		return err
	}), "writeLocalFixture("+rel+")")
}

func assertLocalState(t *testing.T, rig *transferTestRig, rel string, wantExists, wantSym, wantReg bool) {
	t.Helper()
	var exists, isSym, isReg bool
	err := rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		info, lErr := root.Lstat(mustLocalDest(t, rel))
		if errors.Is(lErr, ports.ErrNotFound) {
			return nil
		}
		if lErr != nil {
			return lErr
		}
		exists, isSym, isReg = true, info.IsSymlink(), info.IsRegular()
		return nil
	})
	requireNoErr(t, err, "assertLocalState("+rel+")")
	if exists != wantExists || (wantExists && (isSym != wantSym || isReg != wantReg)) {
		t.Fatalf("本地目标 %s 状态失配: got=(exists=%v,sym=%v,reg=%v) want=(%v,%v,%v)", rel, exists, isSym, isReg, wantExists, wantSym, wantReg)
	}
}

func assertRemoteExist(t *testing.T, rfs *sim.SimRemoteFS, rawPath string, want bool) {
	t.Helper()
	_, err := rfs.Lstat(context.Background(), mustRemotePath(t, rawPath))
	got := err == nil
	if err != nil && !errors.Is(err, ports.ErrNotFound) {
		requireNoErr(t, err, "assertRemoteExist("+rawPath+")")
	}
	if got != want {
		t.Fatalf("远端路径 %s 存在性=%v, want=%v", rawPath, got, want)
	}
}

func TestSymlinkSkip_UploadDownloadSingleAndRecursive(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()

	assertSymlinkSkipUpload(t, ctx, rig)
	assertSymlinkSkipDownload(t, ctx, rig)
}

func assertSymlinkSkipUpload(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	requireNoErr(t, rig.opReadFS.PutFile(mustLocalSource(t, "/op/real.txt"), []byte("real")), "op real")
	requireNoErr(t, rig.opReadFS.PutSymlink(mustLocalSource(t, "/op/link.txt"), mustLocalSource(t, "/op/real.txt")), "op link")
	opSrc, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/op/link.txt"), pathalg.SymlinkReject)
	requireNoErr(t, err, "NewOperatorUploadSource")
	upOpRes, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: opSrc, RemoteDest: mustRemotePath(t, "/skip_up/op_link.txt"),
		SymlinkPolicy: pathalg.SymlinkSkip,
	})
	requireNoErr(t, err, "operator single SymlinkSkip")
	if upOpRes.SymlinksSkipped != 1 || upOpRes.FilesUploaded != 0 {
		t.Fatalf("Operator 单文件 SymlinkSkip 失配: %+v", upOpRes)
	}
	assertRemoteExist(t, rig.remoteFS, "/skip_up/op_link.txt", false)

	writeLocalFixture(t, rig, "single/target.txt", "scoped-real")
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		return root.CreateSymlink(mustLocalDest(t, "single/slink.txt"), "target.txt")
	}), "scoped single symlink")
	scopedSingleSrc, err := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "single/slink.txt"))
	requireNoErr(t, err, "NewScopedUploadSource single")
	upScopedRes, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: scopedSingleSrc, RemoteDest: mustRemotePath(t, "/skip_up/scoped_link.txt"),
		SymlinkPolicy: pathalg.SymlinkSkip,
	})
	requireNoErr(t, err, "scoped single SymlinkSkip")
	if upScopedRes.SymlinksSkipped != 1 || upScopedRes.FilesUploaded != 0 {
		t.Fatalf("Scoped 单文件 SymlinkSkip 失配: %+v", upScopedRes)
	}
	assertRemoteExist(t, rig.remoteFS, "/skip_up/scoped_link.txt", false)

	writeLocalFixture(t, rig, "updir/keep.txt", "keep-data")
	writeLocalFixture(t, rig, "updir/sub/nested.txt", "nested-data")
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		if e := root.CreateSymlink(mustLocalDest(t, "updir/link1"), "keep.txt"); e != nil {
			return e
		}
		return root.CreateSymlink(mustLocalDest(t, "updir/sub/link2"), "nested.txt")
	}), "create recursive upload symlinks")
	recSrc, err := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "updir"))
	requireNoErr(t, err, "NewScopedUploadSource rec")
	upRecRes, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: recSrc, RemoteDest: mustRemotePath(t, "/skip_up_tree"),
		Recursive: true, SymlinkPolicy: pathalg.SymlinkSkip,
	})
	requireNoErr(t, err, "recursive upload SymlinkSkip")
	if upRecRes.FilesUploaded != 2 || upRecRes.SymlinksSkipped != 2 {
		t.Fatalf("递归上传 SymlinkSkip 失配: %+v", upRecRes)
	}
	assertRemoteExist(t, rig.remoteFS, "/skip_up_tree/link1", false)
	assertRemoteExist(t, rig.remoteFS, "/skip_up_tree/sub/link2", false)
}

func assertSymlinkSkipDownload(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	mustWriteRemote(t, rig.remoteFS, "/rskip/real.txt", []byte("r-real"))
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/rskip/sym.txt"), "real.txt"), "remote single symlink")
	dlSingle, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/rskip/sym.txt"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl_single_skip.txt"), SymlinkPolicy: pathalg.SymlinkSkip,
	})
	requireNoErr(t, err, "single download SymlinkSkip")
	if dlSingle.SymlinksSkipped != 1 || dlSingle.FilesDownloaded != 0 {
		t.Fatalf("单文件下载 SymlinkSkip 失配: res=%+v", dlSingle)
	}
	assertLocalState(t, rig, "dl_single_skip.txt", false, false, false)

	dlRec, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/rskip"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl_rec_skip"),
		Recursive: true, SymlinkPolicy: pathalg.SymlinkSkip,
	})
	requireNoErr(t, err, "recursive download SymlinkSkip")
	assertLocalState(t, rig, "dl_rec_skip/sym.txt", false, false, false)
	if dlRec.FilesDownloaded != 1 || dlRec.SymlinksSkipped != 1 || dlRec.SymlinksCreated != 0 ||
		string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl_rec_skip/real.txt")) != "r-real" {
		t.Fatalf("递归下载 SymlinkSkip 失配: res=%+v", dlRec)
	}
}

func TestDownloadSymlinkFollow_GuardrailsAndMCPSandbox(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()

	assertDownloadFollowRegularAndDir(t, ctx, rig)
	assertDownloadFollowCycleHopAndDangling(t, ctx, rig)
	assertDownloadFollowStrictPathsAndMCP(t, ctx)
}

func assertDownloadFollowRegularAndDir(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	mustWriteRemote(t, rig.remoteFS, "/targets/doc.txt", []byte("followed-doc"))
	mustWriteRemote(t, rig.remoteFS, "/targets/sub/item.txt", []byte("followed-dir-item"))
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/links"), 0o755), "MkdirAll /links")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/links/file_link.txt"), "/targets/doc.txt"), "file_link")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/links/dir_link"), "/targets/sub"), "dir_link")

	res1, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/links/file_link.txt"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "follow_one.txt"),
		SymlinkPolicy: pathalg.SymlinkFollow,
	})
	requireNoErr(t, err, "follow single regular symlink")
	assertLocalState(t, rig, "follow_one.txt", true, false, true)
	if res1.FilesDownloaded != 1 || res1.SymlinksCreated != 0 ||
		string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "follow_one.txt")) != "followed-doc" {
		t.Fatalf("单文件 SymlinkFollow 必须落盘为常规文件: res=%+v", res1)
	}

	resDir, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/links"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "follow_tree"),
		Recursive: true, SymlinkPolicy: pathalg.SymlinkFollow,
	})
	requireNoErr(t, err, "follow recursive tree")
	if resDir.FilesDownloaded != 2 || resDir.SymlinksCreated != 0 {
		t.Fatalf("递归 SymlinkFollow 计数失配: %+v", resDir)
	}
	for _, tc := range []struct{ rel, want string }{
		{"follow_tree/file_link.txt", "followed-doc"},
		{"follow_tree/dir_link/item.txt", "followed-dir-item"},
	} {
		assertLocalState(t, rig, tc.rel, true, false, true)
		if string(mustReadLocal(t, rig.scopedFS, rig.localRoot, tc.rel)) != tc.want {
			t.Fatalf("递归 SymlinkFollow 落盘 %s 内容失配", tc.rel)
		}
	}
}

func assertDownloadFollowCycleHopAndDangling(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	mustWriteRemote(t, rig.remoteFS, "/cycle/a.txt", []byte("a"))
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/cycle/loop"), "/cycle"), "dir cycle symlink")
	_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/cycle"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "cycle_out"),
		Recursive: true, SymlinkPolicy: pathalg.SymlinkFollow,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "目录软链环路必须归入 ErrSymlinkPolicyDenied")
	requireErrIs(t, err, ports.ErrSymlinkRejected, "目录软链环路必须同步包装 ports.ErrSymlinkRejected")
	if !domi18n.HasErrorID(err, domi18n.KeyUCTransferRemoteCycle) {
		t.Fatalf("目录环路期望 KeyUCTransferRemoteCycle，实际=%v", err)
	}
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/cycle/s1"), "/cycle/s2"), "s1")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/cycle/s2"), "/cycle/s1"), "s2")
	_, err = rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/cycle/s1"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "cycle_sym.txt"),
		SymlinkPolicy: pathalg.SymlinkFollow,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "软链自环必须拒绝")

	mustWriteRemote(t, rig.remoteFS, "/hops/real.txt", []byte("end"))
	for i := range 41 {
		next := fmt.Sprintf("/hops/l%d", i+1)
		if i == 40 {
			next = "/hops/real.txt"
		}
		requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, fmt.Sprintf("/hops/l%d", i)), next), "hop symlink")
	}
	_, err = rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/hops/l0"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "hop_out.txt"),
		SymlinkPolicy: pathalg.SymlinkFollow,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "超过 40 跳软链必须拒绝")

	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/dang"), 0o755), "MkdirAll /dang")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/dang/broken"), "/does/not/exist"), "dangling symlink")
	_, err = rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dang/broken"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dang_out.txt"),
		SymlinkPolicy: pathalg.SymlinkFollow,
	})
	requireErrIs(t, err, ports.ErrNotFound, "悬空软链必须返回 ErrNotFound")
}

func assertDownloadFollowStrictPathsAndMCP(t *testing.T, ctx context.Context) {
	t.Helper()
	strictRig := newTransferRig(t, rigOptions{
		profile:        gate.PolicyProfileStrictAgent,
		approvalThresh: security.RiskDangerous,
		protectedPats:  []string{"/etc/**"},
	})
	defer strictRig.close()
	mustWriteRemote(t, strictRig.remoteFS, "/etc/secret", []byte("top-secret"))
	requireNoErr(t, strictRig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/pub"), 0o755), "MkdirAll /pub")
	requireNoErr(t, strictRig.remoteFS.PutSymlink(mustRemotePath(t, "/pub/escape.txt"), "/etc/secret"), "escape symlink")
	_, err := strictRig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: strictRig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/escape.txt"),
		LocalRoot: strictRig.localRoot, LocalDest: mustLocalDest(t, "escape.txt"),
		SymlinkPolicy: pathalg.SymlinkFollow,
	})
	if err == nil {
		t.Fatalf("StrictPaths 下越界软链必须拒绝")
	}
	assertLocalState(t, strictRig, "escape.txt", false, false, false)

	mcpSvc := strictRig.svc.WithoutOperatorReadFS()
	for _, pol := range []pathalg.SymlinkPolicy{pathalg.SymlinkFollow, pathalg.SymlinkSkip} {
		_, mErr := mcpSvc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: strictRig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/escape.txt"),
			LocalRoot: strictRig.localRoot, LocalDest: mustLocalDest(t, "mcp_blocked.txt"),
			SymlinkPolicy: pol,
		})
		requireErrIs(t, mErr, transfer.ErrSymlinkPolicyDenied, "MCP 沙箱必须硬拒 "+pol.String())
	}
}

func TestPhase2OverwriteStateMachine_SingleAndRecursive(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertSingleOverwritePolicies(t, ctx)
	assertRecursiveUploadOverwriteFSM(t, ctx)
	assertRecursiveDownloadOverwriteFSM(t, ctx)
}

func assertSingleOverwritePolicies(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	writeLocalFixture(t, rig, "src_one.txt", "new-upload")
	mustWriteRemote(t, rig.remoteFS, "/single_up.txt", []byte("old-remote"))
	srcUp, err := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "src_one.txt"))
	requireNoErr(t, err, "NewScopedUploadSource")
	upReq := transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: srcUp, RemoteDest: mustRemotePath(t, "/single_up.txt"),
		OverwritePolicy: transfer.OverwriteAsk,
	}
	_, err = rig.svc.SCPUpload(ctx, upReq)
	requireErrIs(t, err, ports.ErrAlreadyExists, "非 TTY 单文件上传 OverwriteAsk 必须 Fail-Closed")

	svc := newTransferServiceWithInteraction(t, rig, &scriptedInteraction{interactive: true, replies: []string{"", "q", "y"}})
	resSkip, err := svc.SCPUpload(ctx, upReq)
	requireNoErr(t, err, "单文件空回车跳过")
	if resSkip.FilesSkipped != 1 || resSkip.FilesUploaded != 0 || string(mustReadRemote(t, rig.remoteFS, "/single_up.txt")) != "old-remote" {
		t.Fatalf("单文件跳过失配: %+v", resSkip)
	}
	_, err = svc.SCPUpload(ctx, upReq)
	requireErrIs(t, err, context.Canceled, "单文件答 q 必须中止")
	resOver, err := svc.SCPUpload(ctx, upReq)
	requireNoErr(t, err, "单文件答 y 覆盖")
	if resOver.FilesUploaded != 1 || string(mustReadRemote(t, rig.remoteFS, "/single_up.txt")) != "new-upload" {
		t.Fatalf("单文件覆盖失配: %+v", resOver)
	}

	writeLocalFixture(t, rig, "single_dl.txt", "old-local")
	dlReq := transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/single_up.txt"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "single_dl.txt"),
		OverwritePolicy: transfer.OverwriteAsk,
	}
	_, err = rig.svc.SCPDownload(ctx, dlReq)
	requireErrIs(t, err, ports.ErrAlreadyExists, "非 TTY 单文件下载 OverwriteAsk 必须 Fail-Closed")
	dlReq.OverwritePrompt = func(context.Context, string, bool) (transfer.OverwriteDecision, error) {
		return transfer.OverwriteDecisionSkip, nil
	}
	dlSkip, err := rig.svc.SCPDownload(ctx, dlReq)
	requireNoErr(t, err, "单文件下载回调跳过")
	if dlSkip.FilesSkipped != 1 || string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "single_dl.txt")) != "old-local" {
		t.Fatalf("单文件下载跳过失配: %+v", dlSkip)
	}
}

func assertRecursiveUploadOverwriteFSM(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"} {
		writeLocalFixture(t, rig, "batch_up/"+name, "new-"+name)
	}
	src, err := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "batch_up"))
	requireNoErr(t, err, "NewScopedUploadSource")
	runRecUp := func(prefix string, svc *transfer.Service) (transfer.SCPUploadResult, error) {
		for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
			mustWriteRemote(t, rig.remoteFS, prefix+"/"+name, []byte("old-"+name))
		}
		return svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: src, RemoteDest: mustRemotePath(t, prefix),
			Recursive: true, OverwritePolicy: transfer.OverwriteAsk,
		})
	}
	_, err = runRecUp("/up_q", newTransferServiceWithInteraction(t, rig, &scriptedInteraction{interactive: true, replies: []string{"y", "q"}}))
	requireErrIs(t, err, context.Canceled, "递归上传 q 必须中止")
	if string(mustReadRemote(t, rig.remoteFS, "/up_q/a.txt")) != "old-a.txt" {
		t.Fatalf("Phase-2 中止前绝不可覆盖已答 y 文件")
	}
	assertRemoteExist(t, rig.remoteFS, "/up_q/e.txt", false)

	interNYA := &scriptedInteraction{interactive: true, replies: []string{"n", "y", "a"}}
	resNYA, err := runRecUp("/up_nya", newTransferServiceWithInteraction(t, rig, interNYA))
	requireNoErr(t, err, "递归上传 n/y/a")
	if resNYA.FilesSkipped != 1 || resNYA.FilesUploaded != 4 || interNYA.callCount() != 3 ||
		string(mustReadRemote(t, rig.remoteFS, "/up_nya/a.txt")) != "old-a.txt" ||
		string(mustReadRemote(t, rig.remoteFS, "/up_nya/d.txt")) != "new-d.txt" ||
		string(mustReadRemote(t, rig.remoteFS, "/up_nya/e.txt")) != "new-e.txt" {
		t.Fatalf("递归上传 n/y/a 失配: res=%+v calls=%d", resNYA, interNYA.callCount())
	}

	interS := &scriptedInteraction{interactive: true, replies: []string{"s"}}
	resS, err := runRecUp("/up_s", newTransferServiceWithInteraction(t, rig, interS))
	requireNoErr(t, err, "递归上传 s")
	if resS.FilesSkipped != 4 || resS.FilesUploaded != 1 || interS.callCount() != 1 ||
		string(mustReadRemote(t, rig.remoteFS, "/up_s/d.txt")) != "old-d.txt" ||
		string(mustReadRemote(t, rig.remoteFS, "/up_s/e.txt")) != "new-e.txt" {
		t.Fatalf("递归上传 s 失配: res=%+v calls=%d", resS, interS.callCount())
	}
}

func assertRecursiveDownloadOverwriteFSM(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt", "e.txt"} {
		mustWriteRemote(t, rig.remoteFS, "/rdl/"+name, []byte("rem-"+name))
	}
	runRecDL := func(prefix string, svc *transfer.Service, prompt transfer.OverwritePromptFunc) (transfer.SCPDownloadResult, error) {
		for _, name := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
			writeLocalFixture(t, rig, prefix+"/"+name, "loc-"+name)
		}
		return svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/rdl"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, prefix),
			Recursive: true, OverwritePolicy: transfer.OverwriteAsk, OverwritePrompt: prompt,
		})
	}

	_, err := runRecDL("dl_nontty", rig.svc, nil)
	requireErrIs(t, err, ports.ErrAlreadyExists, "非 TTY 递归下载必须 Fail-Closed")

	qAns := []transfer.OverwriteDecision{transfer.OverwriteDecisionOverwrite, transfer.OverwriteDecisionAbort}
	_, err = runRecDL("dl_q", rig.svc, func(context.Context, string, bool) (transfer.OverwriteDecision, error) {
		d := qAns[0]
		qAns = qAns[1:]
		return d, nil
	})
	requireErrIs(t, err, context.Canceled, "递归下载 q 必须中止")
	assertLocalState(t, rig, "dl_q/e.txt", false, false, false)
	if string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl_q/a.txt")) != "loc-a.txt" {
		t.Fatalf("递归下载 Phase-2 q 中止不得有任何写入")
	}

	interNYA := &scriptedInteraction{interactive: true, replies: []string{"n", "y", "a"}}
	resNYA, err := runRecDL("dl_nya", newTransferServiceWithInteraction(t, rig, interNYA), nil)
	requireNoErr(t, err, "递归下载 n/y/a")
	if resNYA.FilesSkipped != 1 || resNYA.FilesDownloaded != 4 || interNYA.callCount() != 3 ||
		string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl_nya/a.txt")) != "loc-a.txt" ||
		string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl_nya/d.txt")) != "rem-d.txt" ||
		string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl_nya/e.txt")) != "rem-e.txt" {
		t.Fatalf("递归下载 n/y/a 失配: res=%+v calls=%d", resNYA, interNYA.callCount())
	}

	interS := &scriptedInteraction{interactive: true, replies: []string{"s"}}
	resS, err := runRecDL("dl_s", newTransferServiceWithInteraction(t, rig, interS), nil)
	requireNoErr(t, err, "递归下载 s")
	if resS.FilesSkipped != 4 || resS.FilesDownloaded != 1 || interS.callCount() != 1 ||
		string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl_s/c.txt")) != "loc-c.txt" ||
		string(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl_s/e.txt")) != "rem-e.txt" {
		t.Fatalf("递归下载 s 失配: res=%+v calls=%d", resS, interS.callCount())
	}
}
