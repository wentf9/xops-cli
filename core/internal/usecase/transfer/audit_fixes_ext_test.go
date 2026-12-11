package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestRemoveTree_BlocksDotDotDotCanonicalRootAndPreservesRootSymlink(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertRemoveTreeStaticDotAndRootRejects(t, ctx)
	assertRemoveTreeDynamicCanonicalRootAndRelative(t, ctx)
}

func assertRemoveTreeStaticDotAndRootRejects(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	mustWriteRemote(t, rig.remoteFS, "/keep/sentinel.txt", []byte("do-not-delete"))

	for _, raw := range []string{".", "..", "a/..", "../..", "a/../..", "/", "/C:", "c:"} {
		_, err := rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
			CallBase: rig.callBase(nil),
			Path:     mustRemotePath(t, raw),
		})
		requireErrIs(t, err, ports.ErrPermissionDenied, "RemoveTree("+raw+") 必须拒绝")
	}

	for _, cwd := range []string{"/", "/C:"} {
		rig.dialer.mu.Lock()
		rig.dialer.onRealPath = func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, bool, error) {
			if p.String() == "." {
				return mustRemotePath(t, cwd), true, nil
			}
			var z pathalg.RemotePath
			return z, false, nil
		}
		rig.dialer.mu.Unlock()
		_, err := rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
			CallBase: rig.callBase(nil),
			Path:     mustRemotePath(t, "."),
		})
		requireErrIs(t, err, ports.ErrPermissionDenied, "CWD="+cwd+" 下 RemoveTree(.) 必须拒绝")
	}
	if string(mustReadRemote(t, rig.remoteFS, "/keep/sentinel.txt")) != "do-not-delete" {
		t.Fatal("静态拦截路径不得删除任何文件")
	}
}

func assertRemoveTreeDynamicCanonicalRootAndRelative(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	mustWriteRemote(t, rig.remoteFS, "/root_guard.txt", []byte("root-alive"))
	mustWriteRemote(t, rig.remoteFS, "/alias_root/child.txt", []byte("child-alive"))
	mustWriteRemote(t, rig.remoteFS, "/alias_winroot/child.txt", []byte("win-alive"))
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/work"), 0o755), "MkdirAll /work")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/work/link_to_root"), "/"), "PutSymlink link_to_root")
	mustWriteRemote(t, rig.remoteFS, "/work/keep.txt", []byte("keep-work"))
	mustWriteRemote(t, rig.remoteFS, "/work/sub/target/a.txt", []byte("del-a"))
	mustWriteRemote(t, rig.remoteFS, "/work/sub/target/nested/b.txt", []byte("del-b"))

	rig.dialer.mu.Lock()
	rig.dialer.onRealPath = func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, bool, error) {
		switch p.String() {
		case ".":
			return mustRemotePath(t, "/work"), true, nil
		case "/alias_root":
			return mustRemotePath(t, "/"), true, nil
		case "/alias_winroot":
			return mustRemotePath(t, "/C:"), true, nil
		default:
			var z pathalg.RemotePath
			return z, false, nil
		}
	}
	rig.dialer.mu.Unlock()

	_, err := rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/alias_root"),
	})
	requireErrIs(t, err, ports.ErrPermissionDenied, "RealPath 解析至 / 的目录必须拒绝")
	if string(mustReadRemote(t, rig.remoteFS, "/alias_root/child.txt")) != "child-alive" {
		t.Fatal("解析至 / 被拒后不得删除其子文件")
	}

	_, err = rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/alias_winroot"),
	})
	requireErrIs(t, err, ports.ErrPermissionDenied, "RealPath 解析至 /C: 的目录必须拒绝")
	if string(mustReadRemote(t, rig.remoteFS, "/alias_winroot/child.txt")) != "win-alive" {
		t.Fatal("解析至 /C: 被拒后不得删除其子文件")
	}

	resSym, err := rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/work/link_to_root"),
	})
	requireNoErr(t, err, "RemoveTree(link_to_root)")
	if resSym.FilesRemoved != 1 || resSym.DirsRemoved != 0 {
		t.Fatalf("指向根的软链期望仅删 1 个软链条目，实际=%+v", resSym)
	}
	if _, err := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/work/link_to_root")); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("软链自身应已删除，实际=%v", err)
	}
	if string(mustReadRemote(t, rig.remoteFS, "/root_guard.txt")) != "root-alive" {
		t.Fatal("删除指向 / 的软链绝不得触及根目录文件")
	}

	mustWriteRemote(t, rig.remoteFS, "/sub/target/a.txt", []byte("del-a"))
	mustWriteRemote(t, rig.remoteFS, "/sub/target/nested/b.txt", []byte("del-b"))
	rig.dialer.mu.Lock()
	rig.dialer.onRealPath = nil
	rig.dialer.mu.Unlock()
	resRel, err := rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "sub/target"),
	})
	requireNoErr(t, err, "RemoveTree(sub/target)")
	if resRel.FilesRemoved != 2 || resRel.DirsRemoved != 2 || resRel.TotalRemoved != 4 {
		t.Fatalf("相对目录递归删除统计异常: %+v", resRel)
	}
	if _, err := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/sub/target")); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("相对目录应已被删除，实际=%v", err)
	}
	if string(mustReadRemote(t, rig.remoteFS, "/work/keep.txt")) != "keep-work" {
		t.Fatal("合法相对目录删除不得波及同级文件")
	}
}

func TestCopyTree_ExpandIntoDirDoesNotPolluteSrcCanonicalPaths(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{
		profile:        gate.PolicyProfileStrictOperator,
		approvalThresh: security.RiskModerate,
	})
	defer rig.close()

	mustWriteRemote(t, rig.remoteFS, "/etc/shadow", []byte("secret-shadow"))
	mustWriteRemote(t, rig.remoteFS, "/srv/app/config.txt", []byte("cfg-v1"))
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/srv/bak"), 0o755), "MkdirAll /srv/bak")

	var probedSrcGhost atomic.Bool
	rig.dialer.mu.Lock()
	rig.dialer.onRealPath = func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, bool, error) {
		if p.String() == "/srv/app/app" {
			probedSrcGhost.Store(true)
			return mustRemotePath(t, "/etc/shadow"), true, nil
		}
		var z pathalg.RemotePath
		return z, false, nil
	}
	rig.dialer.mu.Unlock()

	req := transfer.CopyRemoteTreeRequest{
		CallBase:      rig.callBase(nil),
		SrcPath:       mustRemotePath(t, "/srv/app"),
		DstPath:       mustRemotePath(t, "/srv/bak"),
		ExpandIntoDir: true,
	}
	_, err := rig.svc.CopyTree(ctx, req)
	requireErrIs(t, err, gate.ErrApprovalRequired, "StrictOperator CopyTree 无审批通道时应触发审批拒绝")
	if probedSrcGhost.Load() {
		t.Fatal("CopyTree(ExpandIntoDir=true) 绝不得对 SrcPath 探测幽灵展开路径 /srv/app/app")
	}

	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	req.Approver = approver
	res, err := rig.svc.CopyTree(ctx, req)
	requireNoErr(t, err, "CopyTree approved")
	if probedSrcGhost.Load() {
		t.Fatal("CopyTree(ExpandIntoDir=true) 批准后亦绝不得对 SrcPath 探测幽灵展开路径 /srv/app/app")
	}
	lastReq := approver.LastRequest()
	if !lastReq.IsValid() {
		t.Fatal("期望 CopyTree 经 Approver 发起一次审批请求")
	}
	recPaths := lastReq.Envelope().Binding().RecursivePaths()
	if slices.Contains(recPaths, "/srv/app/app") || slices.Contains(recPaths, "/etc/shadow") {
		t.Fatalf("OperationBinding.RecursivePaths 遭到 SrcPath 展开污染: %v", recPaths)
	}
	if !slices.Contains(recPaths, "/srv/app") || !slices.Contains(recPaths, "/srv/bak") || !slices.Contains(recPaths, "/srv/bak/app") {
		t.Fatalf("OperationBinding.RecursivePaths 缺少合法源/目标/展开路径: %v", recPaths)
	}
	if lastReq.Envelope().Risk() != security.RiskModerate {
		t.Fatalf("无敏感路径时风险不应被幽灵路径误抬升: got=%v", lastReq.Envelope().Risk())
	}
	if res.DstPath.String() != "/srv/bak/app" || res.FilesCopied != 1 {
		t.Fatalf("CopyTree 展开结果失配: %+v", res)
	}
	if !bytes.Equal(mustReadRemote(t, rig.remoteFS, "/srv/bak/app/config.txt"), []byte("cfg-v1")) {
		t.Fatal("展开复制后目标文件内容不匹配")
	}
}

func TestCopyTree_Win32CaseInsensitiveOverlapAndDevInoCycleGuard(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	assertCopyTreeWin32CaseFoldOverlap(t, ctx)
	assertCopyTreeDevInoCycleRejected(t, ctx)
}

func assertCopyTreeWin32CaseFoldOverlap(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	mustWriteRemote(t, rig.remoteFS, "/C:/App/a.txt", []byte("win-data"))

	var dotProbes atomic.Int64
	rig.dialer.mu.Lock()
	rig.dialer.onRealPath = func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, bool, error) {
		if p.String() == "." {
			dotProbes.Add(1)
			return mustRemotePath(t, "/C:/Users/ops"), true, nil
		}
		if winAbs, ok := p.AsSFTPWindowsAbs(); ok {
			return winAbs, true, nil
		}
		var z pathalg.RemotePath
		return z, false, nil
	}
	rig.dialer.mu.Unlock()

	dotProbes.Store(0)
	_, err := rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil),
		SrcPath:  mustRemotePath(t, "/C:/App"),
		DstPath:  mustRemotePath(t, "/c:/app/sub"),
	})
	requireErrIs(t, err, transfer.ErrInvalidRequest, "Win32 大小写折叠子树重叠必须拒绝")
	if !domi18n.HasErrorID(err, domi18n.KeyUCTransferSubtreeOverlap) {
		t.Fatalf("期望 KeyUCTransferSubtreeOverlap，实际=%v", err)
	}
	if got := dotProbes.Load(); got != 1 {
		t.Fatalf("copyRemoteDir 期望单次 ProbeNamespace（RealPath('.')==1），实际=%d", got)
	}

	_, err = rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil),
		SrcPath:  mustRemotePath(t, "/C:/App"),
		DstPath:  mustRemotePath(t, "/c:/APP"),
	})
	requireErrIs(t, err, transfer.ErrInvalidRequest, "Win32 大小写折叠自拷贝必须拒绝")
	if !domi18n.HasErrorID(err, domi18n.KeyUCTransferSelfCopyForbidden) {
		t.Fatalf("期望 KeyUCTransferSelfCopyForbidden，实际=%v", err)
	}

	res, err := rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil),
		SrcPath:  mustRemotePath(t, "/C:/App"),
		DstPath:  mustRemotePath(t, "/c:/app2"),
	})
	requireNoErr(t, err, "Win32 兄弟目录 /c:/app2 复制应成功")
	if res.FilesCopied != 1 {
		t.Fatalf("期望复制 1 个文件，实际=%+v", res)
	}
}

func assertCopyTreeDevInoCycleRejected(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/loop/sub"), 0o755), "MkdirAll /loop/sub")
	loopStat, err := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/loop"))
	requireNoErr(t, err, "Lstat /loop")

	rig.dialer.mu.Lock()
	rig.dialer.onLstatOverride = func(p pathalg.RemotePath) (ports.RemoteFileStat, bool, error) {
		if p.String() == "/loop/sub" {
			return loopStat, true, nil
		}
		var z ports.RemoteFileStat
		return z, false, nil
	}
	rig.dialer.mu.Unlock()

	_, err = rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil),
		SrcPath:  mustRemotePath(t, "/loop"),
		DstPath:  mustRemotePath(t, "/loop_dst"),
	})
	requireErrIs(t, err, transfer.ErrInvalidRequest, "bind-mount (dev, ino) 目录环路必须拒绝")
	if !domi18n.HasErrorID(err, domi18n.KeyUCTransferRemoteCycle) {
		t.Fatalf("期望 KeyUCTransferRemoteCycle，实际=%v", err)
	}
}

func TestSFTPSession_CanceledCtxCloseAnd100CyclesZeroLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newSessTestRig(t, gate.PolicyProfileDirectOperator, nil)
	defer rig.close()

	lease, err := rig.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase:    transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1"},
		ExplicitCLI: true,
	})
	requireNoErr(t, err, "OpenSFTPSession")
	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	requireNoErr(t, rig.svc.CloseSFTPSession(canceledCtx, lease.Handle()), "已取消 ctx 下 CloseSFTPSession 必须确定性成功")
	select {
	case <-lease.Disconnected():
	default:
		t.Fatal("已取消 ctx CloseSFTPSession 后 lease.Disconnected() 应立即就绪")
	}
	_, err = rig.svc.Stat(ctx, transfer.StatRequest{
		CallBase: transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1", SessionHandle: algebraic.Some(lease.Handle())},
		Path:     mustRemotePath(t, "/"),
	})
	requireErrIs(t, err, pool.ErrHandleNotFound, "已取消 ctx 关闭后句柄应已从池中摘除")

	for i := range 100 {
		l, oErr := rig.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
			CallBase:    transfer.CallBase{Plan: rig.plan, NodeID: "node-transfer-1"},
			ExplicitCLI: true,
		})
		if oErr != nil {
			t.Fatalf("cycle %d OpenSFTPSession: %v", i, oErr)
		}
		rig.dialer.currentConn().simulateDrop()
		<-l.Disconnected()
	}
	if active := rig.pool.Stats().ActiveHandles; active != 0 {
		t.Fatalf("100 次断连退役后连接池活跃句柄应为 0，实际=%d", active)
	}
}
