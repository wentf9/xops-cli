package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestRemoteAtomic_ReadWriteAndPreconditionExclusivity(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true, omitScopedFS: true, omitJournals: true})
	defer rig.close()
	ctx := context.Background()

	p := mustRemotePath(t, "/app/cfg/service.toml")
	w1, err := rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: p, Content: []byte("port = 8080\n"), CreateParents: true, NoClobber: true,
	})
	requireNoErr(t, err, "WriteFile create")
	if w1.BytesWritten != 12 || !w1.Stat.Anchor().IsValid() {
		t.Fatalf("WriteFile 结果异常: %+v", w1)
	}
	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: p, Content: []byte("port = 9090\n"), NoClobber: true,
	})
	requireErrIs(t, err, ports.ErrAlreadyExists, "WriteFile NoClobber 必须阻断覆写")

	r1, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: rig.callBase(nil), Path: p})
	requireNoErr(t, err, "ReadFile")
	if string(r1.Content) != "port = 8080\n" || !r1.Digest.Equal(w1.Digest) || !r1.Stat.Anchor().Equal(w1.Stat.Anchor()) {
		t.Fatalf("ReadFile 快照不一致: %+v", r1)
	}
	_, err = rig.svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: rig.callBase(nil), Path: p, MaxBytes: 4})
	requireErrIs(t, err, ports.ErrLimitExceeded, "超出 MaxBytes 必须拒绝")
	_, err = rig.svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/app/cfg")})
	requireErrIs(t, err, ports.ErrRemoteIsDir, "读取目录必须返回 ErrRemoteIsDir")

	w2, err := rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: p, Content: []byte("port = 8443\n"), ExpectedAnchor: algebraic.Some(r1.Stat.Anchor()),
	})
	requireNoErr(t, err, "WriteFile with matching ExpectedAnchor")
	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: p, Content: []byte("stale"), ExpectedAnchor: algebraic.Some(r1.Stat.Anchor()),
	})
	requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "过期锚点写入必须失败")

	rigZeroDial := newTransferRig(t, rigOptions{omitOperatorRead: true, omitScopedFS: true, omitJournals: true})
	defer rigZeroDial.close()
	_, err = rigZeroDial.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rigZeroDial.callBase(nil), Path: p, Content: []byte("x"),
		NoClobber: true, ExpectedAnchor: algebraic.Some(w2.Stat.Anchor()),
	})
	requireErrIs(t, err, ports.ErrInvalidArgument, "互斥 NoClobber+ExpectedAnchor 必须拒绝")
	if rigZeroDial.dialer.dialCount.Load() != 0 {
		t.Fatalf("互斥前置校验失败前不应拨号，实际=%d", rigZeroDial.dialer.dialCount.Load())
	}
}

func TestRemoteAtomic_PatchFileAndConcurrentLostUpdatePrevention(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true, omitScopedFS: true, omitJournals: true})
	defer rig.close()
	ctx := context.Background()

	p := mustRemotePath(t, "/etc/app/config.ini")
	st0 := mustWriteRemote(t, rig.remoteFS, "/etc/app/config.ini", []byte("mode=dev\nlog=info\nlog=info\n"))

	ambEdit, err := transfer.NewTextEdit("log=info", "log=warn", false)
	requireNoErr(t, err, "ambEdit")
	_, err = rig.svc.PatchFile(ctx, transfer.PatchFileRequest{CallBase: rig.callBase(nil), Path: p, Edits: []transfer.TextEdit{ambEdit}})
	requireErrIs(t, err, transfer.ErrPatchAmbiguous, "多处命中且非 ReplaceAll 必须返回 ErrPatchAmbiguous")
	missEdit, err := transfer.NewTextEdit("nonexistent", "x", false)
	requireNoErr(t, err, "missEdit")
	_, err = rig.svc.PatchFile(ctx, transfer.PatchFileRequest{CallBase: rig.callBase(nil), Path: p, Edits: []transfer.TextEdit{missEdit}})
	requireErrIs(t, err, transfer.ErrPatchNoMatch, "未命中必须返回 ErrPatchNoMatch")

	e1, err := transfer.NewTextEdit("mode=dev", "mode=prod", false)
	requireNoErr(t, err, "e1")
	e2, err := transfer.NewTextEdit("log=info", "log=warn", true)
	requireNoErr(t, err, "e2")
	pRes, err := rig.svc.PatchFile(ctx, transfer.PatchFileRequest{
		CallBase: rig.callBase(nil), Path: p, Edits: []transfer.TextEdit{e1, e2},
		ExpectedAnchor: algebraic.Some(st0.Anchor()),
	})
	requireNoErr(t, err, "PatchFile success")
	if pRes.Replacements != 3 || string(mustReadRemote(t, rig.remoteFS, "/etc/app/config.ini")) != "mode=prod\nlog=warn\nlog=warn\n" {
		t.Fatalf("PatchFile 结果异常: %+v", pRes)
	}

	var injected atomic.Bool
	rig.dialer.mu.Lock()
	rig.dialer.onBeforeWriteAtomic = func(hCtx context.Context, target pathalg.RemotePath) error {
		if target.Equal(p) && injected.CompareAndSwap(false, true) {
			spec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
			_, wErr := rig.remoteFS.WriteFileAtomic(hCtx, p, spec, bytes.NewReader([]byte("concurrent-writer-won\n")))
			return wErr
		}
		return nil
	}
	rig.dialer.mu.Unlock()

	e3, err := transfer.NewTextEdit("mode=prod", "mode=stale-overwrite", false)
	requireNoErr(t, err, "e3")
	_, err = rig.svc.PatchFile(ctx, transfer.PatchFileRequest{CallBase: rig.callBase(nil), Path: p, Edits: []transfer.TextEdit{e3}})
	requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "并发修改必须触发 ErrRemoteAnchorMismatch 防止 Lost Update")
	if string(mustReadRemote(t, rig.remoteFS, "/etc/app/config.ini")) != "concurrent-writer-won\n" {
		t.Fatalf("并发写入者内容遭到覆写！")
	}
}

func TestRemoteAtomic_RenameFilePreconditionsAndRound2Redirect(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true, omitScopedFS: true, omitJournals: true})
	defer rig.close()
	ctx := context.Background()

	oldP := mustRemotePath(t, "/work/a.tmp")
	newP := mustRemotePath(t, "/work/b.cfg")
	mustWriteRemote(t, rig.remoteFS, "/work/a.tmp", []byte("new-v2"))
	stB := mustWriteRemote(t, rig.remoteFS, "/work/b.cfg", []byte("old-v1"))

	err := rig.svc.RenameFile(ctx, transfer.RenameFileRequest{CallBase: rig.callBase(nil), OldPath: oldP, NewPath: newP, NoClobber: true})
	requireErrIs(t, err, ports.ErrAlreadyExists, "RenameFile NoClobber 必须阻断")

	err = rig.svc.RenameFile(ctx, transfer.RenameFileRequest{
		CallBase: rig.callBase(nil), OldPath: oldP, NewPath: newP, NoClobber: true, ExpectedAnchor: algebraic.Some(stB.Anchor()),
	})
	requireErrIs(t, err, ports.ErrInvalidArgument, "RenameFile 互斥前提必须拒绝")

	wrongAnc, err := ports.NewRemoteFileAnchor(ports.RemoteFileRegular, true, 99, 99999)
	requireNoErr(t, err, "wrongAnc")
	err = rig.svc.RenameFile(ctx, transfer.RenameFileRequest{
		CallBase: rig.callBase(nil), OldPath: oldP, NewPath: newP, ExpectedAnchor: algebraic.Some(wrongAnc),
	})
	requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "不匹配锚点必须阻断 RenameFile")

	requireNoErr(t, rig.svc.RenameFile(ctx, transfer.RenameFileRequest{
		CallBase: rig.callBase(nil), OldPath: oldP, NewPath: newP, ExpectedAnchor: algebraic.Some(stB.Anchor()),
	}), "匹配锚点 RenameFile")
	if string(mustReadRemote(t, rig.remoteFS, "/work/b.cfg")) != "new-v2" {
		t.Fatalf("重命名后内容不符")
	}

	strictRig := newTransferRig(t, rigOptions{profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous, omitOperatorRead: true})
	defer strictRig.close()
	mustWriteRemote(t, strictRig.remoteFS, "/tmp/src.txt", []byte("evil"))
	mustWriteRemote(t, strictRig.remoteFS, "/etc/passwd", []byte("root:x:0:0"))
	requireNoErr(t, strictRig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/target-link"), "/etc/passwd"), "PutSymlink target-link")
	err = strictRig.svc.RenameFile(ctx, transfer.RenameFileRequest{
		CallBase: strictRig.callBase(nil), OldPath: mustRemotePath(t, "/tmp/src.txt"), NewPath: mustRemotePath(t, "/tmp/target-link"),
	})
	if err == nil {
		t.Fatalf("StrictAgent Round-2 必须阻断重命名覆盖 /etc/passwd 软链目标")
	}
	if string(mustReadRemote(t, strictRig.remoteFS, "/etc/passwd")) != "root:x:0:0" {
		t.Fatalf("/etc/passwd 不得被篡改")
	}
}

func TestRound2Canonicalization_MultiHopIntermediateDanglingAndRelativeAnchoring(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous, omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp"), 0o755), "MkdirAll /tmp")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/h1"), "/tmp/h2"), "PutSymlink h1")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/h2"), "/etc/cron.d/pwn"), "PutSymlink h2")
	_, err := rig.svc.WriteFile(ctx, transfer.WriteFileRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/tmp/h1"), Content: []byte("pwn")})
	requireErrIs(t, err, gate.ErrApprovalRequired, "多跳悬空软链指向 /etc/cron.d/pwn 必须在 Round-2 拦截")

	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/dangling_dir"), "/etc/newdir"), "PutSymlink dangling_dir")
	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/tmp/dangling_dir/evil.conf"), Content: []byte("x"), CreateParents: true,
	})
	requireErrIs(t, err, gate.ErrApprovalRequired, "中间悬空目录软链 WriteFile(CreateParents) 必须拦截")
	err = rig.svc.MkdirAll(ctx, transfer.MkdirAllRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/tmp/dangling_dir/sub")})
	requireErrIs(t, err, gate.ErrApprovalRequired, "中间悬空目录软链 MkdirAll 必须拦截")
	if _, sErr := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/etc/newdir")); sErr == nil {
		t.Fatalf("/etc/newdir 不得被创建")
	}

	rig.dialer.mu.Lock()
	rig.dialer.onRealPath = func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, bool, error) {
		if p.String() == "." {
			return mustRemotePath(t, "/tmp"), true, nil
		}
		var z pathalg.RemotePath
		return z, false, nil
	}
	rig.dialer.mu.Unlock()
	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "../etc/shadow"), Content: []byte("pwn")})
	requireErrIs(t, err, gate.ErrApprovalRequired, "相对路径 ../etc/shadow 必须锚定工作目录并被 Round-2 阻断")
	rig.dialer.mu.Lock()
	rig.dialer.onRealPath = nil
	rig.dialer.mu.Unlock()

	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/loop1"), "/tmp/loop2"), "PutSymlink loop1")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/loop2"), "/tmp/loop1"), "PutSymlink loop2")
	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/tmp/loop1"), Content: []byte("x")})
	requireErrIs(t, err, gate.ErrCanonicalizeProbeFailed, "RealPath 检出软链环路必须以规范化探测失败 Fail-Closed 拒绝")
	requireErrIs(t, err, ports.ErrSymlinkRejected, "RealPath 检出软链环路必须保留底层软链拒绝根因")
	rig.dialer.mu.Lock()
	rig.dialer.onRealPath = func(_ context.Context, p pathalg.RemotePath) (pathalg.RemotePath, bool, error) {
		if p.String() == "." {
			var z pathalg.RemotePath
			return z, false, nil
		}
		var z pathalg.RemotePath
		return z, true, ports.ErrNotFound
	}
	rig.dialer.mu.Unlock()
	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/tmp/loop1"), Content: []byte("x")})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "悬空软链展开环路必须受 MaxSymlinkHops 预算拦截")
}

func TestRemoteAtomic_ReadFileModTimeChangeAndRelativeSingleSegmentWrite(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true, omitScopedFS: true, omitJournals: true})
	defer rig.close()
	ctx := context.Background()

	p := mustRemotePath(t, "/app/same.txt")
	mustWriteRemote(t, rig.remoteFS, "/app/same.txt", []byte("abcd"))
	newMod := time.Date(2026, time.January, 2, 3, 4, 5, 0, time.UTC)
	var mutated atomic.Bool
	rig.dialer.mu.Lock()
	rig.dialer.onAfterWithReadFile = func(hCtx context.Context, target pathalg.RemotePath) error {
		if target.Equal(p) && mutated.CompareAndSwap(false, true) {
			return rig.remoteFS.Chtimes(hCtx, p, newMod, newMod)
		}
		return nil
	}
	rig.dialer.mu.Unlock()
	_, err := rig.svc.ReadFile(ctx, transfer.ReadFileRequest{CallBase: rig.callBase(nil), Path: p})
	requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "读取窗口内 ModTime 变更必须触发 ErrRemoteAnchorMismatch")

	wRes, err := rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "hello.txt"), Content: []byte("hi"), CreateParents: true,
	})
	requireNoErr(t, err, "单段相对路径 WriteFile(CreateParents=true)")
	if wRes.BytesWritten != 2 {
		t.Fatalf("BytesWritten=%d, want 2", wRes.BytesWritten)
	}
}

func TestRound2Canonicalization_POSIXRelativeDanglingSymlinkUnderSymlinkParent(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous, omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/etc/sub"), 0o755), "MkdirAll /etc/sub")
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp"), 0o755), "MkdirAll /tmp")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/link"), "/etc/sub"), "PutSymlink /tmp/link")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/etc/sub/rel"), "../pwn.conf"), "PutSymlink rel")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/etc/sub/rel_dir"), "../new_cron/pwn"), "PutSymlink rel_dir")

	_, err := rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/tmp/link/rel"), Content: []byte("pwn"),
	})
	requireErrIs(t, err, gate.ErrApprovalRequired, "相对悬空软链 WriteFile 必须经 RealPath(cur.Dir()) 解析至 /etc/pwn.conf 并拦截")

	_, err = rig.svc.WriteFile(ctx, transfer.WriteFileRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/tmp/link/rel_dir/x"), Content: []byte("pwn"), CreateParents: true,
	})
	requireErrIs(t, err, gate.ErrApprovalRequired, "中间相对悬空目录软链 WriteFile(CreateParents) 必须在 Round-2 拦截")

	err = rig.svc.MkdirAll(ctx, transfer.MkdirAllRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/tmp/link/rel_dir/sub"),
	})
	requireErrIs(t, err, gate.ErrApprovalRequired, "中间相对悬空目录软链 MkdirAll 必须在 Round-2 拦截")

	dest, err := fsm.NewUploadDest(mustRemotePath(t, "/tmp/link/rel"))
	requireNoErr(t, err, "NewUploadDest")
	_, err = rig.svc.StartTransfer(ctx, transfer.StartTransferRequest{CallBase: rig.callBase(nil), Dest: dest, TotalBytes: 4})
	requireErrIs(t, err, gate.ErrApprovalRequired, "StartTransfer 指向相对悬空软链必须在 Round-2 拦截")

	for _, forbidden := range []string{"/etc/pwn.conf", "/etc/new_cron"} {
		if _, sErr := rig.remoteFS.Lstat(ctx, mustRemotePath(t, forbidden)); !errors.Is(sErr, ports.ErrNotFound) {
			t.Fatalf("受保护目标 %s 不得被创建，实际 Lstat err=%v", forbidden, sErr)
		}
	}
}
