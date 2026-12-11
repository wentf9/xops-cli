package transfer_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSCPUpload_DualModalityParallelResumeTimesAndEvents(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	payload := makePatternPayload(20*1024 + 333)
	expDig := security.DigestBytes(payload)

	t.Run("scoped_upload_without_operator_read_fs", func(t *testing.T) {
		assertScopedSCPUploadWithoutOperatorRead(t, ctx, payload, expDig)
	})
	t.Run("operator_upload_symlink_policy_resume_and_zero_byte", func(t *testing.T) {
		assertOperatorSCPUploadSymlinkAndResume(t, ctx, payload, expDig)
	})
}

func assertScopedSCPUploadWithoutOperatorRead(t *testing.T, ctx context.Context, payload []byte, expDig security.Digest) {
	t.Helper()
	mcpRig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer mcpRig.close()
	opSrc, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/home/op/app.bin"), pathalg.SymlinkReject)
	requireNoErr(t, err, "NewOperatorUploadSource")
	_, err = mcpRig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{CallBase: mcpRig.callBase(nil), Source: opSrc, RemoteDest: mustRemotePath(t, "/srv/app.bin")})
	requireErrIs(t, err, transfer.ErrOperatorReadUnavailable, "无 OperatorReadFS 时必须 Fail-Closed")

	srcMtime := time.Date(2025, time.June, 15, 10, 20, 30, 0, time.UTC)
	requireNoErr(t, mcpRig.scopedFS.WithRoot(mcpRig.localRoot, func(root ports.RootHandle) error {
		dest := mustLocalDest(t, "staging/app.bin")
		if err := root.MkdirAll(mustLocalDest(t, "staging"), 0o755); err != nil {
			return err
		}
		if _, err := root.WriteChunk(dest, 0, bytes.NewReader(payload), int64(len(payload)), 0o640); err != nil {
			return err
		}
		return root.Chtimes(dest, srcMtime, srcMtime)
	}), "prepare scoped upload file")

	scopedSrc, err := transfer.NewScopedUploadSource(mcpRig.localRoot, mustLocalDest(t, "staging/app.bin"))
	requireNoErr(t, err, "NewScopedUploadSource")
	requireNoErr(t, mcpRig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/srv"), 0o755), "MkdirAll /srv")
	stream := mustNewOpStream(t, mcpRig.rng)
	upRes, err := mcpRig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: mcpRig.callBase(stream), Source: scopedSrc, RemoteDest: mustRemotePath(t, "/srv/app.bin"),
		ChunkSize: 4096, Concurrency: 4, PreserveMode: true, PreserveTimes: true, ExpectedDigest: algebraic.Some(expDig),
	})
	requireNoErr(t, err, "Scoped SCPUpload")
	if !upRes.Digest.Equal(expDig) || upRes.BytesTransferred != int64(len(payload)) || !upRes.ModTimePreserved || upRes.ChunksTransferred != 6 {
		t.Fatalf("Scoped SCPUpload 结果异常: %+v", upRes)
	}
	if !bytes.Equal(mustReadRemote(t, mcpRig.remoteFS, "/srv/app.bin"), payload) {
		t.Fatalf("远端内容与上传载荷不一致")
	}
	st, err := mcpRig.remoteFS.Stat(ctx, mustRemotePath(t, "/srv/app.bin"))
	requireNoErr(t, err, "Stat uploaded")
	if !st.ModTime().Equal(srcMtime) || st.Perm() != 0o640 {
		t.Fatalf("PreserveMode/PreserveTimes 未生效: perm=%#o mtime=%v", st.Perm(), st.ModTime())
	}
	evs := drainOpStream(t, stream)
	assertHasStartedAndCompleted(t, evs, true)
}

func assertOperatorSCPUploadSymlinkAndResume(t *testing.T, ctx context.Context, payload []byte, expDig security.Digest) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	requireNoErr(t, rig.opReadFS.PutFile(mustLocalSource(t, "/data/real.bin"), payload), "PutFile real")
	requireNoErr(t, rig.opReadFS.PutSymlink(mustLocalSource(t, "/data/link.bin"), mustLocalSource(t, "/data/real.bin")), "PutSymlink")
	requireNoErr(t, rig.opReadFS.PutFile(mustLocalSource(t, "/data/empty.bin"), nil), "PutFile empty")
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/dst"), 0o755), "MkdirAll /dst")

	rejectSrc, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/data/link.bin"), pathalg.SymlinkReject)
	requireNoErr(t, err, "rejectSrc")
	_, err = rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{CallBase: rig.callBase(nil), Source: rejectSrc, RemoteDest: mustRemotePath(t, "/dst/out.bin")})
	requireErrIs(t, err, ports.ErrSymlinkRejected, "SymlinkReject 必须拒绝软链源")

	followSrc, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/data/link.bin"), pathalg.SymlinkFollowOperatorSource)
	requireNoErr(t, err, "followSrc")
	badDig := security.DigestBytes([]byte("wrong"))
	_, err = rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: followSrc, RemoteDest: mustRemotePath(t, "/dst/out.bin"),
		ChunkSize: 4096, ExpectedDigest: algebraic.Some(badDig),
	})
	requireErrIs(t, err, transfer.ErrDigestMismatch, "摘要不匹配须拒绝")

	var onceCancel atomic.Bool
	rig.dialer.mu.Lock()
	rig.dialer.onBeforeRenameAtomic = func(_ context.Context, _, _ pathalg.RemotePath) error {
		if onceCancel.CompareAndSwap(false, true) {
			return ports.ErrClosed
		}
		return nil
	}
	rig.dialer.mu.Unlock()
	_, err = rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: followSrc, RemoteDest: mustRemotePath(t, "/dst/out.bin"),
		ChunkSize: 4096, Concurrency: 4, Resume: true,
	})
	requireErrIs(t, err, ports.ErrClosed, "首次模拟中断应保留 Resume 暂存文件")

	opMtime := time.Date(2025, time.July, 1, 12, 0, 0, 0, time.UTC)
	resFollow, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: followSrc, RemoteDest: mustRemotePath(t, "/dst/out.bin"),
		ChunkSize: 4096, Concurrency: 4, Resume: true, PreserveTimes: true, ModTime: algebraic.Some(opMtime),
	})
	requireNoErr(t, err, "Resume SCPUpload")
	if !resFollow.Digest.Equal(expDig) || !resFollow.ModTimePreserved || resFollow.ResumedBytes <= 0 {
		t.Fatalf("Operator Resume SCPUpload 结果异常: %+v", resFollow)
	}

	emptySrc, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/data/empty.bin"), pathalg.SymlinkReject)
	requireNoErr(t, err, "emptySrc")
	emptyRes, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{CallBase: rig.callBase(nil), Source: emptySrc, RemoteDest: mustRemotePath(t, "/dst/empty.bin")})
	requireNoErr(t, err, "0-byte SCPUpload")
	if emptyRes.BytesTransferred != 0 || len(mustReadRemote(t, rig.remoteFS, "/dst/empty.bin")) != 0 {
		t.Fatalf("0 字节上传结果异常: %+v", emptyRes)
	}
}

func TestSCPUpload_SinglePassExpandAndDanglingSymlinkNoClobber(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	ctx := context.Background()

	requireNoErr(t, rig.opReadFS.PutFile(mustLocalSource(t, "/src/conf.yml"), []byte("k: v")), "PutFile")
	src, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/src/conf.yml"), pathalg.SymlinkReject)
	requireNoErr(t, err, "NewOperatorUploadSource")

	t.Run("expand_into_dir_single_pass", func(t *testing.T) {
		requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/dir"), 0o755), "MkdirAll /dir")
		_, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{CallBase: rig.callBase(nil), Source: src, RemoteDest: mustRemotePath(t, "/dir"), ExpandIntoDir: false})
		requireErrIs(t, err, ports.ErrRemoteIsDir, "ExpandIntoDir=false 必须拒绝目录目标")
		res, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{CallBase: rig.callBase(nil), Source: src, RemoteDest: mustRemotePath(t, "/dir"), ExpandIntoDir: true})
		requireNoErr(t, err, "ExpandIntoDir=true 单次展开")
		if res.RemotePath.String() != "/dir/conf.yml" {
			t.Fatalf("展开路径=%s, want /dir/conf.yml", res.RemotePath)
		}
	})

	t.Run("inv_b4_forbid_double_dir_expansion", func(t *testing.T) {
		requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/nested/conf.yml"), 0o755), "MkdirAll /nested/conf.yml")
		_, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{CallBase: rig.callBase(nil), Source: src, RemoteDest: mustRemotePath(t, "/nested"), ExpandIntoDir: true})
		requireErrIs(t, err, ports.ErrRemoteIsDir, "禁止二次容器目录展开")
	})

	t.Run("dangling_symlink_no_clobber_and_replace", func(t *testing.T) {
		requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/dir/dangling"), "/nonexistent/target"), "PutSymlink dangling")
		_, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{CallBase: rig.callBase(nil), Source: src, RemoteDest: mustRemotePath(t, "/dir/dangling"), NoClobber: true})
		requireErrIs(t, err, ports.ErrAlreadyExists, "悬空软链必须触发 NoClobber")
		_, err = rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{CallBase: rig.callBase(nil), Source: src, RemoteDest: mustRemotePath(t, "/dir/dangling"), NoClobber: false})
		requireNoErr(t, err, "NoClobber=false 应替换悬空软链")
		if string(mustReadRemote(t, rig.remoteFS, "/dir/dangling")) != "k: v" {
			t.Fatalf("替换悬空软链后内容不符")
		}
	})
}

func TestSCPDownload_ParallelSingleFileZeroOpReadResumeTimesAndRejectSpecial(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	payload := makePatternPayload(22*1024 + 511)
	expDig := security.DigestBytes(payload)
	remTime := time.Date(2025, time.August, 5, 9, 0, 0, 0, time.UTC)
	mustWriteRemote(t, rig.remoteFS, "/pub/pkg.tar", payload)
	requireNoErr(t, rig.remoteFS.Chtimes(ctx, mustRemotePath(t, "/pub/pkg.tar"), remTime, remTime), "remote Chtimes")
	mustWriteRemote(t, rig.remoteFS, "/pub/zero.bin", nil)

	res, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/pkg.tar"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/pkg.tar"),
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: 4096, Concurrency: 4, PreserveTimes: true,
		ExpectedDigest: algebraic.Some(expDig),
	})
	requireNoErr(t, err, "parallel SCPDownload")
	if res.FilesDownloaded != 1 || res.BytesTransferred != int64(len(payload)) || !res.ModTimePreserved || res.ChunksTransferred != 6 {
		t.Fatalf("SCPDownload 结果异常: %+v", res)
	}
	if !bytes.Equal(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl/pkg.tar"), payload) {
		t.Fatalf("本地落盘内容不符")
	}
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		info, sErr := root.Stat(mustLocalDest(t, "dl/pkg.tar"))
		requireNoErr(t, sErr, "local Stat")
		if !info.ModTime().Equal(remTime) {
			t.Fatalf("本地 mtime=%v, want %v", info.ModTime(), remTime)
		}
		return nil
	}), "verify local mtime")

	_, err = rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/pkg.tar"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/pkg.tar"),
		SymlinkPolicy: pathalg.SymlinkReject, NoClobber: true,
	})
	requireErrIs(t, err, ports.ErrAlreadyExists, "本地 NoClobber 必须拦截")

	zRes, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/zero.bin"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/zero.bin"),
		SymlinkPolicy: pathalg.SymlinkReject,
	})
	requireNoErr(t, err, "0-byte SCPDownload")
	if zRes.BytesTransferred != 0 || len(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl/zero.bin")) != 0 {
		t.Fatalf("0 字节下载异常: %+v", zRes)
	}

	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/pub/safe_link"), "pkg.tar"), "PutSymlink safe_link")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/pub/esc_link"), "../../../etc/passwd"), "PutSymlink esc_link")
	_, err = rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/safe_link"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/safe_link"), SymlinkPolicy: pathalg.SymlinkReject,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "SymlinkReject 须拒绝单软链下载")
	slRes, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/safe_link"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/safe_link"), SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireNoErr(t, err, "SymlinkContainedRelative 安全单软链下载")
	if slRes.SymlinksCreated != 1 {
		t.Fatalf("SymlinksCreated=%d, want 1", slRes.SymlinksCreated)
	}
	_, err = rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/esc_link"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/esc_link"), SymlinkPolicy: pathalg.SymlinkContainedRelative,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "越界单软链必须拒绝")

	_, err = rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/pkg.tar"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/other.tar"),
		SymlinkPolicy: pathalg.SymlinkFollowOperatorSource,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "下载禁止 SymlinkFollowOperatorSource")

	fifoAnchor, err := ports.NewRemoteFileAnchor(ports.RemoteFileOther, false, 0, 0)
	requireNoErr(t, err, "NewRemoteFileAnchor(Other)")
	fifoStat, err := ports.NewRemoteFileStat(ports.RemoteFileStatSpec{Path: mustRemotePath(t, "/pub/fifo"), Anchor: fifoAnchor})
	requireNoErr(t, err, "NewRemoteFileStat(Other)")
	rig.dialer.mu.Lock()
	rig.dialer.onLstatOverride = func(p pathalg.RemotePath) (ports.RemoteFileStat, bool, error) {
		return fifoStat, p.String() == "/pub/fifo", nil
	}
	rig.dialer.mu.Unlock()
	_, err = rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/pub/fifo"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/fifo"),
		SymlinkPolicy: pathalg.SymlinkReject,
	})
	requireErrIs(t, err, transfer.ErrRemoteObjectUnsupported, "必须拒绝 RemoteFileOther 特殊对象")
}

func TestSCPDownload_RecursiveTreeSymlinkPolicyCollisionsAndDirMtime(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	subTime := time.Date(2025, time.April, 20, 14, 0, 0, 0, time.UTC)
	mustWriteRemote(t, rig.remoteFS, "/tree/sub/a.txt", []byte("hello-a"))
	mustWriteRemote(t, rig.remoteFS, "/tree/root.txt", []byte("hello-root"))
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tree/sub/rel_link"), "../root.txt"), "safe rel symlink")
	requireNoErr(t, rig.remoteFS.Chtimes(ctx, mustRemotePath(t, "/tree/sub"), subTime, subTime), "dir chtimes")

	_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/tree"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "out-reject"),
		Recursive: true, SymlinkPolicy: pathalg.SymlinkReject,
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "SymlinkReject 须拒绝目录树内软链")

	res, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/tree"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "out-ok"),
		Recursive: true, SymlinkPolicy: pathalg.SymlinkContainedRelative, PreserveTimes: true,
	})
	requireNoErr(t, err, "recursive SCPDownload with safe relative symlink")
	if res.FilesDownloaded != 2 || res.DirsCreated != 2 || res.SymlinksCreated != 1 || !res.ModTimePreserved {
		t.Fatalf("递归下载结果异常: %+v", res)
	}
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		info, sErr := root.Lstat(mustLocalDest(t, "out-ok/sub"))
		requireNoErr(t, sErr, "Lstat out-ok/sub")
		if !info.ModTime().Equal(subTime) {
			t.Fatalf("目录 mtime 未自底向上保留: got=%v want=%v", info.ModTime(), subTime)
		}
		return nil
	}), "verify dir mtime")

	t.Run("adversarial_escaping_relative_symlink_rejected", func(t *testing.T) {
		mustWriteRemote(t, rig.remoteFS, "/badtree/sub/f.txt", []byte("x"))
		requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/badtree/sub/esc"), "../../../../etc/passwd"), "escaping symlink")
		_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/badtree"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "out-esc"),
			Recursive: true, SymlinkPolicy: pathalg.SymlinkContainedRelative,
		})
		requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "越界相对软链必须拒绝")
	})

	t.Run("adversarial_case_collision_rejected", func(t *testing.T) {
		mustWriteRemote(t, rig.remoteFS, "/coltree/Cafe", []byte("1"))
		mustWriteRemote(t, rig.remoteFS, "/coltree/cafe", []byte("2"))
		_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/coltree"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "out-col"),
			Recursive: true, SymlinkPolicy: pathalg.SymlinkReject,
		})
		requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "大小写碰撞路径必须拒绝")
	})

	t.Run("adversarial_windows_reserved_name_rejected", func(t *testing.T) {
		mustWriteRemote(t, rig.remoteFS, "/wintree/CON", []byte("x"))
		_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/wintree"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "out-win"),
			Recursive: true, SymlinkPolicy: pathalg.SymlinkReject,
		})
		if err == nil {
			t.Fatalf("Windows 保留名 CON 必须拒绝")
		}
	})

	t.Run("adversarial_max_files_limit_rejected", func(t *testing.T) {
		_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/tree"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "out-limit"),
			Recursive: true, SymlinkPolicy: pathalg.SymlinkContainedRelative, MaxFiles: 2,
		})
		requireErrIs(t, err, ports.ErrLimitExceeded, "超出 MaxFiles 必须拒绝")
	})
}

func assertHasStartedAndCompleted(t *testing.T, evs []events.Event, expectSucceeded bool) {
	t.Helper()
	var sawStart, sawDone bool
	for _, ev := range evs {
		switch v := ev.(type) {
		case *events.OperationStartedEvent:
			sawStart = true
		case *events.OperationCompletedEvent:
			sawDone = true
			if v.Succeeded() != expectSucceeded {
				t.Fatalf("OperationCompleted.Succeeded=%v, want %v", v.Succeeded(), expectSucceeded)
			}
		case *events.ApprovalChallengeEvent, *events.AuditRecordEvent, *events.BusDroppedEvent,
			*events.DiagnosticEvent, *events.FSMTransitionEvent, *events.MetricSampleEvent,
			*events.OutputChunkEvent, *events.PoolStateEvent, *events.StepEvent, *events.TransferProgressEvent:
		default:
			t.Fatalf("未知事件变体: %T", ev)
		}
	}
	if !sawStart || !sawDone {
		t.Fatalf("事件流缺少 Started/Completed: sawStart=%v sawDone=%v total=%d", sawStart, sawDone, len(evs))
	}
}

func TestSCPUpload_ExpandIntoDirRound2ProtectionAndDrift(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous,
		protectedPats: []string{"/etc/**", "/root/**", "/**/authorized_keys"},
	})
	defer rig.close()
	ctx := context.Background()

	t.Run("round2_blocks_protected_authorized_keys_expansion", func(t *testing.T) {
		requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/home/ops/.ssh"), 0o700), "MkdirAll .ssh")
		requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp"), 0o755), "MkdirAll /tmp")
		requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/link_ssh"), "/home/ops/.ssh"), "PutSymlink link_ssh")
		requireNoErr(t, rig.opReadFS.PutFile(mustLocalSource(t, "/local/authorized_keys"), []byte("ssh-ed25519 AAAA")), "PutFile authorized_keys")
		akSrc, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/local/authorized_keys"), pathalg.SymlinkReject)
		requireNoErr(t, err, "NewOperatorUploadSource")

		for _, target := range []string{"/home/ops/.ssh", "/tmp/link_ssh"} {
			_, err = rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
				CallBase: rig.callBase(nil), Source: akSrc, RemoteDest: mustRemotePath(t, target), ExpandIntoDir: true,
			})
			requireErrIs(t, err, gate.ErrApprovalRequired, "ExpandIntoDir 展开至 "+target+"/authorized_keys 必须被 Round-2 拦截")
		}
		if _, sErr := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/home/ops/.ssh/authorized_keys")); sErr == nil {
			t.Fatalf("/home/ops/.ssh/authorized_keys 不得被写入")
		}
	})

	t.Run("toctou_symlink_drift_escalates_zero_writes", func(t *testing.T) {
		assertExpandIntoDirTOCTOUDrift(t, ctx, rig)
	})
}

func assertExpandIntoDirTOCTOUDrift(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/tmp/drop"), 0o755), "MkdirAll /tmp/drop")
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/etc"), 0o755), "MkdirAll /etc")
	requireNoErr(t, rig.opReadFS.PutFile(mustLocalSource(t, "/local/normal.txt"), []byte("hello")), "PutFile normal.txt")
	normSrc, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/local/normal.txt"), pathalg.SymlinkReject)
	requireNoErr(t, err, "normSrc")
	var lstatHits atomic.Int64
	rig.dialer.mu.Lock()
	rig.dialer.onLstatOverride = func(p pathalg.RemotePath) (ports.RemoteFileStat, bool, error) {
		var z ports.RemoteFileStat
		if p.String() == "/tmp/drop" && lstatHits.Add(1) == 2 {
			if rErr := rig.remoteFS.RemoveDir(ctx, mustRemotePath(t, "/tmp/drop")); rErr != nil {
				return z, false, rErr
			}
			if sErr := rig.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/drop"), "/etc"); sErr != nil {
				return z, false, sErr
			}
		}
		return z, false, nil
	}
	rig.dialer.mu.Unlock()
	_, err = rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: normSrc, RemoteDest: mustRemotePath(t, "/tmp/drop"), ExpandIntoDir: true,
	})
	requireErrIs(t, err, gate.ErrScopeEscalated, "ExpandIntoDir 漂移至 /etc 必须触发 ErrScopeEscalated")
	if _, sErr := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/etc/normal.txt")); sErr == nil {
		t.Fatalf("/etc/normal.txt 不得被写入")
	}
}

func TestSCPUpload_ResumePrefixVerificationResistsSparseHolesAndSwappedSource(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	ctx := context.Background()

	const chunkSz = 4096
	payloadA := makePatternPayload(3 * chunkSz)
	payloadB := bytes.Repeat([]byte{0x5a, 0xa5, 0x3c, 0xc3}, 3*chunkSz/4)
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/up"), 0o755), "MkdirAll /up")
	dest := mustRemotePath(t, "/up/file.bin")
	sum := sha256.Sum256([]byte("xops.scp.upload.v1\x00" + dest.String()))
	stagePath := mustRemotePath(t, "/up/.xops-stage-"+hex.EncodeToString(sum[:12])+".part")

	t.Run("repair_sparse_hole_and_reuse_verified_chunks", func(t *testing.T) {
		requireNoErr(t, rig.remoteFS.WriteChunk(ctx, stagePath, chunkSz, bytes.NewReader(payloadA[chunkSz:2*chunkSz]), chunkSz), "seed chunk 1")
		requireNoErr(t, rig.remoteFS.WriteChunk(ctx, stagePath, 2*chunkSz, bytes.NewReader(payloadA[2*chunkSz:]), chunkSz), "seed chunk 2")
		requireNoErr(t, rig.opReadFS.PutFile(mustLocalSource(t, "/local/a.bin"), payloadA), "PutFile a.bin")
		srcA, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/local/a.bin"), pathalg.SymlinkReject)
		requireNoErr(t, err, "srcA")
		resA, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: srcA, RemoteDest: dest, ChunkSize: chunkSz, Concurrency: 4, Resume: true,
		})
		requireNoErr(t, err, "SCPUpload Resume sparse hole repair")
		if resA.ResumedBytes != 2*chunkSz || resA.ChunksTransferred != 1 || !bytes.Equal(mustReadRemote(t, rig.remoteFS, dest.String()), payloadA) {
			t.Fatalf("稀疏空洞修复结果异常: res=%+v", resA)
		}
	})

	t.Run("same_size_swapped_source_reuploads_all_chunks", func(t *testing.T) {
		requireNoErr(t, rig.remoteFS.WriteChunk(ctx, stagePath, 0, bytes.NewReader(payloadA), int64(len(payloadA))), "seed stale payloadA stage")
		requireNoErr(t, rig.opReadFS.PutFile(mustLocalSource(t, "/local/b.bin"), payloadB), "PutFile b.bin")
		srcB, err := transfer.NewOperatorUploadSource(mustLocalSource(t, "/local/b.bin"), pathalg.SymlinkReject)
		requireNoErr(t, err, "srcB")
		resB, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: srcB, RemoteDest: dest, ChunkSize: chunkSz, Concurrency: 4, Resume: true,
		})
		requireNoErr(t, err, "SCPUpload Resume swapped source")
		if resB.ResumedBytes != 0 || resB.ChunksTransferred != 3 || !bytes.Equal(mustReadRemote(t, rig.remoteFS, dest.String()), payloadB) {
			t.Fatalf("换源续传结果异常: res=%+v", resB)
		}
	})
}

func TestSCPDownload_OrderedWindowResumeIsolationAndSymlinkOverwrite(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	const chunkSz = 4096
	payload1 := makePatternPayload(4 * chunkSz)
	t1 := time.Date(2025, time.October, 1, 10, 0, 0, 0, time.UTC)
	mustWriteRemote(t, rig.remoteFS, "/dl/data.bin", payload1)
	requireNoErr(t, rig.remoteFS.Chtimes(ctx, mustRemotePath(t, "/dl/data.bin"), t1, t1), "Chtimes t1")

	t.Run("ordered_sliding_window_interrupt_and_resume", func(t *testing.T) {
		assertOrderedWindowInterruptAndResume(t, ctx, rig, chunkSz, payload1)
	})

	t.Run("remote_source_change_invalidates_stage_token", func(t *testing.T) {
		payload2 := bytes.Repeat([]byte{0x77, 0x88, 0x99, 0xaa}, chunkSz)
		t2 := t1.Add(time.Hour)
		mustWriteRemote(t, rig.remoteFS, "/dl/data.bin", payload2)
		requireNoErr(t, rig.remoteFS.Chtimes(ctx, mustRemotePath(t, "/dl/data.bin"), t2, t2), "Chtimes t2")
		resChanged, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dl/data.bin"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "ordered/data.bin"),
			SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: chunkSz, Concurrency: 3, Resume: true,
		})
		requireNoErr(t, err, "换源后 SCPDownload Resume")
		if resChanged.ResumedBytes != 0 || !bytes.Equal(mustReadLocal(t, rig.scopedFS, rig.localRoot, "ordered/data.bin"), payload2) {
			t.Fatalf("远端源变更后不得复用旧暂存: %+v", resChanged)
		}
	})

	t.Run("local_symlink_overwrite_semantics", func(t *testing.T) {
		assertLocalSymlinkOverwriteSemantics(t, rig)
	})
}

func assertOrderedWindowInterruptAndResume(t *testing.T, ctx context.Context, rig *transferTestRig, chunkSz int64, payload1 []byte) {
	t.Helper()
	chunk2Read := make(chan struct{})
	chunk0Written := make(chan struct{})
	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = func(rCtx context.Context, _ pathalg.RemotePath, offset, _ int64) error {
		switch offset {
		case 2 * chunkSz:
			close(chunk2Read)
		case 3 * chunkSz:
			close(chunk0Written)
		case chunkSz:
			select {
			case <-chunk2Read:
			case <-rCtx.Done():
				return rCtx.Err()
			}
			select {
			case <-chunk0Written:
			case <-rCtx.Done():
				return rCtx.Err()
			}
			return ports.ErrClosed
		}
		return nil
	}
	rig.dialer.mu.Unlock()
	_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dl/data.bin"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "ordered/data.bin"),
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: chunkSz, Concurrency: 3, Resume: true,
	})
	requireErrIs(t, err, ports.ErrClosed, "chunk 1 模拟中断应失败并保留严格连续前缀")
	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = nil
	rig.dialer.mu.Unlock()

	resResume, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dl/data.bin"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "ordered/data.bin"),
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: chunkSz, Concurrency: 3, Resume: true,
	})
	requireNoErr(t, err, "有序续传 SCPDownload")
	if resResume.ResumedBytes != chunkSz || resResume.ChunksTransferred != 3 || !bytes.Equal(mustReadLocal(t, rig.scopedFS, rig.localRoot, "ordered/data.bin"), payload1) {
		t.Fatalf("有序续传结果异常: %+v", resResume)
	}
}

func assertLocalSymlinkOverwriteSemantics(t *testing.T, rig *transferTestRig) {
	t.Helper()
	ctx := context.Background()
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/dl/sym"), "target.txt"), "PutSymlink /dl/sym")
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		if _, err := root.WriteChunk(mustLocalDest(t, "sym_over_file"), 0, bytes.NewReader([]byte("old")), 3, 0o600); err != nil {
			return err
		}
		if err := root.CreateSymlink(mustLocalDest(t, "sym_over_sym"), "old.txt"); err != nil {
			return err
		}
		return root.MkdirAll(mustLocalDest(t, "sym_over_dir"), 0o755)
	}), "seed local overwrite targets")

	for _, name := range []string{"sym_over_file", "sym_over_sym"} {
		_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dl/sym"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, name),
			SymlinkPolicy: pathalg.SymlinkContainedRelative, NoClobber: true,
		})
		requireErrIs(t, err, ports.ErrAlreadyExists, "NoClobber=true 必须阻断软链覆写 "+name)
		res, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
			CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dl/sym"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, name),
			SymlinkPolicy: pathalg.SymlinkContainedRelative, NoClobber: false,
		})
		requireNoErr(t, err, "NoClobber=false 覆写 "+name)
		if res.SymlinksCreated != 1 {
			t.Fatalf("SymlinksCreated=%d, want 1", res.SymlinksCreated)
		}
	}
	_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: mustRemotePath(t, "/dl/sym"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "sym_over_dir"),
		SymlinkPolicy: pathalg.SymlinkContainedRelative, NoClobber: false,
	})
	if !errors.Is(err, ports.ErrRemoteIsDir) {
		t.Fatalf("软链禁止覆写已有目录: got %v, want ErrRemoteIsDir", err)
	}
}

func TestSCPDownload_MidTransferSourceSwapAndSymlinkDriftBeforeRename(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertSCPDownloadAnchorSwapRejected(t)
	assertSCPDownloadSymlinkDriftRejected(t)
}

func assertSCPDownloadAnchorSwapRejected(t *testing.T) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	const chunkSz = 4096
	orig := makePatternPayload(2 * chunkSz)
	swapped := bytes.Repeat([]byte{0xde, 0xad, 0xbe, 0xef}, 2*chunkSz/4)
	srcPath := mustRemotePath(t, "/pub/swap.bin")
	mustWriteRemote(t, rig.remoteFS, srcPath.String(), orig)

	var injected atomic.Bool
	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = func(_ context.Context, p pathalg.RemotePath, offset, _ int64) error {
		if p.Equal(srcPath) && offset == chunkSz && injected.CompareAndSwap(false, true) {
			mustWriteRemote(t, rig.remoteFS, srcPath.String(), swapped)
		}
		return nil
	}
	rig.dialer.mu.Unlock()

	_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: srcPath,
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/swap.bin"),
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: chunkSz, Concurrency: 1, Resume: true,
	})
	requireErrIs(t, err, ports.ErrRemoteAnchorMismatch, "SCPDownload 传输窗口内远端换源必须在 Rename 前拒绝")
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		_, lErr := root.Lstat(mustLocalDest(t, "dl/swap.bin"))
		requireErrIs(t, lErr, ports.ErrNotFound, "失配后本地目标文件不得提交落盘")
		return nil
	}), "check no local swap.bin")

	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = nil
	rig.dialer.mu.Unlock()
	res, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: srcPath,
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/swap.bin"),
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: chunkSz, Concurrency: 2, Resume: true,
	})
	requireNoErr(t, err, "清理暂存后重新下载应成功")
	if res.ResumedBytes != 0 || !bytes.Equal(mustReadLocal(t, rig.scopedFS, rig.localRoot, "dl/swap.bin"), swapped) {
		t.Fatalf("重下不得复用已清理的混合暂存: res=%+v", res)
	}
}

func assertSCPDownloadSymlinkDriftRejected(t *testing.T) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous, omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	const chunkSz = 4096
	srcPath := mustRemotePath(t, "/tmp/pub/drift.bin")
	mustWriteRemote(t, rig.remoteFS, srcPath.String(), makePatternPayload(2*chunkSz))
	mustWriteRemote(t, rig.remoteFS, "/etc/shadow", bytes.Repeat([]byte("S"), 2*chunkSz))

	var drifted atomic.Bool
	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = func(hCtx context.Context, p pathalg.RemotePath, offset, _ int64) error {
		if p.Equal(srcPath) && offset == chunkSz && drifted.CompareAndSwap(false, true) {
			if rErr := rig.remoteFS.Remove(hCtx, srcPath); rErr != nil {
				return rErr
			}
			return rig.remoteFS.PutSymlink(srcPath, "/etc/shadow")
		}
		return nil
	}
	rig.dialer.mu.Unlock()

	_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(nil), RemoteSource: srcPath,
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dl/drift.bin"),
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: chunkSz, Concurrency: 1,
	})
	requireErrIs(t, err, gate.ErrScopeEscalated, "StrictAgent 下 SCPDownload 传输中软链漂移至 /etc/shadow 必须返回 ErrScopeEscalated")
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		_, lErr := root.Lstat(mustLocalDest(t, "dl/drift.bin"))
		requireErrIs(t, lErr, ports.ErrNotFound, "漂移拦截后本地目标文件不得落盘")
		return nil
	}), "check no local drift.bin")
}

func TestSCPUpload_RecursiveScopedDirectoryAndAdversarialGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertRecursiveSCPUploadHappyPath(t)
	assertRecursiveSCPUploadAdversarialGuards(t)
}

func seedRecursiveUploadLocalTree(t *testing.T, rig *transferTestRig, payload1, payload2 []byte, rootMtime, subMtime, fileMtime time.Time) {
	t.Helper()
	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		for _, d := range []string{"tree/sub", "tree/empty"} {
			if err := root.MkdirAll(mustLocalDest(t, d), 0o750); err != nil {
				return err
			}
		}
		if _, err := root.WriteChunk(mustLocalDest(t, "tree/root.bin"), 0, bytes.NewReader(payload1), int64(len(payload1)), 0o640); err != nil {
			return err
		}
		if _, err := root.WriteChunk(mustLocalDest(t, "tree/sub/cfg.txt"), 0, bytes.NewReader(payload2), int64(len(payload2)), 0o600); err != nil {
			return err
		}
		if err := root.Chtimes(mustLocalDest(t, "tree/sub/cfg.txt"), fileMtime, fileMtime); err != nil {
			return err
		}
		if err := root.Chtimes(mustLocalDest(t, "tree/sub"), subMtime, subMtime); err != nil {
			return err
		}
		return root.Chtimes(mustLocalDest(t, "tree"), rootMtime, rootMtime)
	}), "seed recursive local tree")
}

func assertRecursiveSCPUploadHappyPath(t *testing.T) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{omitOperatorRead: true})
	defer rig.close()
	ctx := context.Background()

	rootMtime := time.Date(2025, time.March, 10, 10, 0, 0, 0, time.UTC)
	subMtime := time.Date(2025, time.March, 11, 11, 0, 0, 0, time.UTC)
	fileMtime := time.Date(2025, time.March, 12, 12, 0, 0, 0, time.UTC)
	payload1, payload2 := makePatternPayload(9*1024+17), []byte("nested-config-body")
	seedRecursiveUploadLocalTree(t, rig, payload1, payload2, rootMtime, subMtime, fileMtime)

	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/deploy"), 0o755), "MkdirAll /deploy")
	src, err := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "tree"))
	requireNoErr(t, err, "NewScopedUploadSource")

	auditBefore := len(rig.auditClust.Entries())
	res, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: src, RemoteDest: mustRemotePath(t, "/deploy"),
		Recursive: true, ExpandIntoDir: true, PreserveMode: true, PreserveTimes: true,
		SymlinkPolicy: pathalg.SymlinkReject, ChunkSize: 4096, Concurrency: 2,
	})
	requireNoErr(t, err, "Recursive SCPUpload")
	if res.RemotePath.String() != "/deploy/tree" || res.FilesUploaded != 2 || res.DirsCreated != 3 || !res.ModTimePreserved || res.BytesTransferred != int64(len(payload1)+len(payload2)) {
		t.Fatalf("递归上传汇总失配: %+v", res)
	}
	if gotAudits := len(rig.auditClust.Entries()) - auditBefore; gotAudits != 2 {
		t.Fatalf("递归上传必须收口为单次 Gate 鉴权(2 条审计)，实际=%d", gotAudits)
	}
	if !bytes.Equal(mustReadRemote(t, rig.remoteFS, "/deploy/tree/root.bin"), payload1) || !bytes.Equal(mustReadRemote(t, rig.remoteFS, "/deploy/tree/sub/cfg.txt"), payload2) {
		t.Fatalf("远端递归上传文件内容不符")
	}
	stRoot, err := rig.remoteFS.Stat(ctx, mustRemotePath(t, "/deploy/tree"))
	requireNoErr(t, err, "Stat /deploy/tree")
	stSub, err := rig.remoteFS.Stat(ctx, mustRemotePath(t, "/deploy/tree/sub"))
	requireNoErr(t, err, "Stat /deploy/tree/sub")
	stCfg, err := rig.remoteFS.Stat(ctx, mustRemotePath(t, "/deploy/tree/sub/cfg.txt"))
	requireNoErr(t, err, "Stat cfg.txt")
	if !stRoot.ModTime().Equal(rootMtime) || !stSub.ModTime().Equal(subMtime) || !stCfg.ModTime().Equal(fileMtime) || stCfg.Perm() != 0o600 {
		t.Fatalf("自底向上目录/文件 mtime 或 perm 失配: root=%v sub=%v cfg=%v perm=%#o", stRoot.ModTime(), stSub.ModTime(), stCfg.ModTime(), stCfg.Perm())
	}

	_, err = rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
		CallBase: rig.callBase(nil), Source: src, RemoteDest: mustRemotePath(t, "/deploy"),
		Recursive: true, ExpandIntoDir: true, NoClobber: true, SymlinkPolicy: pathalg.SymlinkReject,
	})
	requireErrIs(t, err, ports.ErrAlreadyExists, "递归上传 NoClobber 必须拦截已有文件")
}

func assertRecursiveSCPUploadAdversarialGuards(t *testing.T) {
	t.Helper()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()
	ctx := context.Background()

	requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		if err := root.MkdirAll(mustLocalDest(t, "adv"), 0o755); err != nil {
			return err
		}
		_, err := root.WriteChunk(mustLocalDest(t, "adv/a.txt"), 0, bytes.NewReader([]byte("0123456789")), 10, 0o644)
		return err
	}), "seed adv")
	advSrc, _ := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "adv"))

	t.Run("reject_operator_source_recursive_upload", func(t *testing.T) {
		opSrc, _ := transfer.NewOperatorUploadSource(mustLocalSource(t, "/op/dir"), pathalg.SymlinkReject)
		_, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: opSrc, RemoteDest: mustRemotePath(t, "/dst"),
			Recursive: true, SymlinkPolicy: pathalg.SymlinkReject,
		})
		requireErrIs(t, err, ports.ErrUnsupported, "Operator 源递归上传必须拒绝")
		requireErrIs(t, err, transfer.ErrInvalidRequest, "Operator 源递归上传须保留 ErrInvalidRequest")
		if id, ok := domi18n.ErrorID(err); !ok || id != domi18n.KeyUCTransferRecursiveUploadUnsup {
			t.Fatalf("Operator 源递归上传应使用专用键 %s，实际=(%q, %v) err=%q", domi18n.KeyUCTransferRecursiveUploadUnsup, id, ok, err.Error())
		}
	})

	t.Run("reject_non_reject_symlink_policy", func(t *testing.T) {
		_, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: advSrc, RemoteDest: mustRemotePath(t, "/dst"),
			Recursive: true, SymlinkPolicy: pathalg.SymlinkContainedRelative,
		})
		requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "递归上传仅允许 SymlinkReject")
	})

	t.Run("enforce_max_files_and_max_total_bytes", func(t *testing.T) {
		_, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: advSrc, RemoteDest: mustRemotePath(t, "/dst1"),
			Recursive: true, SymlinkPolicy: pathalg.SymlinkReject, MaxFiles: 1,
		})
		requireErrIs(t, err, ports.ErrLimitExceeded, "MaxFiles 超限必须拦截")
		_, err = rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: advSrc, RemoteDest: mustRemotePath(t, "/dst2"),
			Recursive: true, SymlinkPolicy: pathalg.SymlinkReject, MaxTotalBytes: 5,
		})
		requireErrIs(t, err, fsm.ErrTransferSizeExceeded, "MaxTotalBytes 超限必须拦截")
	})

	t.Run("reject_tree_containing_symlink_with_zero_remote_writes", func(t *testing.T) {
		requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
			return root.CreateSymlink(mustLocalDest(t, "adv/bad_link"), "a.txt")
		}), "CreateSymlink bad_link")
		_, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: advSrc, RemoteDest: mustRemotePath(t, "/dst_sym"),
			Recursive: true, SymlinkPolicy: pathalg.SymlinkReject,
		})
		requireErrIs(t, err, ports.ErrSymlinkRejected, "目录内软链必须写前拦截")
		if _, lErr := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/dst_sym")); !errors.Is(lErr, ports.ErrNotFound) {
			t.Fatalf("软链拦截后不得在远端创建目录: err=%v", lErr)
		}
	})

	t.Run("inv_b4_reject_dir_expansion_colliding_with_regular_file", func(t *testing.T) {
		requireNoErr(t, rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
			return root.Remove(mustLocalDest(t, "adv/bad_link"))
		}), "remove bad_link")
		mustWriteRemote(t, rig.remoteFS, "/box/adv", []byte("blocking-file"))
		_, err := rig.svc.SCPUpload(ctx, transfer.SCPUploadRequest{
			CallBase: rig.callBase(nil), Source: advSrc, RemoteDest: mustRemotePath(t, "/box"),
			Recursive: true, ExpandIntoDir: true, SymlinkPolicy: pathalg.SymlinkReject,
		})
		requireErrIs(t, err, ports.ErrAlreadyExists, "目录展开碰撞已有非目录文件必须拒绝")
	})
}
