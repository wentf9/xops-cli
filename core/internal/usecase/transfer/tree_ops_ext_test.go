package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func seedLocalScopedFile(t *testing.T, scoped *sim.SimScopedRootFS, root pathalg.LocalDir, rel string, data []byte, mtime time.Time) {
	t.Helper()
	dest := mustLocalDest(t, rel)
	err := scoped.WithRoot(root, func(h ports.RootHandle) error {
		if parent, ok := dest.Parent(); ok {
			if mErr := h.MkdirAll(parent, 0o755); mErr != nil {
				return mErr
			}
		}
		if aErr := h.AtomicReplace(dest, 0o644, func(w io.Writer) error {
			_, wErr := w.Write(data)
			return wErr
		}); aErr != nil {
			return aErr
		}
		if !mtime.IsZero() {
			return h.Chtimes(dest, mtime, mtime)
		}
		return nil
	})
	requireNoErr(t, err, "seedLocalScopedFile("+rel+")")
}

func TestRemoveTree_PostOrderSymlinkSafetyRiskFloorAndLimits(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig := newTransferRig(t, rigOptions{})
	defer rig.close()

	mustWriteRemote(t, rig.remoteFS, "/outside/victim.txt", []byte("keep-me"))
	mustWriteRemote(t, rig.remoteFS, "/work/tree/a.txt", []byte("a"))
	mustWriteRemote(t, rig.remoteFS, "/work/tree/sub/b.txt", []byte("b"))
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/work/tree/sub/escape_link"), "/outside"), "PutSymlink escape")
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/work/top_link"), "/outside/victim.txt"), "PutSymlink top")

	resLink, err := rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/work/top_link"),
	})
	requireNoErr(t, err, "RemoveTree(top_link)")
	if resLink.FilesRemoved != 1 || resLink.DirsRemoved != 0 || resLink.TotalRemoved != 1 {
		t.Fatalf("顶层软链删除统计异常: %+v", resLink)
	}
	if string(mustReadRemote(t, rig.remoteFS, "/outside/victim.txt")) != "keep-me" {
		t.Fatal("RemoveTree 绝不能跟随软链删除外部目标")
	}

	resDir, err := rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/work/tree"),
	})
	requireNoErr(t, err, "RemoveTree(/work/tree)")
	if resDir.FilesRemoved != 3 || resDir.DirsRemoved != 2 || resDir.TotalRemoved != 5 {
		t.Fatalf("后序目录删除统计异常: %+v", resDir)
	}
	if _, err := rig.remoteFS.Lstat(ctx, mustRemotePath(t, "/work/tree")); !errors.Is(err, ports.ErrNotFound) {
		t.Fatalf("/work/tree 应已被删除，实际=%v", err)
	}
	if string(mustReadRemote(t, rig.remoteFS, "/outside/victim.txt")) != "keep-me" {
		t.Fatal("目录内软链绝不能影响 /outside/victim.txt")
	}

	_, err = rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/"),
	})
	requireErrIs(t, err, ports.ErrPermissionDenied, "RemoveTree(/) 必须拒绝")

	for i := range 5 {
		mustWriteRemote(t, rig.remoteFS, fmt.Sprintf("/lim/f%d.txt", i), []byte("x"))
	}
	_, err = rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/lim"), MaxEntries: 3,
	})
	requireErrIs(t, err, ports.ErrLimitExceeded, "超出 MaxEntries 必须中止返回 ErrLimitExceeded")

	var deepPath strings.Builder
	deepPath.WriteString("/deep")
	for i := range 66 {
		fmt.Fprintf(&deepPath, "/d%d", i)
	}
	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, deepPath.String()), 0o755), "MkdirAll deep")
	_, err = rig.svc.RemoveTree(ctx, transfer.RemoveTreeRequest{
		CallBase: rig.callBase(nil), Path: mustRemotePath(t, "/deep"),
	})
	requireErrIs(t, err, ports.ErrLimitExceeded, "超过 64 层深度必须返回 ErrLimitExceeded")

	rigStrict := newTransferRig(t, rigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThresh: security.RiskDangerous,
	})
	defer rigStrict.close()
	mustWriteRemote(t, rigStrict.remoteFS, "/var/outside.txt", []byte("safe"))
	mustWriteRemote(t, rigStrict.remoteFS, "/tmp/safe_rm/f.txt", []byte("1"))
	requireNoErr(t, rigStrict.remoteFS.PutSymlink(mustRemotePath(t, "/tmp/safe_rm/ext_link"), "/var/outside.txt"), "PutSymlink ext_link")
	baseSafe := rigStrict.callBase(nil)
	baseSafe.Risk = algebraic.Some(security.RiskSafe)
	rmReq := transfer.RemoveTreeRequest{CallBase: baseSafe, Path: mustRemotePath(t, "/tmp/safe_rm")}
	_, err = rigStrict.svc.RemoveTree(ctx, rmReq)
	requireErrIs(t, err, gate.ErrApprovalRequired, "RemoveTree 风险下界恒为 RiskDangerous，不得被 RiskSafe 降级")
	approver := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	approver.SetDecision(ports.ApprovalDecisionApproved)
	rmReq.Approver = approver
	sRes, err := rigStrict.svc.RemoveTree(ctx, rmReq)
	requireNoErr(t, err, "StrictAgent RemoveTree approved with internal symlink")
	if sRes.FilesRemoved != 2 || sRes.DirsRemoved != 1 {
		t.Fatalf("StrictAgent RemoveTree 统计异常: %+v", sRes)
	}
	if string(mustReadRemote(t, rigStrict.remoteFS, "/var/outside.txt")) != "safe" {
		t.Fatal("StrictAgent RemoveTree 绝不能跟随软链删除 /var/outside.txt")
	}
}

func TestCopyTree_FileDirPreserveOverlapCollisionAndLimits(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()

	tsFile := time.Date(2025, time.April, 12, 10, 0, 0, 0, time.UTC)
	tsDir := time.Date(2025, time.April, 11, 9, 0, 0, 0, time.UTC)
	mustWriteRemote(t, rig.remoteFS, "/src/a.txt", []byte("alpha-data"))
	mustWriteRemote(t, rig.remoteFS, "/src/sub/b.bin", makePatternPayload(12000))
	requireNoErr(t, rig.remoteFS.Chmod(ctx, mustRemotePath(t, "/src/a.txt"), 0o600), "Chmod a.txt")
	requireNoErr(t, rig.remoteFS.Chtimes(ctx, mustRemotePath(t, "/src/a.txt"), tsFile, tsFile), "Chtimes a.txt")
	requireNoErr(t, rig.remoteFS.Chtimes(ctx, mustRemotePath(t, "/src/sub"), tsDir, tsDir), "Chtimes /src/sub")

	requireNoErr(t, rig.remoteFS.MkdirAll(ctx, mustRemotePath(t, "/single"), 0o755), "MkdirAll /single")
	fRes, err := rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/src/a.txt"), DstPath: mustRemotePath(t, "/single/a_copy.txt"),
		PreserveMode: true, PreserveTimes: true,
	})
	requireNoErr(t, err, "CopyTree(single file)")
	if fRes.FilesCopied != 1 || fRes.BytesCopied != 10 || !fRes.Digest.IsSome() || !fRes.ModTimePreserved {
		t.Fatalf("单文件 CopyTree 结果异常: %+v", fRes)
	}
	if string(mustReadRemote(t, rig.remoteFS, "/single/a_copy.txt")) != "alpha-data" {
		t.Fatal("单文件拷贝内容不匹配")
	}

	dRes, err := rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/src"), DstPath: mustRemotePath(t, "/dst"),
		PreserveMode: true, PreserveTimes: true,
	})
	requireNoErr(t, err, "CopyTree(dir)")
	if dRes.FilesCopied != 2 || dRes.DirsCreated != 2 || !dRes.ModTimePreserved {
		t.Fatalf("目录 CopyTree 结果异常: %+v", dRes)
	}
	subStat, err := rig.remoteFS.Stat(ctx, mustRemotePath(t, "/dst/sub"))
	requireNoErr(t, err, "Stat(/dst/sub)")
	if !subStat.ModTime().Equal(tsDir) {
		t.Fatalf("目录 mtime 未自底向上保留: got=%v want=%v", subStat.ModTime(), tsDir)
	}
	aStat, err := rig.remoteFS.Stat(ctx, mustRemotePath(t, "/dst/a.txt"))
	requireNoErr(t, err, "Stat(/dst/a.txt)")
	if aStat.Perm() != 0o600 || !aStat.ModTime().Equal(tsFile) {
		t.Fatalf("文件模式/mtime 未保留: perm=%#o mtime=%v", aStat.Perm(), aStat.ModTime())
	}
	if !bytes.Equal(mustReadRemote(t, rig.remoteFS, "/dst/sub/b.bin"), makePatternPayload(12000)) {
		t.Fatal("目录子文件内容不匹配")
	}

	_, err = rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/src"), DstPath: mustRemotePath(t, "/dst"), NoClobber: true,
	})
	requireErrIs(t, err, ports.ErrAlreadyExists, "NoClobber 应拒绝已存在目录")

	_, err = rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/src"), DstPath: mustRemotePath(t, "/src"),
	})
	requireErrIs(t, err, transfer.ErrInvalidRequest, "同路径自拷贝必须拒绝")
	_, err = rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/src"), DstPath: mustRemotePath(t, "/src/sub/nested"),
	})
	requireErrIs(t, err, transfer.ErrInvalidRequest, "dst inside src 必须拒绝")

	mustWriteRemote(t, rig.remoteFS, "/coll/Readme.txt", []byte("1"))
	mustWriteRemote(t, rig.remoteFS, "/coll/readme.txt", []byte("2"))
	_, err = rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/coll"), DstPath: mustRemotePath(t, "/coll_dst"),
	})
	requireErrIs(t, err, pathalg.ErrNameCollision, "跨平台大小写碰撞必须拦截")

	mustWriteRemote(t, rig.remoteFS, "/sym/ok.txt", []byte("1"))
	requireNoErr(t, rig.remoteFS.PutSymlink(mustRemotePath(t, "/sym/l"), "ok.txt"), "PutSymlink")
	_, err = rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/sym"), DstPath: mustRemotePath(t, "/sym_dst"),
	})
	requireErrIs(t, err, transfer.ErrSymlinkPolicyDenied, "默认 SymlinkReject 应拒绝目录内软链")

	_, err = rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/src"), DstPath: mustRemotePath(t, "/lim_files"), MaxFiles: 1,
	})
	requireErrIs(t, err, ports.ErrLimitExceeded, "超出 MaxFiles 必须拒绝")
	_, err = rig.svc.CopyTree(ctx, transfer.CopyRemoteTreeRequest{
		CallBase: rig.callBase(nil), SrcPath: mustRemotePath(t, "/src"), DstPath: mustRemotePath(t, "/lim_bytes"), MaxTotalBytes: 100,
	})
	requireErrIs(t, err, fsm.ErrTransferSizeExceeded, "超出 MaxTotalBytes 必须拒绝")
}

func assertDualProgressMonotonic(t *testing.T, evs []events.Event, wantTotalBytes uint64, wantFilesTotal uint32) {
	t.Helper()
	var prevBytes uint64
	var prevFiles uint32
	var last *events.TransferProgressEvent
	for _, ev := range evs {
		tp, ok := ev.(*events.TransferProgressEvent)
		if !ok {
			continue
		}
		checkDualProgressEvent(t, tp, wantTotalBytes, wantFilesTotal, prevBytes, prevFiles)
		prevBytes, prevFiles, last = tp.BytesTransferred(), tp.FilesCompleted(), tp
	}
	if last == nil {
		t.Fatal("未收到任何双维度 TransferProgressEvent")
	}
	if last.BytesTransferred() != wantTotalBytes || last.FilesCompleted() != wantFilesTotal {
		t.Fatalf("终态双进度未收敛至完整总量: bytes=%d/%d files=%d/%d",
			last.BytesTransferred(), wantTotalBytes, last.FilesCompleted(), wantFilesTotal)
	}
}

func checkDualProgressEvent(t *testing.T, tp *events.TransferProgressEvent, wantTotalBytes uint64, wantFilesTotal uint32, prevBytes uint64, prevFiles uint32) {
	t.Helper()
	if tp.TotalBytes() != wantTotalBytes || tp.FilesTotal() != wantFilesTotal {
		t.Fatalf("双维度进度总量不符: total=%d(want %d) filesTotal=%d(want %d)",
			tp.TotalBytes(), wantTotalBytes, tp.FilesTotal(), wantFilesTotal)
	}
	if tp.BytesTransferred() < prevBytes || tp.FilesCompleted() < prevFiles {
		t.Fatalf("双维度进度发生倒退: bytes %d->%d files %d->%d",
			prevBytes, tp.BytesTransferred(), prevFiles, tp.FilesCompleted())
	}
	if tp.FilePath() == "" || (tp.FileTotalBytes() > 0 && tp.FileBytesTransferred() > tp.FileTotalBytes()) {
		t.Fatalf("子文件进度异常: path=%q fileDone=%d fileTotal=%d",
			tp.FilePath(), tp.FileBytesTransferred(), tp.FileTotalBytes())
	}
}

type concurrencyBarrierHook struct {
	active, peak atomic.Int64
	ready        chan struct{}
	closed       atomic.Bool
}

func newConcurrencyBarrierHook() *concurrencyBarrierHook {
	return &concurrencyBarrierHook{ready: make(chan struct{})}
}

func (b *concurrencyBarrierHook) hook(_ context.Context, _ pathalg.RemotePath, _, length int64) error {
	if length == 0 {
		return nil
	}
	cur := b.active.Add(1)
	defer b.active.Add(-1)
	for prev := b.peak.Load(); cur > prev; prev = b.peak.Load() {
		if b.peak.CompareAndSwap(prev, cur) {
			break
		}
	}
	if cur >= 2 && b.closed.CompareAndSwap(false, true) {
		close(b.ready)
	}
	if !b.closed.Load() {
		<-b.ready
	}
	return nil
}

func collectStreamConcurrently(ctx context.Context, st *events.OperationStream, op func(context.Context) error) ([]events.Event, error) {
	var evs []events.Event
	err := conc.RunWait(ctx, func(wCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			for {
				ev, ok, nErr := st.Next(c)
				if nErr != nil || !ok {
					return nErr
				}
				evs = append(evs, ev)
			}
		}); gErr != nil {
			return gErr
		}
		return op(wCtx)
	})
	return evs, err
}

func seedConcurrentDirFixtures(t *testing.T, rig *transferTestRig) (map[string][]byte, uint64) {
	t.Helper()
	var totalBytes uint64
	payloads := make(map[string][]byte)
	ts := time.Date(2025, time.May, 1, 12, 0, 0, 0, time.UTC)
	for i := range 6 {
		rel := fmt.Sprintf("updir/g%d/f%d.bin", i%2, i)
		data := makePatternPayload(10000 + i*1024)
		payloads[rel] = data
		totalBytes += uint64(len(data))
		seedLocalScopedFile(t, rig.scopedFS, rig.localRoot, rel, data, ts)
	}
	seedLocalScopedFile(t, rig.scopedFS, rig.localRoot, "updir/empty.txt", nil, ts)
	payloads["updir/empty.txt"] = nil
	return payloads, totalBytes
}

func verifySingleDownloadZeroExtendedProgress(t *testing.T, ctx context.Context, rig *transferTestRig) {
	t.Helper()
	singleStream := mustNewOpStream(t, rig.rng)
	_, err := rig.svc.SCPDownload(ctx, transfer.SCPDownloadRequest{
		CallBase: rig.callBase(singleStream), RemoteSource: mustRemotePath(t, "/srv/updir/g0/f0.bin"),
		LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "single.bin"), ChunkSize: 4096,
	})
	requireNoErr(t, err, "single SCPDownload")
	for _, ev := range drainOpStream(t, singleStream) {
		tp, ok := ev.(*events.TransferProgressEvent)
		if !ok {
			continue
		}
		if tp.FilePath() != "" || tp.FileBytesTransferred() != 0 || tp.FileTotalBytes() != 0 || tp.FilesCompleted() != 0 || tp.FilesTotal() != 0 {
			t.Fatalf("单文件传输扩展进度字段应保持零值: %+v", tp)
		}
	}
}

func TestConcurrentDirUploadDownload_DualProgressAndSessionReuse(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newTransferRig(t, rigOptions{})
	defer rig.close()

	lease, err := rig.svc.OpenSFTPSession(ctx, transfer.OpenSFTPSessionRequest{
		CallBase: rig.callBase(nil), ExplicitCLI: true,
	})
	requireNoErr(t, err, "OpenSFTPSession")
	handle := lease.Handle()
	defer func() { _ = rig.svc.CloseSFTPSession(ctx, handle) }()

	payloads, totalBytes := seedConcurrentDirFixtures(t, rig)

	upBarrier := newConcurrencyBarrierHook()
	rig.dialer.mu.Lock()
	rig.dialer.onWriteChunk = upBarrier.hook
	rig.dialer.mu.Unlock()
	upStream := mustNewOpStream(t, rig.rng)
	src, err := transfer.NewScopedUploadSource(rig.localRoot, mustLocalDest(t, "updir"))
	requireNoErr(t, err, "NewScopedUploadSource")
	upBase := rig.callBase(upStream)
	upBase.SessionHandle = algebraic.Some(handle)
	var upRes transfer.SCPUploadResult
	upEvs, err := collectStreamConcurrently(ctx, upStream, func(c context.Context) error {
		var uErr error
		upRes, uErr = rig.svc.SCPUpload(c, transfer.SCPUploadRequest{
			CallBase: upBase, Source: src, RemoteDest: mustRemotePath(t, "/srv/updir"),
			Recursive: true, PreserveTimes: true, Concurrency: 4, ChunkSize: 4096,
		})
		return uErr
	})
	rig.dialer.mu.Lock()
	rig.dialer.onWriteChunk = nil
	rig.dialer.mu.Unlock()
	requireNoErr(t, err, "concurrent SCPUpload")
	if upRes.FilesUploaded != 7 || uint64(upRes.BytesTransferred) != totalBytes || upBarrier.peak.Load() < 2 {
		t.Fatalf("并发目录上传异常: files=%d bytes=%d(want %d) peak=%d",
			upRes.FilesUploaded, upRes.BytesTransferred, totalBytes, upBarrier.peak.Load())
	}
	assertDualProgressMonotonic(t, upEvs, totalBytes, 7)
	for rel, want := range payloads {
		if got := mustReadRemote(t, rig.remoteFS, "/srv/"+rel); !bytes.Equal(got, want) {
			t.Fatalf("上传文件 /srv/%s 内容不匹配", rel)
		}
	}

	dlBarrier := newConcurrencyBarrierHook()
	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = dlBarrier.hook
	rig.dialer.mu.Unlock()
	dlStream := mustNewOpStream(t, rig.rng)
	dlBase := rig.callBase(dlStream)
	dlBase.SessionHandle = algebraic.Some(handle)
	var dlRes transfer.SCPDownloadResult
	dlEvs, err := collectStreamConcurrently(ctx, dlStream, func(c context.Context) error {
		var dErr error
		dlRes, dErr = rig.svc.SCPDownload(c, transfer.SCPDownloadRequest{
			CallBase: dlBase, RemoteSource: mustRemotePath(t, "/srv/updir"),
			LocalRoot: rig.localRoot, LocalDest: mustLocalDest(t, "dldir"),
			Recursive: true, PreserveTimes: true, Concurrency: 4, ChunkSize: 4096,
		})
		return dErr
	})
	rig.dialer.mu.Lock()
	rig.dialer.onReadChunk = nil
	rig.dialer.mu.Unlock()
	requireNoErr(t, err, "concurrent SCPDownload")
	if dlRes.FilesDownloaded != 7 || uint64(dlRes.BytesTransferred) != totalBytes || dlBarrier.peak.Load() < 2 {
		t.Fatalf("并发目录下载异常: files=%d bytes=%d(want %d) peak=%d",
			dlRes.FilesDownloaded, dlRes.BytesTransferred, totalBytes, dlBarrier.peak.Load())
	}
	assertDualProgressMonotonic(t, dlEvs, totalBytes, 7)
	for rel, want := range payloads {
		locRel := "dldir/" + strings.TrimPrefix(rel, "updir/")
		if got := mustReadLocal(t, rig.scopedFS, rig.localRoot, locRel); !bytes.Equal(got, want) {
			t.Fatalf("下载文件 %s 内容不匹配", locRel)
		}
	}

	verifySingleDownloadZeroExtendedProgress(t, ctx, rig)
}
