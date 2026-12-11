package engine_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"io/fs"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngine_SFTPSession_RegularFullLifecycleAndConcurrentProgress(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newSFTPSessRig(t, sftpSessRigOpts{interactiveTerm: true})
	defer rig.close(t)

	vfsSpec, err := engine.NewRemoteStatVFS(engine.RemoteStatVFSSpec{
		BlockSize: 4096, TotalBlocks: 2000, FreeBlocks: 1500, AvailableBlocks: 1200,
	})
	if err != nil {
		t.Fatalf("NewRemoteStatVFS: %v", err)
	}
	rig.rfs.SetStatVFS(algebraic.Some(vfsSpec))
	workDir := mustSFTPRemotePath(t, "/work/app")
	if err := rig.rfs.MkdirAll(ctx, workDir, 0o755); err != nil {
		t.Fatalf("seed remote dir: %v", err)
	}
	linkPath := mustSFTPRemotePath(t, "/work/app/latest.link")
	if err := rig.rfs.PutSymlink(linkPath, "hello.txt"); err != nil {
		t.Fatalf("PutSymlink: %v", err)
	}

	sess, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession: %v", err)
	}
	assertRegularSessionMeta(t, sess)
	if got := rig.dialer.openRFSCalls.Load(); got != 1 {
		t.Fatalf("OpenSFTPSession 期望仅打开 1 条 SFTP 子系统，实际=%d", got)
	}

	assertSessionRemoteFSOps(t, ctx, sess, workDir, linkPath)
	assertSessionConcurrentTransferAndProgress(t, ctx, rig, sess)
	assertSessionTreeOps(t, ctx, sess)

	if got := rig.dialer.openRFSCalls.Load(); got != 1 {
		t.Fatalf("常驻 SFTP 会话操作期间不得重开子系统，openRFSCalls=%d", got)
	}

	assertSessionExecShellAndLocalOps(t, ctx, rig, sess, workDir)
	assertSessionConcurrentCloseAndPostCloseFailClosed(t, ctx, sess, workDir)
}

func assertRegularSessionMeta(t *testing.T, sess *engine.SFTPSession) {
	t.Helper()
	if !sess.IsValid() || sess.IsClosed() || sess.IsPrivileged() {
		t.Fatalf("常规 SFTPSession 状态失配: valid=%v closed=%v priv=%v", sess.IsValid(), sess.IsClosed(), sess.IsPrivileged())
	}
	sum := sess.TargetSummary()
	if sess.NodeID() != "sftp-node" || sum.DisplayName != "sftp-node" || sum.Username != "ops" || sum.Privileged || !sum.Target.IsValid() {
		t.Fatalf("TargetSummary 失配: %+v", sum)
	}
	if err := sess.DisconnectErr(); err != nil {
		t.Fatalf("健康会话 DisconnectErr 期望 nil，实际=%v", err)
	}
	select {
	case <-sess.Disconnected():
		t.Fatal("健康会话 Disconnected() 不得提前关闭")
	default:
	}
}

func assertSessionRemoteFSOps(t *testing.T, ctx context.Context, sess *engine.SFTPSession, workDir, linkPath pathalg.RemotePath) {
	t.Helper()
	fileA := assertSessionRemoteReadOps(t, ctx, sess, workDir, linkPath)
	assertSessionRemoteWriteOps(t, ctx, sess, fileA)
}

func assertSessionRemoteReadOps(t *testing.T, ctx context.Context, sess *engine.SFTPSession, workDir, linkPath pathalg.RemotePath) pathalg.RemotePath {
	t.Helper()
	rp, err := sess.RealPath(ctx, workDir)
	if err != nil || rp.String() != "/work/app" {
		t.Fatalf("RealPath 失配: rp=%s err=%v", rp, err)
	}
	fileA := mustSFTPRemotePath(t, "/work/app/hello.txt")
	wRes, err := sess.WriteFile(ctx, engine.SFTPWriteFileRequest{Path: fileA, Content: []byte("hello-persistent-sftp")})
	if err != nil || wRes.BytesWritten != int64(len("hello-persistent-sftp")) {
		t.Fatalf("WriteFile 失配: res=%+v err=%v", wRes, err)
	}
	rRes, err := sess.ReadFile(ctx, fileA, 4096)
	if err != nil || string(rRes.Content) != "hello-persistent-sftp" {
		t.Fatalf("ReadFile 失配: res=%+v err=%v", rRes, err)
	}
	assertSessionRemoteMetadataOps(t, ctx, sess, workDir, fileA, linkPath)
	return fileA
}

func assertSessionRemoteMetadataOps(t *testing.T, ctx context.Context, sess *engine.SFTPSession, workDir, fileA, linkPath pathalg.RemotePath) {
	t.Helper()
	st, err := sess.Stat(ctx, fileA, true)
	if err != nil || !st.IsRegular() {
		t.Fatalf("Stat 失配: st=%+v err=%v", st, err)
	}
	lst, err := sess.Stat(ctx, linkPath, false)
	if err != nil || !lst.IsSymlink() {
		t.Fatalf("Lstat 软链失配: st=%+v err=%v", lst, err)
	}
	linkTarget, err := sess.ReadLink(ctx, linkPath)
	if err != nil || linkTarget != "hello.txt" {
		t.Fatalf("ReadLink 失配: got=%q err=%v", linkTarget, err)
	}
	vfs, err := sess.StatVFS(ctx, workDir)
	if err != nil || vfs.AvailableBytes() != 1200*4096 || vfs.TotalBytes() != 2000*4096 {
		t.Fatalf("StatVFS 失配: vfs=%+v err=%v", vfs, err)
	}
	list, err := sess.ListDir(ctx, workDir)
	if err != nil || len(list.Entries) < 2 {
		t.Fatalf("ListDir 失配: list=%+v err=%v", list, err)
	}
}

func assertSessionRemoteWriteOps(t *testing.T, ctx context.Context, sess *engine.SFTPSession, fileA pathalg.RemotePath) {
	t.Helper()
	subDir := mustSFTPRemotePath(t, "/work/app/sub/nested")
	if err := sess.MkdirAll(ctx, subDir, algebraic.Some(fs.FileMode(0o750))); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := sess.Chmod(ctx, fileA, 0o640); err != nil {
		t.Fatalf("Chmod: %v", err)
	}
	ts := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)
	if err := sess.Chtimes(ctx, fileA, ts, ts); err != nil {
		t.Fatalf("Chtimes: %v", err)
	}
	fileCopy := mustSFTPRemotePath(t, "/work/app/copied.txt")
	cpRes, err := sess.CopyFile(ctx, engine.SFTPCopyFileRequest{SrcPath: fileA, DstPath: fileCopy, PreserveMode: true, PreserveTimes: true})
	if err != nil || cpRes.BytesCopied != int64(len("hello-persistent-sftp")) {
		t.Fatalf("CopyFile 失配: res=%+v err=%v", cpRes, err)
	}
	fileRenamed := mustSFTPRemotePath(t, "/work/app/renamed.txt")
	if err := sess.Rename(ctx, fileCopy, fileRenamed, true); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	if err := sess.Remove(ctx, fileRenamed); err != nil {
		t.Fatalf("Remove: %v", err)
	}
	if err := sess.RemoveDir(ctx, subDir); err != nil {
		t.Fatalf("RemoveDir: %v", err)
	}
}

func assertSessionConcurrentTransferAndProgress(t *testing.T, ctx context.Context, rig *sftpSessRig, sess *engine.SFTPSession) {
	t.Helper()
	seedLocalTransferBundle(t, rig)
	assertSessionConcurrentUploadDir(t, ctx, rig, sess)
	assertSessionConcurrentDownloadDir(t, ctx, rig, sess)
}

func seedLocalTransferBundle(t *testing.T, rig *sftpSessRig) {
	t.Helper()
	seedLocalFiles := map[string]string{
		"bundle/a.txt":     strings.Repeat("A", 16<<10),
		"bundle/b.txt":     strings.Repeat("B", 16<<10),
		"bundle/sub/c.txt": strings.Repeat("C", 16<<10),
	}
	if err := rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		dSub, _ := pathalg.ParseLocalRootedDest("bundle/sub")
		if err := root.MkdirAll(dSub, 0o700); err != nil {
			return err
		}
		for rel, content := range seedLocalFiles {
			dest, _ := pathalg.ParseLocalRootedDest(rel)
			if err := root.AtomicReplace(dest, 0o600, func(w io.Writer) error {
				_, wErr := io.WriteString(w, content)
				return wErr
			}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("seed local bundle: %v", err)
	}
}

func assertSessionConcurrentUploadDir(t *testing.T, ctx context.Context, rig *sftpSessRig, sess *engine.SFTPSession) {
	t.Helper()
	upSrcDest, _ := pathalg.ParseLocalRootedDest("bundle")
	upSrc, err := engine.NewScopedUploadSource(rig.localRoot, upSrcDest)
	if err != nil {
		t.Fatalf("NewScopedUploadSource: %v", err)
	}
	upStream, err := sess.NewOperationStream(ctx, 128)
	if err != nil {
		t.Fatalf("NewOperationStream(upload): %v", err)
	}
	var upEvents []*events.TransferProgressEvent
	var upRes engine.SCPUploadResult
	if err := conc.RunWait(ctx, func(c context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gc context.Context) error {
			upEvents = drainProgressEvents(gc, upStream)
			return nil
		}); gErr != nil {
			return gErr
		}
		var uErr error
		upRes, uErr = sess.Upload(c, engine.SFTPUploadRequest{
			CallOptions: engine.CallOptions{OperationStream: upStream},
			Source:      upSrc,
			RemoteDest:  mustSFTPRemotePath(t, "/work/uploaded-bundle"),
			Recursive:   true,
			Concurrency: 3,
			ChunkSize:   4 << 10,
		})
		return uErr
	}); err != nil {
		t.Fatalf("sess.Upload(dir): %v", err)
	}
	if upRes.FilesUploaded != 3 || upRes.BytesTransferred != 48<<10 {
		t.Fatalf("Upload 目录统计失配: %+v", upRes)
	}
	assertDualProgressEvents(t, "upload", upEvents, 3, 48<<10)
}

func assertSessionConcurrentDownloadDir(t *testing.T, ctx context.Context, rig *sftpSessRig, sess *engine.SFTPSession) {
	t.Helper()
	dlStream, err := sess.NewOperationStream(ctx, 128)
	if err != nil {
		t.Fatalf("NewOperationStream(download): %v", err)
	}
	dlDest, _ := pathalg.ParseLocalRootedDest("dl-bundle")
	var dlEvents []*events.TransferProgressEvent
	var dlRes engine.SCPDownloadResult
	if err := conc.RunWait(ctx, func(c context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gc context.Context) error {
			dlEvents = drainProgressEvents(gc, dlStream)
			return nil
		}); gErr != nil {
			return gErr
		}
		var dErr error
		dlRes, dErr = sess.Download(c, engine.SFTPDownloadRequest{
			CallOptions:  engine.CallOptions{OperationStream: dlStream},
			RemoteSource: mustSFTPRemotePath(t, "/work/uploaded-bundle"),
			LocalRoot:    rig.localRoot,
			LocalDest:    dlDest,
			Recursive:    true,
			Concurrency:  3,
			ChunkSize:    4 << 10,
		})
		return dErr
	}); err != nil {
		t.Fatalf("sess.Download(dir): %v", err)
	}
	if dlRes.FilesDownloaded != 3 || dlRes.BytesTransferred != 48<<10 {
		t.Fatalf("Download 目录统计失配: %+v", dlRes)
	}
	assertDualProgressEvents(t, "download", dlEvents, 3, 48<<10)
}

func assertDualProgressEvents(t *testing.T, label string, evs []*events.TransferProgressEvent, wantFiles uint32, wantTotal uint64) {
	t.Helper()
	if len(evs) == 0 {
		t.Fatalf("%s 未收到 TransferProgressEvent", label)
	}
	var prev uint64
	sawFileMeta := false
	for _, ev := range evs {
		if ev.BytesTransferred() < prev {
			t.Fatalf("%s 总进度字节数回退: prev=%d cur=%d", label, prev, ev.BytesTransferred())
		}
		prev = ev.BytesTransferred()
		if ev.FilesTotal() == wantFiles && ev.FilePath() != "" {
			sawFileMeta = true
		}
	}
	if !sawFileMeta || prev != wantTotal {
		t.Fatalf("%s 双维度进度失配: sawFileMeta=%v lastBytes=%d wantTotal=%d count=%d", label, sawFileMeta, prev, wantTotal, len(evs))
	}
}

func assertSessionTreeOps(t *testing.T, ctx context.Context, sess *engine.SFTPSession) {
	t.Helper()
	cpRes, err := sess.CopyTree(ctx, engine.SFTPCopyTreeRequest{
		SrcPath:       mustSFTPRemotePath(t, "/work/uploaded-bundle"),
		DstPath:       mustSFTPRemotePath(t, "/work/copied-bundle"),
		PreserveMode:  true,
		PreserveTimes: true,
	})
	if err != nil || cpRes.FilesCopied != 3 {
		t.Fatalf("sess.CopyTree 失配: res=%+v err=%v", cpRes, err)
	}
	rmRes, err := sess.RemoveTree(ctx, engine.SFTPRemoveTreeRequest{
		Path: mustSFTPRemotePath(t, "/work/copied-bundle"),
	})
	if err != nil || rmRes.FilesRemoved != 3 || rmRes.DirsRemoved < 1 {
		t.Fatalf("sess.RemoveTree 失配: res=%+v err=%v", rmRes, err)
	}
}

func assertSessionExecShellAndLocalOps(t *testing.T, ctx context.Context, rig *sftpSessRig, sess *engine.SFTPSession, workDir pathalg.RemotePath) {
	t.Helper()
	var execOut bytes.Buffer
	out, err := sess.Exec(ctx, engine.SFTPExecRequest{
		Command:    "pwd",
		WorkDir:    algebraic.Some(workDir),
		Stdin:      strings.NewReader(""),
		Stdout:     &execOut,
		RequestTTY: engine.RequestTTYForce,
	})
	if err != nil || !outcomeSucceeded(out) {
		t.Fatalf("sess.Exec(WorkDir+PTY) 失配: out=%+v err=%v", out, err)
	}
	cmdRec, gotPTY, ok := rig.dialer.lastExecRecord()
	gotWD, hasWD := cmdRec.WorkDir().Get()
	if !ok || !gotPTY || !hasWD || gotWD.String() != "/work/app" {
		t.Fatalf("sess.Exec 期望透传 WorkDir=/work/app 且 RequestPTY=true，实际 ok=%v pty=%v hasWD=%v wd=%s", ok, gotPTY, hasWD, gotWD)
	}

	var shellOut bytes.Buffer
	shOut, err := sess.OpenShell(ctx, engine.SFTPOpenShellRequest{
		Stdout: &shellOut, RequestTTY: engine.RequestTTYNo,
	})
	if err != nil || !outcomeSucceeded(shOut) || rig.dialer.shellOpens.Load() != 1 {
		t.Fatalf("sess.OpenShell 失配: out=%+v opens=%d err=%v", shOut, rig.dialer.shellOpens.Load(), err)
	}

	mkdirRel, _ := pathalg.ParseLocalRootedDest("sess-local-dir")
	if _, err := sess.LocalFsOp(ctx, engine.LocalFsOpRequest{
		ExplicitCLI: true, Kind: engine.LocalFsOpMkdir, LocalDir: algebraic.Some(rig.localRoot), Target: mkdirRel,
	}); err != nil {
		t.Fatalf("sess.LocalFsOp: %v", err)
	}
	var locOut bytes.Buffer
	stCmd, err := sess.RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, Command: "echo hi", WorkDir: algebraic.Some(rig.localRoot),
		Interactive: true, ShellBinary: "/bin/sh", Stdout: &locOut,
	})
	if err != nil || stCmd == nil || !stCmd.IsSuccess() || !strings.Contains(locOut.String(), "stdout:/bin/sh") {
		t.Fatalf("sess.RunLocalShellCommand 失配: st=%+v out=%q err=%v", stCmd, locOut.String(), err)
	}
	var lshOut bytes.Buffer
	stShell, err := sess.RunInteractiveLocalShell(ctx, engine.InteractiveLocalShellRequest{
		ExplicitCLI: true, WorkDir: algebraic.Some(rig.localRoot),
		Stdin: strings.NewReader("exit\n"), Stdout: &lshOut,
	})
	wantShell := expectedDefaultInteractiveLocalShell()
	if err != nil || stShell == nil || !stShell.IsSuccess() || !strings.Contains(lshOut.String(), "stdout:"+wantShell) {
		t.Fatalf("sess.RunInteractiveLocalShell 失配: st=%+v out=%q want=%q err=%v", stShell, lshOut.String(), wantShell, err)
	}
}

func assertSessionConcurrentCloseAndPostCloseFailClosed(t *testing.T, ctx context.Context, sess *engine.SFTPSession, workDir pathalg.RemotePath) {
	t.Helper()
	if err := conc.RunWait(ctx, func(c context.Context, n *conc.Nursery) error {
		for range 6 {
			if gErr := n.Go(func(gc context.Context) error { return sess.Close(gc) }); gErr != nil {
				return gErr
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("并发 Close(ctx) 必须幂等成功: %v", err)
	}
	if !sess.IsClosed() || sess.IsValid() {
		t.Fatalf("关闭后 IsClosed/IsValid 状态失配")
	}
	select {
	case <-sess.Disconnected():
	default:
		t.Fatal("主动 Close 后 Disconnected() 必须立刻就绪")
	}
	if err := sess.DisconnectErr(); !errors.Is(err, engine.ErrHandleRevoked) {
		t.Fatalf("主动 Close 后 DisconnectErr 期望 ErrHandleRevoked，实际=%v", err)
	}
	if _, err := sess.RealPath(ctx, workDir); !errors.Is(err, engine.ErrHandleRevoked) {
		t.Fatalf("关后 RealPath 期望 ErrHandleRevoked，实际=%v", err)
	}
	if _, err := sess.Exec(ctx, engine.SFTPExecRequest{Command: "id"}); !errors.Is(err, engine.ErrHandleRevoked) {
		t.Fatalf("关后 Exec 期望 ErrHandleRevoked，实际=%v", err)
	}
	if _, err := sess.RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{ExplicitCLI: true, Command: "echo x"}); !errors.Is(err, engine.ErrHandleRevoked) {
		t.Fatalf("关后 RunLocalShellCommand 期望 ErrHandleRevoked，实际=%v", err)
	}
}

func TestEngine_SFTPSession_PrivilegedSudoAndDoasLifecycle(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	assertPrivilegedSudoSFTPSession(t, ctx)
	assertPrivilegedDoasSFTPSession(t, ctx)
}

func assertPrivilegedSudoSFTPSession(t *testing.T, ctx context.Context) {
	t.Helper()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	privRef, _ := secret.ParseRef("vault/sudo-sftp")
	rigSudo := newSFTPSessRig(t, sftpSessRigOpts{
		sudoPassword:   []byte("root-secret-pass"),
		nodePrivPolicy: algebraic.Some(sudoPol),
		nodePrivRef:    algebraic.Some(privRef),
	})
	defer rigSudo.close(t)

	rootDir := mustSFTPRemotePath(t, "/root/sec")
	_ = rigSudo.rfs.MkdirAll(ctx, rootDir, 0o700)
	sessPlain, err := rigSudo.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(default non-priv): %v", err)
	}
	if sessPlain.IsPrivileged() {
		t.Fatalf("默认未传 --priv 不得隐式提权: %+v", sessPlain.TargetSummary())
	}
	_ = sessPlain.Close(ctx)

	sessSudo, err := rigSudo.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		Privilege:   engine.TransferPrivilegeOptions{UseNodeDefault: true},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(sudo): %v", err)
	}
	sum := sessSudo.TargetSummary()
	if !sessSudo.IsPrivileged() || !sum.Privileged || sum.PrivilegeMode != "sudo" {
		t.Fatalf("sudo 会话摘要失配: %+v", sum)
	}
	openedAfter := rigSudo.privRFS.openCalls.Load()
	if openedAfter == 0 {
		t.Fatalf("sudo 会话必须经 OpenPrivilegedRemoteFS 握手")
	}
	if _, err := sessSudo.RealPath(ctx, rootDir); err != nil {
		t.Fatalf("sudo RealPath: %v", err)
	}
	if _, err := sessSudo.StatVFS(ctx, rootDir); err != nil {
		t.Fatalf("sudo StatVFS: %v", err)
	}
	if rigSudo.privRFS.openCalls.Load() != openedAfter {
		t.Fatalf("sudo 常驻会话复用期间不得重开提权子系统: got=%d want=%d", rigSudo.privRFS.openCalls.Load(), openedAfter)
	}
	var privOut bytes.Buffer
	out, err := sessSudo.Exec(ctx, engine.SFTPExecRequest{
		Command: "whoami", WorkDir: algebraic.Some(rootDir), Stdout: &privOut, RequestTTY: engine.RequestTTYNo,
	})
	if err != nil || !outcomeSucceeded(out) {
		t.Fatalf("sudo sess.Exec(WorkDir) 失配: out=%+v err=%v", out, err)
	}
	cmdRec, _, ok := rigSudo.dialer.lastExecRecord()
	gotWD, hasWD := cmdRec.WorkDir().Get()
	if !ok || !hasWD || gotWD.String() != "/root/sec" {
		t.Fatalf("sudo sess.Exec 期望 WorkDir=/root/sec，实际 ok=%v hasWD=%v wd=%s", ok, hasWD, gotWD)
	}
	if err := sessSudo.Close(ctx); err != nil {
		t.Fatalf("Close(sudo): %v", err)
	}
}

func assertPrivilegedDoasSFTPSession(t *testing.T, ctx context.Context) {
	t.Helper()
	doasPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicyDoas, NonInteractive: true,
	})
	rigDoas := newSFTPSessRig(t, sftpSessRigOpts{})
	defer rigDoas.close(t)
	rootDir := mustSFTPRemotePath(t, "/root/sec")
	_ = rigDoas.rfs.MkdirAll(ctx, rootDir, 0o700)
	sessDoas, err := rigDoas.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		Privilege:   engine.TransferPrivilegeOptions{Policy: algebraic.Some(doasPol)},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(doas -n): %v", err)
	}
	if !sessDoas.IsPrivileged() || sessDoas.TargetSummary().PrivilegeMode != "doas" {
		t.Fatalf("doas 会话摘要失配: %+v", sessDoas.TargetSummary())
	}
	if _, err := sessDoas.ListDir(ctx, rootDir); err != nil {
		t.Fatalf("doas ListDir: %v", err)
	}
	if rigDoas.privRFS.openCalls.Load() != 1 {
		t.Fatalf("doas -n 期望仅打开 1 次提权子系统，实际=%d", rigDoas.privRFS.openCalls.Load())
	}
	if err := sessDoas.Close(ctx); err != nil {
		t.Fatalf("Close(doas): %v", err)
	}
}

func TestEngine_DirectFacade_WorkDirStatVFSRemoveCopyTree(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	rig := newSFTPSessRig(t, sftpSessRigOpts{nodePrivPolicy: algebraic.Some(sudoPol)})
	defer rig.close(t)

	wd := mustSFTPRemotePath(t, "/srv/release")
	_ = rig.rfs.MkdirAll(ctx, wd, 0o755)
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	_, _ = rig.rfs.WriteFileAtomic(ctx, mustSFTPRemotePath(t, "/srv/release/a.txt"), wSpec, strings.NewReader("payload"))

	if out, err := rig.eng.Session().Exec(ctx, engine.ExecRequest{TargetSpec: "sftp-node", Command: "pwd", WorkDir: algebraic.Some(wd)}); err != nil || !outcomeSucceeded(out) {
		t.Fatalf("Engine.Exec(WorkDir): out=%+v err=%v", out, err)
	}
	if res, err := rig.eng.Session().ExecWithSpill(ctx, engine.ExecRequest{
		TargetSpec: "sftp-node",
		Command:    "pwd",
		WorkDir:    algebraic.Some(wd),
	}, engine.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 4}); err != nil || !outcomeSucceeded(res.Outcome) || !res.Spill.Spilled {
		t.Fatalf("Engine.ExecWithSpill(WorkDir): res=%+v err=%v", res, err)
	}
	cp, _ := execution.NewCommandPlan(execution.CommandPlanSpec{Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id"})
	privReq := engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		Command:    algebraic.Some(cp),
		WorkDir:    algebraic.Some(wd),
	}
	if out, err := rig.eng.Session().ExecPrivileged(ctx, privReq); err != nil || !outcomeSucceeded(out) {
		t.Fatalf("Engine.ExecPrivileged(WorkDir): out=%+v err=%v", out, err)
	}
	res, err := rig.eng.Session().ExecPrivilegedWithSpill(ctx, privReq, engine.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 4})
	if err != nil || !outcomeSucceeded(res.Outcome) || !res.Spill.Spilled {
		t.Fatalf("Engine.ExecPrivilegedWithSpill(WorkDir): res=%+v err=%v", res, err)
	}

	rc := engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}}
	if vfs, err := rig.eng.Transfer().StatRemoteVFS(ctx, engine.RemotePathOpRequest{RemoteCall: rc, Path: wd}); err != nil || !vfs.IsValid() {
		t.Fatalf("Engine.StatRemoteVFS: vfs=%+v err=%v", vfs, err)
	}
	rig.rfs.SetStatVFSUnsupported(true)
	if _, err := rig.eng.Transfer().StatRemoteVFS(ctx, engine.RemotePathOpRequest{RemoteCall: rc, Path: wd}); !errors.Is(err, engine.ErrUnsupported) {
		t.Fatalf("StatRemoteVFS 不支持时期望 ErrUnsupported，实际=%v", err)
	}
	rig.rfs.SetStatVFSUnsupported(false)

	cpTree, err := rig.eng.Transfer().CopyRemoteTree(ctx, engine.CopyRemoteTreeRequest{
		RemoteCall: rc, SrcPath: wd, DstPath: mustSFTPRemotePath(t, "/srv/release-bak"),
	})
	if err != nil || cpTree.FilesCopied != 1 {
		t.Fatalf("Engine.CopyRemoteTree 失配: res=%+v err=%v", cpTree, err)
	}
	rmTree, err := rig.eng.Transfer().RemoveRemoteTree(ctx, engine.RemoveRemoteTreeRequest{
		RemoteCall: rc, Path: mustSFTPRemotePath(t, "/srv/release-bak"),
	})
	if err != nil || rmTree.FilesRemoved != 1 || rmTree.DirsRemoved != 1 {
		t.Fatalf("Engine.RemoveRemoteTree 失配: res=%+v err=%v", rmTree, err)
	}
}

func TestEngine_SFTPSession_DisconnectSignalsAndSubsystemRebuild(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	t.Run("UnderlyingConnDrop", func(t *testing.T) { assertSFTPDisconnectConnDrop(t, ctx) })
	t.Run("HopServerAliveRetire", func(t *testing.T) { assertSFTPDisconnectHopRetire(t, ctx) })
	t.Run("SessionKeepAliveExhausted", func(t *testing.T) { assertSFTPDisconnectKeepAlive(t, ctx) })
	t.Run("PoolAndEngineClose", func(t *testing.T) { assertSFTPDisconnectPoolClose(t, ctx) })
	t.Run("TransientSubsystemBreakAutoRebuild", func(t *testing.T) { assertSFTPSubsystemAutoRebuild(t, ctx) })
}

func assertSFTPDisconnectConnDrop(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newSFTPSessRig(t, sftpSessRigOpts{})
	defer rig.close(t)
	sess, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession: %v", err)
	}
	rig.dialer.currentConn().simulateDrop()
	<-sess.Disconnected()
	if err := sess.DisconnectErr(); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("底层连接断开 DisconnectErr 期望 ErrClosed，实际=%v", err)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("断连后 Close 须幂等返回 nil，实际=%v", err)
	}
}

func assertSFTPDisconnectHopRetire(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newSFTPSessRig(t, sftpSessRigOpts{
		hopServerAlive: algebraic.Some(algebraic.FromStdDuration(80 * time.Millisecond)),
		hopAliveCount:  2,
	})
	defer rig.close(t)
	kaTick := make(chan struct{}, 8)
	rig.dialer.onKeepAlive = func(context.Context) error {
		kaTick <- struct{}{}
		return ports.ErrDialFailed
	}
	sess, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(hop KA): %v", err)
	}
	for step := range 2 {
		rig.clk.waitArmed(t, int64(1+2*step))
		rig.clk.Advance(80 * time.Millisecond)
		<-kaTick
	}
	<-sess.Disconnected()
	dErr := sess.DisconnectErr()
	if !errors.Is(dErr, engine.ErrDialFailed) || !errors.Is(dErr, pool.ErrHopRetired) {
		t.Fatalf("跳板摘除 DisconnectErr 期望 ErrDialFailed/ErrHopRetired，实际=%v", dErr)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("Close(hop retire): %v", err)
	}
}

func assertSFTPDisconnectKeepAlive(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newSFTPSessRig(t, sftpSessRigOpts{
		hopServerAlive: algebraic.Some(algebraic.ZeroDuration()),
	})
	defer rig.close(t)
	kaTick := make(chan struct{}, 8)
	rig.dialer.onKeepAlive = func(context.Context) error {
		kaTick <- struct{}{}
		return ports.ErrDialFailed
	}
	sess, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:        engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI:       true,
		KeepAliveInterval: algebraic.Some(algebraic.FromStdDuration(50 * time.Millisecond)),
		KeepAliveCountMax: 2,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession(session KA): %v", err)
	}
	for step := range 2 {
		rig.clk.waitArmed(t, int64(1+2*step))
		rig.clk.Advance(50 * time.Millisecond)
		<-kaTick
	}
	<-sess.Disconnected()
	dErr := sess.DisconnectErr()
	if !errors.Is(dErr, engine.ErrDialFailed) || !errors.Is(dErr, ports.ErrClosed) {
		t.Fatalf("KeepAlive 耗尽 DisconnectErr 期望 ErrDialFailed+ErrClosed，实际=%v", dErr)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("Close(session KA): %v", err)
	}
}

func assertSFTPDisconnectPoolClose(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newSFTPSessRig(t, sftpSessRigOpts{})
	sess, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		rig.close(t)
		t.Fatalf("OpenSFTPSession: %v", err)
	}
	rig.close(t)
	<-sess.Disconnected()
	if err := sess.DisconnectErr(); !errors.Is(err, engine.ErrEngineClosed) {
		t.Fatalf("Engine/Pool Close 后 DisconnectErr 期望 ErrEngineClosed，实际=%v", err)
	}
	if _, err := sess.RealPath(ctx, mustSFTPRemotePath(t, "/")); !errors.Is(err, engine.ErrEngineClosed) {
		t.Fatalf("Engine 关闭后操作期望 ErrEngineClosed，实际=%v", err)
	}
	if err := sess.Close(ctx); err != nil {
		t.Fatalf("Engine 关闭后 sess.Close 须幂等返回 nil，实际=%v", err)
	}
}

func assertSFTPSubsystemAutoRebuild(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newSFTPSessRig(t, sftpSessRigOpts{})
	defer rig.close(t)
	dir := mustSFTPRemotePath(t, "/tmp")
	_ = rig.rfs.MkdirAll(ctx, dir, 0o755)
	sess, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	})
	if err != nil {
		t.Fatalf("OpenSFTPSession: %v", err)
	}
	defer func() { _ = sess.Close(ctx) }()

	rig.dialer.breakNextOp.Store(true)
	if _, err := sess.Stat(ctx, dir, true); !errors.Is(err, ports.ErrClosed) {
		t.Fatalf("通道瞬断单次操作期望 ErrClosed，实际=%v", err)
	}
	select {
	case <-sess.Disconnected():
		t.Fatal("底层连接仍存活时，子系统瞬断不得触发会话断连")
	default:
	}
	if err := sess.DisconnectErr(); err != nil {
		t.Fatalf("子系统瞬断期间 DisconnectErr 期望 nil，实际=%v", err)
	}
	if _, err := sess.Stat(ctx, dir, true); err != nil {
		t.Fatalf("下一次调用期望自动重建子系统并成功: %v", err)
	}
	if got := rig.dialer.openRFSCalls.Load(); got != 2 {
		t.Fatalf("重建后期望 openRFSCalls==2，实际=%d", got)
	}
	if _, err := sess.RealPath(ctx, dir); err != nil {
		t.Fatalf("重建后继续复用子系统失败: %v", err)
	}
	if got := rig.dialer.openRFSCalls.Load(); got != 2 {
		t.Fatalf("重建后继续调用不得再次重开子系统，openRFSCalls=%d", got)
	}
}

func TestEngine_LocalShellExecution_StreamingBatchBlockedExplicitScoped(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newSFTPSessRig(t, sftpSessRigOpts{
		blockedPatterns: []string{"*rm -rf /*", "*/bin/evil*"},
	})
	defer rig.close(t)

	var outBuf, errBuf bytes.Buffer
	st, err := rig.eng.Session().RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true,
		Command:     "ls -la | grep foo",
		WorkDir:     algebraic.Some(rig.localRoot),
		Interactive: true,
		ShellBinary: "/bin/sh",
		NodeID:      "sftp-node",
		Stdin:       strings.NewReader("interactive-stdin"),
		Stdout:      &outBuf,
		Stderr:      &errBuf,
	})
	if err != nil || st == nil || !st.IsSuccess() || !strings.Contains(outBuf.String(), "interactive-stdin") || errBuf.String() != "stderr-ok\n" {
		t.Fatalf("RunLocalShellCommand(interactive) 失配: st=%+v out=%q errOut=%q err=%v", st, outBuf.String(), errBuf.String(), err)
	}

	outBuf.Reset()
	batchReader := strings.NewReader("next-script-command\n")
	stBatch, err := rig.eng.Session().RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true,
		Command:     "echo batch",
		WorkDir:     algebraic.Some(rig.localRoot),
		Interactive: false,
		ShellBinary: "/bin/sh",
		Stdin:       batchReader,
		Stdout:      &outBuf,
	})
	if err != nil || stBatch == nil || !stBatch.IsSuccess() {
		t.Fatalf("RunLocalShellCommand(batch) 失败: st=%+v err=%v", stBatch, err)
	}
	if !rig.proc.lastStdinNil || batchReader.Len() != len("next-script-command\n") {
		t.Fatalf("batch 模式必须置 Stdin==nil 且不得读取脚本输入: lastStdinNil=%v remaining=%d", rig.proc.lastStdinNil, batchReader.Len())
	}

	beforeCalls := rig.proc.totalCalls()
	if _, err := rig.eng.Session().RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, Command: "rm -rf /", ShellBinary: "/bin/sh",
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("blocked_patterns 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	if _, err := rig.eng.Session().RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{
		ExplicitCLI: false, Command: "echo nope", ShellBinary: "/bin/sh",
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("!ExplicitCLI RunLocalShellCommand 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := rig.eng.Session().RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, ScopedLocalOnly: true, Command: "echo nope", ShellBinary: "/bin/sh",
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("ScopedLocalOnly RunLocalShellCommand 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := rig.eng.Session().RunInteractiveLocalShell(ctx, engine.InteractiveLocalShellRequest{
		ExplicitCLI: true, ShellOverride: "/bin/evil", Stdin: strings.NewReader(""), Stdout: &outBuf,
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("blocked_patterns RunInteractiveLocalShell 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	if _, err := rig.eng.Session().RunInteractiveLocalShell(ctx, engine.InteractiveLocalShellRequest{
		ExplicitCLI: false, Stdin: strings.NewReader(""), Stdout: &outBuf,
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("!ExplicitCLI RunInteractiveLocalShell 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := rig.eng.Session().RunInteractiveLocalShell(ctx, engine.InteractiveLocalShellRequest{
		ExplicitCLI: true, ScopedLocalOnly: true, Stdin: strings.NewReader(""), Stdout: &outBuf,
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("ScopedLocalOnly RunInteractiveLocalShell 期望 ErrInvalidRequest，实际=%v", err)
	}
	if rig.proc.totalCalls() != beforeCalls {
		t.Fatalf("拒载路径严禁触发本机 ProcessPort: before=%d after=%d", beforeCalls, rig.proc.totalCalls())
	}

	var lshOut bytes.Buffer
	stSh, err := rig.eng.Session().RunInteractiveLocalShell(ctx, engine.InteractiveLocalShellRequest{
		ExplicitCLI: true, WorkDir: algebraic.Some(rig.localRoot),
		Stdin: strings.NewReader("ls\n"), Stdout: &lshOut,
	})
	wantShell := expectedDefaultInteractiveLocalShell()
	if err != nil || stSh == nil || !stSh.IsSuccess() || !strings.Contains(lshOut.String(), "stdout:"+wantShell) {
		t.Fatalf("RunInteractiveLocalShell 失配: st=%+v out=%q want=%q err=%v", stSh, lshOut.String(), wantShell, err)
	}
}

func TestEngine_MCPSandbox_AdversarialPhysicalIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	t.Run("StrictAgentMCPModeBlocksAllLocalAndSFTPSessionOps", func(t *testing.T) {
		rig := newSFTPSessRig(t, sftpSessRigOpts{
			profile:        engine.PolicyProfileStrictAgent,
			approvalThresh: security.RiskDangerous,
		})
		defer rig.close(t)
		assertMCPBlockedAllFiveOps(t, ctx, rig)

		srv, err := rig.eng.NewMCPServer(engine.MCPConfig{
			TransferRoot:            algebraic.Some(rig.transferRoot),
			ArtifactRoot:            algebraic.Some(rig.artifactRoot),
			AllowOptionalReconciler: true,
		})
		if err != nil {
			t.Fatalf("NewMCPServer: %v", err)
		}
		if _, err := srv.Prepare(ctx); err != nil {
			t.Fatalf("MCPServer.Prepare: %v", err)
		}
		assertMCPToolsSmokeOK(t, ctx, rig, srv)
	})

	t.Run("DirectOperatorLateMCPAttachFlipsIrreversibly", func(t *testing.T) {
		rig := newSFTPSessRig(t, sftpSessRigOpts{
			profile:        engine.PolicyProfileDirectOperator,
			approvalThresh: security.RiskDangerous,
		})
		defer rig.close(t)

		if _, err := rig.eng.NewMCPServer(engine.MCPConfig{MaxMessageBytes: -1}); err == nil {
			t.Fatal("非法 MCPConfig 期望 NewMCPServer 失败")
		}
		var outBuf bytes.Buffer
		if st, err := rig.eng.Session().RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{
			ExplicitCLI: true, Command: "echo ok", ShellBinary: "/bin/sh", Stdout: &outBuf,
		}); err != nil || !st.IsSuccess() {
			t.Fatalf("失败的 NewMCPServer 不得阻断 CLI RunLocalShellCommand: st=%+v err=%v", st, err)
		}

		srv, err := rig.eng.NewMCPServer(engine.MCPConfig{
			TransferRoot:            algebraic.Some(rig.transferRoot),
			ArtifactRoot:            algebraic.Some(rig.artifactRoot),
			AllowOptionalReconciler: true,
		})
		if err != nil {
			t.Fatalf("NewMCPServer: %v", err)
		}
		if _, err := srv.Prepare(ctx); err != nil {
			t.Fatalf("MCPServer.Prepare: %v", err)
		}
		assertMCPBlockedAllFiveOps(t, ctx, rig)
		assertMCPToolsSmokeOK(t, ctx, rig, srv)
	})
}

func assertMCPBlockedAllFiveOps(t *testing.T, ctx context.Context, rig *sftpSessRig) {
	t.Helper()
	beforeDial := rig.dialer.dialCalls.Load()
	beforeProc := rig.proc.totalCalls()
	var outBuf bytes.Buffer

	if _, err := rig.eng.Transfer().OpenSFTPSession(ctx, engine.OpenSFTPSessionRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{TargetSpec: "sftp-node"}},
		ExplicitCLI: true,
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("MCP 模式 OpenSFTPSession 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	if _, err := rig.eng.Session().RunLocalShellCommand(ctx, engine.InteractiveLocalShellCommandRequest{
		ExplicitCLI: true, Command: "id", ShellBinary: "/bin/sh", Stdout: &outBuf,
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("MCP 模式 RunLocalShellCommand 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	if _, err := rig.eng.Session().RunInteractiveLocalShell(ctx, engine.InteractiveLocalShellRequest{
		ExplicitCLI: true, Stdin: strings.NewReader("id\n"), Stdout: &outBuf,
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("MCP 模式 RunInteractiveLocalShell 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	if _, err := rig.eng.Session().ExecLocalCommandInShell(ctx, engine.LocalShellCommandRequest{
		ExplicitCLI: true, Command: "/bin/echo nope",
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("MCP 模式 ExecLocalCommandInShell 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	forbiddenDir, _ := pathalg.ParseLocalRootedDest("mcp-forbidden-dir")
	if _, err := rig.eng.Transfer().LocalFsOp(ctx, engine.LocalFsOpRequest{
		ExplicitCLI: true, Kind: engine.LocalFsOpMkdir, LocalDir: algebraic.Some(rig.localRoot), Target: forbiddenDir,
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("MCP 模式 LocalFsOp 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	if rig.dialer.dialCalls.Load() != beforeDial {
		t.Fatalf("MCP 拒载 OpenSFTPSession 绝不得触及 Dialer: before=%d after=%d", beforeDial, rig.dialer.dialCalls.Load())
	}
	if rig.proc.totalCalls() != beforeProc {
		t.Fatalf("MCP 拒载本地 Shell 绝不得触及 ProcessPort: before=%d after=%d", beforeProc, rig.proc.totalCalls())
	}
	if err := rig.scopedFS.WithRoot(rig.localRoot, func(root ports.RootHandle) error {
		if _, statErr := root.Stat(forbiddenDir); statErr == nil {
			t.Fatal("MCP LocalFsOp 拒载后不得产生本机目录副作用")
		}
		return nil
	}); err != nil {
		t.Fatalf("WithRoot: %v", err)
	}
}

func assertMCPToolsSmokeOK(t *testing.T, ctx context.Context, rig *sftpSessRig, srv *engine.MCPServer) {
	t.Helper()
	rawList, _ := jsonv2.Marshal(map[string]any{"jsonrpc": "2.0", "id": 900, "method": "tools/list"})
	respBytes, hasResp, err := srv.HandleMessage(ctx, rawList)
	if err != nil || !hasResp {
		t.Fatalf("MCP tools/list 失败: hasResp=%v err=%v", hasResp, err)
	}
	var listEnv struct {
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := jsonv2.Unmarshal(respBytes, &listEnv); err != nil {
		t.Fatalf("解析 tools/list 失败: %v body=%s", err, respBytes)
	}
	if len(listEnv.Result.Tools) != 7 {
		t.Fatalf("MCP 工具数期望精确 7 个，实际=%d (%+v)", len(listEnv.Result.Tools), listEnv.Result.Tools)
	}
	nodesRes, nodesBody := callEngineMCPTool(t, srv, 901, protocol.ToolNameNodes, map[string]any{"action": "list_nodes"})
	if nodesRes.IsError {
		t.Fatalf("MCP nodes.list_nodes 回归失败: %+v", nodesBody)
	}
	p := mustSFTPRemotePath(t, "/srv/mcp-smoke.txt")
	_ = rig.rfs.MkdirAll(ctx, mustSFTPRemotePath(t, "/srv"), 0o755)
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	_, _ = rig.rfs.WriteFileAtomic(ctx, p, wSpec, strings.NewReader("mcp-ok"))
	fileRes, fileBody := callEngineMCPTool(t, srv, 902, protocol.ToolNameFile, map[string]any{
		"action": "read", "target": "sftp-node", "path": "/srv/mcp-smoke.txt",
	})
	if fileRes.IsError || fileBody["content"] != "mcp-ok" {
		t.Fatalf("MCP file.read 回归失败: isErr=%v body=%+v", fileRes.IsError, fileBody)
	}
	execRes, execBody := callEngineMCPTool(t, srv, 903, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "sftp-node", "command": "echo mcp-smoke",
	})
	if execRes.IsError {
		t.Fatalf("MCP terminal_exec.exec 回归失败: %+v", execBody)
	}
}
