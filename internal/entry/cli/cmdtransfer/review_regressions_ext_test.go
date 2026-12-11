package cmdtransfer_test

import (
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
)

type renameResultSpyStub struct {
	overwriteSpyStub
	renameRes   engine.RenameFileResult
	batchReport engine.BatchSCPUploadReport
	batchErr    error
	nilStream   bool
}

func (s *renameResultSpyStub) RenameRemoteFileWithResult(_ context.Context, req engine.RemoteRenameRequest) (engine.RenameFileResult, error) {
	s.lastRename = req
	return s.renameRes, nil
}

func (s *renameResultSpyStub) NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error) {
	if s.nilStream {
		return nil, nil
	}
	return s.p3TransferStub.NewOperationStream(ctx, buffer)
}

func (s *renameResultSpyStub) BatchSCPUpload(_ context.Context, req engine.BatchSCPUploadRequest) (engine.BatchSCPUploadReport, error) {
	s.lastBatchReq = req
	return s.batchReport, s.batchErr
}

func TestReview_CmdTransferRenameSkippedNonTTYAndMaxBytes(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	stub := &renameResultSpyStub{renameRes: engine.RenameFileResult{Skipped: true}}
	rt, outText, errText := newOverwriteSpyRuntime(&stub.overwriteSpyStub)
	rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return transferHandle(stub), nil
	}
	if code := cmdtransfer.RunSFTP(ctx, rt, []string{"mv", "web", "/srv/a", "/srv/b"}); code != clikit.ExitOK {
		t.Fatalf("sftp mv skipped 失败: code=%d stderr=%q", code, errText.String())
	}
	if !strings.Contains(outText.String(), "skipped 1 existing file(s)") || strings.Contains(outText.String(), "renamed") {
		t.Fatalf("sftp mv skipped 文本输出失配: %q", outText.String())
	}
	rtJSON, outJSON, errJSON := newOverwriteSpyRuntime(&stub.overwriteSpyStub)
	rtJSON.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return transferHandle(stub), nil
	}
	if code := cmdtransfer.RunSFTP(ctx, rtJSON, []string{"mv", "--json", "web", "/srv/a", "/srv/b"}); code != clikit.ExitOK {
		t.Fatalf("sftp mv --json skipped 失败: code=%d stderr=%q", code, errJSON.String())
	}
	var mvResp struct {
		OK      bool `json:"ok"`
		Skipped bool `json:"skipped"`
	}
	if err := jsonv2.Unmarshal([]byte(outJSON.String()), &mvResp); err != nil || !mvResp.OK || !mvResp.Skipped {
		t.Fatalf("sftp mv --json skipped 视图失配: err=%v raw=%q", err, outJSON.String())
	}

	assertNonTTYOverwriteCoercion(t, ctx)

	stubMB := &overwriteSpyStub{}
	rtMB, _, errMB := newOverwriteSpyRuntime(stubMB)
	if code := cmdtransfer.RunSFTP(ctx, rtMB, []string{"get", "--max-bytes", "4096", "web", "/srv/a", "."}); code != clikit.ExitOK || stubMB.lastDownload.MaxTotalBytes != 4096 {
		t.Fatalf("sftp get --max-bytes 未透传: code=%d maxBytes=%d stderr=%q", code, stubMB.lastDownload.MaxTotalBytes, errMB.String())
	}
	if code := cmdtransfer.RunSFTP(ctx, rtMB, []string{"put", "--max-bytes", "8192", "web", "/tmp/a", "/srv/a"}); code != clikit.ExitOK || stubMB.lastUpload.MaxTotalBytes != 8192 {
		t.Fatalf("sftp put --max-bytes 未透传: code=%d maxBytes=%d stderr=%q", code, stubMB.lastUpload.MaxTotalBytes, errMB.String())
	}

	assertSFTPWriteSymlinkPolicyAndHint(t, ctx)
}

func assertSFTPWriteSymlinkPolicyAndHint(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, badPol := range []string{"follow", "skip"} {
		rtW, _, errW := newOverwriteSpyRuntime(&overwriteSpyStub{})
		if code := cmdtransfer.RunSFTP(ctx, rtW, []string{"write", "--symlink-policy", badPol, "web", "/srv/a"}); code != clikit.ExitUsage {
			t.Fatalf("sftp write --symlink-policy %s 期望 ExitUsage，实际=%d stderr=%q", badPol, code, errW.String())
		}
	}
	rtWSym, _, errWSym := newOverwriteSpyRuntime(&overwriteSpyStub{})
	rtWSym.Hooks.ReadOperatorFile = func(context.Context, pathalg.LocalSourcePath, pathalg.SymlinkPolicy, int64) ([]byte, error) {
		return nil, engine.ErrSymlinkRejected
	}
	if code := cmdtransfer.RunSFTP(ctx, rtWSym, []string{"write", "--file", "/tmp/link.txt", "web", "/srv/a"}); code != clikit.ExitGeneral {
		t.Fatalf("sftp write 本地软链拒绝期望 ExitGeneral，实际=%d stderr=%q", code, errWSym.String())
	}
	if !strings.Contains(errWSym.String(), "--symlink-policy follow_operator_source") || strings.Contains(errWSym.String(), "--symlink-policy skip") {
		t.Fatalf("sftp write 本地软链提示应仅推荐 follow_operator_source 且禁止推荐 skip: %q", errWSym.String())
	}
	rtWSymJSON, _, errWSymJSON := newOverwriteSpyRuntime(&overwriteSpyStub{})
	rtWSymJSON.Hooks.ReadOperatorFile = rtWSym.Hooks.ReadOperatorFile
	if code := cmdtransfer.RunSFTP(ctx, rtWSymJSON, []string{"write", "--json", "--file", "/tmp/link.txt", "web", "/srv/a"}); code != clikit.ExitGeneral {
		t.Fatalf("sftp write --json 本地软链拒绝期望 ExitGeneral，实际=%d", code)
	}
	if strings.Contains(errWSymJSON.String(), "--symlink-policy") {
		t.Fatalf("sftp write --json 不应向 stderr 输出提示: %q", errWSymJSON.String())
	}
}

func assertNonTTYOverwriteCoercion(t *testing.T, ctx context.Context) {
	t.Helper()
	newNonTTY := func(stub *overwriteSpyStub) (*clikit.Runtime, *strings.Builder) {
		rt, _, errBuf := newOverwriteSpyRuntime(stub)
		rt.Hooks.StdinIsTTY = func() bool { return false }
		return rt, errBuf
	}
	stub := &overwriteSpyStub{}
	rt, errBuf := newNonTTY(stub)
	if code := cmdtransfer.RunSCP(ctx, rt, []string{"/tmp/a.txt", "web:/tmp/a.txt"}); code != clikit.ExitOK || stub.lastUpload.OverwritePolicy != engine.OverwriteNoClobber {
		t.Fatalf("非 TTY scp upload 期望 OverwriteNoClobber: code=%d pol=%v err=%q", code, stub.lastUpload.OverwritePolicy, errBuf.String())
	}
	if code := cmdtransfer.RunSCP(ctx, rt, []string{"-f", "/tmp/a.txt", "web:/tmp/a.txt"}); code != clikit.ExitOK || stub.lastUpload.OverwritePolicy != engine.OverwriteForce {
		t.Fatalf("非 TTY scp -f 期望 OverwriteForce: code=%d pol=%v", code, stub.lastUpload.OverwritePolicy)
	}
	if code := cmdtransfer.RunSCP(ctx, rt, []string{"web:/tmp/a.txt", "."}); code != clikit.ExitOK || stub.lastDownload.OverwritePolicy != engine.OverwriteNoClobber {
		t.Fatalf("非 TTY scp download 期望 OverwriteNoClobber: code=%d pol=%v", code, stub.lastDownload.OverwritePolicy)
	}
	if code := cmdtransfer.RunSCP(ctx, rt, []string{"src:/a", "dst:/b"}); code != clikit.ExitOK || stub.lastRelayReq.OverwritePolicy != engine.OverwriteNoClobber {
		t.Fatalf("非 TTY scp relay 期望 OverwriteNoClobber: code=%d pol=%v", code, stub.lastRelayReq.OverwritePolicy)
	}
	if code := cmdtransfer.RunSFTP(ctx, rt, []string{"write", "web", "/srv/a"}); code != clikit.ExitOK || stub.lastWriteReq.OverwritePolicy != engine.OverwriteNoClobber {
		t.Fatalf("非 TTY sftp write 期望 OverwriteNoClobber: code=%d pol=%v", code, stub.lastWriteReq.OverwritePolicy)
	}
	if code := cmdtransfer.RunSFTP(ctx, rt, []string{"mv", "web", "/srv/a", "/srv/b"}); code != clikit.ExitOK || stub.lastRename.OverwritePolicy != engine.OverwriteNoClobber {
		t.Fatalf("非 TTY sftp mv 期望 OverwriteNoClobber: code=%d pol=%v", code, stub.lastRename.OverwritePolicy)
	}
}

func TestReview_BatchProgressCloseSkipSummaryAndInteractiveRememberFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	nid, _ := inventory.ParseNodeID("web-1")
	hid, _ := inventory.ParseHostID("host-1")
	node, err := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, Origin: inventory.NewOriginManaged()})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	rp, _ := pathalg.ParseAbsRemotePath("/srv/a.txt")

	var unregCalls atomic.Int32
	stub := &renameResultSpyStub{
		nilStream: true,
		batchReport: engine.BatchSCPUploadReport{
			SucceededCount: 1,
			Results: []engine.BatchSCPNodeResult{{
				NodeID: nid,
				Result: engine.SCPUploadResult{RemotePath: rp, FilesUploaded: 1, SymlinksSkipped: 2, FilesSkipped: 3, BytesTransferred: 10},
			}},
		},
	}
	stub.nodes = []inventory.Node{node}
	rt, outText, errText := newOverwriteSpyRuntime(&stub.overwriteSpyStub)
	rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		h := transferHandle(stub)
		h.BindPromptPause = func(_, _ func()) func() {
			return func() { unregCalls.Add(1) }
		}
		return h, nil
	}
	batchResolve := stubNodesBatchResolver([]inventory.Node{node})
	rt.Hooks.StderrIsTTY = func() bool { return true }
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rt, []string{"--all", "/tmp/a.txt", "/srv/a.txt"}, batchResolve); code != clikit.ExitOK {
		t.Fatalf("batch scp 失败: code=%d stderr=%q", code, errText.String())
	}
	if unregCalls.Load() != 1 {
		t.Fatalf("Term #2: batch scp 退出必须经 renderer.Close 注销 BindPromptPause，实际 unreg=%d", unregCalls.Load())
	}
	if !strings.Contains(outText.String(), "skipped 2 symlink(s)") || !strings.Contains(outText.String(), "skipped 3 existing file(s)") {
		t.Fatalf("batch scp 文本缺失跳过统计: %q", outText.String())
	}

	stubErr := &renameResultSpyStub{batchErr: engine.ErrSymlinkRejected}
	stubErr.nodes = []inventory.Node{node}
	rtErr, _, errSym := newOverwriteSpyRuntime(&stubErr.overwriteSpyStub)
	rtErr.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return transferHandle(stubErr), nil
	}
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtErr, []string{"--all", "/tmp/link.txt", "/srv/a.txt"}, batchResolve); code != clikit.ExitSSHError {
		t.Fatalf("batch ErrSymlinkRejected 期望 ExitSSHError，实际=%d", code)
	}
	if !strings.Contains(errSym.String(), "--symlink-policy") {
		t.Fatalf("batch ErrSymlinkRejected 缺失可操作软链提示: %q", errSym.String())
	}
	stubPop := &renameResultSpyStub{
		batchReport: engine.BatchSCPUploadReport{
			FailedCount: 1,
			Results: []engine.BatchSCPNodeResult{{
				NodeID: nid,
				Err:    engine.ErrSymlinkRejected,
			}},
		},
	}
	stubPop.nodes = []inventory.Node{node}
	rtPop, _, errPop := newOverwriteSpyRuntime(&stubPop.overwriteSpyStub)
	rtPop.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return transferHandle(stubPop), nil
	}
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtPop, []string{"--all", "/tmp/link.txt", "/srv/a.txt"}, batchResolve); code != clikit.ExitSSHError {
		t.Fatalf("batch populated Results ErrSymlinkRejected 期望 ExitSSHError，实际=%d", code)
	}
	if !strings.Contains(errPop.String(), "--symlink-policy") {
		t.Fatalf("batch populated Results ErrSymlinkRejected 缺失可操作软链提示: %q", errPop.String())
	}
	rtPopJSON, _, errPopJSON := newOverwriteSpyRuntime(&stubPop.overwriteSpyStub)
	rtPopJSON.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return transferHandle(stubPop), nil
	}
	if code := cmdtransfer.RunSCPWithBatchResolverForTest(ctx, rtPopJSON, []string{"--json", "--all", "/tmp/link.txt", "/srv/a.txt"}, batchResolve); code != clikit.ExitSSHError {
		t.Fatalf("batch --json populated Results ErrSymlinkRejected 期望 ExitSSHError，实际=%d", code)
	}
	if strings.Contains(errPopJSON.String(), "--symlink-policy") {
		t.Fatalf("batch --json 模式不应向 stderr 输出文本软链提示: %q", errPopJSON.String())
	}

	assertInteractiveSFTPRememberFallback(t, ctx)
}

func assertInteractiveSFTPRememberFallback(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, tc := range []struct {
		name                string
		args                []string
		interactiveRemember bool
		stdinTTY            bool
		wantQuiet           bool
	}{
		{"tty_quiet_forwards_non_interactive", []string{"--remember", "-q", "ops@10.0.0.1"}, true, true, true},
		{"piped_stdout_forwards_non_interactive", []string{"--remember", "ops@10.0.0.1"}, false, true, false},
		{"tty_interactive_forwards_non_interactive", []string{"--remember", "ops@10.0.0.1"}, true, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remStub := &rememberTransferStub{}
			engineCalls := 0
			rtRem := newRememberTransferRuntime(remStub, t.TempDir(), tc.interactiveRemember, tc.stdinTTY)
			rtRem.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
				engineCalls++
				return transferHandle(remStub), nil
			}
			var gotReq clikit.SFTPShellStartRequest
			rtRem.Hooks.RunSFTPShell = func(_ context.Context, req clikit.SFTPShellStartRequest) error {
				gotReq = req
				return nil
			}
			if code := cmdtransfer.RunSFTP(ctx, rtRem, tc.args); code != clikit.ExitOK {
				t.Fatalf("%s: 期望 ExitOK，实际=%d", tc.name, code)
			}
			if m, ok := gotReq.RememberMode.Get(); !ok || m != engine.RememberAlways || !gotReq.RememberAllowNonInteractive || gotReq.InitOptions.Quiet != tc.wantQuiet {
				t.Fatalf("%s: SFTPShellStartRequest 透传异常: mode=%v allowNonInt=%v quiet=%v", tc.name, gotReq.RememberMode, gotReq.RememberAllowNonInteractive, gotReq.InitOptions.Quiet)
			}
			if engineCalls != 0 || remStub.resolveCalled || remStub.rememberCalled {
				t.Fatalf("%s: 不得二次启动 Engine 或触发 post-exit 兜底: engineCalls=%d resolve=%v remember=%v", tc.name, engineCalls, remStub.resolveCalled, remStub.rememberCalled)
			}
		})
	}
}

func TestSFTPRecoverRejectsPrivilegeAndInteractiveHooksVerified(t *testing.T) {
	ctx := context.Background()
	for _, args := range [][]string{
		{"recover", "--priv"},
		{"recover", "--sudo", "web-01", "op-1"},
		{"--doas", "recover"},
	} {
		rt := newRememberTransferRuntime(&rememberTransferStub{}, t.TempDir(), false, true)
		rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			t.Fatalf("sftp recover 带提权标志 %v 不应初始化 Engine", args)
			return clikit.EngineHandle{}, nil
		}
		if code := cmdtransfer.RunSFTP(ctx, rt, args); code != clikit.ExitUsage {
			t.Fatalf("sftp %v 期望 ExitUsage(%d)，实际=%d", args, clikit.ExitUsage, code)
		}
	}

	rt := newRememberTransferRuntime(&rememberTransferStub{}, t.TempDir(), false, true)
	rt.Hooks.BindPromptPause = func(_, _ func()) func() { return func() {} }
	engineCalls := 0
	rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		engineCalls++
		return clikit.EngineHandle{}, nil
	}
	var gotReq clikit.SFTPShellStartRequest
	rt.Hooks.RunSFTPShell = func(_ context.Context, req clikit.SFTPShellStartRequest) error {
		gotReq = req
		return nil
	}
	if code := cmdtransfer.RunSFTP(ctx, rt, []string{"--remember", "ops@10.0.0.1"}); code != clikit.ExitOK {
		t.Fatalf("交互式 sftp --remember 返回非零: %d", code)
	}
	if gotReq.BindPromptPause == nil || !gotReq.RememberAllowNonInteractive {
		t.Fatalf("buildSFTPInteractiveRequest 未透传 BindPromptPause 或 RememberAllowNonInteractive: %+v", gotReq)
	}
	if engineCalls != 0 {
		t.Fatalf("交互式 sftp 不应再初始化第二套 Engine，实际 engineCalls=%d", engineCalls)
	}
}
