package cmdtransfer_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
)

type rememberTransferStub struct {
	transferStub
	lastListReq    engine.RemotePathOpRequest
	resolveCalled  bool
	rememberCalled bool
}

func (s *rememberTransferStub) ListRemoteDir(_ context.Context, req engine.RemotePathOpRequest) (engine.ListDirResult, error) {
	s.lastListReq = req
	return engine.ListDirResult{Path: req.Path}, nil
}

func (s *rememberTransferStub) ResolveTarget(_ context.Context, _ engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	s.resolveCalled = true
	return res, nil
}

func (s *rememberTransferStub) RememberTarget(_ context.Context, _ engine.RememberTargetRequest) (res engine.RememberTargetResult, err error) {
	s.rememberCalled = true
	return res, nil
}

func newRememberTransferRuntime(stub *rememberTransferStub, workDir string, interactiveRemember, stdinTTY bool) *clikit.Runtime {
	var stdout, stderr bytes.Buffer
	return &clikit.Runtime{
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			h := transferHandle(stub)
			h.InteractiveRememberActive = interactiveRemember
			return h, nil
		},
		Hooks: clikit.SubEntryHooks{
			ResolveWorkDir: func() (pathalg.LocalDir, error) { return pathalg.ParseLocalDir(workDir) },
			StdinIsTTY:     func() bool { return stdinTTY },
		},
	}
}

func TestCmdTransfer_RememberFlagsForwardingAndInteractiveSkip(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	workDir := t.TempDir()

	assertSCPRememberFlagsForwarding(t, ctx, workDir)
	assertSFTPRememberFlagsForwarding(t, ctx, workDir)
}

func assertSCPRememberFlagsForwarding(t *testing.T, ctx context.Context, workDir string) {
	t.Helper()
	for _, interactive := range []bool{true, false} {
		stub := &rememberTransferStub{}
		rt := newRememberTransferRuntime(stub, workDir, interactive, interactive)
		if code := cmdtransfer.RunSCP(ctx, rt, []string{"--remember", "--alias", "scp1", "local.txt", "ops@10.0.0.1:/tmp/remote.txt"}); code != clikit.ExitOK {
			t.Fatalf("interactive=%v scp --remember 期望 ExitOK，实际=%d", interactive, code)
		}
		if m, ok := stub.lastUpload.RememberMode.Get(); !ok || m != engine.RememberAlways || !stub.lastUpload.RememberAllowNonInteractive || stub.lastUpload.RememberAlias != "scp1" {
			t.Fatalf(
				"interactive=%v SCPUploadRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q",
				interactive, stub.lastUpload.RememberMode, stub.lastUpload.RememberAllowNonInteractive, stub.lastUpload.RememberAlias,
			)
		}
		if stub.rememberCalled || stub.resolveCalled {
			t.Fatalf("interactive=%v scp 不应触发 post-exit Resolve/RememberTarget", interactive)
		}
	}

	stubDL := &rememberTransferStub{}
	rtDL := newRememberTransferRuntime(stubDL, workDir, true, true)
	if code := cmdtransfer.RunSCP(ctx, rtDL, []string{"--no-remember", "ops@10.0.0.1:/tmp/a.txt", "a.txt"}); code != clikit.ExitOK {
		t.Fatalf("scp --no-remember 期望 ExitOK，实际=%d", code)
	}
	if m, ok := stubDL.lastDownload.RememberMode.Get(); !ok || m != engine.RememberNever {
		t.Fatalf("SCPDownloadRequest.RememberMode 期望 RememberNever，实际=%v", stubDL.lastDownload.RememberMode)
	}
}

func assertSFTPRememberFlagsForwarding(t *testing.T, ctx context.Context, workDir string) {
	t.Helper()
	stubLS := &rememberTransferStub{}
	rtLS := newRememberTransferRuntime(stubLS, workDir, false, false)
	if code := cmdtransfer.RunSFTP(ctx, rtLS, []string{"--remember", "--alias", "sftp1", "ls", "ops@10.0.0.1", "/tmp"}); code != clikit.ExitOK {
		t.Fatalf("sftp ls --remember 期望 ExitOK，实际=%d", code)
	}
	if m, ok := stubLS.lastListReq.RememberMode.Get(); !ok || m != engine.RememberAlways || !stubLS.lastListReq.RememberAllowNonInteractive || stubLS.lastListReq.RememberAlias != "sftp1" {
		t.Fatalf("RemotePathOpRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q", stubLS.lastListReq.RememberMode, stubLS.lastListReq.RememberAllowNonInteractive, stubLS.lastListReq.RememberAlias)
	}
	if stubLS.rememberCalled || stubLS.resolveCalled {
		t.Fatal("sftp ls 不应触发 post-exit RememberTarget")
	}

	var gotReq clikit.SFTPShellStartRequest
	stubShell := &rememberTransferStub{}
	rtShell := newRememberTransferRuntime(stubShell, workDir, false, true)
	rtShell.Hooks.RunSFTPShell = func(_ context.Context, req clikit.SFTPShellStartRequest) error {
		gotReq = req
		return nil
	}
	if code := cmdtransfer.RunSFTP(ctx, rtShell, []string{"--remember", "--alias", "shell1", "ops@10.0.0.1"}); code != clikit.ExitOK {
		t.Fatalf("sftp 交互 --remember 期望 ExitOK，实际=%d", code)
	}
	if m, ok := gotReq.RememberMode.Get(); !ok || m != engine.RememberAlways || !gotReq.RememberAllowNonInteractive || gotReq.RememberAlias != "shell1" {
		t.Fatalf("SFTPShellStartRequest 记忆透传失配: mode=%v allowNonInt=%v alias=%q", gotReq.RememberMode, gotReq.RememberAllowNonInteractive, gotReq.RememberAlias)
	}
	if stubShell.rememberCalled || stubShell.resolveCalled {
		t.Fatal("交互 SFTP Shell 退出后不应触发 post-exit RememberTarget")
	}
}
