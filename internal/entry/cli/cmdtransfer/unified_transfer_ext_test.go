package cmdtransfer_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestRunSFTP_InteractiveTargetSpecSplitting(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, tc := range []struct {
		raw        string
		wantTarget string
		wantDir    string
	}{
		{"web:2222", "web:2222", ""},
		{"10.0.0.1:2222", "10.0.0.1:2222", ""},
		{"root@web:2222", "root@web:2222", ""},
		{"fe80::1", "fe80::1", ""},
		{"fe80::1%eth0", "fe80::1%eth0", ""},
		{"[::1]:2222", "[::1]:2222", ""},
		{"managed:web", "managed:web", ""},
		{"user@host:/var/log", "user@host", "/var/log"},
		{"user@host:/tmp/backup:2026", "user@host", "/tmp/backup:2026"},
		{"user@host:logs", "user@host", "logs"},
		{"user@host:", "user@host", "."},
		{"web:2222:/tmp/backup:2026", "web:2222", "/tmp/backup:2026"},
		{"web:2222:logs", "web:2222", "logs"},
		{"web:2222:", "web:2222", "."},
		{"10.0.0.1:2222:subdir", "10.0.0.1:2222", "subdir"},
		{"managed:web:2222:/tmp/backup:2026", "managed:web:2222", "/tmp/backup:2026"},
		{"[::1]:/var/log", "[::1]", "/var/log"},
		{"[::1]:/tmp/backup:2026", "[::1]", "/tmp/backup:2026"},
		{"[::1]:2222:/var/log", "[::1]:2222", "/var/log"},
		{"[::1]:2222:/tmp/backup:2026", "[::1]:2222", "/tmp/backup:2026"},
		{"a:/tmp", "a", "/tmp"},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			var got clikit.SFTPShellStartRequest
			rt, _, stderr := newTransferRuntime(&transferStub{}, "/tmp")
			rt.Hooks.RunSFTPShell = func(_ context.Context, req clikit.SFTPShellStartRequest) error {
				got = req
				return nil
			}
			if code := cmdtransfer.RunSFTP(context.Background(), rt, []string{tc.raw}); code != clikit.ExitOK {
				t.Fatalf("sftp %q 失败: code=%d stderr=%q", tc.raw, code, stderr.String())
			}
			if got.TargetSpec != tc.wantTarget || got.InitialDir != tc.wantDir {
				t.Fatalf("sftp %q 拆分失配: got=(%q,%q) want=(%q,%q)", tc.raw, got.TargetSpec, got.InitialDir, tc.wantTarget, tc.wantDir)
			}
		})
	}

	for _, bad := range []string{"fe80::1:/tmp", "::1:/tmp", "2001:db8:0:0:0:0:0:1:/tmp", "fe80::1%eth0:/tmp", "fe80::/tmp", "user@fe80::1:/tmp"} {
		rtBad, _, _ := newTransferRuntime(&transferStub{}, "/tmp")
		rtBad.Hooks.RunSFTPShell = func(context.Context, clikit.SFTPShellStartRequest) error { return nil }
		if code := cmdtransfer.RunSFTP(context.Background(), rtBad, []string{bad}); code != clikit.ExitUsage {
			t.Fatalf("无括号 IPv6+路径 %q 必须返回 ExitUsage，实际=%d", bad, code)
		}
	}
}

func TestRunSCP_SingleLetterAliasAndUnifiedSelection(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub := &transferStub{}
	rt, _, stderr := newTransferRuntime(stub, "/tmp")
	if code := cmdtransfer.RunSCP(context.Background(), rt, []string{"a:/tmp/file", "/tmp/out"}); code != clikit.ExitOK {
		t.Fatalf("scp a:/tmp/file 失败: code=%d stderr=%q", code, stderr.String())
	}
	if stub.lastDownload.TargetSpec != "a" || stub.lastDownload.RemoteSource.String() != "/tmp/file" {
		t.Fatalf("单字母别名 a:/tmp/file 解析失配: target=%q path=%s", stub.lastDownload.TargetSpec, stub.lastDownload.RemoteSource)
	}

	uStub := &p3TransferStub{selErr: engine.ErrInvalidRequest}
	rtBatch, _, _ := newP3TransferRuntime(uStub, false)
	_ = cmdtransfer.RunSCP(context.Background(), rtBatch, []string{
		"--targets", "web1,web2", "--exclude-nodes", "web2", "/tmp/a.txt", "/srv/a.txt",
	})
	if !slices.Equal(uStub.lastSelReq.Targets, []string{"web1", "web2"}) || !slices.Equal(uStub.lastSelReq.ExcludeNodes, []string{"web2"}) {
		t.Fatalf("批量 scp --targets + --exclude-nodes 未经统一 ResolveSelection 透传: %+v", uStub.lastSelReq)
	}
}

func TestRunSCP_CSVValidationAndExclusionsFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, args := range [][]string{
		{"--target", "", "/tmp/a.txt", "/srv/a.txt"},
		{"--targets", ",", "/tmp/a.txt", "/srv/a.txt"},
		{"--targets", "w1,,w2", "/tmp/a.txt", "/srv/a.txt"},
		{"--tags", "", "/tmp/a.txt", "/srv/a.txt"},
		{"--tags", ",", "/tmp/a.txt", "/srv/a.txt"},
		{"--exclude-tags", "", "--all", "/tmp/a.txt", "/srv/a.txt"},
		{"--exclude-tags", ",", "--all", "/tmp/a.txt", "/srv/a.txt"},
		{"--nodes", "w1,", "/tmp/a.txt", "/srv/a.txt"},
		{"--exclude-nodes", ",", "--all", "/tmp/a.txt", "/srv/a.txt"},
	} {
		rt, _, _ := newTransferRuntime(&transferStub{}, "/tmp")
		if code := cmdtransfer.RunSCP(context.Background(), rt, args); code != clikit.ExitUsage {
			t.Fatalf("scp %v 应返回 ExitUsage，实际=%d", args, code)
		}
	}

	for _, args := range [][]string{
		{"--exclude-nodes", "web1", "web1:/srv/a.txt", "/tmp/a.txt"},
		{"--exclude-tags", "prod", "web1:/srv/a.txt", "/tmp/a.txt"},
		{"--exclude-nodes", "web2", "web1:/srv/a.txt", "web2:/srv/b.txt"},
		{"--exclude-tags", "prod", "web1:/srv/a.txt", "web2:/srv/b.txt"},
	} {
		rt, _, _ := newTransferRuntime(&transferStub{}, "/tmp")
		if code := cmdtransfer.RunSCP(context.Background(), rt, args); code != clikit.ExitUsage {
			t.Fatalf("非批量下载/中继携带排除参数 %v 应返回 ExitUsage，实际=%d", args, code)
		}
	}

	uStub := &p3TransferStub{}
	rtSingle, _, _ := newP3TransferRuntime(uStub, false)
	if code := cmdtransfer.RunSCP(context.Background(), rtSingle, []string{"--exclude-nodes", "web1", "/tmp/a.txt", "web1:/srv/a.txt"}); code != clikit.ExitUsage {
		t.Fatalf("单机上传被排除时应返回 ExitUsage，实际=%d", code)
	}
	if uStub.selCalls == 0 || !slices.Equal(uStub.lastSelReq.Targets, []string{"web1"}) || !slices.Equal(uStub.lastSelReq.ExcludeNodes, []string{"web1"}) {
		t.Fatalf("单机上传未向 ResolveSelection 透传目标与排除项: calls=%d req=%+v", uStub.selCalls, uStub.lastSelReq)
	}
	if uStub.lastUpload.TargetSpec != "" {
		t.Fatalf("目标被排除后绝不得发起 SCPUpload: lastUpload=%+v", uStub.lastUpload)
	}

	assertUnifiedBatchSCPRequireAndForwarding(t)
}

func assertUnifiedBatchSCPRequireAndForwarding(t *testing.T) {
	t.Helper()
	uStub := &p3TransferStub{}
	rt, _, _ := newP3TransferRuntime(uStub, false)
	if code := cmdtransfer.RunSCP(context.Background(), rt, []string{
		"--targets", "web1,web2", "--exclude-tags", "canary", "/tmp/a.txt", "/srv/a.txt",
	}); code != clikit.ExitUsage {
		t.Fatalf("空 SelectionResult 期望 ExitUsage，实际=%d", code)
	}
	if uStub.selCalls != 1 || !slices.Equal(uStub.lastSelReq.Targets, []string{"web1", "web2"}) ||
		len(uStub.lastSelReq.ExcludeTags) != 1 || uStub.lastSelReq.ExcludeTags[0].String() != "canary" {
		t.Fatalf("批量 scp --targets + --exclude-tags 未经 ResolveSelection 透传: calls=%d req=%+v", uStub.selCalls, uStub.lastSelReq)
	}

	rtNoUnified, _, errNoUnified := newP3TransferRuntime(&p3TransferStub{}, false)
	rtNoUnified.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return transferHandle(&transferStub{}), nil
	}
	if code := cmdtransfer.RunSCP(context.Background(), rtNoUnified, []string{
		"--targets", "web1", "/tmp/a.txt", "/srv/a.txt",
	}); code != clikit.ExitGeneral || !strings.Contains(errNoUnified.String(), "UnifiedResolverClient") {
		t.Fatalf("缺少 UnifiedResolverClient 期望 ExitGeneral，实际=%d stderr=%q", code, errNoUnified.String())
	}
}

func TestRunSFTP_InteractiveNotConfiguredReturnsExitGeneral(t *testing.T) {
	defer goleak.VerifyNone(t)

	rt, _, stderr := newTransferRuntime(&transferStub{}, "/tmp")
	rt.Hooks.RunSFTPShell = func(context.Context, clikit.SFTPShellStartRequest) error {
		return i18n.EF(clikit.ErrNotConfigured, i18n.KeyCmdConfigNotInitialized, i18n.BoundStr("path", "/tmp/missing/config.yaml"))
	}
	if code := cmdtransfer.RunSFTP(context.Background(), rt, []string{"user@host"}); code != clikit.ExitGeneral {
		t.Fatalf("交互式 sftp 遇到 ErrNotConfigured 期望 ExitGeneral(1)，实际=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "xops init") {
		t.Fatalf("未初始化错误应提示 xops init，实际 stderr=%q", stderr.String())
	}

	rtSSH, _, stderrSSH := newTransferRuntime(&transferStub{}, "/tmp")
	rtSSH.Hooks.RunSFTPShell = func(context.Context, clikit.SFTPShellStartRequest) error {
		return engine.ErrDialFailed
	}
	if code := cmdtransfer.RunSFTP(context.Background(), rtSSH, []string{"user@host"}); code != clikit.ExitSSHError {
		t.Fatalf("交互式 sftp 遇到传输故障期望 ExitSSHError(255)，实际=%d stderr=%q", code, stderrSSH.String())
	}
}
