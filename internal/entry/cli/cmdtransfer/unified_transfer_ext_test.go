package cmdtransfer_test

import (
	"context"
	"slices"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
)

type unifiedBatchSCPStub struct {
	p3TransferStub
	lastSelReq engine.SelectionRequest
	selRes     engine.SelectionResult
	selErr     error
	selCalled  bool
}

var _ clikit.UnifiedResolverClient = (*unifiedBatchSCPStub)(nil)

func (s *unifiedBatchSCPStub) ResolveAssetRef(_ context.Context, _ engine.AssetKind, _ string, _ engine.InventoryQueryRequest) (res engine.ResolvedAsset, rev engine.Revision, err error) {
	return res, rev, nil
}
func (s *unifiedBatchSCPStub) ListOpenSSHVirtualHosts(_ context.Context) ([]engine.OpenSSHVirtualHost, error) {
	return nil, nil
}
func (s *unifiedBatchSCPStub) ResolveSelection(_ context.Context, req engine.SelectionRequest) (res engine.SelectionResult, err error) {
	s.selCalled = true
	s.lastSelReq = req
	if s.selErr != nil {
		return res, s.selErr
	}
	return s.selRes, nil
}

// TestRunSFTP_InteractiveTargetSpecSplitting 验证交互式 `xops sftp` 自左向右词法拆分器：
//   - 纯目标（含端口、裸 IPv6、括号 IPv6+端口、显式命名空间前缀）原样保留，不误拆为 InitialDir；
//   - 带目录形式（含目录自身包含 `:`、端口+相对目录、单字母主机 `a:/tmp`、空目录 `user@host:`、`[::1]:2222:/tmp/backup:2026`）精确拆分；
//   - 无括号 IPv6+路径（`fe80::1:/tmp`、`::1:/tmp`、`2001:db8:0:0:0:0:0:1:/tmp`、`fe80::1%eth0:/tmp`、`fe80::/tmp`）明确以 ExitUsage 拒绝。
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
		{"openssh:prod-1", "openssh:prod-1", ""},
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

// TestRunSCP_SingleLetterAliasAndUnifiedSelection 验证：
//  1. 小写单字母别名 + 远端绝对路径（`a:/tmp/file`）正确识别为远端主机 `a` 而非本地盘符；
//  2. `scp --targets ... --exclude-nodes ...` 经 UnifiedResolverClient.ResolveSelection 统一求值。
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

	uStub := &unifiedBatchSCPStub{selErr: engine.ErrInvalidRequest}
	rtBatch, _, _ := newP3TransferRuntime(&uStub.p3TransferStub, false)
	rtBatch.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return clikit.EngineHandle{Runner: uStub}, nil
	}
	_ = cmdtransfer.RunSCP(context.Background(), rtBatch, []string{
		"--targets", "web1,web2", "--exclude-nodes", "web2", "/tmp/a.txt", "/srv/a.txt",
	})
	if !slices.Equal(uStub.lastSelReq.Targets, []string{"web1", "web2"}) || !slices.Equal(uStub.lastSelReq.ExcludeNodes, []string{"web2"}) {
		t.Fatalf("批量 scp --targets + --exclude-nodes 未经统一 ResolveSelection 透传: %+v", uStub.lastSelReq)
	}
}

// TestRunSCP_CSVValidationAndExclusionsFailClosed 验证：
//  1. 空/纯逗号/含空项 CSV 标志严格以 ExitUsage 拒绝；
//  2. 单机下载与双远端中继携带 --exclude-nodes/--exclude-tags 明确以 ExitUsage 拒绝；
//  3. 单机上传携带 --exclude-nodes/--exclude-tags 必经 ResolveSelection 求值，命中排除时返回 ExitUsage 且不发起传输；
//  4. BatchTargetResolver 回退路径同样对 --targets 应用 --exclude-nodes / --exclude-tags 过滤。
func TestRunSCP_CSVValidationAndExclusionsFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	// 1. 空/非法 CSV 选择器参数。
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

	// 2. 下载与双远端中继模式明确拒绝 --exclude-nodes / --exclude-tags。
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

	// 3. 单机上传携带 --exclude-nodes 经 UnifiedResolverClient.ResolveSelection 求值，空结果时阻断上传。
	uStub := &unifiedBatchSCPStub{}
	rtSingle, _, _ := newP3TransferRuntime(&uStub.p3TransferStub, false)
	rtSingle.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return clikit.EngineHandle{Runner: uStub}, nil
	}
	if code := cmdtransfer.RunSCP(context.Background(), rtSingle, []string{"--exclude-nodes", "web1", "/tmp/a.txt", "web1:/srv/a.txt"}); code != clikit.ExitUsage {
		t.Fatalf("单机上传被排除时应返回 ExitUsage，实际=%d", code)
	}
	if !uStub.selCalled || !slices.Equal(uStub.lastSelReq.Targets, []string{"web1"}) || !slices.Equal(uStub.lastSelReq.ExcludeNodes, []string{"web1"}) {
		t.Fatalf("单机上传未向 ResolveSelection 透传目标与排除项: called=%v req=%+v", uStub.selCalled, uStub.lastSelReq)
	}
	if uStub.lastUpload.TargetSpec != "" {
		t.Fatalf("目标被排除后绝不得发起 SCPUpload: lastUpload=%+v", uStub.lastUpload)
	}

	// 4. BatchTargetResolver 回退路径对 --targets 应用 --exclude-nodes 与 --exclude-tags 过滤。
	assertFallbackBatchSCPTargetExclusions(t)
}

type recordingFallbackBatchStub struct {
	p3TransferStub
	resolvedSpecs []string
}

func (s *recordingFallbackBatchStub) ResolveTarget(_ context.Context, req engine.ResolveTargetRequest) (res engine.ResolvedTarget, err error) {
	s.resolvedSpecs = append(s.resolvedSpecs, req.Target)
	return res, nil
}

func assertFallbackBatchSCPTargetExclusions(t *testing.T) {
	t.Helper()
	n1 := mustTestNode(t, "web1", "prod")
	n2 := mustTestNode(t, "web2", "canary")
	fbStub := &recordingFallbackBatchStub{p3TransferStub: p3TransferStub{nodes: []inventory.Node{n1, n2}}}
	rt, _, _ := newP3TransferRuntime(&fbStub.p3TransferStub, false)
	rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return clikit.EngineHandle{Runner: fbStub}, nil
	}
	if code := cmdtransfer.RunSCP(context.Background(), rt, []string{
		"--targets", "web1,web2", "--exclude-tags", "canary", "/tmp/a.txt", "/srv/a.txt",
	}); code != clikit.ExitOK {
		t.Fatalf("回退路径 --targets + --exclude-tags 失败: code=%d", code)
	}
	if !slices.Equal(fbStub.resolvedSpecs, []string{"web1"}) {
		t.Fatalf("回退路径应对 --targets 排除 canary 节点 web2，实际解析=%v", fbStub.resolvedSpecs)
	}

	// 若全部 --targets 被 --exclude-nodes 排除，必须以 ExitUsage 失败且零解析。
	fbEmpty := &recordingFallbackBatchStub{p3TransferStub: p3TransferStub{nodes: []inventory.Node{n1, n2}}}
	rtEmpty, _, _ := newP3TransferRuntime(&fbEmpty.p3TransferStub, false)
	rtEmpty.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
		return clikit.EngineHandle{Runner: fbEmpty}, nil
	}
	if code := cmdtransfer.RunSCP(context.Background(), rtEmpty, []string{
		"--targets", "web1", "--exclude-nodes", "web1", "/tmp/a.txt", "/srv/a.txt",
	}); code != clikit.ExitUsage || len(fbEmpty.resolvedSpecs) != 0 {
		t.Fatalf("回退路径全排除应返回 ExitUsage 且零调用: code=%d specs=%v", code, fbEmpty.resolvedSpecs)
	}
}

func mustTestNode(t *testing.T, id string, tags ...string) inventory.Node {
	t.Helper()
	nid, _ := inventory.ParseNodeID(id)
	hid, _ := inventory.ParseHostID("host-" + id)
	iid, _ := inventory.ParseIdentityID("id-" + id)
	var parsed []inventory.Tag
	for _, raw := range tags {
		tg, _ := inventory.ParseTag(raw)
		parsed = append(parsed, tg)
	}
	n, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: iid, Tags: parsed, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(%s): %v", id, err)
	}
	return n
}
