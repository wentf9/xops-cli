package cmdtransfer_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer"
)

type p3TransferStub struct {
	transferStub
	nodes         []inventory.Node
	lastBatchReq  engine.BatchSCPUploadRequest
	lastRelayReq  engine.RelayRemoteTransferRequest
	lastListReq   engine.RemotePathOpRequest
	lastStatReq   engine.RemoteStatRequest
	lastWriteReq  engine.RemoteFileWriteRequest
	lastSelReq    engine.SelectionRequest
	selRes        engine.SelectionResult
	selErr        error
	selCalls      int
	emitProgress  bool
	streamCounter int
}

var _ clikit.OperationStreamClient = (*p3TransferStub)(nil)

func (s *p3TransferStub) ResolveAssetRef(
	_ context.Context, _ engine.AssetKind, _ string, _ engine.InventoryQueryRequest,
) (res engine.ResolvedAsset, rev engine.Revision, err error) {
	return res, rev, nil
}

func (s *p3TransferStub) ResolveSelection(_ context.Context, req engine.SelectionRequest) (res engine.SelectionResult, err error) {
	s.selCalls++
	s.lastSelReq = req
	if s.selErr != nil {
		return res, s.selErr
	}
	return s.selRes, nil
}

func parseStubNodeIDs(raw []string) ([]inventory.NodeID, error) {
	out := make([]inventory.NodeID, 0, len(raw))
	for _, s := range raw {
		id, err := inventory.ParseNodeID(s)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func stubNodesBatchResolver(nodes []inventory.Node) cmdtransfer.TestBatchTargetResolverFunc {
	return func(
		_ context.Context,
		_ clikit.EngineClients,
		req engine.SelectionRequest,
	) ([]engine.BatchSCPTarget, map[inventory.NodeID]string, int, error) {
		nodeIDs, err := parseStubNodeIDs(req.Nodes)
		if err != nil {
			return nil, nil, clikit.ExitUsage, err
		}
		excludeIDs, err := parseStubNodeIDs(req.ExcludeNodes)
		if err != nil {
			return nil, nil, clikit.ExitUsage, err
		}
		sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
			All:          req.All,
			Nodes:        nodeIDs,
			Tags:         req.Tags,
			ExcludeNodes: excludeIDs,
			ExcludeTags:  req.ExcludeTags,
		})
		if err != nil {
			return nil, nil, clikit.ExitUsage, err
		}
		return matchStubBatchTargets(nodes, sel)
	}
}

func matchStubBatchTargets(
	nodes []inventory.Node,
	sel playbook.TargetSelector,
) ([]engine.BatchSCPTarget, map[inventory.NodeID]string, int, error) {
	targets := make([]engine.BatchSCPTarget, 0, len(nodes))
	labels := make(map[inventory.NodeID]string, len(nodes))
	for _, n := range nodes {
		if !sel.MatchesNode(n) {
			continue
		}
		targets = append(targets, engine.BatchSCPTarget{SlotNodeID: n.ID()})
		label := n.ID().String()
		if aliases := n.Aliases(); len(aliases) > 0 {
			label = aliases[0].String()
		}
		labels[n.ID()] = label
	}
	if len(targets) == 0 {
		return nil, nil, clikit.ExitUsage, clikit.ErrUsage
	}
	return targets, labels, clikit.ExitOK, nil
}

func (s *p3TransferStub) NewOperationStream(_ context.Context, buf int) (*events.OperationStream, error) {
	s.streamCounter++
	tr, _ := security.ParseTraceID("0123456789abcdef0123456789abcdef")
	op, _ := security.ParseOperationID("fedcba9876543210")
	return events.NewOperationStream(events.OperationStreamConfig{TraceID: tr, OperationID: op, OperationBuffer: buf})
}

func (s *p3TransferStub) emitOneProgress(ctx context.Context, st *events.OperationStream) {
	if !s.emitProgress || st == nil {
		return
	}
	meta, _ := events.NewEventMeta(events.EventMetaSpec{
		TraceID: st.TraceID(), OperationID: algebraic.Some(st.OperationID()), OccurredAt: time.Unix(1700000000, 0).UTC(), Seq: 1,
	})
	ev, _ := events.NewTransferProgressEvent(events.TransferProgressSpec{
		Meta: meta, TransferID: st.OperationID(), Direction: fsm.TransferDirectionUpload,
		BytesTransferred: 1024, TotalBytes: 1024, RateBytesPerSec: 1024,
		Elapsed: algebraic.FromStdDuration(time.Second), Stage: "committed",
	})
	_ = st.Emit(ctx, ev)
}

func (s *p3TransferStub) SCPUpload(ctx context.Context, req engine.SCPUploadRequest) (engine.SCPUploadResult, error) {
	s.emitOneProgress(ctx, req.OperationStream)
	return s.transferStub.SCPUpload(ctx, req)
}

func (s *p3TransferStub) SCPDownload(ctx context.Context, req engine.SCPDownloadRequest) (engine.SCPDownloadResult, error) {
	s.emitOneProgress(ctx, req.OperationStream)
	return s.transferStub.SCPDownload(ctx, req)
}

func (s *p3TransferStub) ListRemoteDir(_ context.Context, req engine.RemotePathOpRequest) (engine.ListDirResult, error) {
	s.lastListReq = req
	return engine.ListDirResult{Path: req.Path}, nil
}

func (s *p3TransferStub) StatRemoteFile(_ context.Context, req engine.RemoteStatRequest) (st engine.RemoteFileStat, err error) {
	s.lastStatReq = req
	return st, nil
}

func (s *p3TransferStub) WriteRemoteFile(_ context.Context, req engine.RemoteFileWriteRequest) (engine.WriteFileResult, error) {
	s.lastWriteReq = req
	return engine.WriteFileResult{BytesWritten: int64(len(req.Content))}, nil
}

func (s *p3TransferStub) BatchSCPUpload(_ context.Context, req engine.BatchSCPUploadRequest) (engine.BatchSCPUploadReport, error) {
	s.lastBatchReq = req
	nid, _ := inventory.ParseNodeID("web-1")
	return engine.BatchSCPUploadReport{
		SucceededCount: len(req.Targets),
		Duration:       algebraic.FromStdDuration(100 * time.Millisecond),
		Results: []engine.BatchSCPNodeResult{
			{
				NodeID:   nid,
				Result:   engine.SCPUploadResult{RemotePath: req.RemoteDest, FilesUploaded: 1, BytesTransferred: 42},
				Duration: algebraic.FromStdDuration(50 * time.Millisecond),
			},
		},
	}, nil
}

func (s *p3TransferStub) RelayRemoteTransfer(ctx context.Context, req engine.RelayRemoteTransferRequest) (engine.RelayRemoteTransferResult, error) {
	s.lastRelayReq = req
	s.emitOneProgress(ctx, req.OperationStream)
	return engine.RelayRemoteTransferResult{
		SrcPath:          req.SrcPath,
		DstPath:          req.DstPath,
		FilesTransferred: 1,
		BytesTransferred: 1024,
	}, nil
}

func newP3TransferRuntime(stub *p3TransferStub, stderrTTY bool) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	var stdout, stderr bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader("payload"),
		Stdout:          &stdout,
		Stderr:          &stderr,
		ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return transferHandle(stub), nil
		},
		Hooks: clikit.SubEntryHooks{
			StderrIsTTY: func() bool { return stderrTTY },
			ResolveWorkDir: func() (pathalg.LocalDir, error) {
				return pathalg.ParseLocalDir("/tmp/work")
			},
		},
	}
	return rt, &stdout, &stderr
}

func makeTestNode(t *testing.T, idRaw, tagRaw string) inventory.Node {
	t.Helper()
	nid, err := inventory.ParseNodeID(idRaw)
	if err != nil {
		t.Fatalf("ParseNodeID: %v", err)
	}
	hid, _ := inventory.ParseHostID("h-" + idRaw)
	iid, _ := inventory.ParseIdentityID("i-" + idRaw)
	tag, _ := inventory.ParseTag(tagRaw)
	n, err := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Tags: []inventory.Tag{tag}, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	return n
}

func TestRunSCP_IFilePermanentlyRejected(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, bad := range [][]string{
		{"-I", "hosts.txt", "--json", "a.txt", "/tmp/a.txt"},
		{"--ifile", "hosts.txt", "--json", "a.txt", "/tmp/a.txt"},
		{"--ifile=hosts.txt", "--json", "a.txt", "/tmp/a.txt"},
	} {
		rt, stdout, _ := newP3TransferRuntime(&p3TransferStub{}, false)
		if c := cmdtransfer.RunSCP(context.Background(), rt, bad); c != clikit.ExitUsage {
			t.Fatalf("%v 必须返回 ExitUsage，实际=%d", bad, c)
		}
		var env clikit.ErrorEnvelope
		if err := jsonv2.Unmarshal(stdout.Bytes(), &env); err != nil || env.OK || env.ErrorCode != "usage_error" {
			t.Fatalf("%v 必须返回合法 JSON ErrorEnvelope: err=%v env=%+v", bad, err, env)
		}
	}
}

func TestRunSCP_PrivilegeProgressAndJSONIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub := &p3TransferStub{emitProgress: true}
	rt, stdout, stderr := newP3TransferRuntime(stub, true)
	code := cmdtransfer.RunSCP(context.Background(), rt, []string{
		"--sudo", "--non-interactive", "--privilege-user", "root",
		"--sftp-server", "/usr/libexec/sftp-server",
		"/tmp/a.txt", "web:/etc/a.txt",
	})
	if code != clikit.ExitOK {
		t.Fatalf("scp --sudo 失败: code=%d stderr=%q", code, stderr.String())
	}
	if !stub.lastUpload.Privilege.IsActive() {
		t.Fatal("SCPUploadRequest.Privilege 必须启用")
	}
	if sp, ok := stub.lastUpload.Privilege.SFTPServerPath.Get(); !ok || sp.String() != "/usr/libexec/sftp-server" {
		t.Fatalf("SFTPServerPath 失配: ok=%v sp=%s", ok, sp)
	}
	if !strings.Contains(stderr.String(), "100%") || !strings.Contains(stderr.String(), "\r\x1b[K") {
		t.Fatalf("TTY 模式应在 stderr 渲染进度条并清行: %q", stderr.String())
	}
	if strings.Contains(stdout.String(), "\x1b[K") {
		t.Fatalf("stdout 绝不可包含进度条转义序列: %q", stdout.String())
	}

	stubJSON := &p3TransferStub{emitProgress: true}
	rtJSON, outJSON, errJSON := newP3TransferRuntime(stubJSON, true)
	if c := cmdtransfer.RunSCP(context.Background(), rtJSON, []string{"--json", "/tmp/a.txt", "web:/tmp/a.txt"}); c != clikit.ExitOK {
		t.Fatalf("scp --json 失败: code=%d stderr=%q", c, errJSON.String())
	}
	if errJSON.Len() != 0 {
		t.Fatalf("--json 模式下 stderr 必须静默: %q", errJSON.String())
	}
	var parsed map[string]any
	if err := jsonv2.Unmarshal(outJSON.Bytes(), &parsed); err != nil {
		t.Fatalf("--json stdout 必须为合法 JSON: err=%v raw=%q", err, outJSON.String())
	}

	for _, flag := range []string{"--no-progress", "--quiet", "-q"} {
		stubSup := &p3TransferStub{emitProgress: true}
		rtSup, _, errSup := newP3TransferRuntime(stubSup, true)
		if c := cmdtransfer.RunSCP(context.Background(), rtSup, []string{flag, "/tmp/a.txt", "web:/tmp/a.txt"}); c != clikit.ExitOK {
			t.Fatalf("scp %s 失败: code=%d", flag, c)
		}
		if errSup.Len() != 0 {
			t.Fatalf("scp %s 必须抑制 stderr 进度条: %q", flag, errSup.String())
		}
	}
}

func TestRunSCP_BatchUploadAndRemoteRelay(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub := &p3TransferStub{
		nodes: []inventory.Node{
			makeTestNode(t, "web-1", "prod"),
			makeTestNode(t, "web-2", "prod"),
			makeTestNode(t, "dev-1", "dev"),
		},
	}
	rt, out, errBuf := newP3TransferRuntime(stub, false)
	code := cmdtransfer.RunSCPWithBatchResolverForTest(context.Background(), rt, []string{
		"--tags", "prod", "--exclude-nodes", "web-2", "--sudo", "--non-interactive",
		"--concurrency", "3", "--fail-fast", "--json", "/tmp/app.bin", "/srv/app.bin",
	}, stubNodesBatchResolver(stub.nodes))
	if code != clikit.ExitOK {
		t.Fatalf("批量 scp 失败: code=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
	}
	if len(stub.lastBatchReq.Targets) != 1 || stub.lastBatchReq.NodeConcurrency != 3 || !stub.lastBatchReq.FailFast || !stub.lastBatchReq.Privilege.IsActive() {
		t.Fatalf("BatchSCPUploadRequest 失配: targets=%d conc=%d ff=%v priv=%v",
			len(stub.lastBatchReq.Targets), stub.lastBatchReq.NodeConcurrency, stub.lastBatchReq.FailFast, stub.lastBatchReq.Privilege.IsActive())
	}
	var batchResp struct {
		OK             bool   `json:"ok"`
		Direction      string `json:"direction"`
		SucceededCount int    `json:"succeeded_count"`
	}
	if err := jsonv2.Unmarshal(out.Bytes(), &batchResp); err != nil || !batchResp.OK || batchResp.Direction != "batch_upload" || batchResp.SucceededCount != 1 {
		t.Fatalf("批量 scp JSON 失配: err=%v resp=%+v raw=%q", err, batchResp, out.String())
	}

	rtBadBatch, _, _ := newP3TransferRuntime(stub, false)
	if c := cmdtransfer.RunSCP(context.Background(), rtBadBatch, []string{"--all", "/tmp/a", "web:/tmp/a"}); c != clikit.ExitUsage {
		t.Fatalf("批量 scp 混用 host: 前缀应返回 ExitUsage，实际=%d", c)
	}

	assertRemoteRelayPrivilege(t)

	assertBatchAndRelayPromptMode(t, stub.nodes)

	rtBadRelay, _, _ := newP3TransferRuntime(&p3TransferStub{}, false)
	if c := cmdtransfer.RunSCP(context.Background(), rtBadRelay, []string{"--src-privilege", "sudo", "/tmp/a", "web:/tmp/a"}); c != clikit.ExitUsage {
		t.Fatalf("非中继路径 --src-privilege 应返回 ExitUsage，实际=%d", c)
	}
}

func assertRemoteRelayPrivilege(t *testing.T) {
	t.Helper()
	stubRelay := &p3TransferStub{emitProgress: true}
	rtRelay, outRelay, errRelay := newP3TransferRuntime(stubRelay, true)
	code := cmdtransfer.RunSCP(context.Background(), rtRelay, []string{
		"--src-privilege", "sudo", "--dst-privilege", "doas", "--non-interactive",
		"--sftp-server", "/usr/libexec/sftp-server",
		"host-a:/var/log/a.log", "host-b:/tmp/a.log",
	})
	if code != clikit.ExitOK {
		t.Fatalf("scp relay 失败: code=%d stderr=%q", code, errRelay.String())
	}
	if stubRelay.lastRelayReq.SrcTarget.TargetSpec != "host-a" || stubRelay.lastRelayReq.DstTarget.TargetSpec != "host-b" {
		t.Fatalf("relay 端点失配: src=%q dst=%q", stubRelay.lastRelayReq.SrcTarget.TargetSpec, stubRelay.lastRelayReq.DstTarget.TargetSpec)
	}
	srcPol, okS := stubRelay.lastRelayReq.SrcPrivilege.Policy.Get()
	dstPol, okD := stubRelay.lastRelayReq.DstPrivilege.Policy.Get()
	if !okS || srcPol.Method() != inventory.PrivilegePolicySudo || !okD || dstPol.Method() != inventory.PrivilegePolicyDoas || !dstPol.NonInteractive() {
		t.Fatalf("relay 提权失配: src=(%v,%v) dst=(%v,%v)", okS, srcPol, okD, dstPol)
	}
	if stubRelay.lastRelayReq.SrcPrivilege.PromptMode != engine.PrivilegePromptUnset || stubRelay.lastRelayReq.DstPrivilege.PromptMode != engine.PrivilegePromptUnset {
		t.Fatalf("relay 未传 --prompt-password 时 PromptMode 应为 Unset: src=%v dst=%v",
			stubRelay.lastRelayReq.SrcPrivilege.PromptMode, stubRelay.lastRelayReq.DstPrivilege.PromptMode)
	}
	if !strings.Contains(errRelay.String(), "100%") || strings.Contains(outRelay.String(), "\x1b[K") {
		t.Fatalf("relay 进度条应仅输出至 stderr: stderr=%q stdout=%q", errRelay.String(), outRelay.String())
	}
}

func assertBatchAndRelayPromptMode(t *testing.T, nodes []inventory.Node) {
	t.Helper()
	stubBatchPrompt := &p3TransferStub{nodes: nodes}
	rtBatchPrompt, _, errBatchPrompt := newP3TransferRuntime(stubBatchPrompt, false)
	if c := cmdtransfer.RunSCPWithBatchResolverForTest(context.Background(), rtBatchPrompt, []string{
		"--nodes", "web-1,web-2", "--sudo", "--prompt-password", "--concurrency", "3", "/tmp/app.bin", "/srv/app.bin",
	}, stubNodesBatchResolver(nodes)); c != clikit.ExitOK {
		t.Fatalf("批量 scp --prompt-password 失败: code=%d stderr=%q", c, errBatchPrompt.String())
	}
	if stubBatchPrompt.lastBatchReq.Privilege.PromptMode != engine.PrivilegePromptForce || errBatchPrompt.Len() == 0 {
		t.Fatalf("批量 scp --prompt-password 失配: mode=%v stderr=%q", stubBatchPrompt.lastBatchReq.Privilege.PromptMode, errBatchPrompt.String())
	}
	stubRelayPrompt := &p3TransferStub{}
	rtRelayPrompt, _, errRelayPrompt := newP3TransferRuntime(stubRelayPrompt, false)
	if c := cmdtransfer.RunSCP(context.Background(), rtRelayPrompt, []string{
		"--src-privilege", "sudo", "--dst-privilege", "sudo", "--prompt-password",
		"host-a:/var/log/a.log", "host-b:/tmp/a.log",
	}); c != clikit.ExitOK {
		t.Fatalf("relay --prompt-password 失败: code=%d stderr=%q", c, errRelayPrompt.String())
	}
	if stubRelayPrompt.lastRelayReq.SrcPrivilege.PromptMode != engine.PrivilegePromptForce ||
		stubRelayPrompt.lastRelayReq.DstPrivilege.PromptMode != engine.PrivilegePromptForce {
		t.Fatalf("relay --prompt-password 应投影为 PrivilegePromptForce: src=%v dst=%v",
			stubRelayPrompt.lastRelayReq.SrcPrivilege.PromptMode, stubRelayPrompt.lastRelayReq.DstPrivilege.PromptMode)
	}
}

func TestRunSFTP_PrivilegeSFTPServerGetPutAndInteractive(t *testing.T) {
	defer goleak.VerifyNone(t)

	stub := &p3TransferStub{emitProgress: true}
	rt, _, stderr := newP3TransferRuntime(stub, true)
	if c := cmdtransfer.RunSFTP(context.Background(), rt, []string{
		"--sudo", "--non-interactive", "--sftp-server", "/usr/lib/openssh/sftp-server",
		"ls", "web", "/root",
	}); c != clikit.ExitOK {
		t.Fatalf("sftp --sudo ls 失败: code=%d stderr=%q", c, stderr.String())
	}
	if sp, ok := stub.lastListReq.Privilege.SFTPServerPath.Get(); !stub.lastListReq.Privilege.IsActive() || !ok || sp.String() != "/usr/lib/openssh/sftp-server" {
		t.Fatalf("sftp ls 提权字段未透传: %+v", stub.lastListReq.Privilege)
	}

	if c := cmdtransfer.RunSFTP(context.Background(), rt, []string{
		"get", "--sudo", "--non-interactive", "web", "/etc/shadow", "/tmp/shadow.bak",
	}); c != clikit.ExitOK {
		t.Fatalf("sftp get --sudo 失败: code=%d stderr=%q", c, stderr.String())
	}
	if !stub.lastDownload.Privilege.IsActive() || !strings.Contains(stderr.String(), "100%") {
		t.Fatalf("sftp get 提权或进度条缺失: priv=%v stderr=%q", stub.lastDownload.Privilege.IsActive(), stderr.String())
	}
	if c := cmdtransfer.RunSFTP(context.Background(), rt, []string{
		"put", "--sudo", "--non-interactive", "web", "/tmp/local.conf", "/etc/app.conf",
	}); c != clikit.ExitOK {
		t.Fatalf("sftp put --sudo 失败: code=%d stderr=%q", c, stderr.String())
	}
	if !stub.lastUpload.Privilege.IsActive() {
		t.Fatal("sftp put 提权字段未透传")
	}

	var captured clikit.SFTPShellStartRequest
	rtShell, _, errShell := newP3TransferRuntime(stub, true)
	rtShell.Hooks.RunSFTPShell = func(_ context.Context, req clikit.SFTPShellStartRequest) error {
		captured = req
		return nil
	}
	if c := cmdtransfer.RunSFTP(context.Background(), rtShell, []string{
		"--sudo", "--non-interactive", "--sftp-server", "/opt/homebrew/libexec/sftp-server", "web:/etc",
	}); c != clikit.ExitOK {
		t.Fatalf("sftp 交互启动失败: code=%d stderr=%q", c, errShell.String())
	}
	if sp, ok := captured.SFTPServerPath.Get(); !captured.Privilege.IsActive() || !ok || sp.String() != "/opt/homebrew/libexec/sftp-server" || captured.InitialDir != "/etc" {
		t.Fatalf("SFTPShellStartRequest 透传失配: %+v", captured)
	}
	if captured.NoProgress {
		t.Fatalf("默认交互式 sftp 不应关闭进度条")
	}
}

func TestRunSFTP_InteractiveNoProgressAndQuietPlumbing(t *testing.T) {
	defer goleak.VerifyNone(t)
	stub := &p3TransferStub{}
	var captured clikit.SFTPShellStartRequest
	rtShell, _, errShell := newP3TransferRuntime(stub, true)
	rtShell.Hooks.RunSFTPShell = func(_ context.Context, req clikit.SFTPShellStartRequest) error {
		captured = req
		return nil
	}
	for _, flag := range []string{"--no-progress", "-q", "--quiet"} {
		captured = clikit.SFTPShellStartRequest{}
		if c := cmdtransfer.RunSFTP(context.Background(), rtShell, []string{flag, "web"}); c != clikit.ExitOK {
			t.Fatalf("sftp %s 交互启动失败: code=%d stderr=%q", flag, c, errShell.String())
		}
		if !captured.NoProgress {
			t.Fatalf("sftp %s 必须将 NoProgress=true 透传至 SFTPShellStartRequest", flag)
		}
	}
}
