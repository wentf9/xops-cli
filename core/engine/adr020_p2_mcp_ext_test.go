package engine_test

import (
	"context"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngineMCP_P2T3_TerminalExecLocalAndRemoteSpill(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskModerate, false, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	bigOut := strings.Repeat("0123456789abcdef\n", 1500) // ~25.5 KiB > 16 KiB
	rig.dialer.mu.Lock()
	rig.dialer.onCmd = func(_ context.Context, _ execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		_, _ = stdout.Write([]byte(bigOut))
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	rig.dialer.mu.Unlock()

	// 1. 默认 local_artifact 写入 artifactRoot 并返回头尾折叠预览与 artifact_id/artifact_path。
	localBody := callEngineMCPToolApprove(t, srv, 10, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "ops@10.20.0.1:22", "command": "cat /var/log/big",
	})
	if localBody["folded"] != true || localBody["spill_mode"] != "local_artifact" {
		t.Fatalf("local_artifact 折叠响应失配: %+v", localBody)
	}
	artPath, _ := localBody["artifact_path"].(string)
	dest, err := pathalg.ParseLocalRootedDest(artPath)
	if err != nil {
		t.Fatalf("ParseLocalRootedDest(%q): %v", artPath, err)
	}
	limits, _ := ports.NewReadLimits(1 << 20)
	var saved []byte
	if err := rig.scopedFS.WithRoot(rig.artifactRoot, func(root ports.RootHandle) error {
		var rErr error
		saved, rErr = root.ReadAllBounded(dest, limits)
		return rErr
	}); err != nil {
		t.Fatalf("读取本地制品文件失败: %v", err)
	}
	if string(saved) != bigOut {
		t.Fatalf("本地制品内容不匹配: got=%d want=%d", len(saved), len(bigOut))
	}

	// 2. remote_cache：strict_agent 两步审批单次完成（零二次 r.transfer 调用），输出落盘至 <$HOME>/.cache/xops-mcp/exec-<id>.log。
	remBody := callEngineMCPToolApprove(t, srv, 20, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "ops@10.20.0.1:22", "command": "cat /var/log/big",
		"max_inline_bytes": 2048, "spill_mode": "remote_cache",
	})
	if remBody["folded"] != true || remBody["spill_mode"] != "remote_cache" || remBody["spill_error"] != nil {
		t.Fatalf("remote_cache 响应失配: %+v", remBody)
	}
	remPathStr, _ := remBody["artifact_path"].(string)
	remPath, err := pathalg.ParseRemotePath(remPathStr)
	if err != nil {
		t.Fatalf("ParseRemotePath(%q): %v", remPathStr, err)
	}
	if _, err := rig.remoteFS.Stat(ctx, remPath); err != nil {
		t.Fatalf("远端落盘制品不存在: %v", err)
	}

	// 3. 远端落盘遇 ENOSPC 失败时，保留 ExecutionOutcome + 折叠预览 + artifact_id 并返回非致命 spill_error。
	rig.remoteFS.SetENOSPC(true)
	defer rig.remoteFS.SetENOSPC(false)
	degradedBody := callEngineMCPToolApprove(t, srv, 30, protocol.ToolNameTerminalExec, map[string]any{
		"action": "exec", "target": "ops@10.20.0.1:22", "command": "cat /var/log/big2",
		"max_inline_bytes": 2048, "spill_mode": "remote_cache",
	})
	if degradedBody["folded"] != true || degradedBody["artifact_id"] == nil || degradedBody["spill_error"] == nil {
		t.Fatalf("remote_cache ENOSPC 应降级为非致命 spill_error 且保留结果: %+v", degradedBody)
	}
}

func seedMCPFileTree(t *testing.T, ctx context.Context, rig *fullSimRig) {
	t.Helper()
	mustWriteRemote := func(p, content string) {
		rp, err := pathalg.ParseRemotePath(p)
		if err != nil {
			t.Fatalf("ParseRemotePath(%s): %v", p, err)
		}
		wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
		if _, err := rig.remoteFS.WriteFileAtomic(ctx, rp, wSpec, strings.NewReader(content)); err != nil {
			t.Fatalf("WriteFileAtomic(%s): %v", p, err)
		}
	}
	for _, d := range []string{"/work/tree", "/work/tree/.git", "/work/tree/src"} {
		rp, _ := pathalg.ParseRemotePath(d)
		_ = rig.remoteFS.MkdirAll(ctx, rp, 0o755)
	}
	mustWriteRemote("/work/tree/.git/HEAD", "ref: refs/heads/main\n")
	mustWriteRemote("/work/tree/src/app.go", "l1\nl2\nl3\nl4\n")
	mustWriteRemote("/work/tree/cfg.json", "{\n    \"name\": \"xops\",\n    \"ver\": 1\n}\n")
}

func assertMCPStatTreeSingleAudit(t *testing.T, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	beforeAudit := len(rig.auditClust.Entries())
	statRes, statBody := callEngineMCPTool(t, srv, 2, protocol.ToolNameFile, map[string]any{
		"action": "stat", "target": "ops@10.20.0.1:22", "path": "/work/tree", "tree_depth": 2,
	})
	if statRes.IsError {
		t.Fatalf("file stat tree 失败: %+v", statBody)
	}
	entries, _ := statBody["entries"].([]any)
	if len(entries) < 3 {
		t.Fatalf("file stat tree 期望至少 3 条非忽略条目，实际=%+v", entries)
	}
	for _, raw := range entries {
		m, _ := raw.(map[string]any)
		if strings.Contains(m["rel_path"].(string), ".git") {
			t.Fatalf("默认 ignore_patterns 未过滤 .git: %+v", m)
		}
	}
	statTreeAudits := 0
	for _, e := range rig.auditClust.Entries()[beforeAudit:] {
		if e.Binding().Action() == "stat_tree" && e.Phase() == ports.AuditPhaseFinalized {
			statTreeAudits++
		}
	}
	if statTreeAudits != 1 {
		t.Fatalf("StatTree 必须单租约单审计（期望 1 条 Finalized），实际=%d", statTreeAudits)
	}
}

func TestEngineMCP_P2T3_FileSliceStatTreeFuzzyPatchAndJSONLint(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	seedMCPFileTree(t, ctx, rig)

	// 1. file read 行号范围切片 + line_numbers。
	readRes, readBody := callEngineMCPTool(t, srv, 1, protocol.ToolNameFile, map[string]any{
		"action": "read", "target": "ops@10.20.0.1:22", "path": "/work/tree/src/app.go",
		"start_line": 2, "end_line": 3, "line_numbers": true,
	})
	if readRes.IsError || readBody["content"] != "2: l2\n3: l3" || readBody["truncated"] != true {
		t.Fatalf("file read 行号切片失配: isErr=%v body=%+v", readRes.IsError, readBody)
	}

	// 2. file stat 单租约 StatTree（tree_depth=2，默认忽略 .git，仅产生 1 条 stat_tree 审计记录）。
	assertMCPStatTreeSingleAudit(t, rig, srv)

	// 3. file patch fuzzy_indent + .json 非阻断 lint_warning（故意制造合法 patch 后破坏 JSON 语法，验证非阻断告警）。
	patchRes, patchBody := callEngineMCPTool(t, srv, 3, protocol.ToolNameFile, map[string]any{
		"action": "patch", "target": "ops@10.20.0.1:22", "path": "/work/tree/cfg.json",
		"edits": []map[string]any{
			{"old_text": "\"ver\": 1", "new_text": "\"ver\": [broken", "fuzzy_indent": true},
		},
	})
	if patchRes.IsError || patchBody["lint_warning"] == nil || patchBody["lint_warning"] == "" {
		t.Fatalf("file patch .json 损坏语法须非阻断成功并返回 lint_warning: isErr=%v body=%+v", patchRes.IsError, patchBody)
	}
}

func assertMCPTransferSandbox(t *testing.T, ctx context.Context, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	if err := rig.scopedFS.WithRoot(rig.transferRoot, func(root ports.RootHandle) error {
		d, _ := pathalg.ParseLocalRootedDest("dir/a.txt")
		dirD, _ := pathalg.ParseLocalRootedDest("dir")
		if err := root.MkdirAll(dirD, 0o700); err != nil {
			return err
		}
		if err := root.AtomicReplace(d, 0o600, func(w io.Writer) error {
			_, wErr := w.Write([]byte("sandbox-upload-payload"))
			return wErr
		}); err != nil {
			return err
		}
		symD, _ := pathalg.ParseLocalRootedDest("evil-link")
		return root.CreateSymlink(symD, "dir/a.txt")
	}); err != nil {
		t.Fatalf("prepare local sandbox: %v", err)
	}
	upRes, upBody := callEngineMCPTool(t, srv, 10, protocol.ToolNameTransfer, map[string]any{
		"action": "upload", "target": "ops@10.20.0.1:22", "local_path": "dir", "remote_path": "/srv/updir", "recursive": true,
	})
	if upRes.IsError || upBody["files_uploaded"] != float64(1) {
		t.Fatalf("transfer upload 失败: isErr=%v body=%+v", upRes.IsError, upBody)
	}
	symRes, _ := callEngineMCPTool(t, srv, 11, protocol.ToolNameTransfer, map[string]any{
		"action": "upload", "target": "ops@10.20.0.1:22", "local_path": "evil-link", "remote_path": "/srv/evil.txt",
	})
	if !symRes.IsError {
		t.Fatal("transfer upload 必须强制 SymlinkReject 拒绝本地软链")
	}
	dlRes, dlBody := callEngineMCPTool(t, srv, 12, protocol.ToolNameTransfer, map[string]any{
		"action": "download", "target": "ops@10.20.0.1:22", "remote_path": "/srv/updir", "local_dest": "dl-dir", "recursive": true,
	})
	if dlRes.IsError || dlBody["files_downloaded"] != float64(1) {
		t.Fatalf("transfer download 失败: isErr=%v body=%+v", dlRes.IsError, dlBody)
	}
	srvNoRoot, err := rig.eng.NewMCPServer(engine.MCPConfig{AllowOptionalReconciler: true})
	if err != nil {
		t.Fatalf("NewMCPServer(no root): %v", err)
	}
	defer func() { _ = srvNoRoot.Close(ctx) }()
	_, _ = srvNoRoot.Prepare(ctx)
	noRootRes, _ := callEngineMCPTool(t, srvNoRoot, 13, protocol.ToolNameTransfer, map[string]any{
		"action": "upload", "target": "ops@10.20.0.1:22", "local_path": "dir/a.txt", "remote_path": "/srv/x.txt",
	})
	if !noRootRes.IsError {
		t.Fatal("TransferRoot 缺席时 transfer upload 必须失败关闭")
	}
}

func runConcurrentEngineMCPTunnelStart(t *testing.T, ctx context.Context, srv *engine.MCPServer) {
	t.Helper()
	fwdTokens := make([]string, 6)
	var errCount atomic.Int32
	if err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		for i := range 6 {
			idx := i
			if gErr := n.Go(func(context.Context) error {
				r, b := callEngineMCPTool(t, srv, int64(20+idx), protocol.ToolNameTunnel, map[string]any{
					"action": "start_forward", "target": "ops@10.20.0.1:22",
					"direction": "local", "bind_addr": "127.0.0.1:18080", "target_addr": "10.0.0.2:80",
					"request_id": "mcp-fwd-idem-1", "ttl_seconds": 60,
				})
				if r.IsError {
					errCount.Add(1)
					return nil
				}
				fwdTokens[idx], _ = b["handle_token"].(string)
				return nil
			}); gErr != nil {
				return gErr
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("concurrent start_forward: %v", err)
	}
	if errCount.Load() != 0 || fwdTokens[0] == "" {
		t.Fatalf("并发幂等 start_forward 失败: errs=%d tokens=%v", errCount.Load(), fwdTokens)
	}
	for _, tok := range fwdTokens[1:] {
		if tok != fwdTokens[0] {
			t.Fatalf("并发相同 request_id 必须返回同一 handle_token: %v", fwdTokens)
		}
	}
}

func assertMCPTunnelLifecycle(t *testing.T, ctx context.Context, rig *fullSimRig, srv *engine.MCPServer) {
	t.Helper()
	sub, err := rig.eng.SystemBus().Subscribe()
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer sub.Close()

	runConcurrentEngineMCPTunnelStart(t, ctx, srv)

	driftRes, driftBody := callEngineMCPTool(t, srv, 30, protocol.ToolNameTunnel, map[string]any{
		"action": "start_forward", "target": "ops@10.20.0.1:22",
		"direction": "local", "bind_addr": "127.0.0.1:18080", "target_addr": "10.0.0.2:80",
		"request_id": "mcp-fwd-idem-1", "ttl_seconds": 120,
	})
	if !driftRes.IsError || driftBody["code"] != "invalid_params" {
		t.Fatalf("ttl_seconds 漂移期望 invalid_params，实际=%+v", driftBody)
	}
	listRes, listBody := callEngineMCPTool(t, srv, 31, protocol.ToolNameTunnel, map[string]any{"action": "list"})
	if listRes.IsError || len(listBody["tunnels"].([]any)) != 1 {
		t.Fatalf("tunnel list 期望 1 条活跃隧道: isErr=%v body=%+v", listRes.IsError, listBody)
	}
	rig.clk.Advance(61 * time.Second)
	waitCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	for {
		ev, ok, nErr := sub.Next(waitCtx)
		if !ok || nErr != nil {
			t.Fatalf("等待 tunnel_ttl_expired 事件失败: ok=%v err=%v", ok, nErr)
		}
		if dEv, okD := ev.(*events.DiagnosticEvent); okD && dEv.Code() == "tunnel_ttl_expired" {
			break
		}
	}
	closedRes, _ := callEngineMCPTool(t, srv, 32, protocol.ToolNameTunnel, map[string]any{
		"action": "start_forward", "target": "ops@10.20.0.1:22",
		"direction": "local", "bind_addr": "127.0.0.1:18080", "target_addr": "10.0.0.2:80",
		"request_id": "mcp-fwd-idem-1", "ttl_seconds": 60,
	})
	if !closedRes.IsError {
		t.Fatal("TTL 到期后复用原 request_id 必须返回终态错误")
	}
}

func TestEngineMCP_P2T3_TransferUploadDownloadAndTunnelLifecycle(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	assertMCPTransferSandbox(t, ctx, rig, srv)
	assertMCPTunnelLifecycle(t, ctx, rig, srv)
	assertMCPToolRejectsForbiddenActions(t, srv)
}

func assertMCPToolRejectsForbiddenActions(t *testing.T, srv *engine.MCPServer) {
	t.Helper()
	cases := []struct {
		id     int64
		tool   string
		action string
	}{
		{90, protocol.ToolNameNodes, "remember_target"},
		{91, protocol.ToolNameFile, "local_fs_op"},
		{92, protocol.ToolNameTerminalExec, "exec_local_shell"},
	}
	for _, tc := range cases {
		res, _ := callEngineMCPTool(t, srv, tc.id, tc.tool, map[string]any{"action": tc.action, "target": "ops@10.20.0.1:22"})
		if !res.IsError {
			t.Fatalf("MCP 工具 %s 绝不可接受禁止动作 %q", tc.tool, tc.action)
		}
	}
}
