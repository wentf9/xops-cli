package engine_test

import (
	"bufio"
	"context"
	jsonv2 "encoding/json/v2"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngineMCP_NeverFallsBackToHostTTYApprover(t *testing.T) {
	defer goleak.VerifyNone(t)
	hostTTY := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	hostTTY.SetPolicy(ports.ApprovalDecisionApproved, "host-tty-active", nil, false)

	rig, srv := newEngineMCPRigWithHostApprover(t, security.RiskModerate, hostTTY)
	defer rig.close(t)

	res, body := callEngineMCPTool(t, srv, 1, protocol.ToolNameFile, map[string]any{
		"action": "write", "target": "ops@10.20.0.1:22", "path": "/work/no-tty-stateless.txt", "content": "bad",
	})
	if !res.IsError || body["code"] != "elicitation_unsupported" {
		t.Fatalf("HandleMessage 期望 elicitation_unsupported，实际 isErr=%v body=%+v", res.IsError, body)
	}

	assertEngineStdioNoElicitDenied(t, srv, "/work/no-tty-stdio.txt")

	assertEngineHTTPNoSSENoTTYFallback(t, srv, "/work/no-tty-http.txt")

	if hostTTY.PromptCount() != 0 {
		t.Fatalf("MCP 路径绝不允许回落本机 TTY ApprovalPort: PromptCount=%d", hostTTY.PromptCount())
	}
	for _, p := range []string{"/work/no-tty-stateless.txt", "/work/no-tty-stdio.txt", "/work/no-tty-http.txt"} {
		rp, _ := pathalg.ParseRemotePath(p)
		if _, err := rig.remoteFS.Stat(context.Background(), rp); err == nil {
			t.Fatalf("未获批准 MCP 写入不得创建远端文件 %s", p)
		}
	}

	resolved, err := rig.eng.Session().ResolveTarget(context.Background(), engine.ResolveTargetRequest{Target: "ops@10.20.0.1:22"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	cliPath, _ := pathalg.ParseRemotePath("/work/cli-tty-ok.txt")
	if _, err := rig.eng.Transfer().WriteRemoteFile(context.Background(), engine.RemoteFileWriteRequest{
		RemoteCall: engine.RemoteCall{Target: resolved},
		Path:       cliPath,
		Content:    []byte("cli-ok"),
	}); err != nil {
		t.Fatalf("同一 Engine 直调 WriteRemoteFile 应经活跃 TTY 批准成功: %v", err)
	}
	if hostTTY.PromptCount() != 1 {
		t.Fatalf("直调路径应触发宿主 TTY 审批 1 次，实际 PromptCount=%d", hostTTY.PromptCount())
	}
}

func newEngineMCPRigWithHostApprover(t *testing.T, threshold security.RiskLevel, hostApprover ports.ApprovalPort) (*fullSimRig, *engine.MCPServer) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261205)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	remoteFS := sim.NewSimRemoteFS(clk)
	for _, dir := range []string{"/tmp", "/work"} {
		rp, _ := pathalg.ParseRemotePath(dir)
		_ = remoteFS.MkdirAll(context.Background(), rp, 0o755)
	}
	var emptyGraph inventory.Graph
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	vault := sim.NewSimVault(rng.Fork())
	innerDialer := sim.NewSimDialer(clk, rng.Fork())
	dialer := &fullFacadeDialer{inner: innerDialer, remoteFS: remoteFS}
	transferRoot, _ := pathalg.ParseLocalDir("/mcp-notty/transfers")
	_ = scopedFS.EnsureRoot(transferRoot, 0o700)

	gCfg := engine.DefaultGuardrailConfig()
	gCfg.ApprovalThreshold = threshold
	var zeroLocalID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileStrictAgent,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
			Approver:   hostApprover,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
			Env:      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		},
		Vault: engine.VaultConfig{
			Vault:   vault,
			Control: vault,
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
			JournalStore:   sim.NewSimJournalStore(),
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Dialer:    dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	mcpSrv, err := eng.NewMCPServer(engine.MCPConfig{TransferRoot: algebraic.Some(transferRoot)})
	if err != nil {
		_ = eng.Close(context.Background())
		t.Fatalf("NewMCPServer: %v", err)
	}
	return &fullSimRig{
		clk: clk, rng: rng, auditClust: auditClust, auditSink: auditSink,
		scopedFS: scopedFS, remoteFS: remoteFS, invStore: invStore,
		vault: vault, dialer: dialer, transferRoot: transferRoot, eng: eng,
	}, mcpSrv
}

func assertEngineStdioNoElicitDenied(t *testing.T, srv *engine.MCPServer, remotePath string) {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(c context.Context) error {
			defer func() {
				_ = outW.Close()
				_ = inR.Close()
			}()
			return srv.ServeStdio(c, inR, outW)
		}); gErr != nil {
			return gErr
		}
		return n.Go(func(_ context.Context) error {
			defer func() {
				_ = inW.Close()
				_ = outR.Close()
			}()
			driveEngineStdioNoElicitClient(t, inW, outR, remotePath)
			return nil
		})
	})
	if err != nil {
		t.Fatalf("ServeStdio: %v", err)
	}
}

func driveEngineStdioNoElicitClient(t *testing.T, inW io.Writer, outR io.Reader, remotePath string) {
	t.Helper()
	sc := bufio.NewScanner(outR)
	sc.Buffer(make([]byte, 0, 32*1024), 1<<20)
	_, _ = io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"no-elicit","version":"1.0"}}}`+"\n")
	if !sc.Scan() {
		t.Fatalf("stdio init 提前结束: %v", sc.Err())
	}
	rawCall, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": protocol.MethodToolsCall,
		"params": map[string]any{
			"name":      protocol.ToolNameFile,
			"arguments": map[string]any{"action": "write", "target": "ops@10.20.0.1:22", "path": remotePath, "content": "bad"},
		},
	})
	_, _ = inW.Write(append(rawCall, '\n'))
	if !sc.Scan() {
		t.Fatalf("stdio call 提前结束: %v", sc.Err())
	}
	var f engineSSEFrame
	if uErr := jsonv2.Unmarshal(sc.Bytes(), &f); uErr != nil {
		t.Fatalf("Unmarshal stdio resp: %v", uErr)
	}
	res, body := f.callResult(t)
	if !res.IsError || body["code"] != "elicitation_unsupported" {
		t.Fatalf("Stdio 无 elicitation 期望 elicitation_unsupported，实际 isErr=%v body=%+v", res.IsError, body)
	}
}

func assertEngineHTTPNoSSENoTTYFallback(t *testing.T, srv *engine.MCPServer, remotePath string) {
	t.Helper()
	h := srv.Handler()
	initReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{"elicitation":{"form":{}}},"clientInfo":{"name":"no-sse","version":"1.0"}}}`,
	))
	initReq.Header.Set("Content-Type", "application/json")
	initRec := httptest.NewRecorder()
	h.ServeHTTP(initRec, initReq)
	sid := initRec.Header().Get("Mcp-Session-Id")
	if initRec.Code != http.StatusOK || sid == "" {
		t.Fatalf("HTTP init 失败: code=%d sid=%q", initRec.Code, sid)
	}
	rawCall, _ := protocol.MarshalCanonical(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": protocol.MethodToolsCall,
		"params": map[string]any{
			"name":      protocol.ToolNameFile,
			"arguments": map[string]any{"action": "write", "target": "ops@10.20.0.1:22", "path": remotePath, "content": "bad"},
		},
	})
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/mcp", strings.NewReader(string(rawCall)))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Mcp-Session-Id", sid)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"elicitation_unsupported"`) {
		t.Fatalf("HTTP 无 SSE Accept 期望 elicitation_unsupported，实际 code=%d body=%s", rec.Code, rec.Body.String())
	}
}
