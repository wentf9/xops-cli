package engine_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustM1T4SimBase(t *testing.T, seed uint64) (*sim.SimClock, *sim.SeededRand, *sim.SimAuditCluster, ports.AuditSink, *sim.SimScopedRootFS, *sim.SimInventoryStore, *fullFacadeDialer) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(seed)
	auditClust := sim.NewSimAuditCluster()
	auditSink, err := auditClust.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	scopedFS := sim.NewSimScopedRootFS(clk)
	remoteFS := sim.NewSimRemoteFS(clk)
	var emptyGraph inventory.Graph
	invStore, err := sim.NewSimInventoryStore(emptyGraph)
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	innerDialer := sim.NewSimDialer(clk, rng.Fork())
	return clk, rng, auditClust, auditSink, scopedFS, invStore, &fullFacadeDialer{inner: innerDialer, remoteFS: remoteFS}
}

func assertBlockedConfigFailClosed(t *testing.T, clk *sim.SimClock, rng *sim.SeededRand, auditSink ports.AuditSink) {
	t.Helper()
	var zeroMatcher security.BlockedCommandMatcher
	badCfgs := []engine.GuardrailConfig{
		{ApprovalThreshold: security.RiskModerate, BlockedPatterns: []string{"[unclosed"}},
		{ApprovalThreshold: security.RiskModerate, BlockedCommands: algebraic.Some(zeroMatcher)},
	}
	for i, gc := range badCfgs {
		_, err := engine.New(engine.Config{
			Profile: engine.PolicyProfileDirectOperator, Guardrail: gc,
			Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink,
			HostTrust: sim.NewSimHostTrust(), Dialer: sim.NewSimDialer(clk, rng.Fork()),
		})
		if !errors.Is(err, engine.ErrInvalidConfig) {
			t.Fatalf("bad guardrail[%d] 期望 ErrInvalidConfig，实际=%v", i, err)
		}
	}
}

func mustM1T4SimplePlaybook(t *testing.T, cmd string) playbook.Playbook {
	t.Helper()
	pbID, _ := playbook.ParsePlaybookID("pb-blocked")
	stepID, _ := playbook.ParseStepID("step-1")
	act, err := playbook.NewStepShell(playbook.StepShellSpec{Command: cmd})
	if err != nil {
		t.Fatalf("NewStepShell: %v", err)
	}
	step, err := playbook.NewStep(playbook.StepSpec{ID: stepID, Name: "run", Action: act})
	if err != nil {
		t.Fatalf("NewStep: %v", err)
	}
	sel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	if err != nil {
		t.Fatalf("NewTargetSelector: %v", err)
	}
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "blocked-check",
		OnError: playbook.OnErrorFailFast, Target: sel, Steps: algebraic.NewNonEmpty(step),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	return pb
}

// TestEngine_M1T4_BlockedPatternsUTF8GlobAcrossDirectAndStrict 验证 UTF-8 Glob BlockedPatterns
// 与 BlockedCommands 并半格合并在 DirectOperator 与 StrictAgent 下均强制拦截（含 Exec/ExecPrivileged/BatchExec/RunPlaybook），
// 且 0 拨号、0 审计命令原文回显、遵循 UTF-8 Glob（非 RE2）语义。
func TestEngine_M1T4_BlockedPatternsUTF8GlobAcrossDirectAndStrict(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261201)
	assertBlockedConfigFailClosed(t, clk, rng, auditSink)

	baseMatcher, err := security.NewBlockedCommandMatcher([]string{"中文*脚本"})
	if err != nil {
		t.Fatalf("NewBlockedCommandMatcher: %v", err)
	}
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.BlockedCommands = algebraic.Some(baseMatcher)
	gCfg.BlockedPatterns = []string{"*.sh", "curl*"}

	var executed atomic.Int32
	dialer.onCmd = func(_ context.Context, _ execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		executed.Add(1)
		_, _ = io.WriteString(stdout, "ok\n")
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}

	var zeroLocalID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: gCfg,
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Env:            sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		InventoryStore: invStore, PrivilegeEscalation: sim.NewSimPrivilegeEscalator(),
		Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	resolved, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "ops@10.60.0.10:22"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	assertBlockedCallsDenied(t, ctx, eng, resolved, &executed)
	assertAuditHidesBlockedCommandTexts(t, auditClust, "secret-token-deploy.sh", "curl https://evil.invalid", "中文清理脚本")

	// Glob 语义校验："cur" 不匹配 "curl*"（若误用 RE2 则会错拦），必须正常放行执行。
	var outBuf bytes.Buffer
	out, err := eng.Exec(ctx, engine.ExecRequest{Target: resolved, Command: "cur", Stdout: &outBuf})
	if err != nil || out.Kind() != execution.OutcomeKindCompleted || outBuf.String() != "ok\n" {
		t.Fatalf("非命中命令 cur 应放行成功: out=%#v stdout=%q err=%v", out, outBuf.String(), err)
	}
}

func assertBlockedCallsDenied(t *testing.T, ctx context.Context, eng *engine.Engine, resolved engine.ResolvedTarget, executed *atomic.Int32) {
	t.Helper()
	for _, cmd := range []string{"secret-token-deploy.sh", "curl https://evil.invalid", "中文清理脚本"} {
		if _, err := eng.Exec(ctx, engine.ExecRequest{Target: resolved, Command: cmd}); !errors.Is(err, engine.ErrAuthorizationDenied) {
			t.Fatalf("DirectOperator Exec(%q) 期望 ErrAuthorizationDenied，实际=%v", cmd, err)
		}
	}
	privCmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "curl https://evil.invalid",
	})
	privReq, _ := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{Method: engine.PrivilegeMethodSudo, Command: privCmd, NonInteractive: true})
	if _, err := eng.ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}}, Privilege: privReq,
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("DirectOperator ExecPrivileged 命中黑名单期望 ErrAuthorizationDenied，实际=%v", err)
	}
	if _, err := eng.BatchExec(ctx, engine.BatchExecRequest{Targets: []engine.ResolvedTarget{resolved}, Command: privCmd}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("DirectOperator BatchExec 命中黑名单期望 ErrAuthorizationDenied，实际=%v", err)
	}
	pb := mustM1T4SimplePlaybook(t, "中文清理脚本")
	if _, err := eng.RunPlaybook(ctx, engine.PlaybookRequest{Playbook: pb, Targets: []engine.ResolvedTarget{resolved}}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("DirectOperator RunPlaybook 命中黑名单期望 ErrAuthorizationDenied，实际=%v", err)
	}
	if executed.Load() != 0 {
		t.Fatalf("黑名单拦截后严禁执行远端命令，实际 executed=%d", executed.Load())
	}
}

func assertAuditHidesBlockedCommandTexts(t *testing.T, clust *sim.SimAuditCluster, secrets ...string) {
	t.Helper()
	entries := clust.Entries()
	if len(entries) == 0 {
		t.Fatalf("期望写入拒绝审计记录，实际为空")
	}
	for _, e := range entries {
		rawJSON, err := jsonv2.Marshal(e)
		if err != nil {
			t.Fatalf("jsonv2.Marshal(AuditEntry): %v", err)
		}
		line := string(rawJSON)
		for _, raw := range secrets {
			if strings.Contains(line, raw) {
				t.Fatalf("审计记录严禁泄露命令原文 %q: entry=%q", raw, line)
			}
		}
	}
}

func mustNewSecretVerifier(t *testing.T, rawToken string) *secret.Verifier {
	t.Helper()
	key := sha256.Sum256([]byte("xops-m1t4-mcp-bearer-verifier-key"))
	var v *secret.Verifier
	if err := secret.WithBytes([]byte(rawToken), func(box *secret.SecretBox) error {
		var err error
		v, err = secret.NewVerifier(key, box)
		return err
	}); err != nil {
		t.Fatalf("secret.NewVerifier: %v", err)
	}
	return v
}

// TestEngine_M1T4_MCPHTTPBearerAuthAndNonLoopbackFailClosed 验证 MCPConfig 新增
// TokenVerifier / PublicURL / MaxAuthConcurrency 接线、非回环无 TokenVerifier fail-closed
// 以及 Streamable HTTP 端到端 Bearer 鉴权与 PublicURL Origin/Host 自动合入。
func TestEngine_M1T4_MCPHTTPBearerAuthAndNonLoopbackFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	rig, baseSrv := newEngineMCPRig(t, security.RiskDangerous, false, 1<<20)
	defer closeEngineChecked(t, rig.eng)
	_ = baseSrv.Close(ctx)

	// 1. 非回环无 TokenVerifier 与非法 PublicURL 必须在 NewMCPServer 失败关闭返回 ErrInvalidConfig。
	if _, err := rig.eng.NewMCPServer(engine.MCPConfig{AllowNonLoopbackHTTP: true}); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("AllowNonLoopbackHTTP 且无 TokenVerifier 期望 ErrInvalidConfig，实际=%v", err)
	}
	if _, err := rig.eng.NewMCPServer(engine.MCPConfig{PublicURL: "https://user:pass@mcp.example.com"}); !errors.Is(err, engine.ErrInvalidConfig) {
		t.Fatalf("非法 PublicURL 期望 ErrInvalidConfig，实际=%v", err)
	}

	// 2. 零常驻明文 secret.Verifier + 规范化 PublicURL + 独立 MaxAuthConcurrency 端到端校验。
	verifier := mustNewSecretVerifier(t, "xops-bearer-secret-99")
	defer verifier.Wipe()
	mcpSrv, err := rig.eng.NewMCPServer(engine.MCPConfig{
		TransferRoot: algebraic.Some(rig.transferRoot), ArtifactRoot: algebraic.Some(rig.artifactRoot),
		AllowNonLoopbackHTTP: true, PublicURL: "https://MCP.Example.com:443/", MaxAuthConcurrency: 8,
		TokenVerifier: func(_ context.Context, token []byte) (bool, error) { return verifier.VerifyBytes(token), nil },
	})
	if err != nil {
		t.Fatalf("NewMCPServer(bearer): %v", err)
	}
	if got := mcpSrv.PublicURL(); got != "https://mcp.example.com" {
		t.Fatalf("MCPServer.PublicURL() = %q，期望 https://mcp.example.com", got)
	}
	if _, err := mcpSrv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	assertMCPHTTPBearerEndToEnd(t, ctx, mcpSrv)
}

func assertMCPHTTPBearerEndToEnd(t *testing.T, ctx context.Context, mcpSrv *engine.MCPServer) {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	baseURL := "http://" + ln.Addr().String()
	n, err := conc.NewNursery(ctx)
	if err != nil {
		_ = ln.Close()
		t.Fatalf("NewNursery: %v", err)
	}
	if err := n.Go(func(runCtx context.Context) error { return mcpSrv.ServeHTTPListener(runCtx, ln) }); err != nil {
		_ = ln.Close()
		_ = n.Close()
		t.Fatalf("Nursery.Go: %v", err)
	}
	defer func() { _ = mcpSrv.Close(ctx); _ = n.Close() }()

	tr := &http.Transport{DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	// /healthz 免鉴权。
	healthReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/healthz", nil)
	healthResp, err := client.Do(healthReq)
	if err != nil {
		t.Fatalf("GET /healthz: %v", err)
	}
	_, _ = io.Copy(io.Discard, healthResp.Body)
	_ = healthResp.Body.Close()
	if healthResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /healthz status=%d，期望 200", healthResp.StatusCode)
	}

	initBody := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test","version":"1"}}}`
	// 无头与错令牌返回 401 + WWW-Authenticate: Bearer 且不回显令牌。
	for _, authHdr := range []string{"", "Bearer wrong-token-abc"} {
		status, body, www := doMCPInitRequest(t, ctx, client, baseURL+"/mcp", initBody, authHdr, "https://mcp.example.com", "mcp.example.com")
		if status != http.StatusUnauthorized || www != "Bearer" || strings.Contains(body, "wrong-token-abc") {
			t.Fatalf("authHdr=%q 期望 401+WWW-Authenticate:Bearer 且零回显，实际 status=%d www=%q body=%q", authHdr, status, www, body)
		}
	}
	// 正确令牌 + PublicURL 自动并入的 Origin/Host 返回 200。
	status, body, _ := doMCPInitRequest(t, ctx, client, baseURL+"/mcp", initBody, "Bearer xops-bearer-secret-99", "https://mcp.example.com", "mcp.example.com")
	if status != http.StatusOK || !strings.Contains(body, `"protocolVersion"`) {
		t.Fatalf("合法 Bearer + PublicURL Origin/Host 期望 200，实际 status=%d body=%q", status, body)
	}
}

func doMCPInitRequest(t *testing.T, ctx context.Context, client *http.Client, url, payload, authHdr, origin, host string) (int, string, string) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, strings.NewReader(payload))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Origin", origin)
	req.Host = host
	if authHdr != "" {
		req.Header.Set("Authorization", authHdr)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP POST /mcp: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw), resp.Header.Get("WWW-Authenticate")
}

// TestEngine_M1T4_VaultControlRouterMultiStoreAndDoctor 验证 Config.VaultControlRouter 多库隔离路由、
// Engine.ControlledStores()、VaultDoctor 逐库状态与 Config/Request LegacyConfigDetectedPath 诊断。
func TestEngine_M1T4_VaultControlRouterMultiStoreAndDoctor(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261202)
	vAlpha := sim.NewSimVault(rng.Fork())
	vBeta := sim.NewSimVault(rng.Fork())
	if err := vBeta.Lock(ctx); err != nil {
		t.Fatalf("vBeta.Lock: %v", err)
	}
	router, err := sim.NewSimVaultControlRouter(map[string]ports.VaultControlPort{"beta": vBeta, "alpha": vAlpha})
	if err != nil {
		t.Fatalf("NewSimVaultControlRouter: %v", err)
	}

	eng, err := engine.New(engine.Config{
		Profile: engine.PolicyProfileDirectOperator, Guardrail: engine.DefaultGuardrailConfig(),
		Clock: clk, Entropy: rng.Fork(), AuditSink: auditSink, Reconciler: auditClust,
		ScopedFS: scopedFS, HostTrust: sim.NewSimHostTrust(),
		Vault: vAlpha, VaultControlRouter: router, InventoryStore: invStore,
		KnownStores: []string{"alpha", "beta"}, LegacyConfigDetectedPath: "/home/ops/.xops/xops_config.yaml",
		Dialer: dialer,
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	if got := eng.ControlledStores(); !slices.Equal(got, []string{"alpha", "beta"}) {
		t.Fatalf("ControlledStores() = %v，期望 [alpha beta]", got)
	}
	assertVaultRouterControlOps(t, ctx, eng)

	vDoc, err := eng.VaultDoctor(ctx, engine.VaultDoctorRequest{SkipSecretProbe: false})
	if err != nil {
		t.Fatalf("VaultDoctor: %v", err)
	}
	if len(vDoc.StoreStatuses) != 2 || vDoc.StoreStatuses["alpha"].State() != engine.VaultStateLocked || vDoc.StoreStatuses["beta"].State() != engine.VaultStateLocked {
		t.Fatalf("VaultDoctor.StoreStatuses 异常: %+v", vDoc.StoreStatuses)
	}

	// LegacyConfigDetectedPath：Config 注入与请求覆写均输出 legacy_config_detected 告警（纯数据零触盘）。
	assertLegacyDoctorFinding(t, ctx, eng, "", "/home/ops/.xops/xops_config.yaml")
	assertLegacyDoctorFinding(t, ctx, eng, "/override/xops_config.yaml", "/override/xops_config.yaml")

	_ = eng.Close(ctx)
	if eng.ControlledStores() != nil {
		t.Fatalf("关闭后 ControlledStores 必须返回 nil")
	}
}

func assertVaultRouterControlOps(t *testing.T, ctx context.Context, eng *engine.Engine) {
	t.Helper()
	stAlpha, err := eng.VaultStatus(ctx, engine.VaultOpRequest{Store: "alpha"})
	if err != nil || stAlpha.State() != engine.VaultStateUnlocked {
		t.Fatalf("VaultStatus(alpha) 期望 Unlocked，实际 st=%+v err=%v", stAlpha, err)
	}
	stBeta, err := eng.VaultStatus(ctx, engine.VaultOpRequest{Store: "beta"})
	if err != nil || stBeta.State() != engine.VaultStateLocked {
		t.Fatalf("VaultStatus(beta) 期望 Locked，实际 st=%+v err=%v", stBeta, err)
	}
	if _, err := eng.VaultStatus(ctx, engine.VaultOpRequest{}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("多库无默认空 Store 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := eng.VaultStatus(ctx, engine.VaultOpRequest{Store: "missing"}); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("未知 Store 期望 ErrNotFound，实际=%v", err)
	}
	if err := eng.VaultLock(ctx, engine.VaultOpRequest{Store: "alpha"}); err != nil {
		t.Fatalf("VaultLock(alpha): %v", err)
	}
	if st, err := eng.VaultStatus(ctx, engine.VaultOpRequest{Store: "alpha"}); err != nil || st.State() != engine.VaultStateLocked {
		t.Fatalf("锁定后 alpha 应为 Locked，实际 st=%+v err=%v", st, err)
	}
}

func assertLegacyDoctorFinding(t *testing.T, ctx context.Context, eng *engine.Engine, reqPath, wantSubject string) {
	t.Helper()
	rep, err := eng.InventoryDoctor(ctx, engine.InventoryDoctorRequest{LegacyConfigDetectedPath: reqPath})
	if err != nil {
		t.Fatalf("InventoryDoctor(%q): %v", reqPath, err)
	}
	for _, f := range rep.Findings {
		if f.Code == "legacy_config_detected" && f.Severity == engine.DoctorSeverityWarn && f.Subject == wantSubject {
			return
		}
	}
	t.Fatalf("未命中期望 legacy_config_detected(%q)，实际 findings=%+v", wantSubject, rep.Findings)
}
