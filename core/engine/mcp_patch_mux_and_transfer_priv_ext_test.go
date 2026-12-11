package engine_test

import (
	"context"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngineMCP_FilePatchProtectedJSON_ZeroExtraReadAndZeroChallengeLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	etcDir, _ := pathalg.ParseRemotePath("/etc")
	_ = rig.remoteFS.MkdirAll(ctx, etcDir, 0o755)
	appJSON, _ := pathalg.ParseRemotePath("/etc/app.json")
	wSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	if _, err := rig.remoteFS.WriteFileAtomic(ctx, appJSON, wSpec, strings.NewReader("{\"ok\":true}\n")); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}

	beforeEntries := len(rig.auditClust.Entries())
	res, body := callEngineMCPTool(t, srv, 101, protocol.ToolNameFile, map[string]any{
		"action": "patch", "target": "ops@10.20.0.1:22", "path": "/etc/app.json",
		"edits": []map[string]any{{"old_text": "true", "new_text": "{broken"}},
	})
	if res.IsError {
		t.Fatalf("file patch 意外失败: %+v", body)
	}
	warn, _ := body["lint_warning"].(string)
	if warn == "" {
		t.Fatalf("受保护 .json 补丁写坏 JSON 后必须返回非空 lint_warning，实际=%+v", body)
	}
	for _, entry := range rig.auditClust.Entries()[beforeEntries:] {
		if entry.Binding().Tool() == "file" && entry.Binding().Action() == "read" {
			t.Fatalf("MCP file patch 后置 JSON 校验绝不可发起二次 ReadFile 审计: %+v", entry)
		}
	}

	strictRig, strictSrv := newEngineMCPRig(t, security.RiskModerate, false, 4096)
	defer strictRig.close(t)
	if _, err := strictSrv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare(strict): %v", err)
	}
	_ = strictRig.remoteFS.MkdirAll(ctx, etcDir, 0o755)
	_, _ = strictRig.remoteFS.WriteFileAtomic(ctx, appJSON, wSpec, strings.NewReader("{\"ok\":true}\n"))
	strictBefore := len(strictRig.auditClust.Entries())
	sRes, sBody := callEngineMCPTool(t, strictSrv, 102, protocol.ToolNameFile, map[string]any{
		"action": "patch", "target": "ops@10.20.0.1:22", "path": "/etc/app.json",
		"edits": []map[string]any{{"old_text": "true", "new_text": "{broken"}},
	})
	if !sRes.IsError || sBody["code"] != "elicitation_unsupported" || sBody["approval_challenge"] != nil {
		t.Fatalf("StrictAgent 无审批通道期望 elicitation_unsupported 且零 challenge，实际 isErr=%v body=%+v", sRes.IsError, sBody)
	}
	for _, entry := range strictRig.auditClust.Entries()[strictBefore:] {
		if entry.Binding().Tool() == "file" && entry.Binding().Action() == "read" {
			t.Fatalf("StrictAgent 拒绝路径绝不可产生 ReadFile 审计: %+v", entry)
		}
	}
}

type privInheritFixture struct {
	eng      *engine.Engine
	esc      *sim.SimPrivilegeEscalator
	resolved engine.ResolvedTarget
	src      engine.LocalUploadSource
	dstFile  pathalg.RemotePath
	cleanup  func()
}

func newPrivInheritFixture(t *testing.T, ctx context.Context) privInheritFixture {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261209)
	remoteFS := sim.NewSimRemoteFS(clk)
	scopedFS := sim.NewSimScopedRootFS(clk)
	auditClust := sim.NewSimAuditCluster()
	auditSink, _ := auditClust.NewSinkFromEntropy(rng.Fork())
	vault := sim.NewSimVault(rng.Fork())
	passRef, _ := secret.ParseRef("sim-vault/node-sudo")
	_ = secret.WithBytes([]byte("node-sudo-pw"), func(b *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, passRef, b)
	})
	esc := sim.NewSimPrivilegeEscalator()
	esc.SetRequiredPassword([]byte("node-sudo-pw"))
	privRFS := sim.NewSimPrivilegedRemoteFS(esc, remoteFS)

	graph := buildPrivInheritGraph(t, passRef)
	invStore, _ := sim.NewSimInventoryStore(graph)
	dialer := &fullFacadeDialer{inner: sim.NewSimDialer(clk, rng.Fork()), remoteFS: remoteFS}
	var zeroProbe ports.ShellProbeResult
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:   engine.PolicyProfileDirectOperator,
			Guardrail: engine.GuardrailConfig{ApprovalThreshold: security.RiskDangerous},
			AuditSink: auditSink,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
		},
		Vault: engine.VaultConfig{
			Vault: vault,
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			Dialer:             dialer,
			PrivilegedRemoteFS: privRFS,
			ShellProbe:         sim.NewSimShellProbe(zeroProbe),
			HostTrust:          sim.NewSimHostTrust(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	root, _ := pathalg.ParseLocalDir("/inherit-root")
	_ = scopedFS.EnsureRoot(root, 0o700)
	relDest, _ := pathalg.ParseLocalRootedDest("f.txt")
	if err := scopedFS.WithRoot(root, func(h ports.RootHandle) error {
		return h.AtomicReplace(relDest, 0o644, func(w io.Writer) error {
			_, wErr := w.Write([]byte("hello-inherit"))
			return wErr
		})
	}); err != nil {
		t.Fatalf("write local file: %v", err)
	}
	dstDir, _ := pathalg.ParseRemotePath("/out")
	_ = remoteFS.MkdirAll(ctx, dstDir, 0o755)
	dstFile, _ := pathalg.ParseRemotePath("/out/f.txt")

	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "priv-node"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	src, err := engine.NewScopedUploadSource(root, relDest)
	if err != nil {
		t.Fatalf("NewScopedUploadSource: %v", err)
	}
	return privInheritFixture{
		eng: eng, esc: esc, resolved: resolved, src: src, dstFile: dstFile,
		cleanup: func() { _ = eng.Close(ctx); _ = auditSink.Close() },
	}
}

func assertBatchSCPPrivilegeCalls(t *testing.T, ctx context.Context, fx privInheritFixture, req engine.BatchSCPUploadRequest, wantCalls int, label string) {
	t.Helper()
	before := fx.esc.CallCount()
	res, err := fx.eng.Transfer().BatchSCPUpload(ctx, req)
	if err != nil || res.SucceededCount != 1 {
		t.Fatalf("%s failed: res=%+v err=%v", label, res, err)
	}
	if got := fx.esc.CallCount() - before; got != wantCalls {
		t.Fatalf("%s esc calls = %d, want %d", label, got, wantCalls)
	}
}

func assertRelayPrivilegeCalls(t *testing.T, ctx context.Context, fx privInheritFixture, req engine.RelayRemoteTransferRequest, wantCalls int, label string) {
	t.Helper()
	before := fx.esc.CallCount()
	relRes, err := fx.eng.Transfer().RelayRemoteTransfer(ctx, req)
	if err != nil || relRes.FilesTransferred != 1 {
		t.Fatalf("%s failed: res=%+v err=%v", label, relRes, err)
	}
	if got := fx.esc.CallCount() - before; got != wantCalls {
		t.Fatalf("%s esc calls = %d, want %d", label, got, wantCalls)
	}
}

func TestEngine_NodePrivilegeInheritance_RelayAndBatchSCP(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newPrivInheritFixture(t, ctx)
	defer fx.cleanup()

	dstFile2, _ := pathalg.ParseRemotePath("/out/f2.txt")
	dstFile3, _ := pathalg.ParseRemotePath("/out/f3.txt")
	dstFile4, _ := pathalg.ParseRemotePath("/out/f4.txt")
	dstFile5, _ := pathalg.ParseRemotePath("/out/f5.txt")

	t.Run("batch_scp_use_node_default_inherits_privilege", func(t *testing.T) {
		assertBatchSCPPrivilegeCalls(t, ctx, fx, engine.BatchSCPUploadRequest{
			Targets:    []engine.BatchSCPTarget{{Target: fx.resolved}},
			Source:     fx.src,
			RemoteDest: fx.dstFile,
			Privilege:  engine.TransferPrivilegeOptions{UseNodeDefault: true},
		}, 1, "BatchSCPUpload(UseNodeDefault=true)")
	})

	t.Run("relay_use_node_default_inherits_both_sides", func(t *testing.T) {
		assertRelayPrivilegeCalls(t, ctx, fx, engine.RelayRemoteTransferRequest{
			SrcTarget:    engine.TargetInput{TargetSpec: "priv-node"},
			SrcPath:      fx.dstFile,
			DstTarget:    engine.TargetInput{TargetSpec: "priv-node"},
			DstPath:      dstFile2,
			SrcPrivilege: engine.TransferPrivilegeOptions{UseNodeDefault: true},
			DstPrivilege: engine.TransferPrivilegeOptions{UseNodeDefault: true},
		}, 2, "RelayRemoteTransfer(UseNodeDefault=true)")
	})

	fx.esc.SetRequiredPassword([]byte("wrong-pw-to-prove-bypass"))

	t.Run("zero_value_privilege_defaults_off", func(t *testing.T) {
		assertBatchSCPPrivilegeCalls(t, ctx, fx, engine.BatchSCPUploadRequest{
			Targets:    []engine.BatchSCPTarget{{Target: fx.resolved}},
			Source:     fx.src,
			RemoteDest: dstFile3,
		}, 0, "BatchSCPUpload(zero Privilege)")
		assertRelayPrivilegeCalls(t, ctx, fx, engine.RelayRemoteTransferRequest{
			SrcTarget: engine.TargetInput{TargetSpec: "priv-node"}, SrcPath: fx.dstFile,
			DstTarget: engine.TargetInput{TargetSpec: "priv-node"}, DstPath: dstFile4,
		}, 0, "RelayRemoteTransfer(zero Privilege)")
	})

	t.Run("explicit_per_target_policy_none_opts_out_of_batch_node_default", func(t *testing.T) {
		nonePol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
		assertBatchSCPPrivilegeCalls(t, ctx, fx, engine.BatchSCPUploadRequest{
			Targets: []engine.BatchSCPTarget{{
				Target:    fx.resolved,
				Privilege: engine.TransferPrivilegeOptions{Policy: algebraic.Some(nonePol)},
			}},
			Source:     fx.src,
			RemoteDest: dstFile5,
			Privilege:  engine.TransferPrivilegeOptions{UseNodeDefault: true},
		}, 0, "BatchSCPUpload(per-target PrivilegePolicyNone)")
	})
}

func TestEngineMCP_ReusedExistingMuxOmitsExpiresAt(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, true, 4096)
	defer rig.close(t)
	ctx := context.Background()
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}
	firstRes, firstBody := callEngineMCPTool(t, srv, 201, protocol.ToolNameTunnel, map[string]any{
		"action": "start_mux", "target": "ops@10.20.0.1:22",
		"socket_path": "/tmp/xops-p2fix-mux.sock", "control_master": "auto", "ttl_seconds": 60,
	})
	if firstRes.IsError || firstBody["expires_at"] == nil {
		t.Fatalf("首次托管 start_mux 必须成功并返回 expires_at: isErr=%v body=%+v", firstRes.IsError, firstBody)
	}
	secondRes, secondBody := callEngineMCPTool(t, srv, 202, protocol.ToolNameTunnel, map[string]any{
		"action": "start_mux", "target": "ops@10.20.0.1:22",
		"socket_path": "/tmp/xops-p2fix-mux.sock", "control_master": "auto", "ttl_seconds": 60,
	})
	if secondRes.IsError || secondBody["reused_existing"] != true {
		t.Fatalf("二次 start_mux 期望复用已有主进程: isErr=%v body=%+v", secondRes.IsError, secondBody)
	}
	if _, hasExp := secondBody["expires_at"]; hasExp {
		t.Fatalf("ReusedExisting 且无托管句柄时必须省略 expires_at，实际=%+v", secondBody)
	}
}

func buildPrivInheritGraph(t *testing.T, passRef secret.Ref) inventory.Graph {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-priv")
	hostAddr, _ := netaddr.ParseCanonicalHost("10.20.0.9")
	ep, _ := netaddr.NewEndpoint(hostAddr, 22)
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-priv")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: u, Auth: auth})
	nID, _ := inventory.ParseNodeID("priv-node")
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySudo, NonInteractive: false,
	})
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID),
		Origin:               inventory.NewOriginManaged(),
		Privilege:            algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(passRef),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node},
		KnownStores: []string{"sim-vault"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}
