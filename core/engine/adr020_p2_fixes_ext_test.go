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

// TestP2Fix_MCP_FilePatchProtectedJSON_ZeroExtraReadAndZeroChallengeLeak 验证：
// 在 strict_agent + /etc/** 受保护规则下，MCP file patch 改写 /etc/app.json 为非法 JSON 时：
//  1. 仅执行 patch 内单次远端读取，零二次 ReadFile；
//  2. 纯内存返回非空 lint_warning；
//  3. 不在 Gate 留下任何孤儿审批挑战或多余 ReadFile 审计记录。
func TestP2Fix_MCP_FilePatchProtectedJSON_ZeroExtraReadAndZeroChallengeLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig, srv := newEngineMCPRig(t, security.RiskModerate, false, 4096)
	defer rig.close(t)
	ctx := context.Background()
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
	body := callEngineMCPToolApprove(t, srv, 101, protocol.ToolNameFile, map[string]any{
		"action": "patch", "target": "ops@10.20.0.1:22", "path": "/etc/app.json",
		"edits": []map[string]any{{"old_text": "true", "new_text": "{broken"}},
	})
	warn, _ := body["lint_warning"].(string)
	if warn == "" {
		t.Fatalf("受保护 .json 补丁写坏 JSON 后必须返回非空 lint_warning，实际=%+v", body)
	}
	for _, entry := range rig.auditClust.Entries()[beforeEntries:] {
		if entry.Binding().Tool() == "file" && entry.Binding().Action() == "read" {
			t.Fatalf("MCP file patch 后置 JSON 校验绝不可发起二次 ReadFile 审计: %+v", entry)
		}
	}
}

// TestP2Fix_Engine_NodePrivilegeInheritance_RelayAndBatchSCP 验证：
// Engine.RelayRemoteTransfer 与 Engine.BatchSCPUpload 自动继承节点持久化 PrivilegePolicy 与 PrivilegePasswordRef，
// 且显式 PrivilegePolicyNone 可精准退出继承。
func TestP2Fix_Engine_NodePrivilegeInheritance_RelayAndBatchSCP(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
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
	eng, err := engine.New(engine.Config{
		Profile:   engine.PolicyProfileDirectOperator,
		Guardrail: engine.GuardrailConfig{ApprovalThreshold: security.RiskDangerous},
		AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
		InventoryStore: invStore, Vault: vault, ScopedFS: scopedFS,
		Dialer: dialer, PrivilegedRemoteFS: privRFS,
		HostTrust: sim.NewSimHostTrust(),
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer func() { _ = eng.Close(ctx); _ = auditSink.Close() }()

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
	dstFile2, _ := pathalg.ParseRemotePath("/out/f2.txt")
	dstFile3, _ := pathalg.ParseRemotePath("/out/f3.txt")

	resolved, err := eng.ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "priv-node"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	src, err := engine.NewScopedUploadSource(root, relDest)
	if err != nil {
		t.Fatalf("NewScopedUploadSource: %v", err)
	}

	// 1. BatchSCPUpload 零值 Privilege 自动继承节点 sudo + PrivilegePasswordRef（须通过密码校验）。
	res, err := eng.BatchSCPUpload(ctx, engine.BatchSCPUploadRequest{
		Targets:    []engine.BatchSCPTarget{{Target: resolved}},
		Source:     src,
		RemoteDest: dstFile,
	})
	if err != nil || res.SucceededCount != 1 {
		t.Fatalf("BatchSCPUpload 应自动继承节点提权策略与口令引用: res=%+v err=%v", res, err)
	}

	// 2. RelayRemoteTransfer 零值 SrcPrivilege/DstPrivilege 同样自动继承节点提权与口令引用。
	relRes, err := eng.RelayRemoteTransfer(ctx, engine.RelayRemoteTransferRequest{
		SrcTarget: engine.TargetInput{TargetSpec: "priv-node"}, SrcPath: dstFile,
		DstTarget: engine.TargetInput{TargetSpec: "priv-node"}, DstPath: dstFile2,
	})
	if err != nil || relRes.FilesTransferred != 1 {
		t.Fatalf("RelayRemoteTransfer 应自动继承节点提权策略与口令引用: res=%+v err=%v", relRes, err)
	}

	// 3. 显式 PrivilegePolicyNone 退出继承（即使节点配置了密码提权也不再调用提权端口）。
	nonePol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	esc.SetRequiredPassword([]byte("wrong-pw-to-prove-bypass"))
	resNone, err := eng.BatchSCPUpload(ctx, engine.BatchSCPUploadRequest{
		Targets:    []engine.BatchSCPTarget{{Target: resolved}},
		Source:     src,
		RemoteDest: dstFile3,
		Privilege:  engine.TransferPrivilegeOptions{Policy: algebraic.Some(nonePol)},
	})
	if err != nil || resNone.SucceededCount != 1 {
		t.Fatalf("显式 PrivilegePolicyNone 应退出节点提权继承并走普通 SFTP: res=%+v err=%v", resNone, err)
	}
}

// TestP2Fix_MCP_ReusedExistingMuxOmitsExpiresAt 验证复用已有 ControlMaster（ReusedExisting==true 且 Handle==None）时响应省略 expires_at。
func TestP2Fix_MCP_ReusedExistingMuxOmitsExpiresAt(t *testing.T) {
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
