package nodeops_test

import (
	"context"
	"errors"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/nodeops"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	"github.com/wentf9/xops-cli/core/ports"
)

type nodeopsFixture struct {
	g       *gate.Gate
	cluster *sim.SimAuditCluster
	sink    *sim.SimAuditSink
	inv     *ucinv.Service
}

func newNodeopsFixture(t *testing.T) nodeopsFixture {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612031)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: security.RiskDangerous,
		NoElicitFallback:  gate.NoElicitFallbackDeny,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileStrictAgent, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	store, err := sim.NewSimInventoryStore(buildNodeopsSeedGraph(t))
	if err != nil {
		t.Fatalf("NewSimInventoryStore: %v", err)
	}
	inv, err := ucinv.NewService(ucinv.ServiceConfig{
		Store: store, Gate: g, Clock: clk, Entropy: rng.Fork(),
		Importers: []ports.FormatImporter{sim.NewSimFileFormatImporter("openssh")},
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return nodeopsFixture{g: g, cluster: cluster, sink: sink, inv: inv.ForMCPSandbox()}
}

func buildNodeopsSeedGraph(t *testing.T) inventory.Graph {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-synced")
	ep, _ := netaddr.ParseEndpoint("10.30.0.10:22")
	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "openssh", SourceKey: "seed-scope", ExternalID: "web-synced",
	})
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep, SyncSource: algebraic.Some(ss)})
	iID, _ := inventory.ParseIdentityID("id-ops")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: u, Auth: auth, SyncSource: algebraic.Some(ss)})
	nID, _ := inventory.ParseNodeID("web-synced")
	n, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(iID),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(ss),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{n},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func assertErrKey(t *testing.T, label string, err, wantSentinel error, wantKey domi18n.MessageID) {
	t.Helper()
	if !errors.Is(err, wantSentinel) {
		t.Fatalf("%s: 期望 errors.Is(%v)，实际=%v", label, wantSentinel, err)
	}
	if id, ok := domi18n.ErrorID(err); !ok || id != wantKey {
		t.Fatalf("%s: ErrorID 期望 %q，实际 ok=%v id=%q (err=%v)", label, wantKey, ok, id, err)
	}
}

// TestNodeops_UnknownActionFailClosedAndNilGuards 验证 Phase 0 Minor #1 防御性收口：
//  1. Query / MutateProfileOrDefault / Inspect / Import 全部显式动作枚举并在 default 分支 fail-closed 返回 KeyMCPUnknownToolAction；
//  2. 四大导出入口均对称拦截 inv == nil 与 g == nil，Inspect(resolve) 拦截 resolveFn == nil。
func TestNodeops_UnknownActionFailClosedAndNilGuards(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodeopsFixture(t)
	noneRisk := algebraic.None[security.RiskLevel]()
	noneAppr := algebraic.None[gate.ApprovalSubmission]()
	qReq := ucinv.QueryRequest{}
	stubResolve := func(context.Context, string, option.OptionLayer) (ucinv.ResolvedTarget, error) {
		var zero ucinv.ResolvedTarget
		return zero, nil
	}

	// 1. 显式未知动作 default fail-closed 拒载。
	for _, bad := range []string{"", "unknown_act", "apply_import"} {
		_, err := nodeops.Query(ctx, fx.inv, fx.g, nodeops.Args{Action: bad}, qReq)
		assertErrKey(t, "Query("+bad+")", err, protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction)
	}
	for _, bad := range []string{"", "unknown_act", "create_node"} {
		_, err := nodeops.MutateProfileOrDefault(ctx, fx.inv, fx.g, nodeops.Args{Action: bad}, noneRisk, noneAppr)
		assertErrKey(t, "MutateProfileOrDefault("+bad+")", err, protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction)
	}
	for _, bad := range []string{"", "unknown_act", "get_node"} {
		_, err := nodeops.Inspect(ctx, fx.inv, fx.g, stubResolve, nodeops.Args{Action: bad}, qReq)
		assertErrKey(t, "Inspect("+bad+")", err, protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction)
	}
	for _, bad := range []string{"", "unknown_act", "doctor"} {
		_, err := nodeops.Import(ctx, fx.inv, fx.g, nodeops.Args{Action: bad}, noneRisk, noneAppr)
		assertErrKey(t, "Import("+bad+")", err, protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction)
	}

	// 2. inv == nil 与 g == nil 对称防空守卫。
	_, err := nodeops.Query(ctx, nil, fx.g, nodeops.Args{Action: "list_hosts"}, qReq)
	assertErrKey(t, "Query(inv=nil)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil)
	_, err = nodeops.Query(ctx, fx.inv, nil, nodeops.Args{Action: "list_hosts"}, qReq)
	assertErrKey(t, "Query(g=nil)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil)

	_, err = nodeops.MutateProfileOrDefault(ctx, nil, fx.g, nodeops.Args{Action: "delete_profile"}, noneRisk, noneAppr)
	assertErrKey(t, "Mutate(inv=nil)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil)
	_, err = nodeops.MutateProfileOrDefault(ctx, fx.inv, nil, nodeops.Args{Action: "delete_profile"}, noneRisk, noneAppr)
	assertErrKey(t, "Mutate(g=nil)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil)

	_, err = nodeops.Inspect(ctx, nil, fx.g, stubResolve, nodeops.Args{Action: "doctor"}, qReq)
	assertErrKey(t, "Inspect(inv=nil)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil)
	_, err = nodeops.Inspect(ctx, fx.inv, nil, stubResolve, nodeops.Args{Action: "doctor"}, qReq)
	assertErrKey(t, "Inspect(g=nil)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil)
	_, err = nodeops.Inspect(ctx, fx.inv, fx.g, nil, nodeops.Args{Action: "resolve", Target: "web-synced"}, qReq)
	assertErrKey(t, "Inspect(resolveFn=nil)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil)

	_, err = nodeops.Import(ctx, nil, fx.g, nodeops.Args{Action: "list_import_formats"}, noneRisk, noneAppr)
	assertErrKey(t, "Import(inv=nil)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil)
	_, err = nodeops.Import(ctx, fx.inv, nil, nodeops.Args{Action: "list_import_formats"}, noneRisk, noneAppr)
	assertErrKey(t, "Import(g=nil)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldNil)
}

// TestNodeops_ImportSandboxAndDefaultIdentityValidation 验证参数层双重物理拒载与参数校验边界：
//  1. plan_import / apply_import 对 sync_mode=prune、follow_includes=true、file_path 立即发射结构化拒绝错误；
//  2. sync_mode=upsert 缺 sync_source 返回 KeyUCInvSyncScopeRequired；非法 sync_mode / merge_policy 返回 ErrInvalidParams；
//  3. set_default_identity 校验 identity_id 与 clear 互斥且二选一必填；
//  4. RejectWritableSyncSource 与 PreserveNodeSyncSource 保证 sync_source 只读且更新不擦除。
func TestNodeops_ImportSandboxAndDefaultIdentityValidation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	fx := newNodeopsFixture(t)
	noneRisk := algebraic.None[security.RiskLevel]()
	noneAppr := algebraic.None[gate.ApprovalSubmission]()

	for _, action := range []string{"plan_import", "apply_import"} {
		_, err := nodeops.Import(ctx, fx.inv, fx.g, nodeops.Args{
			Action: action, Format: "openssh", Content: "a,10.0.0.1,22,ops\n",
			SyncMode: "prune", SyncSource: "s1",
		}, noneRisk, noneAppr)
		assertErrKey(t, action+"(prune)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvSyncPruneForbidden)

		_, err = nodeops.Import(ctx, fx.inv, fx.g, nodeops.Args{
			Action: action, Format: "openssh", Content: "a,10.0.0.1,22,ops\n",
			FollowIncludes: true,
		}, noneRisk, noneAppr)
		assertErrKey(t, action+"(follow_includes)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden)

		_, err = nodeops.Import(ctx, fx.inv, fx.g, nodeops.Args{
			Action: action, Format: "openssh", FilePath: "/etc/ssh/ssh_config",
		}, noneRisk, noneAppr)
		assertErrKey(t, action+"(file_path)", err, gate.ErrAuthorizationDenied, domi18n.KeyUCInvImportFileForbidden)

		_, err = nodeops.Import(ctx, fx.inv, fx.g, nodeops.Args{
			Action: action, Format: "openssh", Content: "a,10.0.0.1,22,ops\n",
			SyncMode: "upsert",
		}, noneRisk, noneAppr)
		assertErrKey(t, action+"(upsert_no_scope)", err, protocol.ErrInvalidParams, domi18n.KeyUCInvSyncScopeRequired)

		_, err = nodeops.Import(ctx, fx.inv, fx.g, nodeops.Args{
			Action: action, Format: "openssh", Content: "a,10.0.0.1,22,ops\n",
			SyncMode: "bogus",
		}, noneRisk, noneAppr)
		assertErrKey(t, action+"(bad_sync_mode)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid)

		_, err = nodeops.Import(ctx, fx.inv, fx.g, nodeops.Args{
			Action: action, Format: "openssh", Content: "a,10.0.0.1,22,ops\n",
			MergePolicy: "bogus",
		}, noneRisk, noneAppr)
		assertErrKey(t, action+"(bad_merge_policy)", err, protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid)
	}

	// set_default_identity 参数互斥与必填校验。
	_, err := nodeops.MutateProfileOrDefault(ctx, fx.inv, fx.g, nodeops.Args{
		Action: "set_default_identity", IdentityID: "id-ops", Clear: true,
	}, noneRisk, noneAppr)
	assertErrKey(t, "set_default_identity(both)", err, protocol.ErrInvalidParams, domi18n.KeyCommonMutuallyExclusive)

	_, err = nodeops.MutateProfileOrDefault(ctx, fx.inv, fx.g, nodeops.Args{
		Action: "set_default_identity",
	}, noneRisk, noneAppr)
	assertErrKey(t, "set_default_identity(neither)", err, protocol.ErrInvalidParams, domi18n.KeyCommonOneOfRequired)

	// 只读 sync_source 防写与三类实体（Host / Identity / Node）对称保留及非 ErrAssetNotFound 失败关闭。
	assertErrKey(t, "RejectWritableSyncSource(true)", nodeops.RejectWritableSyncSource(true), protocol.ErrInvalidParams, domi18n.KeyMCPFeatureForbidden)
	if err := nodeops.RejectWritableSyncSource(false); err != nil {
		t.Fatalf("RejectWritableSyncSource(false) 不应报错: %v", err)
	}
	assertSyncSourcePreservationMatrix(t, ctx, fx.inv)

	// Halted 熔断态下 MutateProfileOrDefault 与 Import 立即返回 gate.ErrGateHalted。
	triggerHalt(t, fx.g, fx.cluster, fx.sink)
	if _, err := nodeops.MutateProfileOrDefault(ctx, fx.inv, fx.g, nodeops.Args{Action: "delete_profile", ID: "p1"}, noneRisk, noneAppr); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("Halted 下 MutateProfileOrDefault 期望 ErrGateHalted，实际=%v", err)
	}
	if _, err := nodeops.Import(ctx, fx.inv, fx.g, nodeops.Args{Action: "list_import_formats"}, noneRisk, noneAppr); !errors.Is(err, gate.ErrGateHalted) {
		t.Fatalf("Halted 下 Import 期望 ErrGateHalted，实际=%v", err)
	}
}

func assertSyncSourcePreservationMatrix(t *testing.T, ctx context.Context, inv *ucinv.Service) {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-synced")
	ep, _ := netaddr.ParseEndpoint("10.30.0.10:22")
	iID, _ := inventory.ParseIdentityID("id-ops")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	nID, _ := inventory.ParseNodeID("web-synced")

	updH, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep, Description: "host-edited"})
	updI, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: u, Auth: auth, Description: "ident-edited"})
	updN, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(iID), Origin: inventory.NewOriginManaged(), Description: "node-edited",
	})
	assertSyncSourcePreserveExisting(t, ctx, inv, updH, updI, updN)
	assertSyncSourcePreserveMissingAndFailClosed(t, ctx, inv, hID, ep, iID, u, auth, updH, updI, updN)
}

func assertSyncSourcePreserveExisting(
	t *testing.T,
	ctx context.Context,
	inv *ucinv.Service,
	updH inventory.Host,
	updI inventory.Identity,
	updN inventory.Node,
) {
	t.Helper()
	gotH, err := nodeops.PreserveHostSyncSource(ctx, inv, updH)
	if err != nil || !gotH.SyncSource().IsSome() || gotH.Description() != "host-edited" {
		t.Fatalf("PreserveHostSyncSource 必须保留原有 SyncSource: got=%+v err=%v", gotH, err)
	}
	gotI, err := nodeops.PreserveIdentitySyncSource(ctx, inv, updI)
	if err != nil || !gotI.SyncSource().IsSome() || gotI.Description() != "ident-edited" {
		t.Fatalf("PreserveIdentitySyncSource 必须保留原有 SyncSource: got=%+v err=%v", gotI, err)
	}
	gotN, err := nodeops.PreserveNodeSyncSource(ctx, inv, updN)
	if err != nil || !gotN.SyncSource().IsSome() || gotN.Description() != "node-edited" {
		t.Fatalf("PreserveNodeSyncSource 必须保留原有 SyncSource: got=%+v err=%v", gotN, err)
	}
}

func assertSyncSourcePreserveMissingAndFailClosed(
	t *testing.T,
	ctx context.Context,
	inv *ucinv.Service,
	hID inventory.HostID,
	ep netaddr.Endpoint,
	iID inventory.IdentityID,
	u option.Username,
	auth inventory.AuthMethod,
	updH inventory.Host,
	updI inventory.Identity,
	updN inventory.Node,
) {
	t.Helper()
	hMissID, _ := inventory.ParseHostID("h-missing")
	hMiss, _ := inventory.NewHost(inventory.HostSpec{ID: hMissID, Endpoint: ep})
	if got, err := nodeops.PreserveHostSyncSource(ctx, inv, hMiss); err != nil || got.SyncSource().IsSome() {
		t.Fatalf("PreserveHostSyncSource(missing) 期望保持 None 且无错，实际 got=%+v err=%v", got, err)
	}
	iMissID, _ := inventory.ParseIdentityID("id-missing")
	iMiss, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iMissID, User: u, Auth: auth})
	if got, err := nodeops.PreserveIdentitySyncSource(ctx, inv, iMiss); err != nil || got.SyncSource().IsSome() {
		t.Fatalf("PreserveIdentitySyncSource(missing) 期望保持 None 且无错，实际 got=%+v err=%v", got, err)
	}
	nMissID, _ := inventory.ParseNodeID("n-missing")
	nMiss, _ := inventory.NewNode(inventory.NodeSpec{ID: nMissID, HostRef: hID, IdentityRef: algebraic.Some(iID), Origin: inventory.NewOriginManaged()})
	if got, err := nodeops.PreserveNodeSyncSource(ctx, inv, nMiss); err != nil || got.SyncSource().IsSome() {
		t.Fatalf("PreserveNodeSyncSource(missing) 期望保持 None 且无错，实际 got=%+v err=%v", got, err)
	}

	canceledCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := nodeops.PreserveHostSyncSource(canceledCtx, inv, updH); !errors.Is(err, context.Canceled) {
		t.Fatalf("PreserveHostSyncSource(canceled) 期望 fail-closed 返回 context.Canceled，实际=%v", err)
	}
	if _, err := nodeops.PreserveIdentitySyncSource(canceledCtx, inv, updI); !errors.Is(err, context.Canceled) {
		t.Fatalf("PreserveIdentitySyncSource(canceled) 期望 fail-closed 返回 context.Canceled，实际=%v", err)
	}
	if _, err := nodeops.PreserveNodeSyncSource(canceledCtx, inv, updN); !errors.Is(err, context.Canceled) {
		t.Fatalf("PreserveNodeSyncSource(canceled) 期望 fail-closed 返回 context.Canceled，实际=%v", err)
	}
	if _, err := nodeops.PreserveHostSyncSource(ctx, nil, updH); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("PreserveHostSyncSource(inv=nil) 期望 ErrInvalidParams，实际=%v", err)
	}
	if _, err := nodeops.PreserveIdentitySyncSource(ctx, nil, updI); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("PreserveIdentitySyncSource(inv=nil) 期望 ErrInvalidParams，实际=%v", err)
	}
	if _, err := nodeops.PreserveNodeSyncSource(ctx, nil, updN); !errors.Is(err, protocol.ErrInvalidParams) {
		t.Fatalf("PreserveNodeSyncSource(inv=nil) 期望 ErrInvalidParams，实际=%v", err)
	}
}

func triggerHalt(t *testing.T, g *gate.Gate, cluster *sim.SimAuditCluster, sink *sim.SimAuditSink) {
	t.Helper()
	sink.SetBoundaryHook(func(b sim.AuditBoundary, _ security.OperationID) {
		if b == sim.AuditBoundaryAfterAuthorized {
			cluster.SetENOSPC(true)
		}
	})
	binding, _ := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityKindOf[security.CapInspect](),
		Tool:       "nodes", Action: "halt_probe", NodeID: "probe",
	})
	req, _ := gate.NewGateRequest[security.CapInspect](gate.GateRequestSpec[security.CapInspect]{
		Binding: binding, Risk: security.RiskSafe, ScopeSummary: "trigger halt",
	})
	_ = gate.WithAuthorized[security.CapInspect](context.Background(), g, req, func(context.Context, gate.Authorized[security.CapInspect]) error {
		return nil
	})
	sink.SetBoundaryHook(nil)
	cluster.SetENOSPC(false)
	if !g.IsHalted() {
		t.Fatal("前置条件失败：未触发 StrictAgentProfile Halted 熔断")
	}
}
