package engine_test

import (
	"context"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

// blockingLoadStore 包装 SimInventoryStore，在开启阻断开关时使 Load 阻塞并上报进入信号，
// 用于确定性验证 Engine.ResolveAssetRef 已纳入生命周期追踪并响应 Engine.Close 取消与排空。
type blockingLoadStore struct {
	inner   ports.InventoryStore
	mu      sync.Mutex
	block   bool
	entered chan struct{}
	once    sync.Once
}

func (b *blockingLoadStore) Load(ctx context.Context) (ports.InventorySnapshot, error) {
	b.mu.Lock()
	shouldBlock := b.block
	b.mu.Unlock()
	if shouldBlock {
		b.once.Do(func() { close(b.entered) })
		<-ctx.Done()
		var zero ports.InventorySnapshot
		return zero, ctx.Err()
	}
	return b.inner.Load(ctx)
}

func (b *blockingLoadStore) CommitCAS(ctx context.Context, expected ports.Revision, g inventory.Graph) (ports.DurabilityOutcome, error) {
	return b.inner.CommitCAS(ctx, expected, g)
}

// TestEngine_BatchSCPTarget_SlotNodeIDPreservesMultiUserSlots 验证：
// 当调用方为同主机不同用户非持久化目标（alice@10.30.0.1 与 bob@10.30.0.1）透传消歧后的 SlotNodeID 时，
// Engine.BatchSCPUpload 直接沿用 SlotNodeID 而不无 forceUser 重算碰撞，且独立事件流均正确收发并闭合。
func TestEngine_BatchSCPTarget_SlotNodeIDPreservesMultiUserSlots(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	eng, src, dstFile := newBatchSCPSlotFixture(t, ctx)
	defer func() { _ = eng.Close(ctx) }()

	sel, err := eng.ResolveSelection(ctx, engine.SelectionRequest{
		Targets: []string{"alice@10.30.0.1", "bob@10.30.0.1"},
	})
	if err != nil || len(sel.Items()) != 2 {
		t.Fatalf("ResolveSelection(multi-user): items=%+v err=%v", sel.Items(), err)
	}
	targets, nodeStreams, wantIDs := buildSlotSCPTargets(t, ctx, eng, sel.Items())

	rep, err := eng.BatchSCPUpload(ctx, engine.BatchSCPUploadRequest{
		Targets:     targets,
		Source:      src,
		RemoteDest:  dstFile,
		NodeStreams: nodeStreams,
	})
	if err != nil || rep.SucceededCount != 2 || len(rep.Results) != 2 {
		t.Fatalf("BatchSCPUpload 应保留双用户 SlotNodeID 并发上传成功: rep=%+v err=%v", rep, err)
	}
	gotIDs := []string{rep.Results[0].NodeID.String(), rep.Results[1].NodeID.String()}
	slices.Sort(wantIDs)
	slices.Sort(gotIDs)
	if !slices.Equal(gotIDs, wantIDs) {
		t.Fatalf("BatchSCPUpload 结果 NodeID 失配: got=%v want=%v", gotIDs, wantIDs)
	}
	assertNodeStreamsClosed(t, ctx, nodeStreams)
}

func newBatchSCPSlotFixture(t *testing.T, ctx context.Context) (*engine.Engine, engine.LocalUploadSource, pathalg.RemotePath) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261204)
	remoteFS := sim.NewSimRemoteFS(clk)
	scopedFS := sim.NewSimScopedRootFS(clk)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = auditSink.Close() })

	emptyGraph, _ := inventory.NewGraph(inventory.GraphSpec{})
	invStore, _ := sim.NewSimInventoryStore(emptyGraph)
	dialer := &fullFacadeDialer{inner: sim.NewSimDialer(clk, rng.Fork()), remoteFS: remoteFS}
	eng, err := engine.New(engine.Config{
		Profile:        engine.PolicyProfileDirectOperator,
		Guardrail:      engine.GuardrailConfig{ApprovalThreshold: security.RiskDangerous},
		AuditSink:      auditSink,
		Clock:          clk,
		Entropy:        rng.Fork(),
		InventoryStore: invStore,
		ScopedFS:       scopedFS,
		Dialer:         dialer,
		HostTrust:      sim.NewSimHostTrust(),
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	root, _ := pathalg.ParseLocalDir("/slot-scp-root")
	_ = scopedFS.EnsureRoot(root, 0o700)
	relDest, _ := pathalg.ParseLocalRootedDest("payload.txt")
	if err := scopedFS.WithRoot(root, func(h ports.RootHandle) error {
		return h.AtomicReplace(relDest, 0o644, func(w io.Writer) error {
			_, wErr := w.Write([]byte("slot-node-id-ok"))
			return wErr
		})
	}); err != nil {
		t.Fatalf("write local payload: %v", err)
	}
	dstDir, _ := pathalg.ParseRemotePath("/tmp")
	_ = remoteFS.MkdirAll(ctx, dstDir, 0o755)
	dstFile, _ := pathalg.ParseRemotePath("/tmp/payload.txt")
	src, err := engine.NewScopedUploadSource(root, relDest)
	if err != nil {
		t.Fatalf("NewScopedUploadSource: %v", err)
	}
	return eng, src, dstFile
}

func buildSlotSCPTargets(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	items []engine.SelectionItem,
) ([]engine.BatchSCPTarget, map[inventory.NodeID]*events.OperationStream, []string) {
	t.Helper()
	targets := make([]engine.BatchSCPTarget, 0, len(items))
	nodeStreams := make(map[inventory.NodeID]*events.OperationStream, len(items))
	wantIDs := make([]string, 0, len(items))
	for _, it := range items {
		rt, ok := it.Summary.Payload.(engine.ResolvedTarget)
		if !ok {
			t.Fatalf("SelectionItem %s 缺少 ResolvedTarget", it.NodeID)
		}
		targets = append(targets, engine.BatchSCPTarget{Target: rt, SlotNodeID: it.NodeID})
		st, sErr := eng.NewOperationStream(ctx, 8)
		if sErr != nil {
			t.Fatalf("NewOperationStream: %v", sErr)
		}
		nodeStreams[it.NodeID] = st
		wantIDs = append(wantIDs, it.NodeID.String())
	}
	return targets, nodeStreams, wantIDs
}

func assertNodeStreamsClosed(t *testing.T, ctx context.Context, nodeStreams map[inventory.NodeID]*events.OperationStream) {
	t.Helper()
	for nid, st := range nodeStreams {
		for _, evErr := range st.All(ctx) {
			if evErr != nil {
				t.Fatalf("节点子流 %s 读取异常: %v", nid, evErr)
			}
		}
		if !st.IsClosed() {
			t.Fatalf("节点子流 %s 未确定性关闭", nid)
		}
	}
}

// TestEngine_ResolveAssetRef_LifecycleTrackedAndCanceledOnClose 验证 Engine.ResolveAssetRef：
//  1. 正常路径返回规范资产并确定性关闭 OperationStream；
//  2. 在途调用纳入 e.lifecycle，Engine.Close 取消在途上下文并等待排空后才返回，同时闭合 OperationStream；
//  3. 关闭后再次调用立即返回 ErrEngineClosed 并闭合 OperationStream。
func TestEngine_ResolveAssetRef_LifecycleTrackedAndCanceledOnClose(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	eng, bStore := newBlockingResolveAssetEngine(t)

	// 1. 正常路径解析别名并关闭流。
	okStream, err := eng.NewOperationStream(ctx, 4)
	if err != nil {
		t.Fatalf("NewOperationStream(ok): %v", err)
	}
	ref, _, err := eng.ResolveAssetRef(ctx, engine.AssetKindNode, "wl", engine.InventoryQueryRequest{OperationStream: okStream})
	if err != nil || ref.CanonicalID() != "web-life" || !okStream.IsClosed() {
		t.Fatalf("ResolveAssetRef(wl) 失配: ref=%+v closed=%v err=%v", ref, okStream.IsClosed(), err)
	}

	// 2. 开启阻塞模拟在途调用，Engine.Close 必须取消其 ctx 并等待其返回。
	assertInFlightResolveAssetCanceledOnClose(t, ctx, eng, bStore)

	// 3. 已关闭后调用返回 ErrEngineClosed 并闭合流。
	closedStream, _ := eng.NewOperationStream(ctx, 4)
	if _, _, err := eng.ResolveAssetRef(ctx, engine.AssetKindNode, "wl", engine.InventoryQueryRequest{OperationStream: closedStream}); !errors.Is(err, engine.ErrEngineClosed) {
		t.Fatalf("关闭后 ResolveAssetRef 期望 ErrEngineClosed，实际=%v", err)
	}
	if !closedStream.IsClosed() {
		t.Fatal("关闭后 ResolveAssetRef 仍须关闭 OperationStream")
	}
}

func newBlockingResolveAssetEngine(t *testing.T) (*engine.Engine, *blockingLoadStore) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261205)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	t.Cleanup(func() { _ = auditSink.Close() })

	hid, _ := inventory.ParseHostID("h-life")
	ep, _ := netaddr.ParseEndpoint("10.31.0.1:22")
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	iid, _ := inventory.ParseIdentityID("id-life")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	id, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	nid, _ := inventory.ParseNodeID("web-life")
	al, _ := inventory.ParseAlias("wl")
	n, _ := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Aliases: []inventory.Alias{al}, Origin: inventory.NewOriginManaged()})
	graph, _ := inventory.NewGraph(inventory.GraphSpec{Hosts: []inventory.Host{h}, Identities: []inventory.Identity{id}, Nodes: []inventory.Node{n}})
	baseStore, _ := sim.NewSimInventoryStore(graph)
	bStore := &blockingLoadStore{inner: baseStore, entered: make(chan struct{})}

	eng, err := engine.New(engine.Config{
		Profile:        engine.PolicyProfileDirectOperator,
		Guardrail:      engine.GuardrailConfig{ApprovalThreshold: security.RiskDangerous},
		AuditSink:      auditSink,
		Clock:          clk,
		Entropy:        rng.Fork(),
		InventoryStore: bStore,
		Dialer:         sim.NewSimDialer(clk, rng.Fork()),
		HostTrust:      sim.NewSimHostTrust(),
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng, bStore
}

func assertInFlightResolveAssetCanceledOnClose(t *testing.T, ctx context.Context, eng *engine.Engine, bStore *blockingLoadStore) {
	t.Helper()
	bStore.mu.Lock()
	bStore.block = true
	bStore.mu.Unlock()
	inFlightStream, _ := eng.NewOperationStream(ctx, 4)
	var callErr error
	nrs, err := conc.NewNursery(ctx)
	if err != nil {
		t.Fatalf("NewNursery: %v", err)
	}
	if err := nrs.Go(func(runCtx context.Context) error {
		_, _, callErr = eng.ResolveAssetRef(runCtx, engine.AssetKindNode, "wl", engine.InventoryQueryRequest{OperationStream: inFlightStream})
		return nil
	}); err != nil {
		t.Fatalf("Nursery.Go: %v", err)
	}
	select {
	case <-bStore.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("等待 ResolveAssetRef 进入 Store.Load 超时")
	}
	closeCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if err := eng.Close(closeCtx); err != nil {
		t.Fatalf("Engine.Close 排空在途 ResolveAssetRef 失败: %v", err)
	}
	if err := nrs.Close(); err != nil {
		t.Fatalf("Nursery.Close: %v", err)
	}
	if !errors.Is(callErr, context.Canceled) && !errors.Is(callErr, engine.ErrEngineClosed) {
		t.Fatalf("在途 ResolveAssetRef 被 Close 取消期望 Canceled/ErrEngineClosed，实际=%v", callErr)
	}
	if !inFlightStream.IsClosed() {
		t.Fatal("在途 ResolveAssetRef 取消后必须关闭 OperationStream")
	}
}

// TestEngineMCP_RunPlaybook_HonorsSelectorAndEnforcesPlaybookExclusions 端到端验证 MCP
// terminal_exec(action="run_playbook") 透传调用方 selector 缩窄执行目标，同时无条件强制保留 Playbook 内置 exclude_nodes。
func TestEngineMCP_RunPlaybook_HonorsSelectorAndEnforcesPlaybookExclusions(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, srv := newEngineMCPRigWithPlaybookNodes(t)
	defer rig.close(t)
	if _, err := srv.Prepare(ctx); err != nil {
		t.Fatalf("Prepare: %v", err)
	}

	rig.dialer.mu.Lock()
	rig.dialer.onCmd = func(_ context.Context, _ execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		_, _ = stdout.Write([]byte("pb-ok\n"))
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	rig.dialer.mu.Unlock()

	pbID, _ := playbook.ParsePlaybookID("mcp-selector-pb")
	stepID, _ := playbook.ParseStepID("s1")
	nidA, _ := inventory.ParseNodeID("web-a")
	nidBlocked, _ := inventory.ParseNodeID("web-blocked")
	pbTarget, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		All:          true,
		ExcludeNodes: []inventory.NodeID{nidBlocked},
	})
	if err != nil {
		t.Fatalf("NewTargetSelector(pb): %v", err)
	}
	shellAct, err := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo hi"})
	if err != nil {
		t.Fatalf("NewStepShell: %v", err)
	}
	step, err := playbook.NewStep(playbook.StepSpec{ID: stepID, Name: "echo", Action: shellAct})
	if err != nil {
		t.Fatalf("NewStep: %v", err)
	}
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2,
		ID:      pbID,
		Name:    "mcp-selector-test",
		OnError: playbook.OnErrorFailFast,
		Target:  pbTarget,
		Steps:   algebraic.NewNonEmpty(step),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	agentSel, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{
		Nodes: []inventory.NodeID{nidA, nidBlocked},
	})
	if err != nil {
		t.Fatalf("NewTargetSelector(agent): %v", err)
	}

	// 调用方通过 selector 仅选择 web-a 与 web-blocked（不选 web-b），Playbook 内置排除应剔除 web-blocked，仅在 web-a 上执行。
	body := callEngineMCPToolApprove(t, srv, 301, protocol.ToolNameTerminalExec, map[string]any{
		"action":   "run_playbook",
		"playbook": pb,
		"selector": agentSel,
	})
	report, _ := body["report"].(map[string]any)
	rawNodes, _ := report["nodes"].([]any)
	if len(rawNodes) != 1 {
		t.Fatalf("期望仅在 web-a 单节点执行（web-b 被 selector 缩窄，web-blocked 被内置排除），实际=%+v", body)
	}
	first, _ := rawNodes[0].(map[string]any)
	if gotID, _ := first["node_id"].(string); gotID != "web-a" {
		t.Fatalf("期望执行节点为 web-a，实际=%q (body=%+v)", gotID, body)
	}
}

func newEngineMCPRigWithPlaybookNodes(t *testing.T) (*fullSimRig, *engine.MCPServer) {
	t.Helper()
	rig, srv := newEngineMCPRig(t, security.RiskDangerous, false, 4096)
	ctx := context.Background()

	hid, _ := inventory.ParseHostID("h-pb")
	ep, _ := netaddr.ParseEndpoint("10.20.0.1:22")
	h, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	if _, err := rig.eng.CreateHost(ctx, engine.HostMutationRequest{Host: h}); err != nil {
		t.Fatalf("CreateHost: %v", err)
	}
	iid, _ := inventory.ParseIdentityID("id-pb")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: u, Auth: auth})
	if _, err := rig.eng.CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: ident}); err != nil {
		t.Fatalf("CreateIdentity: %v", err)
	}
	for _, name := range []string{"web-a", "web-b", "web-blocked"} {
		nid, _ := inventory.ParseNodeID(name)
		n, _ := inventory.NewNode(inventory.NodeSpec{ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Origin: inventory.NewOriginManaged()})
		if _, err := rig.eng.CreateNode(ctx, engine.NodeMutationRequest{Node: n}); err != nil {
			t.Fatalf("CreateNode(%s): %v", name, err)
		}
	}
	return rig, srv
}
