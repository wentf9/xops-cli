package transfer_test

import (
	"bytes"
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type fixedErrPromptInteraction struct {
	err   error
	calls atomic.Int64
}

func (*fixedErrPromptInteraction) CanInteract() bool { return true }
func (*fixedErrPromptInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*fixedErrPromptInteraction) PromptApproval(_ context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	dig, err := env.Digest()
	if err != nil {
		return zero, err
	}
	return ports.NewApprovalDecisionResponse(security.VerdictAllow, dig, "")
}
func (*fixedErrPromptInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
func (f *fixedErrPromptInteraction) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, _ func(box *secret.SecretBox) error) error {
	f.calls.Add(1)
	return f.err
}

type scopeTrackingPromptInteraction struct {
	pass     []byte
	inPrompt atomic.Bool
	calls    atomic.Int64
}

func (*scopeTrackingPromptInteraction) CanInteract() bool { return true }
func (*scopeTrackingPromptInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*scopeTrackingPromptInteraction) PromptApproval(_ context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	dig, err := env.Digest()
	if err != nil {
		return zero, err
	}
	return ports.NewApprovalDecisionResponse(security.VerdictAllow, dig, "")
}
func (*scopeTrackingPromptInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
func (s *scopeTrackingPromptInteraction) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, fn func(box *secret.SecretBox) error) error {
	s.calls.Add(1)
	if fn == nil {
		return ports.ErrNilCallback
	}
	return secret.WithBytes(bytes.Clone(s.pass), func(box *secret.SecretBox) error {
		s.inPrompt.Store(true)
		defer s.inPrompt.Store(false)
		return fn(box)
	})
}

type promptScopeCheckPrivRFS struct {
	inner     ports.PrivilegedRemoteFSPort
	inPrompt  *atomic.Bool
	mu        sync.Mutex
	seenScope map[string]bool
}

//xops:syncclosure
func (p *promptScopeCheckPrivRFS) WithPrivilegedRemoteFS(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	fn func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	if lease, ok := opener.(*pool.Lease); ok {
		p.mu.Lock()
		p.seenScope[lease.Endpoint().Host().String()] = p.inPrompt.Load()
		p.mu.Unlock()
	}
	return p.inner.WithPrivilegedRemoteFS(ctx, opener, req, password, fn)
}

func putVaultSecret(t *testing.T, ctx context.Context, v ports.SecretVault, ref secret.Ref, raw []byte) {
	t.Helper()
	requireNoErr(t, secret.WithBytes(bytes.Clone(raw), func(b *secret.SecretBox) error {
		return v.PutAndVerify(ctx, ref, b)
	}), "PutAndVerify")
}

func assertNodeStreamSingleOutcome(t *testing.T, ctx context.Context, label string, st *events.OperationStream, wantOK bool, wantCode string) {
	t.Helper()
	if !st.IsClosed() {
		t.Fatalf("%s 节点事件流必须确定性闭合 (EOF)", label)
	}
	var started, completed int
	var gotOK bool
	var gotCode string
	for ev, err := range st.All(ctx) {
		requireNoErr(t, err, label+" drain stream")
		if ev.Kind() == events.EventKindOperationStarted {
			started++
		}
		if comp, ok := ev.(*events.OperationCompletedEvent); ok {
			completed++
			gotOK, gotCode = comp.Succeeded(), comp.Code()
		}
	}
	if started != 1 || completed != 1 || gotOK != wantOK || gotCode != wantCode {
		t.Fatalf("%s 节点流事件不符: started=%d completed=%d ok=%v(want %v) code=%q(want %q)",
			label, started, completed, gotOK, wantOK, gotCode, wantCode)
	}
}

func seedBatchSCPDirsAndSource(t *testing.T, ctx context.Context, rig *p2XfrRig, hosts []string, localName string) transfer.LocalUploadSource {
	t.Helper()
	mustWriteScopedFile(t, rig.scoped, rig.root, localName, "batch-regression-payload")
	src, err := transfer.NewScopedUploadSource(rig.root, mustLocalDest(t, localName))
	requireNoErr(t, err, "NewScopedUploadSource")
	for _, h := range hosts {
		requireNoErr(t, rig.dialer.rfsForHost(h).MkdirAll(ctx, mustRemotePath(t, "/etc"), 0o755), "MkdirAll "+h)
	}
	return src
}

// TestTransfer_BatchSCPUpload_ForcePromptCancelBackfillsFailedSlots 验证顺序 PrivilegePromptForce 弹窗取消时：
//   - 不得遗留零值槽位或误计入 SucceededCount；
//   - SucceededCount == 0 且 FailedCount == len(targets)；
//   - 全部结果均含合法 NodeID 与 ErrInteractionCanceled，节点流确定性闭合。
func TestTransfer_BatchSCPUpload_ForcePromptCancelBackfillsFailedSlots(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: []byte("pw")})
	defer cleanup()

	cancelUI := &fixedErrPromptInteraction{err: ports.ErrInteractionCanceled}
	svc := newCustomPrivXfrService(t, rig, rig.priv, cancelUI)
	src := seedBatchSCPDirsAndSource(t, ctx, rig, []string{"198.51.100.51", "198.51.100.52"}, "cancel.txt")

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	id1, _ := inventory.ParseNodeID("node-c1")
	id2, _ := inventory.ParseNodeID("node-c2")
	st1, st2 := mustNewOpStream(t, rig.rng), mustNewOpStream(t, rig.rng)
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)

	rep, err := svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-c2", "198.51.100.52", agentAuth, false)},
			{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-c1", "198.51.100.51", agentAuth, false)},
		},
		Source:     src,
		RemoteDest: mustRemotePath(t, "/etc/cancel.txt"),
		Privilege:  transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce},
		NodeStreams: map[inventory.NodeID]*events.OperationStream{
			id1: st1,
			id2: st2,
		},
	})
	if !errors.Is(err, ports.ErrInteractionCanceled) {
		t.Fatalf("期望返回 ErrInteractionCanceled，实际=%v", err)
	}
	if cancelUI.calls.Load() != 1 {
		t.Fatalf("期望仅提示 1 次，实际=%d", cancelUI.calls.Load())
	}
	if rep.SucceededCount != 0 || rep.FailedCount != 2 || len(rep.Results) != 2 {
		t.Fatalf("提示取消后统计异常: rep=%+v", rep)
	}
	wantIDs := []inventory.NodeID{id1, id2}
	for i, r := range rep.Results {
		if !r.NodeID.IsValid() || r.NodeID != wantIDs[i] || !errors.Is(r.Err, ports.ErrInteractionCanceled) || r.ErrMsg == "" {
			t.Fatalf("Results[%d] 未正确回填失败槽位: %+v", i, r)
		}
	}
	if !st1.IsClosed() || !st2.IsClosed() {
		t.Fatalf("提示取消后节点事件流必须确定性闭合: st1=%v st2=%v", st1.IsClosed(), st2.IsClosed())
	}
}

// TestTransfer_BatchSCPUpload_ConcurrentWorkerPanicBackfillsFailedSlots 验证并发工作协程 panic 时：
//   - 触发 panic 的节点与留在任务队列中未被消费/延迟中止的节点槽位均被回填为失败（0 零值槽位、SucceededCount == 0）；
//   - panic 节点的事件流精确发射 1 次 Started + 1 次 code="operation_panicked" 的失败 Completed 并闭合。
func TestTransfer_BatchSCPUpload_ConcurrentWorkerPanicBackfillsFailedSlots(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("panic-worker-pass")
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	t.Run("single_worker_panics_and_backfills_unconsumed", func(t *testing.T) {
		rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: pass})
		defer cleanup()
		esc := sim.NewSimPrivilegeEscalator()
		esc.SetRequiredPassword(pass)
		privPort := &perHostPrivRFS{defaultEsc: esc, panicHost: "198.51.100.61", panicOnCall: 1}
		rec := &recordingPromptInteraction{defaultSecret: pass}
		svc := newCustomPrivXfrService(t, rig, privPort, rec)

		hosts := []string{"198.51.100.61", "198.51.100.62", "198.51.100.63"}
		src := seedBatchSCPDirsAndSource(t, ctx, rig, hosts, "wpanic1.txt")
		id1, _ := inventory.ParseNodeID("node-w1")
		id2, _ := inventory.ParseNodeID("node-w2")
		id3, _ := inventory.ParseNodeID("node-w3")
		st1, st2, st3 := mustNewOpStream(t, rig.rng), mustNewOpStream(t, rig.rng), mustNewOpStream(t, rig.rng)
		priv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}

		rep, err := svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
			Targets: []transfer.BatchSCPTarget{
				{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-w1", hosts[0], agentAuth, false), Privilege: priv},
				{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-w2", hosts[1], agentAuth, false), Privilege: priv},
				{NodeID: id3, Plan: mustPlanWithHostAuth(t, "node-w3", hosts[2], agentAuth, false), Privilege: priv},
			},
			Source: src, RemoteDest: mustRemotePath(t, "/etc/wpanic1.txt"), NodeConcurrency: 1,
			NodeStreams: map[inventory.NodeID]*events.OperationStream{id1: st1, id2: st2, id3: st3},
		})
		if !errors.Is(err, conc.ErrTaskPanicked) {
			t.Fatalf("期望返回 conc.ErrTaskPanicked，实际=%v", err)
		}
		assertAllBatchSlotsFailed(t, rep, []inventory.NodeID{id1, id2, id3}, conc.ErrTaskPanicked)
		assertStreamFailedCompletedAndClosed(t, ctx, "node-w1", st1)
		if !st2.IsClosed() || !st3.IsClosed() {
			t.Fatalf("未消费节点事件流必须闭合: st2=%v st3=%v", st2.IsClosed(), st3.IsClosed())
		}
		if got := rec.takeSubjects(); len(got) != 0 {
			t.Fatalf("并发 worker panic 后不得继续弹窗，实际=%v", got)
		}
	})

	t.Run("concurrent_panic_aborts_deferred_and_backfills", func(t *testing.T) {
		rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: pass})
		defer cleanup()
		esc := sim.NewSimPrivilegeEscalator()
		esc.SetRequiredPassword(pass)
		privPort := &perHostPrivRFS{defaultEsc: esc, panicHost: "198.51.100.64", panicOnCall: 1}
		rec := &recordingPromptInteraction{defaultSecret: pass}
		svc := newCustomPrivXfrService(t, rig, privPort, rec)

		hosts := []string{"198.51.100.64", "198.51.100.65"}
		src := seedBatchSCPDirsAndSource(t, ctx, rig, hosts, "wpanic2.txt")
		id1, _ := inventory.ParseNodeID("node-w4")
		id2, _ := inventory.ParseNodeID("node-w5")
		st1, st2 := mustNewOpStream(t, rig.rng), mustNewOpStream(t, rig.rng)
		priv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}

		rep, err := svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
			Targets: []transfer.BatchSCPTarget{
				{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-w4", hosts[0], agentAuth, false), Privilege: priv},
				{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-w5", hosts[1], agentAuth, false), Privilege: priv},
			},
			Source: src, RemoteDest: mustRemotePath(t, "/etc/wpanic2.txt"), NodeConcurrency: 2,
			NodeStreams: map[inventory.NodeID]*events.OperationStream{id1: st1, id2: st2},
		})
		if !errors.Is(err, conc.ErrTaskPanicked) {
			t.Fatalf("期望返回 conc.ErrTaskPanicked，实际=%v", err)
		}
		assertAllBatchSlotsFailed(t, rep, []inventory.NodeID{id1, id2}, nil)
		assertStreamFailedCompletedAndClosed(t, ctx, "node-w4", st1)
		if !st2.IsClosed() {
			t.Fatal("并发 panic 后同批延迟/中止节点流必须闭合")
		}
		if got := rec.takeSubjects(); len(got) != 0 {
			t.Fatalf("并发 worker panic 后延迟目标不得继续弹窗，实际=%v", got)
		}
	})
}

func assertAllBatchSlotsFailed(t *testing.T, rep transfer.BatchSCPUploadReport, wantIDs []inventory.NodeID, wantErr error) {
	t.Helper()
	if rep.SucceededCount != 0 || rep.FailedCount != len(wantIDs) || len(rep.Results) != len(wantIDs) {
		t.Fatalf("批量失败统计异常: rep=%+v wantFailed=%d", rep, len(wantIDs))
	}
	for i, r := range rep.Results {
		if !r.NodeID.IsValid() || r.NodeID != wantIDs[i] || r.Err == nil || r.ErrMsg == "" {
			t.Fatalf("Results[%d] 必须包含合法 NodeID 与非空错误: %+v", i, r)
		}
		if wantErr != nil && !errors.Is(r.Err, wantErr) {
			t.Fatalf("Results[%d] 期望错误 %v，实际=%v", i, wantErr, r.Err)
		}
	}
}

// TestTransfer_BatchSCPUpload_RequestDenyInheritedOverTargetPolicyAndSubFields 验证请求级 PrivilegePromptDeny
// 在单目标显式设置 Policy（含 TargetUser 等子字段）但 PromptMode 为 Unset 时仍被严格继承，确保全批 0 弹窗。
func TestTransfer_BatchSCPUpload_RequestDenyInheritedOverTargetPolicyAndSubFields(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: []byte("real-sudo")})
	defer cleanup()

	rec := &recordingPromptInteraction{defaultSecret: []byte("real-sudo")}
	svc := newCustomPrivXfrService(t, rig, rig.priv, rec)
	hosts := []string{"198.51.100.71", "198.51.100.72", "198.51.100.73"}
	src := seedBatchSCPDirsAndSource(t, ctx, rig, hosts, "deny_inherit.txt")

	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	id1, _ := inventory.ParseNodeID("node-d1")
	id2, _ := inventory.ParseNodeID("node-d2")
	id3, _ := inventory.ParseNodeID("node-d3")
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	rootUser, err := option.ParseUsername("root")
	requireNoErr(t, err, "ParseUsername")

	rep, runErr := svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-d1", hosts[0], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}},
			{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-d2", hosts[1], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), TargetUser: algebraic.Some(rootUser)}},
			{NodeID: id3, Plan: mustPlanWithHostAuth(t, "node-d3", hosts[2], agentAuth, false)},
		},
		Source:          src,
		RemoteDest:      mustRemotePath(t, "/etc/deny_inherit.txt"),
		NodeConcurrency: 3,
		Privilege:       transfer.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny},
	})
	if !errors.Is(runErr, transfer.ErrInvalidRequest) {
		t.Fatalf("部分提权目标被 Deny 拒弹窗后应返回批量失败汇总，实际=%v", runErr)
	}
	if got := rec.takeSubjects(); len(got) != 0 {
		t.Fatalf("请求级 PrivilegePromptDeny 生效时必须 0 弹窗，实际=%v", got)
	}
	if rep.SucceededCount != 1 || rep.FailedCount != 2 || len(rep.Results) != 3 {
		t.Fatalf("期望 1 成功 2 失败，实际=%+v", rep)
	}
	if !errors.Is(rep.Results[0].Err, ports.ErrAuthFailed) || !errors.Is(rep.Results[1].Err, ports.ErrAuthFailed) {
		t.Fatalf("继承 Deny 的提权目标应返回 ErrAuthFailed: r0=%v r1=%v", rep.Results[0].Err, rep.Results[1].Err)
	}
	if rep.Results[2].Err != nil {
		t.Fatalf("非提权目标应无副作用成功，实际=%v", rep.Results[2].Err)
	}
}

// TestTransfer_BatchSCPUpload_HeterogeneousForceRunsNonForcedOutsidePrompt 验证批量 SCP 混合
// “非提权 + 免密 NonInteractive + 强制 Force”目标时，非强制目标严格在 PromptSecret 闭包之外执行，
// 且 FailFast 在非强制阶段失败时直接跳过后续强制弹窗并回填全部槽位。
func TestTransfer_BatchSCPUpload_HeterogeneousForceRunsNonForcedOutsidePrompt(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pass := []byte("hetero-force-pass")
	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: pass})
	defer cleanup()

	tracker := &scopeTrackingPromptInteraction{pass: pass}
	escForce := sim.NewSimPrivilegeEscalator()
	escForce.SetRequiredPassword(pass)
	escNoPass := sim.NewSimPrivilegeEscalator()
	basePriv := &perHostPrivRFS{
		escByHost:  map[string]*sim.SimPrivilegeEscalator{"198.51.100.82": escForce, "198.51.100.83": escNoPass},
		defaultEsc: escNoPass,
	}
	scopePriv := &promptScopeCheckPrivRFS{inner: basePriv, inPrompt: &tracker.inPrompt, seenScope: map[string]bool{}}
	svc := newCustomPrivXfrService(t, rig, scopePriv, tracker)

	hosts := []string{"198.51.100.81", "198.51.100.82", "198.51.100.83"}
	src := seedBatchSCPDirsAndSource(t, ctx, rig, hosts, "hetero.txt")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	id1, _ := inventory.ParseNodeID("node-h1")
	id2, _ := inventory.ParseNodeID("node-h2")
	id3, _ := inventory.ParseNodeID("node-h3")
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	sudoNoPass := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, true)

	rep, err := svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-h1", hosts[0], agentAuth, false)},
			{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-h2", hosts[1], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce}},
			{NodeID: id3, Plan: mustPlanWithHostAuth(t, "node-h3", hosts[2], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoNoPass)}},
		},
		Source: src, RemoteDest: mustRemotePath(t, "/etc/hetero.txt"),
	})
	requireNoErr(t, err, "BatchSCPUpload(heterogeneous force)")
	if rep.SucceededCount != 3 || rep.FailedCount != 0 || tracker.calls.Load() != 1 {
		t.Fatalf("异构 Force 批量上传结果异常: rep=%+v prompts=%d", rep, tracker.calls.Load())
	}
	if scopePriv.seenScope[hosts[2]] {
		t.Fatal("NonInteractive 非强制目标必须在 PromptSecret 闭包之外执行")
	}
	if !scopePriv.seenScope[hosts[1]] {
		t.Fatal("PrivilegePromptForce 目标必须在 PromptSecret 闭包内执行")
	}

	// FailFast 场景：非强制目标 node-h1 拨号失败后，不得弹出 node-h2 的 Force 提示且全部槽位回填失败。
	rig.dialer.setFailHost(hosts[0], ports.ErrClosed)
	repFF, errFF := svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-h1", hosts[0], agentAuth, false)},
			{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-h2", hosts[1], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce}},
		},
		Source: src, RemoteDest: mustRemotePath(t, "/etc/hetero_ff.txt"), FailFast: true,
	})
	if !errors.Is(errFF, transfer.ErrInvalidRequest) {
		t.Fatalf("FailFast 应返回批量失败汇总，实际=%v", errFF)
	}
	if tracker.calls.Load() != 1 {
		t.Fatalf("非强制目标 FailFast 后不得再触发 Force 弹窗，实际总提示数=%d", tracker.calls.Load())
	}
	assertAllBatchSlotsFailed(t, repFF, []inventory.NodeID{id1, id2}, ports.ErrClosed)
}

// TestTransfer_BatchSCPUpload_HeadlessPreFlightAllowsOverriddenRequestForce 验证无头模式（Interaction == nil）下：
//  1. 请求级默认 Privilege={Policy: sudo, PromptMode: Force} 在所有目标覆写为 Deny 或 None 时预检放行并成功上传；
//  2. 所有目标覆写为 None 时甚至无需 PrivilegedRemoteFS / Vault / Interaction 端口；
//  3. 即使全目标覆写，语法非法的请求级 Privilege 仍被前置校验拒载；
//  4. 只要任一目标实际继承请求级 Force，无头预检仍须返回 ErrInteractionUnavailable。
func TestTransfer_BatchSCPUpload_HeadlessPreFlightAllowsOverriddenRequestForce(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	t.Run("overrides_deny_and_none_succeed_without_interaction", func(t *testing.T) {
		verifyHeadlessBatchOverridesDenyAndNone(t, ctx)
	})
	t.Run("all_none_overrides_and_syntax_vs_inheritance_guards", func(t *testing.T) {
		verifyHeadlessBatchAllNoneAndSyntaxGuards(t, ctx)
	})
}

func verifyHeadlessBatchOverridesDenyAndNone(t *testing.T, ctx context.Context) {
	t.Helper()
	pass := []byte("headless-override-pass")
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	nonePol := mustSudoPrivPolicy(t, inventory.PrivilegePolicyNone, false)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: pass})
	defer cleanup()
	escPass := sim.NewSimPrivilegeEscalator()
	escPass.SetRequiredPassword(pass)
	escNoPass := sim.NewSimPrivilegeEscalator()
	privPort := &perHostPrivRFS{
		escByHost:  map[string]*sim.SimPrivilegeEscalator{"198.51.100.101": escPass, "198.51.100.102": escNoPass},
		defaultEsc: escNoPass,
	}
	svc := newCustomPrivXfrService(t, rig, privPort, nil)

	loginRef, err := secret.ParseRef("vault/headless-login")
	requireNoErr(t, err, "ParseRef")
	putVaultSecret(t, ctx, rig.vault, loginRef, pass)
	pwAuth, _ := inventory.NewAuthPassword(loginRef)

	hosts := []string{"198.51.100.101", "198.51.100.102", "198.51.100.103"}
	src := seedBatchSCPDirsAndSource(t, ctx, rig, hosts, "headless_ov.txt")
	id1, _ := inventory.ParseNodeID("node-ho1")
	id2, _ := inventory.ParseNodeID("node-ho2")
	id3, _ := inventory.ParseNodeID("node-ho3")
	st1, st2, st3 := mustNewOpStream(t, rig.rng), mustNewOpStream(t, rig.rng), mustNewOpStream(t, rig.rng)

	rep, runErr := svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-ho1", hosts[0], pwAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptDeny}},
			{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-ho2", hosts[1], agentAuth, false), Privilege: transfer.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny}},
			{NodeID: id3, Plan: mustPlanWithHostAuth(t, "node-ho3", hosts[2], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(nonePol)}},
		},
		Source:      src,
		RemoteDest:  mustRemotePath(t, "/etc/headless_ov.txt"),
		Privilege:   transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce},
		NodeStreams: map[inventory.NodeID]*events.OperationStream{id1: st1, id2: st2, id3: st3},
	})
	requireNoErr(t, runErr, "BatchSCPUpload(headless overridden request force)")
	if rep.SucceededCount != 3 || rep.FailedCount != 0 {
		t.Fatalf("期望 3 节点全部成功，实际=%+v", rep)
	}
	assertNodeStreamSingleOutcome(t, ctx, "node-ho1", st1, true, "")
	assertNodeStreamSingleOutcome(t, ctx, "node-ho2", st2, true, "")
	assertNodeStreamSingleOutcome(t, ctx, "node-ho3", st3, true, "")
	for _, h := range hosts {
		verifyRemoteBytes(t, rig.dialer.rfsForHost(h), mustRemotePath(t, "/etc/headless_ov.txt"), []byte("batch-regression-payload"))
	}
}

func verifyHeadlessBatchAllNoneAndSyntaxGuards(t *testing.T, ctx context.Context) {
	t.Helper()
	pass := []byte("headless-override-pass")
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	sudoNoPass := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, true)
	nonePol := mustSudoPrivPolicy(t, inventory.PrivilegePolicyNone, false)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: pass})
	defer cleanup()
	headlessBareSvc, err := transfer.NewService(transfer.ServiceConfig{
		Gate: rig.gate, Pool: rig.pool, Clock: rig.clk, Entropy: rig.rng.Fork(), SystemBus: rig.bus,
		ScopedFS: rig.scoped, OperatorReadFS: rig.opRead,
		DefaultChunkSize: 4096, DefaultConcurrency: 4,
	})
	requireNoErr(t, err, "NewService(headless bare)")

	hosts := []string{"198.51.100.104", "198.51.100.105"}
	src := seedBatchSCPDirsAndSource(t, ctx, rig, hosts, "headless_none.txt")
	id1, _ := inventory.ParseNodeID("node-hn1")
	id2, _ := inventory.ParseNodeID("node-hn2")
	p1 := mustPlanWithHostAuth(t, "node-hn1", hosts[0], agentAuth, false)
	p2 := mustPlanWithHostAuth(t, "node-hn2", hosts[1], agentAuth, false)
	ref, _ := secret.ParseRef("vault/unused-req-ref")
	rootUser, _ := option.ParseUsername("root")
	noneTarget := []transfer.BatchSCPTarget{{NodeID: id1, Plan: p1, Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(nonePol)}}}
	dst := mustRemotePath(t, "/etc/headless_none.txt")

	for _, reqPriv := range []transfer.PrivilegeOptions{
		{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce},
		{Policy: algebraic.Some(sudoPol), PasswordRef: algebraic.Some(ref)},
	} {
		rep, runErr := headlessBareSvc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
			Targets: noneTarget, Source: src, RemoteDest: dst, Privilege: reqPriv,
		})
		requireNoErr(t, runErr, "BatchSCPUpload(all targets override None)")
		if rep.SucceededCount != 1 || rep.FailedCount != 0 {
			t.Fatalf("全目标覆写 None 期望成功，实际=%+v", rep)
		}
	}

	var zeroPol inventory.PrivilegePolicy
	for i, badReqPriv := range []transfer.PrivilegeOptions{
		{Policy: algebraic.Some(zeroPol)},
		{TargetUser: algebraic.Some(rootUser)},
		{PromptMode: ports.PrivilegePromptForce},
		{Policy: algebraic.Some(nonePol), PromptMode: ports.PrivilegePromptForce},
		{Policy: algebraic.Some(sudoPol), PasswordRef: algebraic.Some(ref), PromptMode: ports.PrivilegePromptForce},
		{Policy: algebraic.Some(sudoNoPass), PromptMode: ports.PrivilegePromptForce},
	} {
		if _, runErr := headlessBareSvc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
			Targets: noneTarget, Source: src, RemoteDest: dst, Privilege: badReqPriv,
		}); !errors.Is(runErr, transfer.ErrInvalidRequest) {
			t.Fatalf("badReqPriv[%d] 期望 ErrInvalidRequest，实际=%v", i, runErr)
		}
	}

	svcNoInter := newCustomPrivXfrService(t, rig, rig.priv, nil)
	if _, runErr := svcNoInter.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: id1, Plan: p1, Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(nonePol)}},
			{NodeID: id2, Plan: p2},
		},
		Source: src, RemoteDest: dst,
		Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce},
	}); !errors.Is(runErr, ports.ErrInteractionUnavailable) {
		t.Fatalf("有目标继承请求级 Force 时无头预检期望 ErrInteractionUnavailable，实际=%v", runErr)
	}
}

// TestTransfer_BatchSCPUpload_MixedOnDemandAndForcePromptsOnce 验证程序化批量上传混排同认证域的
// per-target OnDemand sudo 与 Force sudo 目标时：
//  1. 非强制阶段以 deferPrompt=true 探测并将需密 OnDemand 目标合并入同 PromptGroup，整批严格仅弹窗 1 次；
//  2. 全部节点流均精确发射 1 次 Started + 1 次 Completed 并闭合，NonInteractive/非提权目标严格在 PromptSecret 外执行；
//  3. 非强制阶段 FailFast 在延迟 OnDemand 之后触发时跳过弹窗并正确收口已启动流；
//  4. 合并组内 Force 目标执行 panic 时，当前 Force 流与剩余延迟 OnDemand 流均发射 operation_panicked 并闭合。
func TestTransfer_BatchSCPUpload_MixedOnDemandAndForcePromptsOnce(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	t.Run("merges_same_group_ondemand_and_force_into_one_prompt", func(t *testing.T) {
		verifyMixedBatchOnDemandAndForceMerge(t, ctx)
	})
	t.Run("failfast_after_deferred_ondemand_skips_prompt_and_closes_streams", func(t *testing.T) {
		verifyMixedBatchFailFastAfterDeferred(t, ctx)
	})
	t.Run("panic_on_force_target_finishes_force_and_deferred_streams", func(t *testing.T) {
		verifyMixedBatchPanicOnForceFinishesDeferred(t, ctx)
	})
}

func verifyMixedBatchOnDemandAndForceMerge(t *testing.T, ctx context.Context) {
	t.Helper()
	pass := []byte("mixed-od-force-pass")
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	sudoNoPass := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, true)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: pass})
	defer cleanup()

	tracker := &scopeTrackingPromptInteraction{pass: pass}
	escPass := sim.NewSimPrivilegeEscalator()
	escPass.SetRequiredPassword(pass)
	escNoPass := sim.NewSimPrivilegeEscalator()
	basePriv := &perHostPrivRFS{
		escByHost:  map[string]*sim.SimPrivilegeEscalator{"198.51.100.115": escNoPass},
		defaultEsc: escPass,
	}
	scopePriv := &promptScopeCheckPrivRFS{inner: basePriv, inPrompt: &tracker.inPrompt, seenScope: map[string]bool{}}
	svc := newCustomPrivXfrService(t, rig, scopePriv, tracker)

	hosts := []string{
		"198.51.100.111", "198.51.100.112", "198.51.100.113",
		"198.51.100.114", "198.51.100.115", "198.51.100.116",
	}
	src := seedBatchSCPDirsAndSource(t, ctx, rig, hosts, "mixed_merge.txt")
	ids := make([]inventory.NodeID, len(hosts))
	streams := make(map[inventory.NodeID]*events.OperationStream, len(hosts))
	for i, name := range []string{"node-m1", "node-m2", "node-m3", "node-m4", "node-m5", "node-m6"} {
		ids[i], _ = inventory.ParseNodeID(name)
		streams[ids[i]] = mustNewOpStream(t, rig.rng)
	}
	forcePriv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce}
	onDemandPriv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}
	noPassPriv := transfer.PrivilegeOptions{Policy: algebraic.Some(sudoNoPass)}

	rep, err := svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: ids[0], Plan: mustPlanWithHostAuth(t, "node-m1", hosts[0], agentAuth, false), Privilege: forcePriv},
			{NodeID: ids[1], Plan: mustPlanWithHostAuth(t, "node-m2", hosts[1], agentAuth, false), Privilege: onDemandPriv},
			{NodeID: ids[2], Plan: mustPlanWithHostAuth(t, "node-m3", hosts[2], agentAuth, false), Privilege: forcePriv},
			{NodeID: ids[3], Plan: mustPlanWithHostAuth(t, "node-m4", hosts[3], agentAuth, false), Privilege: onDemandPriv},
			{NodeID: ids[4], Plan: mustPlanWithHostAuth(t, "node-m5", hosts[4], agentAuth, false), Privilege: noPassPriv},
			{NodeID: ids[5], Plan: mustPlanWithHostAuth(t, "node-m6", hosts[5], agentAuth, false)},
		},
		Source:      src,
		RemoteDest:  mustRemotePath(t, "/etc/mixed_merge.txt"),
		NodeStreams: streams,
	})
	requireNoErr(t, err, "BatchSCPUpload(mixed on-demand + force)")
	if rep.SucceededCount != 6 || rep.FailedCount != 0 || tracker.calls.Load() != 1 {
		t.Fatalf("同认证域 OnDemand + Force 必须 6/6 成功且仅弹窗 1 次: rep=%+v prompts=%d", rep, tracker.calls.Load())
	}
	if scopePriv.seenScope[hosts[4]] {
		t.Fatal("NonInteractive 目标必须在 PromptSecret 闭包之外执行")
	}
	for i := range 4 {
		if !scopePriv.seenScope[hosts[i]] {
			t.Fatalf("提权目标 hosts[%d] 最终必须在 PromptSecret 闭包内完成", i)
		}
	}
	for i, id := range ids {
		assertNodeStreamSingleOutcome(t, ctx, id.String(), streams[id], true, "")
		verifyRemoteBytes(t, rig.dialer.rfsForHost(hosts[i]), mustRemotePath(t, "/etc/mixed_merge.txt"), []byte("batch-regression-payload"))
	}
}

func verifyMixedBatchFailFastAfterDeferred(t *testing.T, ctx context.Context) {
	t.Helper()
	pass := []byte("mixed-od-force-pass")
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: pass})
	defer cleanup()
	tracker := &scopeTrackingPromptInteraction{pass: pass}
	svc := newCustomPrivXfrService(t, rig, rig.priv, tracker)

	hosts := []string{"198.51.100.121", "198.51.100.122", "198.51.100.123"}
	src := seedBatchSCPDirsAndSource(t, ctx, rig, hosts, "mixed_ff.txt")
	rig.dialer.setFailHost(hosts[1], ports.ErrClosed)

	id1, _ := inventory.ParseNodeID("node-mf1")
	id2, _ := inventory.ParseNodeID("node-mf2")
	id3, _ := inventory.ParseNodeID("node-mf3")
	st1, st2, st3 := mustNewOpStream(t, rig.rng), mustNewOpStream(t, rig.rng), mustNewOpStream(t, rig.rng)

	rep, runErr := svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
		Targets: []transfer.BatchSCPTarget{
			{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-mf1", hosts[0], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}},
			{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-mf2", hosts[1], agentAuth, false)},
			{NodeID: id3, Plan: mustPlanWithHostAuth(t, "node-mf3", hosts[2], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce}},
		},
		Source: src, RemoteDest: mustRemotePath(t, "/etc/mixed_ff.txt"), FailFast: true,
		NodeStreams: map[inventory.NodeID]*events.OperationStream{id1: st1, id2: st2, id3: st3},
	})
	if !errors.Is(runErr, transfer.ErrInvalidRequest) || tracker.calls.Load() != 0 {
		t.Fatalf("非强制阶段 FailFast 后必须 0 弹窗并返回批量失败，err=%v prompts=%d", runErr, tracker.calls.Load())
	}
	assertAllBatchSlotsFailed(t, rep, []inventory.NodeID{id1, id2, id3}, ports.ErrClosed)
	assertNodeStreamSingleOutcome(t, ctx, "node-mf1", st1, false, "transfer_error")
	assertNodeStreamSingleOutcome(t, ctx, "node-mf2", st2, false, "transfer_error")
	if !st3.IsClosed() {
		t.Fatal("未执行的 Force 目标事件流必须闭合")
	}
}

func verifyMixedBatchPanicOnForceFinishesDeferred(t *testing.T, ctx context.Context) {
	t.Helper()
	pass := []byte("mixed-od-force-pass")
	sudoPol := mustSudoPrivPolicy(t, inventory.PrivilegePolicySudo, false)
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())

	rig, cleanup := newP2XfrRig(t, p2XfrRigOpts{profile: gate.PolicyProfileDirectOperator, sudoPass: pass})
	defer cleanup()
	esc := sim.NewSimPrivilegeEscalator()
	esc.SetRequiredPassword(pass)
	privPort := &perHostPrivRFS{defaultEsc: esc, panicHost: "198.51.100.124", panicOnCall: 1}
	tracker := &scopeTrackingPromptInteraction{pass: pass}
	svc := newCustomPrivXfrService(t, rig, privPort, tracker)

	hosts := []string{"198.51.100.124", "198.51.100.125"}
	src := seedBatchSCPDirsAndSource(t, ctx, rig, hosts, "mixed_panic.txt")
	id1, _ := inventory.ParseNodeID("node-mp1")
	id2, _ := inventory.ParseNodeID("node-mp2")
	st1, st2 := mustNewOpStream(t, rig.rng), mustNewOpStream(t, rig.rng)

	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_, _ = svc.BatchSCPUpload(ctx, transfer.BatchSCPUploadRequest{
			Targets: []transfer.BatchSCPTarget{
				{NodeID: id1, Plan: mustPlanWithHostAuth(t, "node-mp1", hosts[0], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce}},
				{NodeID: id2, Plan: mustPlanWithHostAuth(t, "node-mp2", hosts[1], agentAuth, false), Privilege: transfer.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}},
			},
			Source: src, RemoteDest: mustRemotePath(t, "/etc/mixed_panic.txt"),
			NodeStreams: map[inventory.NodeID]*events.OperationStream{id1: st1, id2: st2},
		})
	}()
	if !panicked || tracker.calls.Load() != 1 {
		t.Fatalf("期望 Force 阶段注入 panic 向上传播且仅弹窗 1 次: panicked=%v prompts=%d", panicked, tracker.calls.Load())
	}
	assertStreamFailedCompletedAndClosed(t, ctx, "node-mp1", st1)
	assertStreamFailedCompletedAndClosed(t, ctx, "node-mp2", st2)
}
