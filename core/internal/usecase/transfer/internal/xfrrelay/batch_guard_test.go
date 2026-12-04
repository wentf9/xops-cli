package xfrrelay_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrrelay"
	"github.com/wentf9/xops-cli/core/ports"
)

type stubErrInteraction struct {
	err   error
	calls atomic.Int64
}

func (*stubErrInteraction) CanInteract() bool { return true }
func (*stubErrInteraction) Confirm(context.Context, ports.ConfirmRequest) (security.Verdict, error) {
	return security.VerdictAllow, nil
}
func (*stubErrInteraction) PromptApproval(_ context.Context, env security.ApprovalEnvelope) (ports.ApprovalDecisionResponse, error) {
	var zero ports.ApprovalDecisionResponse
	dig, err := env.Digest()
	if err != nil {
		return zero, err
	}
	return ports.NewApprovalDecisionResponse(security.VerdictAllow, dig, "")
}
func (*stubErrInteraction) PromptText(context.Context, ports.TextPromptRequest) (string, error) {
	return "", nil
}

//xops:syncclosure
func (s *stubErrInteraction) PromptSecret(_ context.Context, _ ports.SecretPromptRequest, _ func(box *secret.SecretBox) error) error {
	s.calls.Add(1)
	return s.err
}

type noopPrivRemoteFS struct{}

//xops:syncclosure
func (*noopPrivRemoteFS) WithPrivilegedRemoteFS(
	_ context.Context,
	//xops:borrowed
	_ ports.SessionOpener,
	_ ports.PrivilegeStreamRequest,
	//xops:borrowed
	_ *secret.SecretBox,
	_ func(ctx context.Context, rfs ports.RemoteFSPort) error,
) error {
	return ports.ErrUnsupported
}

func mustTestPlan(t *testing.T, nodeID, host string) plan.SealedConnectionPlan {
	t.Helper()
	ch, err := netaddr.ParseCanonicalHost(host)
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	ep, err := netaddr.NewEndpoint(ch, 22)
	if err != nil {
		t.Fatalf("NewEndpoint: %v", err)
	}
	u, err := option.ParseUsername("ops")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	auth, err := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	if err != nil {
		t.Fatalf("NewAuthAgent: %v", err)
	}
	unset := option.UnsetOptionLayer()
	eff, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, nodeID, u, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return cp
}

func mustStreamReq(t *testing.T, m ports.PrivilegeMethod) ports.PrivilegeStreamRequest {
	t.Helper()
	sr, err := ports.NewPrivilegeStreamRequest(ports.PrivilegeStreamRequestSpec{
		Method: m,
		Mode:   ports.PrivilegeStreamModeSFTPServer,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeStreamRequest(%v): %v", m, err)
	}
	return sr
}

// TestPartitionForcedBatchTargets_GroupsByPromptDomainAndSeparatesNonForced 验证异构提权目标划分：
//   - 仅 NeedsBatchInteractivePrompt(t.Priv) 目标进入强制提示组；
//   - 强制提示组严格按 PromptGroupUser（sudo/doas）先于 PromptGroupTarget（su）排序且组内保序；
//   - 非提权、Deny、PasswordRef、NonInteractive 目标均划入 nonForced 独立执行。
func TestPartitionForcedBatchTargets_GroupsByPromptDomainAndSeparatesNonForced(t *testing.T) {
	defer goleak.VerifyNone(t)
	sudoReq := mustStreamReq(t, ports.PrivilegeMethodSudo)
	suReq := mustStreamReq(t, ports.PrivilegeMethodSu)
	ref, err := secret.ParseRef("vault/static-sudo")
	if err != nil {
		t.Fatalf("ParseRef: %v", err)
	}
	targets := []xfrrelay.PreparedBatchTarget{
		{Priv: xfrcore.ResolvedTransferPrivilege{}}, // 0: 非提权
		{Priv: xfrcore.ResolvedTransferPrivilege{Active: true, StreamReq: suReq, MethodLabel: "su", PromptMode: ports.PrivilegePromptForce}},
		{Priv: xfrcore.ResolvedTransferPrivilege{Active: true, StreamReq: sudoReq, MethodLabel: "sudo", PromptMode: ports.PrivilegePromptForce}},
		{Priv: xfrcore.ResolvedTransferPrivilege{Active: true, StreamReq: sudoReq, MethodLabel: "sudo", PromptMode: ports.PrivilegePromptDeny}},
		{Priv: xfrcore.ResolvedTransferPrivilege{Active: true, StreamReq: sudoReq, MethodLabel: "sudo", PromptMode: ports.PrivilegePromptForce, PasswordRef: algebraic.Some(ref)}},
		{Priv: xfrcore.ResolvedTransferPrivilege{Active: true, StreamReq: sudoReq, MethodLabel: "sudo", PromptMode: ports.PrivilegePromptForce, NonInteractive: true}},
		{Priv: xfrcore.ResolvedTransferPrivilege{Active: true, StreamReq: suReq, MethodLabel: "su", PromptMode: ports.PrivilegePromptForce}},
		{Priv: xfrcore.ResolvedTransferPrivilege{Active: true, StreamReq: sudoReq, MethodLabel: "sudo", PromptMode: ports.PrivilegePromptForce}},
	}
	nonForced, groups := xfrrelay.PartitionForcedBatchTargets(targets)
	if !slices.Equal(nonForced, []int{0, 3, 4, 5}) {
		t.Fatalf("nonForced 索引失配: got=%v want=[0 3 4 5]", nonForced)
	}
	if len(groups) != 2 {
		t.Fatalf("期望划分为 2 个认证域分组，实际=%d (%+v)", len(groups), groups)
	}
	if groups[0].Group != privpass.PromptGroupUser || groups[0].MethodLabel != "sudo" || !slices.Equal(groups[0].Indices, []int{2, 7}) {
		t.Fatalf("Group 0 失配: %+v", groups[0])
	}
	if groups[1].Group != privpass.PromptGroupTarget || groups[1].MethodLabel != "su" || !slices.Equal(groups[1].Indices, []int{1, 6}) {
		t.Fatalf("Group 1 失配: %+v", groups[1])
	}
}

// TestRunDeferredBatchRetry_CancelOrUnavailableCancelsRunWithoutFailFast 验证即使 FailFast == false，
// 延迟重试首组遇到 ErrInteractionCanceled 或 ErrInteractionUnavailable 时也立即取消 runCtx，
// 防止后续认证域分组重复弹出无效提示，并确保全部延迟目标完成终态发射与流闭合。
func TestRunDeferredBatchRetry_CancelOrUnavailableCancelsRunWithoutFailFast(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	for _, wantErr := range []error{ports.ErrInteractionCanceled, ports.ErrInteractionUnavailable} {
		t.Run(wantErr.Error(), func(t *testing.T) {
			verifyDeferredRetryPromptAbort(t, ctx, wantErr)
		})
	}
}

func verifyDeferredRetryPromptAbort(t *testing.T, ctx context.Context, wantErr error) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(7001)
	traceID, _ := trace.NewTraceIDFrom(rng)
	opID, _ := security.NewOperationIDFrom(rng)
	id1, _ := inventory.ParseNodeID("node-sudo")
	id2, _ := inventory.ParseNodeID("node-su")
	dst, _ := pathalg.ParseRemotePath("/etc/app.conf")

	targets := []xfrrelay.PreparedBatchTarget{
		{NodeID: id1, Plan: mustTestPlan(t, "node-sudo", "198.51.100.91")},
		{NodeID: id2, Plan: mustTestPlan(t, "node-su", "198.51.100.92")},
	}
	st1, _ := events.NewOperationStream(events.OperationStreamConfig{TraceID: traceID, OperationID: opID, OperationBuffer: 16})
	st2, _ := events.NewOperationStream(events.OperationStreamConfig{TraceID: traceID, OperationID: opID, OperationBuffer: 16})
	g1 := xfrrelay.NewBatchNodeStreamGuard(ctx, clk, st1, targets[0], dst, traceID, opID)
	g2 := xfrrelay.NewBatchNodeStreamGuard(ctx, clk, st2, targets[1], dst, traceID, opID)
	deferred := []xfrrelay.DeferredBatchTarget{
		{Idx: 0, Guard: g1, MethodLabel: "sudo", Group: privpass.PromptGroupUser},
		{Idx: 1, Guard: g2, MethodLabel: "su", Group: privpass.PromptGroupTarget},
	}

	ui := &stubErrInteraction{err: wantErr}
	runCtx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)
	finishedErrs := make([]error, 2)
	gotErr := xfrrelay.RunDeferredBatchRetry(
		ctx, runCtx, cancelRun, nil, xfrcore.PrivilegePorts{Interaction: ui},
		targets, deferred, false,
		xfrrelay.DeferredBatchHooks{
			OnExec: func(context.Context, xfrrelay.DeferredBatchTarget, xfrrelay.PreparedBatchTarget, ports.RemoteFSPort) error {
				t.Fatal("提示失败后不得进入执行回调")
				return nil
			},
			OnFinish: func(d xfrrelay.DeferredBatchTarget, runErr error) {
				finishedErrs[d.Idx] = runErr
				_ = d.Guard.Finish(ctx, runErr)
			},
		},
	)
	if !errors.Is(gotErr, wantErr) || ui.calls.Load() != 1 {
		t.Fatalf("首组取消/不可用后应单次弹窗返回 %v: gotErr=%v calls=%d", wantErr, gotErr, ui.calls.Load())
	}
	if runCtx.Err() == nil || !errors.Is(context.Cause(runCtx), wantErr) {
		t.Fatalf("runCtx 必须以 %v 取消: err=%v cause=%v", wantErr, runCtx.Err(), context.Cause(runCtx))
	}
	for i, fe := range finishedErrs {
		if !errors.Is(fe, wantErr) {
			t.Fatalf("deferred[%d] onFinish 期望 %v，实际=%v", i, wantErr, fe)
		}
	}
	assertClosedFailedOnce(t, ctx, "node-sudo", st1)
	assertClosedFailedOnce(t, ctx, "node-su", st2)
}

// TestRunDeferredBatchRetry_MergedDeferredAndForcedNilGuardCancel 验证同组混排按需延迟目标（Guard != nil）
// 与强制提示目标（AppendForcedBatchTargets 产生 Guard == nil）在弹窗取消时均被完整回调 OnFinish 且仅弹窗一次。
func TestRunDeferredBatchRetry_MergedDeferredAndForcedNilGuardCancel(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(7002)
	traceID, _ := trace.NewTraceIDFrom(rng)
	opID, _ := security.NewOperationIDFrom(rng)
	id1, _ := inventory.ParseNodeID("node-od")
	id2, _ := inventory.ParseNodeID("node-force")
	dst, _ := pathalg.ParseRemotePath("/etc/merged.conf")

	targets := []xfrrelay.PreparedBatchTarget{
		{NodeID: id1, Plan: mustTestPlan(t, "node-od", "198.51.100.93")},
		{NodeID: id2, Plan: mustTestPlan(t, "node-force", "198.51.100.94")},
	}
	st1, _ := events.NewOperationStream(events.OperationStreamConfig{TraceID: traceID, OperationID: opID, OperationBuffer: 16})
	g1 := xfrrelay.NewBatchNodeStreamGuard(ctx, clk, st1, targets[0], dst, traceID, opID)
	merged := []xfrrelay.DeferredBatchTarget{
		{Idx: 0, Guard: g1, MethodLabel: "sudo", Group: privpass.PromptGroupUser},
	}
	merged = xfrrelay.AppendForcedBatchTargets(merged, []xfrrelay.ForcedBatchGroup{
		{Group: privpass.PromptGroupUser, MethodLabel: "sudo", Indices: []int{1}},
	})

	ui := &stubErrInteraction{err: ports.ErrInteractionCanceled}
	runCtx, cancelRun := context.WithCancelCause(ctx)
	defer cancelRun(nil)
	var finishCounts [2]int
	finishedErrs := make([]error, 2)
	gotErr := xfrrelay.RunDeferredBatchRetry(
		ctx, runCtx, cancelRun, nil, xfrcore.PrivilegePorts{Interaction: ui},
		targets, merged, false,
		xfrrelay.DeferredBatchHooks{
			OnExec: func(context.Context, xfrrelay.DeferredBatchTarget, xfrrelay.PreparedBatchTarget, ports.RemoteFSPort) error {
				t.Fatal("提示取消后不得进入执行回调")
				return nil
			},
			OnFinish: func(d xfrrelay.DeferredBatchTarget, runErr error) {
				finishCounts[d.Idx]++
				finishedErrs[d.Idx] = runErr
				_ = d.Guard.Finish(ctx, runErr)
			},
		},
	)
	if !errors.Is(gotErr, ports.ErrInteractionCanceled) || ui.calls.Load() != 1 {
		t.Fatalf("同组取消应仅提示 1 次并返回 ErrInteractionCanceled: gotErr=%v calls=%d", gotErr, ui.calls.Load())
	}
	for i := range 2 {
		if finishCounts[i] != 1 || !errors.Is(finishedErrs[i], ports.ErrInteractionCanceled) {
			t.Fatalf("slot[%d] finish 异常: count=%d err=%v", i, finishCounts[i], finishedErrs[i])
		}
	}
	assertClosedFailedOnce(t, ctx, "node-od", st1)
}

func assertClosedFailedOnce(t *testing.T, ctx context.Context, label string, st *events.OperationStream) {
	t.Helper()
	if !st.IsClosed() {
		t.Fatalf("%s 事件流必须闭合", label)
	}
	var started, completed int
	var okFinal bool
	for ev, err := range st.All(ctx) {
		if err != nil {
			t.Fatalf("%s drain: %v", label, err)
		}
		if ev.Kind() == events.EventKindOperationStarted {
			started++
		}
		if comp, ok := ev.(*events.OperationCompletedEvent); ok {
			completed++
			okFinal = comp.Succeeded()
		}
	}
	if started != 1 || completed != 1 || okFinal {
		t.Fatalf("%s 事件数或终态不符: started=%d completed=%d ok=%v", label, started, completed, okFinal)
	}
}

// TestPrepareBatchTargets_PreservesRequestPromptDenyWithTargetOverrides 验证 PrepareBatchTargets：
//   - 请求级 PrivilegePromptDeny 在单目标设置 Policy / TargetUser（PromptMode=Unset）时依然继承；
//   - 单目标显式 Deny 覆盖请求级 Force；
//   - 单目标无 Policy 却携带非法子字段时仍严格拒载（不静默被 defaultPriv 覆盖）。
func TestPrepareBatchTargets_PreservesRequestPromptDenyWithTargetOverrides(t *testing.T) {
	defer goleak.VerifyNone(t)
	sudoPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	rootUser, err := option.ParseUsername("root")
	if err != nil {
		t.Fatalf("ParseUsername: %v", err)
	}
	idA, _ := inventory.ParseNodeID("node-a")
	idB, _ := inventory.ParseNodeID("node-b")
	pp := xfrcore.PrivilegePorts{PrivRemoteFS: &noopPrivRemoteFS{}, Interaction: &stubErrInteraction{}}

	targets, hasPriv, err := xfrrelay.PrepareBatchTargets(pp, []xfrrelay.BatchSCPTarget{
		{NodeID: idA, Plan: mustTestPlan(t, "node-a", "198.51.100.95"), Privilege: xfrcore.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}},
		{NodeID: idB, Plan: mustTestPlan(t, "node-b", "198.51.100.96"), Privilege: xfrcore.PrivilegeOptions{Policy: algebraic.Some(sudoPol), TargetUser: algebraic.Some(rootUser)}},
	}, xfrcore.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny})
	if err != nil || !hasPriv || len(targets) != 2 {
		t.Fatalf("PrepareBatchTargets(request Deny): len=%d hasPriv=%v err=%v", len(targets), hasPriv, err)
	}
	for i, tgt := range targets {
		if tgt.Priv.PromptMode != ports.PrivilegePromptDeny {
			t.Fatalf("targets[%d] 期望继承 PrivilegePromptDeny，实际=%v", i, tgt.Priv.PromptMode)
		}
	}

	// 单目标显式 Deny 覆盖请求级 Policy+Force。
	overridden, _, err := xfrrelay.PrepareBatchTargets(pp, []xfrrelay.BatchSCPTarget{
		{NodeID: idA, Plan: mustTestPlan(t, "node-a", "198.51.100.95"), Privilege: xfrcore.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny}},
	}, xfrcore.PrivilegeOptions{Policy: algebraic.Some(sudoPol), PromptMode: ports.PrivilegePromptForce})
	if err != nil || len(overridden) != 1 || !overridden[0].Priv.Active || overridden[0].Priv.PromptMode != ports.PrivilegePromptDeny {
		t.Fatalf("单目标 Deny 覆盖请求级 Force 异常: res=%+v err=%v", overridden, err)
	}

	// 单目标无 Policy 但带冲突子字段（Force 或 TargetUser），必须拒载而非静默被 defaultPriv 覆盖。
	for i, badPriv := range []xfrcore.PrivilegeOptions{
		{PromptMode: ports.PrivilegePromptForce},
		{TargetUser: algebraic.Some(rootUser)},
	} {
		if _, _, err := xfrrelay.PrepareBatchTargets(pp, []xfrrelay.BatchSCPTarget{
			{NodeID: idA, Plan: mustTestPlan(t, "node-a", "198.51.100.95"), Privilege: badPriv},
		}, xfrcore.PrivilegeOptions{Policy: algebraic.Some(sudoPol)}); !errors.Is(err, xfrcore.ErrInvalidRequest) {
			t.Fatalf("badPriv[%d] 期望 ErrInvalidRequest，实际=%v", i, err)
		}
	}
}
