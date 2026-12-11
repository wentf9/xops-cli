package session_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type faRecordingEscalator struct {
	mu      sync.Mutex
	calls   int
	lastFA  algebraic.Option[inventory.AgentSpec]
	payload []byte
}

func (e *faRecordingEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	_ ports.PrivilegeRequest,
	//xops:borrowed
	_ *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()
	e.mu.Lock()
	e.calls++
	e.lastFA = streams.ForwardAgent
	payload := bytes.Clone(e.payload)
	e.mu.Unlock()
	if streams.Stdout != nil && len(payload) > 0 {
		_, _ = streams.Stdout.Write(payload)
	}
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func (e *faRecordingEscalator) snapshot() (int, algebraic.Option[inventory.AgentSpec]) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls, e.lastFA
}

type faSpillTrackingDialer struct {
	*spillTestDialer
	mu         sync.Mutex
	dialedHops []plan.HopSpec
}

func (d *faSpillTrackingDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, via ports.TransportConn) (ports.TransportConn, error) {
	d.mu.Lock()
	d.dialedHops = append(d.dialedHops, hop)
	d.mu.Unlock()
	return d.spillTestDialer.DialHop(ctx, hop, dig, via)
}

var (
	_ ports.PrivilegeEscalationPort = (*faRecordingEscalator)(nil)
	_ ports.DialerPort              = (*faSpillTrackingDialer)(nil)
)

func mustParseAgentSpec(t *testing.T, raw string) inventory.AgentSpec {
	t.Helper()
	spec, err := inventory.ParseAgentSpec(raw)
	if err != nil {
		t.Fatalf("ParseAgentSpec(%q): %v", raw, err)
	}
	return spec
}

func mustPlanWithForwardAgentEnabled(t *testing.T) plan.SealedConnectionPlan {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("10.0.1.20:22")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	cli := option.UnsetOptionLayer().WithForwardAgent(true)
	eff, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, cli, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "fa-priv-node", u, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	pl, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return pl
}

func assertPreGatePrivRejection(t *testing.T, label string, out execution.ExecutionOutcome, err error, wantErrs ...error) {
	t.Helper()
	for _, want := range wantErrs {
		if !errors.Is(err, want) {
			t.Fatalf("%s 期望匹配 %v，实际 err=%v", label, want, err)
		}
	}
	ns, ok := out.(*execution.OutcomeNotStarted)
	if !ok || ns.Phase() != execution.StartPhaseValidate {
		t.Fatalf("%s 期望 OutcomeNotStarted(StartPhaseValidate)，实际 out=%#v", label, out)
	}
}

func TestSession_ExecPrivileged_DisallowForwardAgentAndInvalidRejectedPreGate(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustPlanWithForwardAgentEnabled(t)
	sudoReq := mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", true)
	agDef := mustParseAgentSpec(t, "default")
	agCustom := mustParseAgentSpec(t, "/run/user/1000/custom-agent.sock")
	agNoneKw := mustParseAgentSpec(t, "none")
	spillSpec := ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 16}

	rigDis := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileDirectOperator, disallowForwardAgent: true,
	})
	defer rigDis.close()

	for _, tc := range []struct {
		name string
		ag   inventory.AgentSpec
	}{
		{"default", agDef},
		{"custom", agCustom},
	} {
		req := ucsess.PrivilegeExecRequest{
			Plan: pl, NodeID: "fa-priv-node", Privilege: sudoReq, ForwardAgent: algebraic.Some(tc.ag),
		}
		out, err := rigDis.svc.ExecPrivileged(ctx, req)
		assertPreGatePrivRejection(t, "ExecPrivileged(disallow/"+tc.name+")", out, err, ucsess.ErrInvalidRequest, ports.ErrUnsupported)

		sRes, sErr := rigDis.svc.ExecPrivilegedWithSpill(ctx, req, spillSpec)
		assertPreGatePrivRejection(t, "ExecPrivilegedWithSpill(disallow/"+tc.name+")", sRes.Outcome, sErr, ucsess.ErrInvalidRequest, ports.ErrUnsupported)
	}
	if rigDis.dialer.DialCount() != 0 || len(rigDis.cluster.Entries()) != 0 {
		t.Fatalf("DisallowForwardAgent 拦截路径必须 0 拨号/0 审计: dials=%d audits=%d",
			rigDis.dialer.DialCount(), len(rigDis.cluster.Entries()))
	}

	outOK, errOK := rigDis.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, NodeID: "fa-priv-node", Privilege: sudoReq,
	})
	if errOK != nil {
		t.Fatalf("DisallowForwardAgent=true 且 ForwardAgent=None 应正常放行: %v", errOK)
	}
	requireCompletedExitCode(t, outOK, 0)

	rigAllow := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator})
	defer rigAllow.close()

	var zeroAgent inventory.AgentSpec
	for _, tc := range []struct {
		name string
		ag   inventory.AgentSpec
	}{
		{"zero_invalid", zeroAgent},
		{"none_keyword", agNoneKw},
	} {
		req := ucsess.PrivilegeExecRequest{
			Plan: pl, NodeID: "fa-priv-node", Privilege: sudoReq, ForwardAgent: algebraic.Some(tc.ag),
		}
		out, err := rigAllow.svc.ExecPrivileged(ctx, req)
		assertPreGatePrivRejection(t, "ExecPrivileged(invalid/"+tc.name+")", out, err, ucsess.ErrInvalidRequest)

		sRes, sErr := rigAllow.svc.ExecPrivilegedWithSpill(ctx, req, spillSpec)
		assertPreGatePrivRejection(t, "ExecPrivilegedWithSpill(invalid/"+tc.name+")", sRes.Outcome, sErr, ucsess.ErrInvalidRequest)
	}
	if rigAllow.dialer.DialCount() != 0 || len(rigAllow.cluster.Entries()) != 0 {
		t.Fatalf("非法 ForwardAgent 拦截路径必须 0 拨号/0 审计: dials=%d audits=%d",
			rigAllow.dialer.DialCount(), len(rigAllow.cluster.Entries()))
	}
}

func assertForwardAgentBindingParams(t *testing.T, label string, params map[string]string, fa algebraic.Option[inventory.AgentSpec]) {
	t.Helper()
	ag, has := fa.Get()
	if !has {
		if _, ok := params["forward_agent"]; ok {
			t.Fatalf("%s None 不应写入 forward_agent 参数: %v", label, params)
		}
		if _, ok := params["forward_agent_socket"]; ok {
			t.Fatalf("%s None 不应写入 forward_agent_socket 参数: %v", label, params)
		}
		return
	}
	if params["forward_agent"] != "enabled" {
		t.Fatalf("%s 期望 forward_agent=enabled，实际=%v", label, params)
	}
	wantSock := "default"
	if !strings.EqualFold(ag.String(), "default") {
		sum := sha256.Sum256([]byte(ag.String()))
		wantSock = "sha256:" + hex.EncodeToString(sum[:])
	}
	if params["forward_agent_socket"] != wantSock {
		t.Fatalf("%s forward_agent_socket 失配: got=%q want=%q", label, params["forward_agent_socket"], wantSock)
	}
	if strings.Contains(params["forward_agent_socket"], "/run/") {
		t.Fatalf("%s forward_agent_socket 不得泄露原始本地路径: %q", label, params["forward_agent_socket"])
	}
}

func runPrivForwardAgentBindingMatrix(
	t *testing.T,
	ctx context.Context,
	label string,
	call func(fa algebraic.Option[inventory.AgentSpec], approver ports.ApprovalPort) (execution.ExecutionOutcome, ucsess.RemoteSpillResult, error),
	esc *faRecordingEscalator,
	expectSpill bool,
) {
	t.Helper()
	agDef := mustParseAgentSpec(t, "default")
	agA := mustParseAgentSpec(t, "/run/user/1000/agent-a.sock")
	agB := mustParseAgentSpec(t, "/run/user/1000/agent-b.sock")

	variants := []struct {
		name string
		fa   algebraic.Option[inventory.AgentSpec]
	}{
		{"none", algebraic.None[inventory.AgentSpec]()},
		{"default", algebraic.Some(agDef)},
		{"sockA", algebraic.Some(agA)},
		{"sockB", algebraic.Some(agB)},
	}

	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)
	seenDigests := make(map[string]string, len(variants))
	for _, v := range variants {
		_, _, err := call(v.fa, denyAppr)
		pr := assertSessPromptRequest(t, err, denyAppr, label+"/"+v.name)
		b := pr.Envelope().Binding()
		assertForwardAgentBindingParams(t, label+"/"+v.name, b.Parameters(), v.fa)
		dig, dErr := b.Digest()
		if dErr != nil {
			t.Fatalf("%s/%s Binding.Digest: %v", label, v.name, dErr)
		}
		if prev, dup := seenDigests[dig.String()]; dup {
			t.Fatalf("%s 审批绑定摘要碰撞: %s 与 %s 共享 %s", label, prev, v.name, dig.String())
		}
		seenDigests[dig.String()] = v.name
	}

	outNoCh, _, errNoCh := call(algebraic.Some(agA), nil)
	if outNoCh.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("%s 无通道期望 NotStarted，实际 out=%#v", label, outNoCh)
	}
	requireSessApprovalUnavailable(t, label+"/no_approver", errNoCh)

	tamperAppr := newSessApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	if outT, _, errT := call(algebraic.Some(agA), tamperAppr); !errors.Is(errT, gate.ErrApprovalMismatch) || outT.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("%s 摘要篡改期望 ErrApprovalMismatch + NotStarted，实际 out=%#v err=%v", label, outT, errT)
	}
	if calls, _ := esc.snapshot(); calls != 0 {
		t.Fatalf("%s 拦截期间严禁进入提权执行，实际 calls=%d", label, calls)
	}

	okOut, okSpill, okErr := call(algebraic.Some(agA), newSessApprover(ports.ApprovalDecisionApproved))
	if okErr != nil {
		t.Fatalf("%s 合法批准执行失败: %v", label, okErr)
	}
	requireCompletedExitCode(t, okOut, 0)
	calls, gotFA := esc.snapshot()
	if got, has := gotFA.Get(); calls != 1 || !has || !got.Equal(agA) {
		t.Fatalf("%s 期望提权收到 sockA，实际 calls=%d fa=%v", label, calls, gotFA)
	}
	if expectSpill && !okSpill.Spilled {
		t.Fatalf("%s 合法批准期望触发远端落盘，实际 spill=%+v", label, okSpill)
	}
}

func TestSession_ExecPrivileged_ForwardAgentBindingAndReplayBlocked(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustPlanWithForwardAgentEnabled(t)
	sudoReq := mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", true)

	escExec := &faRecordingEscalator{payload: []byte("uid=0(root)\n")}
	rigExec, cleanupExec := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileStrictAgent, thresh: security.RiskDangerous, escalator: escExec,
	})
	defer cleanupExec()
	runPrivForwardAgentBindingMatrix(t, ctx, "ExecPrivileged",
		func(fa algebraic.Option[inventory.AgentSpec], approver ports.ApprovalPort) (execution.ExecutionOutcome, ucsess.RemoteSpillResult, error) {
			out, err := rigExec.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
				Plan: pl, NodeID: "fa-priv-node", Privilege: sudoReq, ForwardAgent: fa, Approver: approver,
			})
			return out, ucsess.RemoteSpillResult{}, err
		}, escExec, false)

	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	aliceHome := mustP2RemotePath(t, "/home/alice")
	if err := rfs.MkdirAll(ctx, aliceHome, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	payload := bytes.Repeat([]byte("S"), 48)
	dialer := &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: payload}
	escSpill := &faRecordingEscalator{payload: payload}
	rigSpill, cleanupSpill := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileStrictAgent, thresh: security.RiskDangerous, dialer: dialer, escalator: escSpill,
	})
	defer cleanupSpill()
	spillSpec := ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 16}
	runPrivForwardAgentBindingMatrix(t, ctx, "ExecPrivilegedWithSpill",
		func(fa algebraic.Option[inventory.AgentSpec], approver ports.ApprovalPort) (execution.ExecutionOutcome, ucsess.RemoteSpillResult, error) {
			res, err := rigSpill.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
				Plan: pl, NodeID: "fa-priv-node", Privilege: sudoReq, ForwardAgent: fa, Approver: approver,
			}, spillSpec)
			return res.Outcome, res.Spill, err
		}, escSpill, true)
}

func TestSession_ExecPrivileged_NonRawMuxForwardAgentMismatchFallback(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agA := mustParseAgentSpec(t, "/path/a.sock")
	sudoReq := mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", true)

	plAuto := mustTwoHopMuxPlan(t, option.ControlMasterAuto)
	runMuxPrivCase := func(
		pl plan.SealedConnectionPlan,
		kind matrixMasterKind,
		payload string,
	) (*matrixMuxPort, *bastionTrackingDialer, *faRecordingEscalator, string, execution.ExecutionOutcome, error) {
		muxPort, dialer, esc := &matrixMuxPort{kind: kind}, &bastionTrackingDialer{}, &faRecordingEscalator{payload: []byte(payload)}
		rig, cleanup := newP2SessRig(t, p2SessRigOpts{profile: gate.PolicyProfileDirectOperator, dialer: dialer, muxSocket: muxPort, escalator: esc})
		defer cleanup()
		var outBuf bytes.Buffer
		out, err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, NodeID: "app", RequestTTY: ucsess.RequestTTYNo, ForwardAgent: algebraic.Some(agA), Stdout: &outBuf, Privilege: sudoReq,
		})
		return muxPort, dialer, esc, outBuf.String(), out, err
	}

	muxMismatch, dialAuto, escAuto, autoOut, out, err := runMuxPrivCase(plAuto, matrixMasterUnboundXOps, "fallback-direct-ok\n")
	if err != nil {
		t.Fatalf("非 Raw ExecPrivileged(ControlMaster=auto 不兼容回退) 失败: %v", err)
	}
	requireCompletedExitCode(t, out, 0)
	if autoOut != "fallback-direct-ok\n" || muxMismatch.dialMuxCalls != 1 || muxMismatch.lastConn == nil || !muxMismatch.lastConn.closed.Load() {
		t.Fatalf("不兼容回退应先探测并关闭 muxConn: out=%q dialMux=%d conn=%v", autoOut, muxMismatch.dialMuxCalls, muxMismatch.lastConn)
	}
	if len(dialAuto.dialedHops) != 2 || dialAuto.dialedHops[1].Transport().ControlPolicy().IsEnabled() {
		t.Fatalf("回退直连应经 WithoutLeafControlPolicy 剥离末跳 ControlPolicy，实际 dialedHops=%d leafCtrl=%v",
			len(dialAuto.dialedHops), len(dialAuto.dialedHops) == 2 && dialAuto.dialedHops[1].Transport().ControlPolicy().IsEnabled())
	}
	callsAuto, gotAutoFA := escAuto.snapshot()
	if got, has := gotAutoFA.Get(); callsAuto != 1 || !has || !got.Equal(agA) {
		t.Fatalf("回退直连应将 /path/a.sock 透传至 Escalator: calls=%d fa=%v", callsAuto, gotAutoFA)
	}

	muxMatch, dialMatch, _, matchOut, outM, errM := runMuxPrivCase(plAuto, matrixMasterBoundA, "mux-attached-ok\n")
	if errM != nil {
		t.Fatalf("非 Raw ExecPrivileged(兼容 mux 附着) 失败: %v", errM)
	}
	requireCompletedExitCode(t, outM, 0)
	if matchOut != "mux-attached-ok\n" || muxMatch.dialMuxCalls != 1 || len(dialMatch.dialedHops) != 0 ||
		muxMatch.lastConn == nil || !muxMatch.lastConn.closed.Load() {
		t.Fatalf("兼容 mux 附着应 0 池拨号并退出时关闭 muxConn: out=%q dialMux=%d poolDials=%d",
			matchOut, muxMatch.dialMuxCalls, len(dialMatch.dialedHops))
	}

	muxNo, dialNo, _, _, outNo, errNo := runMuxPrivCase(mustTwoHopMuxPlan(t, option.ControlMasterNo), matrixMasterUnboundXOps, "should-not-run\n")
	if !errors.Is(errNo, ports.ErrPermissionDenied) || outNo.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("ControlMaster=no 不兼容期望 ErrPermissionDenied + NotStarted，实际 out=%#v err=%v", outNo, errNo)
	}
	if len(dialNo.dialedHops) != 0 || muxNo.lastConn == nil || !muxNo.lastConn.closed.Load() {
		t.Fatalf("ControlMaster=no 不兼容严禁静默回退拨号且须关闭 muxConn: poolDials=%d", len(dialNo.dialedHops))
	}

	assertPrivSpillMuxMismatchFallback(t, ctx, agA, sudoReq)
}

func assertPrivSpillMuxMismatchFallback(t *testing.T, ctx context.Context, agA inventory.AgentSpec, sudoReq ports.PrivilegeRequest) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rfs := sim.NewSimRemoteFS(clk)
	aliceHome := mustP2RemotePath(t, "/home/alice")
	if err := rfs.MkdirAll(ctx, aliceHome, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	payload := bytes.Repeat([]byte("M"), 40)
	trackDialer := &faSpillTrackingDialer{spillTestDialer: &spillTestDialer{rfs: rfs, homeDir: aliceHome, stdout: payload}}
	muxPort, esc := &matrixMuxPort{kind: matrixMasterUnboundXOps}, &faRecordingEscalator{payload: payload}
	rig, cleanup := newP2SessRig(t, p2SessRigOpts{
		profile: gate.PolicyProfileDirectOperator, dialer: trackDialer, muxSocket: muxPort, escalator: esc,
	})
	defer cleanup()

	cpPath, _ := option.ParseControlPath("/tmp/xops-priv-spill-fb-%h.sock")
	cpAuto := option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(cpPath).WithPersist(option.DisabledControlPersist())
	res, err := rig.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: mustPlanWithControl(t, cpAuto, false), NodeID: "app", RequestTTY: ucsess.RequestTTYNo,
		ForwardAgent: algebraic.Some(agA), Privilege: sudoReq,
	}, ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 16})
	if err != nil {
		t.Fatalf("ExecPrivilegedWithSpill(ControlMaster=auto 不兼容回退) 失败: %v", err)
	}
	requireCompletedExitCode(t, res.Outcome, 0)
	if !res.Spill.Spilled || muxPort.dialMuxCalls != 1 || muxPort.lastConn == nil || !muxPort.lastConn.closed.Load() {
		t.Fatalf("ExecPrivilegedWithSpill 回退直连应完成落盘并关闭不兼容 muxConn: spill=%+v dialMux=%d", res.Spill, muxPort.dialMuxCalls)
	}
	var sawDirect bool
	trackDialer.mu.Lock()
	for _, h := range trackDialer.dialedHops {
		if !h.Transport().ControlPolicy().IsEnabled() {
			sawDirect = true
		}
	}
	trackDialer.mu.Unlock()
	if !sawDirect {
		t.Fatalf("ExecPrivilegedWithSpill 不兼容回退必须通过 WithoutLeafControlPolicy 剥离末跳 ControlPolicy 直连")
	}
}
