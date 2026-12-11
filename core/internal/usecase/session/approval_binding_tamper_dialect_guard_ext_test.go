package session_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSession_ExecPrivileged_Round2TamperRejected(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
		interactive: true,
	})
	defer rig.close()

	refA := mustPutVaultSecret(t, rig.vault, "vault/priv-a", []byte("secret-canary-A"))
	refB := mustPutVaultSecret(t, rig.vault, "vault/priv-b", []byte("secret-canary-B"))
	rig.escalator.SetRequiredPassword([]byte("secret-canary-A"))

	sudoReq := mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false)
	cmdPlan := mustCommandPlan(t, "id")
	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)

	patA := `(?i)custom-pass-a:`
	to30 := algebraic.FromStdDuration(30 * time.Second)
	suPatA, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(patA),
	})

	t.Run("approval_envelope_binding_params_redacted_and_default", func(t *testing.T) {
		_, r1Err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan),
			PasswordRef: algebraic.Some(refA), Timeout: algebraic.Some(to30), Approver: denyAppr,
		})
		pr1 := assertSessPromptRequest(t, r1Err, denyAppr, "ExecPrivileged suPatA")
		params := pr1.Envelope().Binding().Parameters()
		sumA := sha256.Sum256([]byte(patA))
		wantPatHash := "sha256:" + hex.EncodeToString(sumA[:])
		if params["privilege_password_ref"] != "ref:"+refA.String() || params["privilege_prompt_mode"] != "auto" ||
			params["prompt_pattern"] != wantPatHash || params["privilege_timeout"] != "30s" {
			t.Fatalf("ExecPrivileged 绑定参数失配: got=%v", params)
		}

		_, defErr := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq, Approver: denyAppr})
		defParams := assertSessPromptRequest(t, defErr, denyAppr, "ExecPrivileged default").Envelope().Binding().Parameters()
		if defParams["privilege_password_ref"] != "none" || defParams["privilege_prompt_mode"] != "auto" ||
			defParams["prompt_pattern"] != "default" || defParams["privilege_timeout"] != "default" {
			t.Fatalf("ExecPrivileged 默认绑定参数失配: got=%v", defParams)
		}
	})

	t.Run("dimension_isolation_matrix_and_tampered_digest_rejected", func(t *testing.T) {
		assertPrivTamperMatrix(t, ctx, rig, pl, sudoReq, cmdPlan, suPatA, refA, refB, to30, denyAppr)
	})

	t.Run("trusted_approver_executes_successfully", func(t *testing.T) {
		okOut, okErr := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, Privilege: sudoReq, PasswordRef: algebraic.Some(refA), Approver: newSessApprover(ports.ApprovalDecisionApproved),
		})
		if okErr != nil {
			t.Fatalf("受信任批准 ExecPrivileged 失败: %v", okErr)
		}
		assertSucceededOutcome(t, okOut)
	})
}

func assertPrivTamperMatrix(
	t *testing.T, ctx context.Context, rig *fullSessionRig, pl plan.SealedConnectionPlan,
	sudoReq ports.PrivilegeRequest, cmdPlan execution.CommandPlan, suPatA inventory.PrivilegePolicy,
	refA, refB secret.Ref, to30 algebraic.Duration, denyAppr *sim.SimApprovalPort,
) {
	t.Helper()
	suDefault, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	suPatB, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(`(?i)custom-pass-b:`),
	})
	to10 := algebraic.FromStdDuration(10 * time.Second)
	to60 := algebraic.FromStdDuration(60 * time.Second)
	sudoTimeout30, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodSudo, Command: cmdPlan, Timeout: algebraic.Some(to30),
	})

	tamperCases := []struct {
		name  string
		r1Req ucsess.PrivilegeExecRequest
		r2Req ucsess.PrivilegeExecRequest
	}{
		{
			name:  "PasswordRefNoneToRefB",
			r1Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq},
			r2Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq, PasswordRef: algebraic.Some(refB)},
		},
		{
			name:  "PasswordRefAToRefB",
			r1Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq, PasswordRef: algebraic.Some(refA)},
			r2Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq, PasswordRef: algebraic.Some(refB)},
		},
		{
			name:  "PromptModeAutoToForce",
			r1Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq},
			r2Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq, PromptMode: ports.PrivilegePromptForce},
		},
		{
			name:  "PromptModeAutoToDeny",
			r1Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq},
			r2Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq, PromptMode: ports.PrivilegePromptDeny},
		},
		{
			name:  "PromptPatternDefaultToCustom",
			r1Req: ucsess.PrivilegeExecRequest{Plan: pl, Policy: algebraic.Some(suDefault), Command: algebraic.Some(cmdPlan)},
			r2Req: ucsess.PrivilegeExecRequest{Plan: pl, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan)},
		},
		{
			name:  "PromptPatternAToB",
			r1Req: ucsess.PrivilegeExecRequest{Plan: pl, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan)},
			r2Req: ucsess.PrivilegeExecRequest{Plan: pl, Policy: algebraic.Some(suPatB), Command: algebraic.Some(cmdPlan)},
		},
		{
			name:  "PrivilegeTimeoutExplicitNoneTo30s",
			r1Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq, PasswordRef: algebraic.Some(refA)},
			r2Req: ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoTimeout30, PasswordRef: algebraic.Some(refA)},
		},
		{
			name:  "PrivilegeTimeoutPolicy10sTo60s",
			r1Req: ucsess.PrivilegeExecRequest{Plan: pl, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan), Timeout: algebraic.Some(to10)},
			r2Req: ucsess.PrivilegeExecRequest{Plan: pl, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan), Timeout: algebraic.Some(to60)},
		},
	}
	for _, tc := range tamperCases {
		assertPrivBindingDiff(t, ctx, rig, denyAppr, tc.name, tc.r1Req, tc.r2Req)
	}
	tamperAppr := newSessApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	if outT, errT := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: sudoReq, PasswordRef: algebraic.Some(refA), Approver: tamperAppr,
	}); !errors.Is(errT, gate.ErrApprovalMismatch) || outT.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("篡改审批摘要期望 gate.ErrApprovalMismatch + NotStarted，实际 out=%#v err=%v", outT, errT)
	}
	if rig.dialer.DialCount() != 0 {
		t.Fatalf("全部拒绝/篡改路径严禁拨号，实际 dials=%d", rig.dialer.DialCount())
	}
}

func assertPrivBindingDiff(
	t *testing.T, ctx context.Context, rig *fullSessionRig, denyAppr *sim.SimApprovalPort,
	name string, r1Req, r2Req ucsess.PrivilegeExecRequest,
) {
	t.Helper()
	r1Req.Approver = denyAppr
	out1, err1 := rig.svc.ExecPrivileged(ctx, r1Req)
	if !errors.Is(err1, gate.ErrApprovalRejected) || out1.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("%s r1 期望 ErrApprovalRejected + NotStarted，实际 out=%#v err=%v", name, out1, err1)
	}
	b1 := denyAppr.LastRequest().Envelope().Binding()
	r2Req.Approver = denyAppr
	out2, err2 := rig.svc.ExecPrivileged(ctx, r2Req)
	if !errors.Is(err2, gate.ErrApprovalRejected) || out2.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("%s r2 期望 ErrApprovalRejected + NotStarted，实际 out=%#v err=%v", name, out2, err2)
	}
	if b1.Equal(denyAppr.LastRequest().Envelope().Binding()) {
		t.Fatalf("%s 维度变更必须产生不同 OperationBinding", name)
	}
}

type lifoSpyForwarder struct {
	inner     ports.ForwarderPort
	failOnHit int32
	failErr   error
	calls     atomic.Int32
	mu        sync.Mutex
	closed    []string
}

func (f *lifoSpyForwarder) StartForward(ctx context.Context, tr ports.TunnelTransport, spec ports.ForwardSpec, opts ports.ForwardBindOptions) (ports.ForwardHandle, error) {
	n := f.calls.Add(1)
	if f.failOnHit > 0 && n == f.failOnHit {
		return nil, f.failErr
	}
	h, err := f.inner.StartForward(ctx, tr, spec, opts)
	if err != nil {
		return nil, err
	}
	return &recordingCloseHandle{ForwardHandle: h, spy: f, addr: spec.BindAddr()}, nil
}

func (f *lifoSpyForwarder) closedOrder() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.closed)
}

type recordingCloseHandle struct {
	ports.ForwardHandle
	spy  *lifoSpyForwarder
	addr string
	once sync.Once
}

func (h *recordingCloseHandle) Close() error {
	h.once.Do(func() {
		h.spy.mu.Lock()
		h.spy.closed = append(h.spy.closed, h.addr)
		h.spy.mu.Unlock()
	})
	return h.ForwardHandle.Close()
}

func TestSession_ActivateSSHPolicyForwards_HardErrorsNeverSwallowed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")

	t.Run("real_gate_hard_errors_rollback_immediately", func(t *testing.T) {
		assertRealGateReplayedExpiredMismatchNeverSwallowed(t, ctx, pl)
	})

	t.Run("five_hard_errors_trigger_lifo_rollback", func(t *testing.T) {
		lfs, _ := option.ParseLocalForwardList([]string{
			"127.0.0.1:18201 10.0.0.5:80",
			"127.0.0.1:18202 10.0.0.5:81",
			"127.0.0.1:18203 10.0.0.5:82",
		})
		pol := mustPolicyFromLayer(t, option.UnsetOptionLayer().
			WithLocalForwards(lfs).
			WithExitOnForwardFailure(false))
		hardErrs := []struct {
			name string
			err  error
		}{
			{"ErrApprovalReplayed", gate.ErrApprovalReplayed},
			{"ErrApprovalExpired", gate.ErrApprovalExpired},
			{"ErrApprovalMismatch", gate.ErrApprovalMismatch},
			{"ErrApprovalInvalidated", gate.ErrApprovalInvalidated},
			{"ErrNilContext", ports.ErrNilContext},
		}
		wantLIFO := []string{"127.0.0.1:18202", "127.0.0.1:18201"}
		for _, tc := range hardErrs {
			spy := &lifoSpyForwarder{inner: sim.NewSimForwarder(), failOnHit: 3, failErr: tc.err}
			rig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator, customForwarder: spy})
			res, err := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
				ExplicitCLI: true, Plan: pl, Policy: pol,
			})
			active := rig.pool.Stats().ActiveHandles
			gotOrder := spy.closedOrder()
			rig.close()
			if !errors.Is(err, tc.err) || res.IsValid() || len(res.Failed()) != 0 || active != 0 {
				t.Fatalf("%s 不得被 ExitOnForwardFailure=false 吞并: err=%v valid=%v failed=%d active=%d",
					tc.name, err, res.IsValid(), len(res.Failed()), active)
			}
			if !slices.Equal(gotOrder, wantLIFO) {
				t.Fatalf("%s 回滚顺序须为 LIFO %v，实际 %v", tc.name, wantLIFO, gotOrder)
			}
		}
	})
}

func assertRealGateReplayedExpiredMismatchNeverSwallowed(t *testing.T, ctx context.Context, pl plan.SealedConnectionPlan) {
	t.Helper()
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
	})
	defer rig.close()

	rfsTwo, _ := option.ParseRemoteForwardList([]string{
		"127.0.0.1:19201 127.0.0.1:3001",
		"127.0.0.1:19202 127.0.0.1:3002",
	})
	polTwo := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithRemoteForwards(rfsTwo).WithExitOnForwardFailure(false))

	cases := []struct {
		name    string
		onHit2  func(*sim.SimApprovalPort)
		wantErr error
	}{
		{"approval_mismatch_rolls_back", func(ap *sim.SimApprovalPort) { ap.SetTamperDigest(true) }, gate.ErrApprovalMismatch},
		{"approval_expired_rolls_back", func(*sim.SimApprovalPort) { rig.clk.Advance(10 * time.Minute) }, gate.ErrApprovalExpired},
		{"approval_rejected_rolls_back", func(ap *sim.SimApprovalPort) { ap.SetDecision(ports.ApprovalDecisionDenied) }, gate.ErrApprovalRejected},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertSecondForwardGateFailureRollsBack(t, ctx, rig, pl, polTwo, tc.onHit2, tc.wantErr)
		})
	}
}

func assertSecondForwardGateFailureRollsBack(
	t *testing.T, ctx context.Context, rig *fullSessionRig,
	pl plan.SealedConnectionPlan, pol option.EffectivePolicy,
	onHit2 func(*sim.SimApprovalPort), wantErr error,
) {
	t.Helper()
	appr := newSessApprover(ports.ApprovalDecisionApproved)
	appr.SetOnPrompt(func(context.Context, ports.ApprovalPromptRequest) {
		if appr.PromptCount() == 2 {
			onHit2(appr)
		}
	})
	res, err := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
		ExplicitCLI: true, Plan: pl, Policy: pol, Approver: appr,
	})
	if !errors.Is(err, wantErr) || res.IsValid() || rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("真实 Gate %v 必须立即回滚并返回错误: err=%v valid=%v active=%d",
			wantErr, err, res.IsValid(), rig.pool.Stats().ActiveHandles)
	}
}

func TestSession_ForwardBindOptionsDefaultVsExplicitNoTamper(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
	})
	defer rig.close()

	wideSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "0.0.0.0:18090", "10.0.0.5:80")
	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)
	_, defErr := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{Plan: pl, Spec: wideSpec, Approver: denyAppr})
	prDef := assertSessPromptRequest(t, defErr, denyAppr, "StartForward default")
	if got := prDef.Envelope().Binding().Parameters()["gateway_ports"]; got != "default" {
		t.Fatalf("BindOptions=None(GatewayPortsUnset) 期望 gateway_ports=\"default\"，实际=%q", got)
	}
	explicitNo, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsNo})
	_, noErr := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: wideSpec, BindOptions: algebraic.Some(explicitNo), Approver: denyAppr,
	})
	prNo := assertSessPromptRequest(t, noErr, denyAppr, "StartForward explicit no")
	if got := prNo.Envelope().Binding().Parameters()["gateway_ports"]; got != "no" {
		t.Fatalf("显式 GatewayPortsNo 期望 gateway_ports=\"no\"，实际=%q", got)
	}
	if prDef.Envelope().Binding().Equal(prNo.Envelope().Binding()) {
		t.Fatalf("default 与显式 GatewayPortsNo 必须产生不同的 OperationBinding")
	}
}

func TestSession_ControlMux_ForwardBindingParamsTamperRejected(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskModerate,
	})
	defer rig.close()

	litPath, _ := option.NewLiteralControlPath("/tmp/mux-r2-bind.sock")
	cp := option.UnsetControlPolicy().WithMaster(option.ControlMasterYes).WithPath(litPath).WithPersist(option.IndefiniteControlPersist())
	pl := mustPlanWithControl(t, cp, false)
	cmInfo, err := rig.svc.StartControlMaster(ctx, ucsess.ControlMasterRequest{
		Plan: pl, Approver: newSessApprover(ports.ApprovalDecisionApproved),
	})
	if err != nil {
		t.Fatalf("StartControlMaster: %v", err)
	}
	cmHandle, _ := cmInfo.Handle().Get()
	defer func() { _ = rig.svc.StopControlMaster(ctx, cmHandle) }()

	specA, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18301", "10.0.0.5:80")
	specB, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18301", "10.0.0.99:80")
	specUnixTarget, _ := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointTCP, "127.0.0.1:18301", ports.ForwardEndpointUnix, "/var/run/evil.sock")
	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)

	t.Run("forward_binds_target_addr_and_kind_and_allows_approved", func(t *testing.T) {
		assertControlMuxForwardBindingParams(t, ctx, rig, pl, denyAppr, specA, specB, specUnixTarget)
	})
	t.Run("cancel_distinguishes_target_addr", func(t *testing.T) {
		_, canErrA := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
			Target: ucsess.MuxRequest{Plan: pl, Approver: denyAppr}, Action: ports.MuxActionCancel, Forward: algebraic.Some(specA),
		})
		bindCanA := assertSessPromptRequest(t, canErrA, denyAppr, "ControlMux cancel specA").Envelope().Binding()
		_, canErrB := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
			Target: ucsess.MuxRequest{Plan: pl, Approver: denyAppr}, Action: ports.MuxActionCancel, Forward: algebraic.Some(specB),
		})
		if bindCanA.Equal(assertSessPromptRequest(t, canErrB, denyAppr, "ControlMux cancel specB").Envelope().Binding()) {
			t.Fatalf("ControlMux(-O cancel) 替换 target_addr 必须改变 OperationBinding")
		}
	})
	t.Run("tun_forward_binds_mode_and_unit_numbers", func(t *testing.T) {
		assertControlMuxTUNBindingParams(t, ctx, rig, pl, denyAppr)
	})
}

func assertControlMuxForwardBindingParams(
	t *testing.T, ctx context.Context, rig *fullSessionRig, pl plan.SealedConnectionPlan,
	denyAppr *sim.SimApprovalPort, specA, specB, specUnixTarget ports.ForwardSpec,
) {
	t.Helper()
	_, fwdErrA := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approver: denyAppr}, Action: ports.MuxActionForward, Forward: algebraic.Some(specA),
	})
	bindFwdA := assertSessPromptRequest(t, fwdErrA, denyAppr, "ControlMux forward specA").Envelope().Binding()
	fParams := bindFwdA.Parameters()
	if fParams["forward_direction"] != "local" || fParams["bind_kind"] != "tcp" ||
		fParams["bind_addr"] != "127.0.0.1:18301" || fParams["target_kind"] != "tcp" || fParams["target_addr"] != "10.0.0.5:80" {
		t.Fatalf("ControlMux(-O forward) 绑定参数不完整: %v", fParams)
	}
	_, fwdErrB := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approver: denyAppr}, Action: ports.MuxActionForward, Forward: algebraic.Some(specB),
	})
	if bindFwdA.Equal(assertSessPromptRequest(t, fwdErrB, denyAppr, "ControlMux forward specB").Envelope().Binding()) {
		t.Fatalf("ControlMux(-O forward) 替换 target_addr 必须改变 OperationBinding")
	}
	_, fwdErrUnix := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approver: denyAppr}, Action: ports.MuxActionForward, Forward: algebraic.Some(specUnixTarget),
	})
	if bindFwdA.Equal(assertSessPromptRequest(t, fwdErrUnix, denyAppr, "ControlMux forward unix").Envelope().Binding()) {
		t.Fatalf("ControlMux(-O forward) 替换 target_kind 必须改变 OperationBinding")
	}
	if _, err := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approver: newSessApprover(ports.ApprovalDecisionApproved)},
		Action: ports.MuxActionForward, Forward: algebraic.Some(specA),
	}); err != nil {
		t.Fatalf("ControlMux(-O forward) 批准后失败: %v", err)
	}
}

func assertControlMuxTUNBindingParams(t *testing.T, ctx context.Context, rig *fullSessionRig, pl plan.SealedConnectionPlan, denyAppr *sim.SimApprovalPort) {
	t.Helper()
	tunSpecA, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 2, 3)
	tunSpecB, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 2, 4)
	fwdTUNA, _ := ports.NewForwardTUNSpec(tunSpecA)
	fwdTUNB, _ := ports.NewForwardTUNSpec(tunSpecB)
	_, tunErrA := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approver: denyAppr}, Action: ports.MuxActionForward, Forward: algebraic.Some(fwdTUNA),
	})
	bindTUNA := assertSessPromptRequest(t, tunErrA, denyAppr, "ControlMux TUN A").Envelope().Binding()
	tParams := bindTUNA.Parameters()
	if tParams["forward_direction"] != "tun" || tParams["tun_mode"] != "point_to_point" ||
		tParams["tun_local"] != "2" || tParams["tun_remote"] != "3" {
		t.Fatalf("ControlMux(TUN) 绑定参数失配: %v", tParams)
	}
	_, tunErrB := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approver: denyAppr}, Action: ports.MuxActionForward, Forward: algebraic.Some(fwdTUNB),
	})
	if bindTUNA.Equal(assertSessPromptRequest(t, tunErrB, denyAppr, "ControlMux TUN B").Envelope().Binding()) {
		t.Fatalf("ControlMux(TUN) 变更 tun_remote 必须改变 OperationBinding")
	}
}

func TestSession_PrivilegeDialectRawRejectedEarly(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	rawProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectRaw), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile(raw): %v", err)
	}
	rawCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: rawProf, Command: "id",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(raw): %v", err)
	}

	spy := &spyEscalator{inner: sim.NewSimPrivilegeEscalator()}
	svc, _, dialer, _, probe, cleanup := newBlockedRig(t, gate.PolicyProfileDirectOperator, nil, algebraic.None[execution.LaunchProfile](), nil, spy)
	defer cleanup()

	t.Run("static_dialect_raw_rejected_with_zero_dials", func(t *testing.T) {
		assertStaticDialectRawRejected(t, ctx, svc, dialer, spy, pl, rawCmd)
	})
	t.Run("probed_dialect_raw_rejected_without_escalator", func(t *testing.T) {
		assertProbedDialectRawRejected(t, ctx, svc, probe, spy, pl)
	})
}

func assertStaticDialectRawRejected(t *testing.T, ctx context.Context, svc *ucsess.Service, dialer *sim.SimDialer, spy *spyEscalator, pl plan.SealedConnectionPlan, rawCmd execution.CommandPlan) {
	t.Helper()
	explicitRaw, _ := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: ports.PrivilegeMethodSudo, Command: rawCmd, NonInteractive: true,
	})
	out1, err1 := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{Plan: pl, Privilege: explicitRaw})
	if !errors.Is(err1, ports.ErrUnsupported) || !errors.Is(err1, ucsess.ErrInvalidRequest) || out1.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("静态 DialectRaw 显式提权期望 ErrInvalidRequest+ErrUnsupported+NotStarted，实际 out=%#v err=%v", out1, err1)
	}
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto, NonInteractive: true})
	out2, err2 := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Policy: algebraic.Some(autoPol), Command: algebraic.Some(rawCmd),
	})
	if !errors.Is(err2, ports.ErrUnsupported) || !errors.Is(err2, ucsess.ErrInvalidRequest) || out2.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("静态 DialectRaw method=auto 提权期望 ErrInvalidRequest+ErrUnsupported+NotStarted，实际 out=%#v err=%v", out2, err2)
	}
	if _, calls := spy.snapshot(); dialer.DialCount() != 0 || calls != 0 {
		t.Fatalf("静态 DialectRaw 前置拦截严禁拨号或调用 Escalator: dials=%d calls=%d", dialer.DialCount(), calls)
	}
}

func assertProbedDialectRawRejected(t *testing.T, ctx context.Context, svc *ucsess.Service, probe *sim.SimShellProbe, spy *spyEscalator, pl plan.SealedConnectionPlan) {
	t.Helper()
	rawProbe, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectRaw, Interpreter: execution.InterpreterServer, OSFamily: "unknown", ProbeStage: 2,
	})
	probe.SetResult(rawProbe)
	out3, err3 := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", true),
	})
	if !errors.Is(err3, ports.ErrUnsupported) || out3.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("探针返回 DialectRaw 静态提权期望 ErrUnsupported+NotStarted，实际 out=%#v err=%v", out3, err3)
	}
	if _, err4 := svc.ProbePrivilegeMethod(ctx, ucsess.ProbeShellRequest{Plan: pl}); !errors.Is(err4, ports.ErrUnsupported) {
		t.Fatalf("探针返回 DialectRaw ProbePrivilegeMethod 期望 ErrUnsupported，实际=%v", err4)
	}
	if _, calls := spy.snapshot(); calls != 0 {
		t.Fatalf("探针返回 DialectRaw 严禁调用 Escalator，实际 calls=%d", calls)
	}
}
