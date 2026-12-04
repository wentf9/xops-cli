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
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

// TestSession_ExecPrivileged_Round2TamperRejected 验证 ExecPrivileged 两步审批全维度绑定：
// OperationBinding.Parameters 精确包含脱敏 privilege_password_ref、privilege_prompt_mode、prompt_pattern(SHA-256)
// 与 privilege_timeout；Round-2 篡改任一维度均被 gate.ErrApprovalMismatch 确定性拒绝且 0 执行。
func TestSession_ExecPrivileged_Round2TamperRejected(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
		noElicitFallback: gate.NoElicitFallbackChallenge, interactive: true,
	})
	defer rig.close()

	refA := mustPutVaultSecret(t, rig.vault, "vault/priv-a", []byte("secret-canary-A"))
	refB := mustPutVaultSecret(t, rig.vault, "vault/priv-b", []byte("secret-canary-B"))
	rig.escalator.SetRequiredPassword([]byte("secret-canary-A"))

	sudoReq := mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false)
	cmdPlan := mustCommandPlan(t, "id")

	// 1. 核验 Round-1 审批信封参数精确格式且零明文泄露。
	patA := `(?i)custom-pass-a:`
	to30 := algebraic.FromStdDuration(30 * time.Second)
	suPatA, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some(patA),
	})
	_, r1Err := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Policy: algebraic.Some(suPatA), Command: algebraic.Some(cmdPlan),
		PasswordRef: algebraic.Some(refA), Timeout: algebraic.Some(to30),
	})
	chErr := mustExtractChallengeErr(t, r1Err)
	params := chErr.Envelope().Binding().Parameters()
	sumA := sha256.Sum256([]byte(patA))
	wantPatHash := "sha256:" + hex.EncodeToString(sumA[:])
	if params["privilege_password_ref"] != "ref:"+refA.String() || params["privilege_prompt_mode"] != "auto" ||
		params["prompt_pattern"] != wantPatHash || params["privilege_timeout"] != "30s" {
		t.Fatalf("ExecPrivileged 绑定参数失配: got=%v", params)
	}

	// 默认值参数核验（none / auto / default / default）。
	_, defErr := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{Plan: pl, Privilege: sudoReq})
	defParams := mustExtractChallengeErr(t, defErr).Envelope().Binding().Parameters()
	if defParams["privilege_password_ref"] != "none" || defParams["privilege_prompt_mode"] != "auto" ||
		defParams["prompt_pattern"] != "default" || defParams["privilege_timeout"] != "default" {
		t.Fatalf("ExecPrivileged 默认绑定参数失配: got=%v", defParams)
	}

	// 2. Round-2 逐维度篡改矩阵（每次重新发起 R1 挑战，确保命中摘要失配而非单次 nonce 消耗）。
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
		_, cErr := rig.svc.ExecPrivileged(ctx, tc.r1Req)
		sub := mustApproveChallenge(t, cErr)
		tc.r2Req.Approval = algebraic.Some(sub)
		out, err := rig.svc.ExecPrivileged(ctx, tc.r2Req)
		if !errors.Is(err, gate.ErrApprovalMismatch) || out.Kind() != execution.OutcomeKindNotStarted {
			t.Fatalf("%s 篡改期望 gate.ErrApprovalMismatch + NotStarted，实际 out=%#v err=%v", tc.name, out, err)
		}
	}
	if rig.dialer.DialCount() != 0 {
		t.Fatalf("全部篡改拒绝路径严禁拨号，实际 dials=%d", rig.dialer.DialCount())
	}

	// 3. 未篡改合法 Round-2 放行并执行成功。
	_, okChal := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: sudoReq, PasswordRef: algebraic.Some(refA),
	})
	okOut, okErr := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: sudoReq, PasswordRef: algebraic.Some(refA), Approval: algebraic.Some(mustApproveChallenge(t, okChal)),
	})
	if okErr != nil {
		t.Fatalf("未篡改合法 Round-2 ExecPrivileged 失败: %v", okErr)
	}
	assertSucceededOutcome(t, okOut)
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

// TestSession_ActivateSSHPolicyForwards_HardErrorsNeverSwallowed 验证 ExitOnForwardFailure==false 下
// 委托单源 gate.IsGateError 与 ports.ErrNilContext 后，审批重放/过期/失配/失效与空上下文均立即 LIFO 回滚并原样返回错误，
// 绝不静默归入 SSHForwardsActivationResult.Failed()。
func TestSession_ActivateSSHPolicyForwards_HardErrorsNeverSwallowed(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")

	// 1. 真实 Gate：两条远端转发共用单次 Approval -> 第 1 条启动，第 2 条触发 ErrApprovalReplayed 并立即回滚第 1 条。
	assertRealGateReplayedExpiredMismatchNeverSwallowed(t, ctx, pl)

	// 2. 全量 5 类硬错误在 ExitOnForwardFailure=false 下严格触发 LIFO 回滚（先关第 2 条，再关第 1 条）。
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
}

func assertRealGateReplayedExpiredMismatchNeverSwallowed(t *testing.T, ctx context.Context, pl plan.SealedConnectionPlan) {
	t.Helper()
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
		noElicitFallback: gate.NoElicitFallbackChallenge,
	})
	defer rig.close()

	rfsTwo, _ := option.ParseRemoteForwardList([]string{
		"127.0.0.1:19201 127.0.0.1:3001",
		"127.0.0.1:19202 127.0.0.1:3002",
	})
	polTwo := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithRemoteForwards(rfsTwo).WithExitOnForwardFailure(false))
	_, chal1 := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
		ExplicitCLI: true, Plan: pl, Policy: polTwo,
	})
	sub1 := mustApproveChallenge(t, chal1)
	resRep, errRep := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
		ExplicitCLI: true, Plan: pl, Policy: polTwo, Approval: algebraic.Some(sub1),
	})
	if !errors.Is(errRep, gate.ErrApprovalReplayed) || resRep.IsValid() || rig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("真实 Gate ErrApprovalReplayed 必须立即回滚并返回错误: err=%v valid=%v active=%d",
			errRep, resRep.IsValid(), rig.pool.Stats().ActiveHandles)
	}

	// 真实 Gate ErrApprovalMismatch：用转发 A 的批准回执提交转发 B 策略。
	rfsOther, _ := option.ParseRemoteForwardList([]string{"127.0.0.1:19299 127.0.0.1:3099"})
	polOther := mustPolicyFromLayer(t, option.UnsetOptionLayer().WithRemoteForwards(rfsOther).WithExitOnForwardFailure(false))
	_, chalMis := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
		ExplicitCLI: true, Plan: pl, Policy: polTwo,
	})
	resMis, errMis := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
		ExplicitCLI: true, Plan: pl, Policy: polOther, Approval: algebraic.Some(mustApproveChallenge(t, chalMis)),
	})
	if !errors.Is(errMis, gate.ErrApprovalMismatch) || resMis.IsValid() {
		t.Fatalf("真实 Gate ErrApprovalMismatch 必须返回错误而非归入 Failed: err=%v valid=%v", errMis, resMis.IsValid())
	}

	// 真实 Gate ErrApprovalExpired：快进时钟超过默认 5m TTL 后提交审批回执。
	_, chalExp := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
		ExplicitCLI: true, Plan: pl, Policy: polOther,
	})
	subExp := mustApproveChallenge(t, chalExp)
	rig.clk.Advance(10 * time.Minute)
	resExp, errExp := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
		ExplicitCLI: true, Plan: pl, Policy: polOther, Approval: algebraic.Some(subExp),
	})
	if !errors.Is(errExp, gate.ErrApprovalExpired) || resExp.IsValid() {
		t.Fatalf("真实 Gate ErrApprovalExpired 必须返回错误而非归入 Failed: err=%v valid=%v", errExp, resExp.IsValid())
	}
}

// TestSession_ForwardBindOptionsDefaultVsExplicitNoTamper 验证 BuildForwardBindingParams 对
// GatewayPortsUnset 输出 "default"，与显式 "no" 明确区分并阻断 Round-2 覆写状态翻转。
func TestSession_ForwardBindOptionsDefaultVsExplicitNoTamper(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
		noElicitFallback: gate.NoElicitFallbackChallenge,
	})
	defer rig.close()

	wideSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "0.0.0.0:18090", "10.0.0.5:80")
	_, defErr := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{Plan: pl, Spec: wideSpec})
	chDef := mustExtractChallengeErr(t, defErr)
	if got := chDef.Envelope().Binding().Parameters()["gateway_ports"]; got != "default" {
		t.Fatalf("BindOptions=None(GatewayPortsUnset) 期望 gateway_ports=\"default\"，实际=%q", got)
	}
	explicitNo, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsNo})
	if _, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: wideSpec, BindOptions: algebraic.Some(explicitNo), Approval: algebraic.Some(mustApproveChallenge(t, defErr)),
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("Round-2 从 default 翻转为显式 GatewayPortsNo 期望 ErrApprovalMismatch，实际=%v", err)
	}

	_, noErr := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: wideSpec, BindOptions: algebraic.Some(explicitNo),
	})
	if got := mustExtractChallengeErr(t, noErr).Envelope().Binding().Parameters()["gateway_ports"]; got != "no" {
		t.Fatalf("显式 GatewayPortsNo 期望 gateway_ports=\"no\"，实际=%q", got)
	}
}

// TestSession_ControlMux_ForwardBindingParamsTamperRejected 验证 ControlMux(-O forward/cancel)
// 绑定完整 ForwardSpec 拓扑参数（含 target_addr/bind_kind/target_kind 与 TUN 单元），阻断 Round-2 替换转发目标端。
func TestSession_ControlMux_ForwardBindingParamsTamperRejected(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskModerate,
		noElicitFallback: gate.NoElicitFallbackChallenge,
	})
	defer rig.close()

	litPath, _ := option.NewLiteralControlPath("/tmp/mux-r2-bind.sock")
	cp := option.UnsetControlPolicy().WithMaster(option.ControlMasterYes).WithPath(litPath).WithPersist(option.IndefiniteControlPersist())
	pl := mustPlanWithControl(t, cp, false)
	_, cmChal := rig.svc.StartControlMaster(ctx, ucsess.ControlMasterRequest{Plan: pl})
	cmInfo, err := rig.svc.StartControlMaster(ctx, ucsess.ControlMasterRequest{
		Plan: pl, Approval: algebraic.Some(mustApproveChallenge(t, cmChal)),
	})
	if err != nil {
		t.Fatalf("StartControlMaster: %v", err)
	}
	cmHandle, _ := cmInfo.Handle().Get()
	defer func() { _ = rig.svc.StopControlMaster(ctx, cmHandle) }()

	specA, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18301", "10.0.0.5:80")
	specB, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18301", "10.0.0.99:80")
	specUnixTarget, _ := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointTCP, "127.0.0.1:18301", ports.ForwardEndpointUnix, "/var/run/evil.sock")

	// 1. -O forward 参数完整性与 Round-2 篡改 target_addr / target_kind 拒绝。
	_, fwdChal := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl}, Action: ports.MuxActionForward, Forward: algebraic.Some(specA),
	})
	fParams := mustExtractChallengeErr(t, fwdChal).Envelope().Binding().Parameters()
	if fParams["forward_direction"] != "local" || fParams["bind_kind"] != "tcp" ||
		fParams["bind_addr"] != "127.0.0.1:18301" || fParams["target_kind"] != "tcp" || fParams["target_addr"] != "10.0.0.5:80" {
		t.Fatalf("ControlMux(-O forward) 绑定参数不完整: %v", fParams)
	}
	if _, err := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approval: algebraic.Some(mustApproveChallenge(t, fwdChal))},
		Action: ports.MuxActionForward, Forward: algebraic.Some(specB),
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("ControlMux(-O forward) Round-2 替换 target_addr 期望 ErrApprovalMismatch，实际=%v", err)
	}

	_, fwdChal2 := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl}, Action: ports.MuxActionForward, Forward: algebraic.Some(specA),
	})
	if _, err := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approval: algebraic.Some(mustApproveChallenge(t, fwdChal2))},
		Action: ports.MuxActionForward, Forward: algebraic.Some(specUnixTarget),
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("ControlMux(-O forward) Round-2 替换 target_kind 期望 ErrApprovalMismatch，实际=%v", err)
	}

	// 合法未篡改 -O forward 放行。
	_, fwdChalOK := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl}, Action: ports.MuxActionForward, Forward: algebraic.Some(specA),
	})
	if _, err := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approval: algebraic.Some(mustApproveChallenge(t, fwdChalOK))},
		Action: ports.MuxActionForward, Forward: algebraic.Some(specA),
	}); err != nil {
		t.Fatalf("ControlMux(-O forward) 合法 Round-2 失败: %v", err)
	}

	// 2. -O cancel 同样防 Round-2 替换 target_addr。
	_, canChal := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl}, Action: ports.MuxActionCancel, Forward: algebraic.Some(specA),
	})
	if _, err := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approval: algebraic.Some(mustApproveChallenge(t, canChal))},
		Action: ports.MuxActionCancel, Forward: algebraic.Some(specB),
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("ControlMux(-O cancel) Round-2 替换 target_addr 期望 ErrApprovalMismatch，实际=%v", err)
	}

	// 3. TUN 转发规格绑定 tun_mode / tun_local / tun_remote 并防 Round-2 篡改单元号。
	tunSpecA, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 2, 3)
	tunSpecB, _ := ports.NewTUNSpec(ports.TUNModePointToPoint, 2, 4)
	fwdTUNA, _ := ports.NewForwardTUNSpec(tunSpecA)
	fwdTUNB, _ := ports.NewForwardTUNSpec(tunSpecB)
	_, tunChal := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl}, Action: ports.MuxActionForward, Forward: algebraic.Some(fwdTUNA),
	})
	tParams := mustExtractChallengeErr(t, tunChal).Envelope().Binding().Parameters()
	if tParams["forward_direction"] != "tun" || tParams["tun_mode"] != "point_to_point" ||
		tParams["tun_local"] != "2" || tParams["tun_remote"] != "3" {
		t.Fatalf("ControlMux(TUN) 绑定参数失配: %v", tParams)
	}
	if _, err := rig.svc.ControlMux(ctx, ucsess.MuxControlRequest{
		Target: ucsess.MuxRequest{Plan: pl, Approval: algebraic.Some(mustApproveChallenge(t, tunChal))},
		Action: ports.MuxActionForward, Forward: algebraic.Some(fwdTUNB),
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("ControlMux(TUN) Round-2 篡改 tun_remote 期望 ErrApprovalMismatch，实际=%v", err)
	}
}

// TestSession_PrivilegeDialectRawRejectedEarly 验证 DialectRaw 在提权静态路径与探针重投影路径均被前置拦截，
// 零远端拨号、零提权探测、零 Escalator 调用并返回 ErrInvalidRequest + ports.ErrUnsupported。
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

	// 1. 静态 DialectRaw（显式 PrivilegeRequest 与 method=auto Policy）：零拨号立即前置拒绝。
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

	// 2. ShellProbe 探测返回 DialectRaw：静态提权与 ProbePrivilegeMethod 均立即 fail-closed 返回 ErrUnsupported。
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

func mustExtractChallengeErr(t *testing.T, err error) *gate.ApprovalChallengeError {
	t.Helper()
	chErr, ok := errors.AsType[*gate.ApprovalChallengeError](err)
	if !ok || chErr == nil || !chErr.IsValid() {
		t.Fatalf("期望有效 *gate.ApprovalChallengeError，实际=%v", err)
	}
	return chErr
}
