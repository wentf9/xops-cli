package session_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestSession_RemoteForwardIgnoresGatewayPortsAndEscapeChar(t *testing.T) {
	defer goleak.VerifyNone(t)
	var zeroPlan ucsess.SSHPolicyPlan
	if zeroPlan.EscapeChar().IsValid() {
		t.Fatalf("零值 SSHPolicyPlan.EscapeChar() 必须返回无效零值")
	}

	rfs, err := option.ParseRemoteForwardList([]string{
		"9090 127.0.0.1:3000",
		"*:9091 127.0.0.1:3001",
		"10.0.0.5:9092 127.0.0.1:3002",
		"/var/run/rem.sock /tmp/loc.sock",
	})
	if err != nil {
		t.Fatalf("ParseRemoteForwardList: %v", err)
	}
	lfs, err := option.ParseLocalForwardList([]string{"8080 10.0.0.5:80"})
	if err != nil {
		t.Fatalf("ParseLocalForwardList: %v", err)
	}
	escSpec, err := option.ParseEscapeChar("^a")
	if err != nil {
		t.Fatalf("ParseEscapeChar: %v", err)
	}
	for _, gw := range []option.GatewayPortsMode{option.GatewayPortsNo, option.GatewayPortsYes, option.GatewayPortsClientSpecified} {
		pol := mustPolicyFromLayer(t, option.UnsetOptionLayer().
			WithLocalForwards(lfs).
			WithRemoteForwards(rfs).
			WithGatewayPorts(gw).
			WithEscapeChar(escSpec))
		assertGatewayForwardProjection(t, pol, gw, escSpec)
	}
}

func assertGatewayForwardProjection(t *testing.T, pol option.EffectivePolicy, gw option.GatewayPortsMode, escSpec option.EscapeCharSpec) {
	t.Helper()
	sshPlan, err := ucsess.PlanSSHPolicyActivation(pol, false)
	if err != nil {
		t.Fatalf("PlanSSHPolicyActivation(gw=%s): %v", gw, err)
	}
	if !sshPlan.EscapeChar().Equal(escSpec) {
		t.Fatalf("EscapeChar() 失配: got=%v want=%v", sshPlan.EscapeChar(), escSpec)
	}
	fwds := sshPlan.Forwards()
	if len(fwds) != 5 {
		t.Fatalf("gw=%s 期望 5 条转发，实际=%d", gw, len(fwds))
	}
	wantLocal := "127.0.0.1:8080"
	if gw == option.GatewayPortsYes {
		wantLocal = "0.0.0.0:8080"
	}
	if fwds[0].Direction() != ports.ForwardLocal || fwds[0].BindAddr() != wantLocal {
		t.Fatalf("gw=%s LocalForward 失配: got=%s want=%s", gw, fwds[0].BindAddr(), wantLocal)
	}
	wantRemote := [4]string{"127.0.0.1:9090", ":9091", "10.0.0.5:9092", "/var/run/rem.sock"}
	for i, want := range wantRemote {
		if got := fwds[i+1]; got.Direction() != ports.ForwardRemote || got.BindAddr() != want {
			t.Fatalf("gw=%s RemoteForward[%d] 受 GatewayPorts 污染: got=%q want=%q", gw, i, got.BindAddr(), want)
		}
	}
}

func TestSession_ForwardBindOptionsApprovalTamperAndRiskEscalation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
	})
	defer rig.close()

	tcpSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18080", "10.0.0.5:80")
	var zeroOpts ports.ForwardBindOptions
	if _, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: tcpSpec, BindOptions: algebraic.Some(zeroOpts),
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("零值 BindOptions 期望 ErrInvalidRequest，实际=%v", err)
	}

	okInfo, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{Plan: pl, Spec: tcpSpec})
	if err != nil {
		t.Fatalf("回环本地转发默认应保持 RiskModerate 放行: %v", err)
	}
	_ = rig.svc.StopForward(ctx, okInfo.Handle())

	maskRelaxed, _ := option.NewStreamLocalBindMask(0o117)
	maskLoose, _ := option.NewStreamLocalBindMask(0o007)
	unixSpec, _ := ports.NewTypedForwardSpec(ports.ForwardLocal, ports.ForwardEndpointUnix, "/tmp/app.sock", ports.ForwardEndpointUnix, "/var/run/app.sock")
	optsR1, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
		StreamLocalBindMask:   algebraic.Some(maskRelaxed),
	})
	_, err = rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: unixSpec, BindOptions: algebraic.Some(optsR1),
	})
	requireSessApprovalUnavailable(t, "StartForward(unix relaxed mask nil Approver)", err)

	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)
	_, err = rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: unixSpec, BindOptions: algebraic.Some(optsR1), Approver: denyAppr,
	})
	prR1 := assertSessPromptRequest(t, err, denyAppr, "StartForward(optsR1)")
	if prR1.Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("放宽掩码 Unix 转发期望 RiskDangerous，实际=%v", prR1.Envelope().Risk())
	}

	optsTamperMask, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
		StreamLocalBindMask:   algebraic.Some(maskLoose),
	})
	_, err = rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: unixSpec, BindOptions: algebraic.Some(optsTamperMask), Approver: denyAppr,
	})
	prMask := assertSessPromptRequest(t, err, denyAppr, "StartForward(optsTamperMask)")
	if prR1.Envelope().Binding().Equal(prMask.Envelope().Binding()) {
		t.Fatalf("篡改 stream_local_bind_mask 必须产出不同绑定摘要")
	}

	optsTamperUnlink, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(true),
		StreamLocalBindMask:   algebraic.Some(maskRelaxed),
	})
	_, err = rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: unixSpec, BindOptions: algebraic.Some(optsTamperUnlink), Approver: denyAppr,
	})
	prUnlink := assertSessPromptRequest(t, err, denyAppr, "StartForward(optsTamperUnlink)")
	if prR1.Envelope().Binding().Equal(prUnlink.Envelope().Binding()) {
		t.Fatalf("篡改 stream_local_bind_unlink 必须产出不同绑定摘要")
	}

	tamperAppr := newSessApprover(ports.ApprovalDecisionApproved)
	tamperAppr.SetTamperDigest(true)
	if _, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: unixSpec, BindOptions: algebraic.Some(optsR1), Approver: tamperAppr,
	}); !errors.Is(err, gate.ErrApprovalMismatch) {
		t.Fatalf("篡改审批回执摘要期望 ErrApprovalMismatch，实际=%v", err)
	}

	wideSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "0.0.0.0:18081", "10.0.0.5:80")
	gwYesOpts, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsYes})
	_, err = rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: wideSpec, BindOptions: algebraic.Some(gwYesOpts),
	})
	requireSessApprovalUnavailable(t, "StartForward(wideSpec nil Approver)", err)
	infoWide, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: wideSpec, BindOptions: algebraic.Some(gwYesOpts), Approver: newSessApprover(ports.ApprovalDecisionApproved),
	})
	if err != nil {
		t.Fatalf("提交匹配审批后非回环本地转发应放行: %v", err)
	}
	if !rig.forwarder.LastBindOptions().Equal(gwYesOpts) {
		t.Fatalf("ForwarderPort 未收到透传的 BindOptions: got=%+v want=%+v", rig.forwarder.LastBindOptions(), gwYesOpts)
	}
	_ = rig.svc.StopForward(ctx, infoWide.Handle())
}

func TestSession_ActivateSSHPolicyForwardsExitOnFailureSemantics(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	var zeroRes ucsess.SSHForwardsActivationResult
	var zeroFail ucsess.ForwardActivationFailure
	if zeroRes.IsValid() || !zeroRes.IsZero() || zeroFail.IsValid() || !zeroFail.IsZero() || zeroFail.Err() != nil {
		t.Fatalf("零值 SSHForwardsActivationResult / ForwardActivationFailure 必须失败关闭")
	}

	lfs, _ := option.ParseLocalForwardList([]string{"127.0.0.1:18101 10.0.0.5:80", "127.0.0.1:18102 10.0.0.5:81", "127.0.0.1:18103 10.0.0.5:82"})
	mask0177, _ := option.NewStreamLocalBindMask(0o177)
	nonExitPol := mustPolicyFromLayer(t, option.UnsetOptionLayer().
		WithLocalForwards(lfs).
		WithStreamLocalBindUnlink(true).
		WithStreamLocalBindMask(mask0177).
		WithExitOnForwardFailure(false))

	baseFwd := sim.NewSimForwarder()
	partialSpy := &countingForwarder{inner: baseFwd, failOnHit: 2}
	rig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator, customForwarder: partialSpy})
	defer rig.close()

	res, err := rig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
		ExplicitCLI: true, Plan: pl, Policy: nonExitPol,
	})
	if err != nil {
		t.Fatalf("ExitOnForwardFailure=false 运行期单条失败不应整体报错: %v", err)
	}
	if !res.IsValid() || len(res.Started()) != 2 || len(res.Failed()) != 1 {
		t.Fatalf("期望 2 成功 + 1 失败，实际 started=%d failed=%d", len(res.Started()), len(res.Failed()))
	}
	failItem := res.Failed()[0]
	if !failItem.IsValid() || failItem.Spec().BindAddr() != "127.0.0.1:18102" || !errors.Is(failItem.Err(), ports.ErrDialFailed) {
		t.Fatalf("Failed[0] 内容失配: spec=%s err=%v", failItem.Spec().BindAddr(), failItem.Err())
	}
	wantOpts, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(true),
		StreamLocalBindMask:   algebraic.Some(mask0177),
		AddressFamily:         option.AddressFamilyAny,
	})
	if !baseFwd.LastBindOptions().Equal(wantOpts) {
		t.Fatalf("ActivateSSHPolicyForwards 未将策略 BindOptions 透传至 Forwarder: got=%+v want=%+v", baseFwd.LastBindOptions(), wantOpts)
	}
	for _, st := range res.Started() {
		_ = rig.svc.StopForward(ctx, st.Handle())
	}

	rfs, _ := option.ParseRemoteForwardList([]string{"127.0.0.1:19100 127.0.0.1:3000"})
	mixedPol := mustPolicyFromLayer(t, option.UnsetOptionLayer().
		WithLocalForwards(lfs).
		WithRemoteForwards(rfs).
		WithExitOnForwardFailure(false))
	strictRig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
	})
	defer strictRig.close()

	badRes, err := strictRig.svc.ActivateSSHPolicyForwards(ctx, ucsess.ActivateSSHForwardsRequest{
		ExplicitCLI: true, Plan: pl, Policy: mixedPol,
	})
	if !errors.Is(err, gate.ErrApprovalRequired) || badRes.IsValid() || strictRig.pool.Stats().ActiveHandles != 0 {
		t.Fatalf("安全/门控硬错误即使 ExitOnForwardFailure=false 也必须回滚并返回错误: err=%v valid=%v active=%d",
			err, badRes.IsValid(), strictRig.pool.Stats().ActiveHandles)
	}
}

func TestSession_PrivilegeOuterDialectReprojectionAutoAndStatic(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	autoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyAuto, NonInteractive: true})
	suPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySu, PromptPattern: algebraic.Some("Passwort:"),
	})

	for _, tc := range []struct {
		dialect execution.LaunchDialect
		interp  execution.Interpreter
	}{
		{execution.DialectFish, execution.InterpreterFish},
		{execution.DialectCsh, execution.InterpreterCsh},
	} {
		spy := &spyEscalator{inner: sim.NewSimPrivilegeEscalator()}
		svc, _, dialer, _, probe, cleanup := newBlockedRig(t, gate.PolicyProfileDirectOperator, nil, algebraic.None[execution.LaunchProfile](), nil, spy)
		probeRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
			Dialect: tc.dialect, Interpreter: tc.interp, OSFamily: "linux", ProbeStage: 2,
		})
		probe.SetResult(probeRes)
		dialer.SetDefaultProfile(sim.HopFaultProfile{SessionOutput: "XOPS_PRIV=sudo\n"})

		out, err := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, Policy: algebraic.Some(autoPol), Command: algebraic.Some(mustCommandPlan(t, "id")),
		})
		if err != nil {
			cleanup()
			t.Fatalf("auto(%s): %v", tc.dialect, err)
		}
		assertSucceededOutcome(t, out)
		if req, _ := spy.snapshot(); req.Method() != ports.PrivilegeMethodSudo || req.Command().Profile().Dialect() != tc.dialect {
			cleanup()
			t.Fatalf("auto(%s) 外层方言未重投影: method=%v dialect=%v", tc.dialect, req.Method(), req.Command().Profile().Dialect())
		}

		to := algebraic.FromStdDuration(15 * time.Second)
		out, err = svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, Policy: algebraic.Some(suPol), Command: algebraic.Some(mustCommandPlan(t, "whoami")),
			Timeout: algebraic.Some(to),
		})
		if err != nil {
			cleanup()
			t.Fatalf("static su(%s): %v", tc.dialect, err)
		}
		assertSucceededOutcome(t, out)
		if req, _ := spy.snapshot(); req.Method() != ports.PrivilegeMethodSu || req.Command().Profile().Dialect() != tc.dialect ||
			req.PromptPattern().OrElse("") != "Passwort:" || !req.Timeout().OrElse(algebraic.ZeroDuration()).Equal(to) {
			cleanup()
			t.Fatalf("static su(%s) 重投影后元数据失配: %+v", tc.dialect, req)
		}
		cleanup()
	}

	for _, tc := range []struct {
		dialect execution.LaunchDialect
		interp  execution.Interpreter
	}{
		{execution.DialectPowerShell, execution.InterpreterPwsh},
		{execution.DialectCmd, execution.InterpreterCmd},
	} {
		spy := &spyEscalator{inner: sim.NewSimPrivilegeEscalator()}
		svc, _, _, _, probe, cleanup := newBlockedRig(t, gate.PolicyProfileDirectOperator, nil, algebraic.None[execution.LaunchProfile](), nil, spy)
		winProbe, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
			Dialect: tc.dialect, Interpreter: tc.interp, OSFamily: "windows", ProbeStage: 2,
		})
		probe.SetResult(winProbe)
		out, err := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
			Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", true),
		})
		_, calls := spy.snapshot()
		cleanup()
		if !errors.Is(err, ports.ErrUnsupported) || out.Kind() != execution.OutcomeKindNotStarted || calls != 0 {
			t.Fatalf("Windows 方言 %s 静态提权期望 NotStarted+ErrUnsupported 且 0 调用: out=%#v calls=%d err=%v", tc.dialect, out, calls, err)
		}
	}
}
