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

// TestSession_RemoteForwardIgnoresGatewayPortsAndEscapeChar 验证：
//   - -R（ForwardRemote）绝对不受本地 GatewayPorts 影响（无主机->127.0.0.1:port，通配->:port，显式主机->host:port，Unix->socketPath）；
//   - -L/-D 正确按 GatewayPorts(no/yes/clientspecified) 投影；
//   - SSHPolicyPlan.EscapeChar() 透传持久化转义字符且零值安全。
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

// TestSession_ForwardBindOptionsApprovalTamperAndRiskEscalation 验证：
//   - Round-1 审批信封在 Round-2 篡改 ForwardBindOptions（gateway_ports/unlink/mask）时被确定性拒绝；
//   - 非回环 TCP 本地转发与放宽非属主掩码 Unix 本地转发单调升格至 RiskDangerous；
//   - 零值无效 BindOptions 立即返回 ErrInvalidRequest。
func TestSession_ForwardBindOptionsApprovalTamperAndRiskEscalation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	pl := mustTestPlan(t, "")
	rig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
		noElicitFallback: gate.NoElicitFallbackChallenge,
	})
	defer rig.close()

	// 1. 零值无效 BindOptions 必须失败关闭。
	tcpSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "127.0.0.1:18080", "10.0.0.5:80")
	var zeroOpts ports.ForwardBindOptions
	if _, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: tcpSpec, BindOptions: algebraic.Some(zeroOpts),
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("零值 BindOptions 期望 ErrInvalidRequest，实际=%v", err)
	}

	// 2. 回环 TCP + 默认 BindOptions 保持 RiskModerate（阈值 RiskDangerous 下自动放行）。
	okInfo, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{Plan: pl, Spec: tcpSpec})
	if err != nil {
		t.Fatalf("回环本地转发默认应保持 RiskModerate 放行: %v", err)
	}
	_ = rig.svc.StopForward(ctx, okInfo.Handle())

	// 3. 放宽 Unix 非属主掩码（0117 -> 0660）单调升至 RiskDangerous 触发审批；篡改掩码或 unlink 的 Round-2 必被拒绝。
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
	subR1 := mustApproveChallenge(t, err)

	// 篡改 mask (0117 -> 0007) 复用 R1 信封 -> 拒绝（每次篡改均基于全新 R1 挑战，确保命中摘要失配而非单次 nonce 消耗）。
	optsTamperMask, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
		StreamLocalBindMask:   algebraic.Some(maskLoose),
	})
	if _, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: unixSpec, BindOptions: algebraic.Some(optsTamperMask), Approval: algebraic.Some(subR1),
	}); !errors.Is(err, gate.ErrApprovalMismatch) && !errors.Is(err, gate.ErrApprovalRejected) && !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("篡改 stream_local_bind_mask 复用审批信封必须被拒绝，实际=%v", err)
	}

	// 篡改 unlink (false -> true) 复用全新 R1 信封 -> 拒绝。
	_, err = rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: unixSpec, BindOptions: algebraic.Some(optsR1),
	})
	subR1b := mustApproveChallenge(t, err)
	optsTamperUnlink, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(true),
		StreamLocalBindMask:   algebraic.Some(maskRelaxed),
	})
	if _, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: unixSpec, BindOptions: algebraic.Some(optsTamperUnlink), Approval: algebraic.Some(subR1b),
	}); !errors.Is(err, gate.ErrApprovalMismatch) && !errors.Is(err, gate.ErrApprovalRejected) && !errors.Is(err, gate.ErrAuthorizationDenied) {
		t.Fatalf("篡改 stream_local_bind_unlink 复用审批信封必须被拒绝，实际=%v", err)
	}

	// 4. 非回环 TCP（0.0.0.0:18081）或 GatewayPortsYes 单调升至 RiskDangerous 触发审批。
	wideSpec, _ := ports.NewForwardSpec(ports.ForwardLocal, "0.0.0.0:18081", "10.0.0.5:80")
	gwYesOpts, _ := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsYes})
	_, err = rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: wideSpec, BindOptions: algebraic.Some(gwYesOpts),
	})
	subWide := mustApproveChallenge(t, err)
	infoWide, err := rig.svc.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: pl, Spec: wideSpec, BindOptions: algebraic.Some(gwYesOpts), Approval: algebraic.Some(subWide),
	})
	if err != nil {
		t.Fatalf("提交匹配审批后非回环本地转发应放行: %v", err)
	}
	if !rig.forwarder.LastBindOptions().Equal(gwYesOpts) {
		t.Fatalf("ForwarderPort 未收到透传的 BindOptions: got=%+v want=%+v", rig.forwarder.LastBindOptions(), gwYesOpts)
	}
	_ = rig.svc.StopForward(ctx, infoWide.Handle())
}

// TestSession_ActivateSSHPolicyForwardsExitOnFailureSemantics 验证：
//   - ExitOnForwardFailure=false 下仅运行期绑定失败记入 Failed 并继续后续转发；
//   - ExitOnForwardFailure=false 遇安全/门控/取消硬错误仍立即 LIFO 回滚并报错（绝不吞安全错）；
//   - ActivateSSHPolicyForwards 将策略 GatewayPorts/Unlink/Mask 构造成 ForwardBindOptions 透传至 Forwarder。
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

	// 1. ExitOnForwardFailure=false + 第 2 条运行期绑定失败 -> 第 1、3 条启动成功，第 2 条记入 Failed。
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

	// 2. ExitOnForwardFailure=false 遇门控硬错误（第 1 条本地 RiskModerate 放行、第 2 条远端 RiskDangerous 需审批）必须立即回滚并返回审批错！
	rfs, _ := option.ParseRemoteForwardList([]string{"127.0.0.1:19100 127.0.0.1:3000"})
	mixedPol := mustPolicyFromLayer(t, option.UnsetOptionLayer().
		WithLocalForwards(lfs).
		WithRemoteForwards(rfs).
		WithExitOnForwardFailure(false))
	strictRig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
		noElicitFallback: gate.NoElicitFallbackChallenge,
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

// TestSession_PrivilegeOuterDialectReprojectionAutoAndStatic 验证：
//   - auto 与静态 sudo/su 提权在 DialectUnknown 且注入 ShellProbe 时均探测并重投影外层方言（fish/csh）；
//   - 探测到 Windows 方言（PowerShell/Cmd）时无论 auto 还是静态提权均立即 fail-closed 返回 ports.ErrUnsupported。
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

		// 1. auto 提权重投影外层方言。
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

		// 2. 静态 su 策略（DialectUnknown）同样探测并重投影外层方言，且保留 PromptPattern/Timeout。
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

	// 3. Windows 方言（PowerShell/Cmd）在静态提权下立即 fail-closed 返回 ports.ErrUnsupported 且不调用 Escalator。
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
