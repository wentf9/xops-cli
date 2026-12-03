package tck

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// PrivilegeEscalationFixture 描述 PrivilegeEscalationPort 契约测试夹具。
type PrivilegeEscalationFixture struct {
	NewEscalator    func(t *testing.T) (ports.PrivilegeEscalationPort, ports.SessionOpener)
	CorrectPassword string
	WrongPassword   string
	RequirePassword bool
}

// ShellProbeFixture 描述 ShellProbePort 契约测试夹具。
type ShellProbeFixture struct {
	NewProbe func(t *testing.T) (ports.ShellProbePort, ports.SessionOpener)
}

// ForwarderFixture 描述 ForwarderPort 与 ForwardHandle（pool.ManagedResource 兼容）契约测试夹具。
type ForwarderFixture struct {
	NewForwarder func(t *testing.T) (ports.ForwarderPort, ports.TunnelTransport)
	Specs        []ports.ForwardSpec
	// ExerciseHandle 在 StartForward 返回后通过持留的 transport 触发一次通道打开，
	// 并在 Close() 后验证立即返回 ports.ErrClosed（可选）。
	ExerciseHandle func(ctx context.Context, h ports.ForwardHandle) error
}

// TUNDeviceFixture 描述 TUNDevicePort 本机 TUN/TAP 虚拟网卡契约测试夹具。
type TUNDeviceFixture struct {
	NewDevice            func(t *testing.T) ports.TUNDevicePort
	NewUnavailableDevice func(t *testing.T) ports.TUNDevicePort
}

// RunPrivilegeEscalationSuite 验证 PrivilegeEscalationPort 参数守卫、借用口令校验与执行结果契约（0 box.Use）。
func RunPrivilegeEscalationSuite(t *testing.T, fx PrivilegeEscalationFixture) {
	t.Helper()
	requireTrue(t, fx.NewEscalator != nil, "PrivilegeEscalationFixture.NewEscalator 不能为 nil")
	t.Run("ValidationAndRunPrivileged", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		esc, opener := fx.NewEscalator(t)
		req, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method:  ports.PrivilegeMethodSudo,
			Command: MustCommandPlan(t, "id"),
		})
		requireNoErr(t, err, "NewPrivilegeRequest")
		// 验证 PromptPattern 构造契约：仅 su/doas 允许合法 RE2，sudo 或非法正则必须 fail-closed 拒绝。
		_, sudoPatErr := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method: ports.PrivilegeMethodSudo, Command: MustCommandPlan(t, "id"), PromptPattern: algebraic.Some(`password:`),
		})
		requireErrIs(t, sudoPatErr, ports.ErrInvalidArgument, "sudo 设置 PromptPattern 须返回 ErrInvalidArgument")
		suPatReq, suPatErr := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
			Method: ports.PrivilegeMethodSu, Command: MustCommandPlan(t, "id"), PromptPattern: algebraic.Some(`(?i)password:`),
		})
		requireNoErr(t, suPatErr, "su 合法 PromptPattern")
		requireTrue(t, suPatReq.IsValid() && suPatReq.PromptPattern().IsSome(), "su PromptPattern 应保留")
		var nilCtx context.Context
		var zeroReq ports.PrivilegeRequest
		var zeroBox secret.SecretBox
		_, err = esc.RunPrivileged(nilCtx, opener, req, nil, ports.ExecStreams{})
		requireErrIs(t, err, ports.ErrNilContext, "RunPrivileged(nil ctx)")
		_, err = esc.RunPrivileged(ctx, nil, req, nil, ports.ExecStreams{})
		requireErr(t, err, "RunPrivileged(nil opener)")
		_, err = esc.RunPrivileged(ctx, opener, zeroReq, nil, ports.ExecStreams{})
		requireErr(t, err, "RunPrivileged(zero req)")
		_, err = esc.RunPrivileged(ctx, opener, req, &zeroBox, ports.ExecStreams{})
		requireErr(t, err, "RunPrivileged(zero box)")
		if fx.RequirePassword {
			_, err = esc.RunPrivileged(ctx, opener, req, nil, ports.ExecStreams{})
			requireErrIs(t, err, ports.ErrAuthFailed, "需要口令时传 nil 须返回 ErrAuthFailed")
			if fx.WrongPassword != "" {
				requireNoErr(t, secret.WithBytes([]byte(fx.WrongPassword), func(bad *secret.SecretBox) error {
					_, wErr := esc.RunPrivileged(ctx, opener, req, bad, ports.ExecStreams{})
					requireErrIs(t, wErr, ports.ErrAuthFailed, "错误提权口令须返回 ErrAuthFailed")
					return nil
				}), "wrong pass")
			}
			passStr := fx.CorrectPassword
			if passStr == "" {
				passStr = TestSecretTokenA
			}
			var outBuf bytes.Buffer
			requireNoErr(t, secret.WithBytes([]byte(passStr), func(good *secret.SecretBox) error {
				out, rErr := esc.RunPrivileged(ctx, opener, req, good, ports.ExecStreams{Stdout: &outBuf})
				requireNoErr(t, rErr, "RunPrivileged(correct pass)")
				requireTrue(t, out != nil && out.IsValid(), "RunPrivileged 须返回有效 ExecutionOutcome")
				verifyPrivilegeScriptStdinContract(t, ctx, esc, opener, good)
				return nil
			}), "correct pass")
			return
		}
		out, err := esc.RunPrivileged(ctx, opener, req, nil, ports.ExecStreams{})
		requireNoErr(t, err, "RunPrivileged(passwordless)")
		requireTrue(t, out != nil && out.IsValid(), "RunPrivileged 须返回有效 ExecutionOutcome")
		verifyPrivilegeScriptStdinContract(t, ctx, esc, opener, nil)
	})
}

// verifyPrivilegeScriptStdinContract 验证 ADR-022 R-B8 提权脚本独占 stdin 契约：
// PlanKindScript 携带非空 streams.Stdin 必须返回 ErrInvalidArgument，Stdin: nil 正常执行完成。
func verifyPrivilegeScriptStdinContract(
	t *testing.T,
	ctx context.Context,
	esc ports.PrivilegeEscalationPort,
	opener ports.SessionOpener,
	//xops:borrowed
	pass *secret.SecretBox,
) {
	t.Helper()
	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeDisabled)
	requireNoErr(t, err, "POSIXLaunchProfile(sh)")
	scriptCmd, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind:    execution.PlanKindScript,
		Profile: shProf,
		Command: "echo tck-priv-script\n",
	})
	requireNoErr(t, err, "NewCommandPlan(priv script)")
	scriptReq, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method:  ports.PrivilegeMethodSudo,
		Command: scriptCmd,
	})
	requireNoErr(t, err, "NewPrivilegeRequest(script)")
	_, dupErr := esc.RunPrivileged(ctx, opener, scriptReq, pass, ports.ExecStreams{Stdin: strings.NewReader("extra")})
	requireErrIs(t, dupErr, ports.ErrInvalidArgument, "PlanKindScript 提权携带非空 streams.Stdin 须返回 ErrInvalidArgument")
	var outBuf bytes.Buffer
	out, okErr := esc.RunPrivileged(ctx, opener, scriptReq, pass, ports.ExecStreams{Stdout: &outBuf})
	requireNoErr(t, okErr, "RunPrivileged(script, Stdin=nil)")
	requireTrue(t, out != nil && out.IsValid(), "RunPrivileged(script) 须返回有效 ExecutionOutcome")
}

// RunShellProbeSuite 验证 ShellProbePort 空参数拦截与已校验 LaunchProfile 产出契约。
func RunShellProbeSuite(t *testing.T, fx ShellProbeFixture) {
	t.Helper()
	requireTrue(t, fx.NewProbe != nil, "ShellProbeFixture.NewProbe 不能为 nil")
	t.Run("ValidationAndProbe", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		probe, opener := fx.NewProbe(t)
		var nilCtx context.Context
		_, err := probe.ProbeShell(nilCtx, opener)
		requireErrIs(t, err, ports.ErrNilContext, "ProbeShell(nil ctx)")
		_, err = probe.ProbeShell(ctx, nil)
		requireErr(t, err, "ProbeShell(nil opener)")
		res, err := probe.ProbeShell(ctx, opener)
		requireNoErr(t, err, "ProbeShell")
		requireTrue(t, res.IsValid() && res.LaunchProfile().IsValid() && (res.ProbeStage() == 1 || res.ProbeStage() == 2), "ShellProbeResult 必须有效")
	})
}

// RunForwarderSuite 验证 ForwarderPort 启动、ForwardBindOptions 失败关闭守卫与 ForwardHandle（IsValid/Done/幂等 Close）生命周期契约。
func RunForwarderSuite(t *testing.T, fx ForwarderFixture) {
	t.Helper()
	requireTrue(t, fx.NewForwarder != nil && len(fx.Specs) > 0, "ForwarderFixture 缺少必需字段")
	t.Run("ValidationAndForwardLifecycle", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		fwd, tr := fx.NewForwarder(t)
		defOpts := ports.DefaultForwardBindOptions()
		requireTrue(t, defOpts.IsValid() && defOpts.GatewayPorts() == option.GatewayPortsUnset &&
			defOpts.StreamLocalBindUnlink().IsNone() && defOpts.StreamLocalBindMask().IsNone(),
			"DefaultForwardBindOptions 须为全维度不覆写的有效实例(GatewayPortsUnset/None/None)")
		explicitNo, nErr := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{GatewayPorts: option.GatewayPortsNo})
		requireNoErr(t, nErr, "NewForwardBindOptions(no)")
		requireTrue(t, explicitNo.IsValid() && explicitNo.GatewayPorts() == option.GatewayPortsNo && !explicitNo.Equal(defOpts),
			"显式 GatewayPortsNo 须区分于默认 GatewayPortsUnset")
		var nilCtx context.Context
		var zeroSpec ports.ForwardSpec
		var zeroOpts ports.ForwardBindOptions
		_, err := fwd.StartForward(nilCtx, tr, fx.Specs[0], defOpts)
		requireErrIs(t, err, ports.ErrNilContext, "StartForward(nil ctx)")
		_, err = fwd.StartForward(ctx, nil, fx.Specs[0], defOpts)
		requireErr(t, err, "StartForward(nil transport)")
		_, err = fwd.StartForward(ctx, tr, zeroSpec, defOpts)
		requireErr(t, err, "StartForward(zero spec)")
		_, err = fwd.StartForward(ctx, tr, fx.Specs[0], zeroOpts)
		requireErrIs(t, err, ports.ErrInvalidArgument, "StartForward(zero bind opts)")
		_, err = ports.NewForwardSpec(ports.ForwardTUN, "tun0", "tun1")
		requireErr(t, err, "NewForwardSpec(ForwardTUN) 必须拒绝，强制使用 NewForwardTUNSpec")
		for _, sp := range fx.Specs {
			verifySingleForwardHandle(t, ctx, fwd, tr, sp, defOpts, fx.ExerciseHandle)
		}
	})
}

func verifySingleForwardHandle(t *testing.T, ctx context.Context, fwd ports.ForwarderPort, tr ports.TunnelTransport, sp ports.ForwardSpec, opts ports.ForwardBindOptions, exercise func(context.Context, ports.ForwardHandle) error) {
	t.Helper()
	h, sErr := fwd.StartForward(ctx, tr, sp, opts)
	requireNoErr(t, sErr, "StartForward("+sp.Direction().String()+")")
	requireTrue(t, h != nil && h.IsValid() && h.Spec().Equal(sp) && h.BoundAddr() != "", "ForwardHandle 元信息须有效")
	if sp.Direction() == ports.ForwardTUN {
		wantTUN, okW := sp.TUN().Get()
		gotTUN, okG := h.Spec().TUN().Get()
		requireTrue(t, okW && okG && gotTUN.Equal(wantTUN), "ForwardTUN 句柄须完整保留强类型 TUNSpec")
	}
	if exercise != nil {
		requireNoErr(t, exercise(ctx, h), "StartForward 返回后持留传输打开新通道须成功")
	}
	requireNoErr(t, h.Close(), "ForwardHandle.Close(1)")
	requireNoErr(t, h.Close(), "ForwardHandle.Close(2, idempotent)")
	requireTrue(t, !h.IsValid(), "Close 后 ForwardHandle.IsValid 须为 false")
	if exercise != nil {
		requireErrIs(t, exercise(ctx, h), ports.ErrClosed, "Close 后经句柄打开新通道须返回 ErrClosed")
	}
	select {
	case <-h.Done():
	default:
		t.Fatalf("Close 后 ForwardHandle.Done() 必须已关闭")
	}
}

// RunTUNDeviceSuite 验证 TUNDevicePort 的参数守卫、L3/L2 设备打开、接口名返回、关闭与无权限失败关闭契约。
func RunTUNDeviceSuite(t *testing.T, fx TUNDeviceFixture) {
	t.Helper()
	requireTrue(t, fx.NewDevice != nil, "TUNDeviceFixture.NewDevice 不能为 nil")
	t.Run("ValidationOpenAndUnavailable", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		devPort := fx.NewDevice(t)
		var nilCtx context.Context
		var zeroSpec ports.TUNSpec
		p2p, err := ports.NewTUNSpec(ports.TUNModePointToPoint, ports.TUNUnitAny, 0)
		requireNoErr(t, err, "NewTUNSpec(p2p)")
		eth, err := ports.NewTUNSpec(ports.TUNModeEthernet, 2, 3)
		requireNoErr(t, err, "NewTUNSpec(eth)")
		_, _, err = devPort.OpenLocalTUN(nilCtx, p2p)
		requireErrIs(t, err, ports.ErrNilContext, "OpenLocalTUN(nil ctx)")
		_, _, err = devPort.OpenLocalTUN(ctx, zeroSpec)
		requireErr(t, err, "OpenLocalTUN(zero spec)")
		for _, sp := range []ports.TUNSpec{p2p, eth} {
			rwc, iface, oErr := devPort.OpenLocalTUN(ctx, sp)
			requireNoErr(t, oErr, "OpenLocalTUN("+sp.Mode().String()+")")
			requireTrue(t, rwc != nil && iface != "", "OpenLocalTUN 须返回非 nil 读写流与非空本机接口名")
			requireNoErr(t, rwc.Close(), "OpenLocalTUN.Close")
		}
		if fx.NewUnavailableDevice != nil {
			unavail := fx.NewUnavailableDevice(t)
			_, _, err = unavail.OpenLocalTUN(ctx, p2p)
			requireErrIs(t, err, ports.ErrPermissionDenied, "无权限环境 OpenLocalTUN 须返回 ErrPermissionDenied")
		}
	})
}
