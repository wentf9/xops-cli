package tck

import (
	"bytes"
	"context"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/ports"
)

// EnvFixture 描述 EnvPort 契约测试夹具。
type EnvFixture struct {
	NewEnv         func(t *testing.T) ports.EnvPort
	KnownKey       string
	ExpectedValue  string
	MissingKey     string
	ExpectIdentity bool
}

// SSHFPLookupFixture 描述 SSHFPLookupPort 契约测试夹具。
type SSHFPLookupFixture struct {
	NewLookup func(t *testing.T) ports.SSHFPLookupPort
	KnownHost netaddr.CanonicalHost
	MinCount  int
}

// SSHAgentFixture 描述 SSHAgentPort 契约测试夹具。
type SSHAgentFixture struct {
	NewAgent            func(t *testing.T) ports.SSHAgentPort
	NewUnavailableAgent func(t *testing.T) ports.SSHAgentPort
	Spec                algebraic.Option[inventory.AgentSpec]
}

// VaultControlFixture 描述 VaultControlPort 生命周期契约测试夹具。
type VaultControlFixture struct {
	NewUninitialized func(t *testing.T) ports.VaultControlPort
}

// VaultControlRouterFixture 描述多库 VaultControlRouter 按存储名控制面路由契约测试夹具。
type VaultControlRouterFixture struct {
	NewRouter      func(t *testing.T) ports.VaultControlRouter
	ExpectedStores []string // 期望 ControlledStores() 返回的规范有序存储名集合（至少 1 项）
	MissingStore   string   // 未注册存储名（默认 "missing-vault-store"）
}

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

// RunEnvSuite 验证 EnvPort 的只读键查询、Environ 防御性克隆与可选本机身份快照契约。
func RunEnvSuite(t *testing.T, fx EnvFixture) {
	t.Helper()
	requireTrue(t, fx.NewEnv != nil && fx.KnownKey != "", "EnvFixture 缺少必需字段")
	t.Run("LookupEnvironAndIdentity", func(t *testing.T) {
		env := fx.NewEnv(t)
		val, ok := env.LookupEnv(fx.KnownKey)
		requireTrue(t, ok && val == fx.ExpectedValue, "LookupEnv(KnownKey) 返回不匹配")
		if fx.MissingKey != "" {
			_, missingOK := env.LookupEnv(fx.MissingKey)
			requireTrue(t, !missingOK, "LookupEnv(MissingKey) 必须返回 false")
		}
		snap := env.Environ()
		requireTrue(t, snap[fx.KnownKey] == fx.ExpectedValue, "Environ 快照须包含 KnownKey")
		snap[fx.KnownKey] = "mutated-outside"
		valAfter, _ := env.LookupEnv(fx.KnownKey)
		requireTrue(t, valAfter == fx.ExpectedValue, "修改 Environ 返回 map 不得污染内部状态")
		if fx.ExpectIdentity {
			id, err := env.LookupLocalIdentity()
			requireNoErr(t, err, "LookupLocalIdentity")
			requireTrue(t, id.IsValid(), "LocalIdentityInfo 必须有效")
		}
	})
}

// RunSSHFPLookupSuite 验证 SSHFPLookupPort 的空上下文/零主机拒绝与有效 SSHFP 记录返回契约。
func RunSSHFPLookupSuite(t *testing.T, fx SSHFPLookupFixture) {
	t.Helper()
	requireTrue(t, fx.NewLookup != nil && fx.KnownHost.IsValid(), "SSHFPLookupFixture 缺少必需字段")
	t.Run("ValidationAndLookup", func(t *testing.T) {
		ctx := context.Background()
		lp := fx.NewLookup(t)
		var nilCtx context.Context
		var zeroHost netaddr.CanonicalHost
		_, err := lp.LookupSSHFP(nilCtx, fx.KnownHost)
		requireErrIs(t, err, ports.ErrNilContext, "LookupSSHFP(nil ctx)")
		_, err = lp.LookupSSHFP(ctx, zeroHost)
		requireErr(t, err, "LookupSSHFP(zero host)")
		recs, err := lp.LookupSSHFP(ctx, fx.KnownHost)
		requireNoErr(t, err, "LookupSSHFP(known)")
		requireTrue(t, len(recs) >= fx.MinCount, "LookupSSHFP 返回记录数低于夹具预期")
		for _, r := range recs {
			requireTrue(t, r.IsValid(), "返回的每条 SSHFPRecord 均须有效")
		}
	})
}

// RunSSHAgentSuite 验证 SSHAgentPort 的通道连接、公钥列举、签名与不可达失败关闭契约。
func RunSSHAgentSuite(t *testing.T, fx SSHAgentFixture) {
	t.Helper()
	requireTrue(t, fx.NewAgent != nil, "SSHAgentFixture.NewAgent 不能为 nil")
	t.Run("DialListSignAndUnavailable", func(t *testing.T) {
		defer VerifyNoLeaks(t)
		ctx := context.Background()
		ag := fx.NewAgent(t)
		var nilCtx context.Context
		var zeroAgent inventory.AgentSpec
		var zeroFP inventory.KeyFingerprint
		_, err := ag.DialAgent(nilCtx, fx.Spec)
		requireErrIs(t, err, ports.ErrNilContext, "DialAgent(nil ctx)")
		_, err = ag.DialAgent(ctx, algebraic.Some(zeroAgent))
		requireErr(t, err, "DialAgent(Some(zeroSpec))")
		conn, err := ag.DialAgent(ctx, fx.Spec)
		requireNoErr(t, err, "DialAgent")
		requireNoErr(t, conn.Close(), "DialAgent.Close")
		keys, err := ag.ListAgentKeys(ctx, fx.Spec)
		requireNoErr(t, err, "ListAgentKeys")
		requireTrue(t, len(keys) > 0 && keys[0].IsValid(), "ListAgentKeys 至少应返回 1 把有效公钥")
		_, err = ag.SignWithAgent(ctx, fx.Spec, zeroFP, keys[0].Algorithm(), []byte("data"))
		requireErr(t, err, "SignWithAgent(zero fp)")
		sig, err := ag.SignWithAgent(ctx, fx.Spec, keys[0].Fingerprint(), keys[0].Algorithm(), []byte("agent-challenge"))
		requireNoErr(t, err, "SignWithAgent")
		requireTrue(t, sig.IsValid(), "SignWithAgent 必须产出有效 Signature")
		if fx.NewUnavailableAgent != nil {
			unavail := fx.NewUnavailableAgent(t)
			_, err = unavail.DialAgent(ctx, fx.Spec)
			requireErrIs(t, err, ports.ErrSignerUnavailable, "不可用 Agent DialAgent 须返回 ErrSignerUnavailable")
		}
	})
}

// RunVaultControlSuite 验证 VaultControlPort 的 Uninitialized -> Init -> Locked -> Unlock 全状态机契约（0 box.Use）。
func RunVaultControlSuite(t *testing.T, fx VaultControlFixture) {
	t.Helper()
	requireTrue(t, fx.NewUninitialized != nil, "VaultControlFixture.NewUninitialized 不能为 nil")
	t.Run("InitLockUnlockLifecycle", func(t *testing.T) {
		ctx := context.Background()
		vc := fx.NewUninitialized(t)
		var nilCtx context.Context
		var zeroBox secret.SecretBox
		st, err := vc.Status(ctx)
		requireNoErr(t, err, "Status(initial)")
		requireTrue(t, st.IsValid() && st.State() == ports.VaultStateUninitialized && !st.IsUnlocked(), "初始状态须为 Uninitialized")
		requireErrIs(t, vc.Lock(ctx), ports.ErrNotFound, "未初始化 Lock 须返回 ErrNotFound")
		requireErr(t, vc.Init(ctx, nil), "Init(nil box)")
		requireErr(t, vc.Init(ctx, &zeroBox), "Init(zero box)")
		requireNoErr(t, secret.WithBytes([]byte(TestSecretTokenA), func(pass *secret.SecretBox) error {
			requireErrIs(t, vc.Init(nilCtx, pass), ports.ErrNilContext, "Init(nil ctx)")
			requireErrIs(t, vc.Unlock(ctx, pass), ports.ErrNotFound, "未初始化 Unlock 须返回 ErrNotFound")
			requireNoErr(t, vc.Init(ctx, pass), "Init")
			requireErrIs(t, vc.Init(ctx, pass), ports.ErrAlreadyExists, "重复 Init 须返回 ErrAlreadyExists")
			return nil
		}), "Init cycle")
		st, err = vc.Status(ctx)
		requireNoErr(t, err, "Status(after Init)")
		requireTrue(t, st.State() == ports.VaultStateUnlocked && st.IsUnlocked(), "Init 后须处于 Unlocked")
		requireNoErr(t, vc.Lock(ctx), "Lock")
		st, err = vc.Status(ctx)
		requireNoErr(t, err, "Status(after Lock)")
		requireTrue(t, st.State() == ports.VaultStateLocked && !st.IsUnlocked(), "Lock 后须处于 Locked")
		requireNoErr(t, secret.WithBytes([]byte(TestSecretTokenB), func(wrong *secret.SecretBox) error {
			requireErrIs(t, vc.Unlock(ctx, wrong), ports.ErrAuthFailed, "错误主口令 Unlock 须返回 ErrAuthFailed")
			return nil
		}), "Unlock(wrong)")
		requireNoErr(t, secret.WithBytes([]byte(TestSecretTokenA), func(pass *secret.SecretBox) error {
			requireNoErr(t, vc.Unlock(ctx, pass), "Unlock(correct)")
			return nil
		}), "Unlock(correct)")
		st, err = vc.Status(ctx)
		requireNoErr(t, err, "Status(after Unlock)")
		requireTrue(t, st.State() == ports.VaultStateUnlocked && st.IsUnlocked(), "正确解锁后须处于 Unlocked")
	})
}

// RunVaultControlRouterSuite 验证多库 VaultControlRouter 的有序防御性清单、参数守卫与独立路由控制契约。
func RunVaultControlRouterSuite(t *testing.T, fx VaultControlRouterFixture) {
	t.Helper()
	requireTrue(t, fx.NewRouter != nil && len(fx.ExpectedStores) > 0, "VaultControlRouterFixture 缺少必需字段")
	t.Run("RouteAndDefensiveStores", func(t *testing.T) {
		router := fx.NewRouter(t)
		want := slices.Clone(fx.ExpectedStores)
		slices.Sort(want)
		want = slices.Compact(want)
		got := router.ControlledStores()
		requireTrue(t, slices.Equal(got, want), "ControlledStores 须返回按字典序排序去重的存储清单")
		got[0] = "mutated-outside"
		requireTrue(t, slices.Equal(router.ControlledStores(), want), "修改 ControlledStores 返回切片不得污染路由器状态")

		_, err := router.ControlFor("")
		requireErr(t, err, "ControlFor(空存储名) 须失败关闭")
		missing := fx.MissingStore
		if missing == "" {
			missing = "missing-vault-store"
		}
		_, err = router.ControlFor(missing)
		requireErrIs(t, err, ports.ErrNotFound, "ControlFor(未注册存储) 须返回 ErrNotFound")

		ctx := context.Background()
		for _, store := range want {
			ctrl, cErr := router.ControlFor(store)
			requireNoErr(t, cErr, "ControlFor("+store+")")
			requireTrue(t, ctrl != nil, "ControlFor 返回控制器不能为 nil")
			st, sErr := ctrl.Status(ctx)
			requireNoErr(t, sErr, "routed Status("+store+")")
			requireTrue(t, st.IsValid(), "路由控制器 Status 必须有效")
		}
	})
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
				return nil
			}), "correct pass")
			return
		}
		out, err := esc.RunPrivileged(ctx, opener, req, nil, ports.ExecStreams{})
		requireNoErr(t, err, "RunPrivileged(passwordless)")
		requireTrue(t, out != nil && out.IsValid(), "RunPrivileged 须返回有效 ExecutionOutcome")
	})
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
