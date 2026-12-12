package muxdaemon

import (
	"context"
	"errors"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

type policyFakeBackend struct {
	fakeBackend
	mu           sync.Mutex
	resolveFn    func(context.Context, engine.ResolveTargetRequest) (engine.ResolvedTarget, option.EffectivePolicy, error)
	resolveCalls int
	seenFwdSpecs []engine.ForwardSpec
	seenBindOpts []algebraic.Option[engine.ForwardBindOptions]
}

var _ backendPolicyResolver = (*policyFakeBackend)(nil)

func (b *policyFakeBackend) ResolveTargetPolicy(ctx context.Context, req engine.ResolveTargetRequest) (res engine.ResolvedTarget, pol option.EffectivePolicy, err error) {
	b.mu.Lock()
	b.resolveCalls++
	fn := b.resolveFn
	b.mu.Unlock()
	if fn != nil {
		return fn(ctx, req)
	}
	return res, pol, nil
}

func (b *policyFakeBackend) StartForward(
	ctx context.Context,
	rc engine.RemoteCall,
	spec engine.ForwardSpec,
	bindOpts algebraic.Option[engine.ForwardBindOptions],
) (forwardLease, error) {
	b.mu.Lock()
	b.seenFwdSpecs = append(b.seenFwdSpecs, spec)
	b.seenBindOpts = append(b.seenBindOpts, bindOpts)
	b.mu.Unlock()
	return b.fakeBackend.StartForward(ctx, rc, spec, bindOpts)
}

func mustPolicyFromTier2(t *testing.T, tier2 option.OptionLayer) option.EffectivePolicy {
	t.Helper()
	ep, err := netaddr.ParseEndpoint("10.42.0.10:22")
	if err != nil {
		t.Fatalf("ParseEndpoint: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicy(option.OriginManaged, ep, unset, tier2, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	return pol
}

func mustTUNSpec(t *testing.T) engine.ForwardSpec {
	t.Helper()
	tun, err := engine.NewTUNSpec(engine.TUNModePointToPoint, 0, 1)
	if err != nil {
		t.Fatalf("NewTUNSpec: %v", err)
	}
	spec, err := engine.NewForwardTUNSpec(tun)
	if err != nil {
		t.Fatalf("NewForwardTUNSpec: %v", err)
	}
	return spec
}

func TestRunWithBackend_ClearAllForwardingsPreservesTUNAndPropagatesTierBindOptions(t *testing.T) {
	defer goleak.VerifyNone(t)

	mask, err := option.NewStreamLocalBindMask(0o077)
	if err != nil {
		t.Fatalf("NewStreamLocalBindMask: %v", err)
	}
	tier2 := option.UnsetOptionLayer().
		WithClearAllForwardings(true).
		WithGatewayPorts(option.GatewayPortsClientSpecified).
		WithStreamLocalBindUnlink(true).
		WithStreamLocalBindMask(mask)
	pol := mustPolicyFromTier2(t, tier2)

	localSpec := mustLocalFwdSpec(t, "127.0.0.1:8080", "10.0.0.1:80")
	remoteSpec, err := engine.NewForwardSpec(engine.ForwardRemote, "127.0.0.1:9090", "127.0.0.1:90")
	if err != nil {
		t.Fatalf("NewForwardSpec(remote): %v", err)
	}
	dynSpec, err := engine.NewForwardSpec(engine.ForwardDynamic, "127.0.0.1:1080", "")
	if err != nil {
		t.Fatalf("NewForwardSpec(dynamic): %v", err)
	}
	tunSpec := mustTUNSpec(t)

	master := newFakeMaster("/tmp/cm-caf.sock", false, option.IndefiniteControlPersist())
	tunFwd := newFakeForward(tunSpec, "tun0")
	backend := &policyFakeBackend{
		fakeBackend: fakeBackend{master: master, forwards: []*fakeForward{tunFwd}},
		resolveFn: func(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, _ option.EffectivePolicy, _ error) {
			return res, pol, nil
		},
	}

	runCtx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan ReadyInfo, 1)
	var runErr error
	outerErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			runErr = runWithBackend(runCtx, Config{
				TargetSpec: "deploy@policy.internal",
				Forwards:   []engine.ForwardSpec{localSpec, remoteSpec, dynSpec, tunSpec},
				OnReady:    func(info ReadyInfo) { readyCh <- info },
			}, backend)
			return nil
		}); gErr != nil {
			return gErr
		}
		ready := <-readyCh
		cancel()
		if len(ready.Forwards) != 1 || ready.Forwards[0].Spec.Direction() != engine.ForwardTUN {
			return errors.New("expected only TUN forward to survive ClearAllForwardings=yes")
		}
		return nil
	})
	if outerErr != nil || runErr != nil {
		t.Fatalf("ClearAllForwardings 过滤运行失败: outer=%v run=%v", outerErr, runErr)
	}
	if backend.resolveCalls != 1 || len(backend.seenFwdSpecs) != 1 || backend.seenFwdSpecs[0].Direction() != engine.ForwardTUN {
		t.Fatalf("应仅启动 1 条 TUN 转发: resolveCalls=%d seen=%+v", backend.resolveCalls, backend.seenFwdSpecs)
	}
	bo, ok := backend.seenBindOpts[0].Get()
	gotMask, hasMask := bo.StreamLocalBindMask().Get()
	if !ok || bo.GatewayPorts() != option.GatewayPortsClientSpecified ||
		!bo.StreamLocalBindUnlink().OrElse(false) || !hasMask || gotMask.Value() != 0o077 {
		t.Fatalf("四层折叠 BindOptions 未正确透传至 StartForward: ok=%v bo=%+v", ok, bo)
	}
}

func TestRunWithBackend_ResolvePolicyErrorAndClearAllWithoutMasterFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)

	resolveErr := errors.New("resolve target failed")
	spec := mustLocalFwdSpec(t, "127.0.0.1:8081", "10.0.0.2:80")
	bErr := &policyFakeBackend{
		fakeBackend: fakeBackend{master: newFakeMaster("/tmp/cm-err.sock", false, option.IndefiniteControlPersist())},
		resolveFn: func(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, pol option.EffectivePolicy, _ error) {
			return res, pol, resolveErr
		},
	}
	if err := runWithBackend(context.Background(), Config{
		TargetSpec: "deploy@bad.internal",
		Forwards:   []engine.ForwardSpec{spec},
	}, bErr); !errors.Is(err, resolveErr) {
		t.Fatalf("ResolveTargetPolicy 错误应直接透传，实际=%v", err)
	}
	if bErr.masterStartCalls.Load() != 0 || bErr.startedFwds.Load() != 0 {
		t.Fatalf("策略解析失败后禁止启动主控或转发: master=%d fwds=%d", bErr.masterStartCalls.Load(), bErr.startedFwds.Load())
	}

	polClear := mustPolicyFromTier2(t, option.UnsetOptionLayer().WithClearAllForwardings(true))
	bNoFallback := &policyFakeBackend{
		fakeBackend: fakeBackend{masterErr: engine.ErrControlMasterDisabled},
		resolveFn: func(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, _ option.EffectivePolicy, _ error) {
			return res, polClear, nil
		},
	}
	if err := runWithBackend(context.Background(), Config{
		TargetSpec: "deploy@cleared.internal",
		Forwards:   []engine.ForwardSpec{spec},
	}, bNoFallback); !errors.Is(err, engine.ErrControlMasterDisabled) {
		t.Fatalf("全部转发被清空后遇到 ErrControlMasterDisabled 应 fail-closed，实际=%v", err)
	}
	if bNoFallback.masterStartCalls.Load() != 0 || bNoFallback.startedFwds.Load() != 0 {
		t.Fatalf("ClearAllForwardings=yes 清空且策略禁用主控时不得拨号启动主控或转发: master=%d started=%d",
			bNoFallback.masterStartCalls.Load(), bNoFallback.startedFwds.Load())
	}
}

func TestRunWithBackend_ClearAllForwardingsRespectsControlMasterNoAndFailsClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	localSpec := mustLocalFwdSpec(t, "127.0.0.1:8080", "10.0.0.1:80")
	masterNoClearCLI := option.UnsetOptionLayer().
		WithControlPolicy(option.UnsetControlPolicy().WithMaster(option.ControlMasterNo)).
		WithClearAllForwardings(true)
	pathNoneClearCLI := option.UnsetOptionLayer().
		WithControlPolicy(option.UnsetControlPolicy().WithPath(option.DisabledControlPath())).
		WithClearAllForwardings(true)
	polClear := mustPolicyFromTier2(t, option.UnsetOptionLayer().WithClearAllForwardings(true))

	bWithPol := &policyFakeBackend{
		fakeBackend: fakeBackend{master: newFakeMaster("/tmp/cm-must-not-start.sock", false, option.IndefiniteControlPersist())},
		resolveFn: func(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, _ option.EffectivePolicy, _ error) {
			return res, polClear, nil
		},
	}
	assertClearAllMuxDisabledFailClosed(t, "with_policy_resolver", masterNoClearCLI, localSpec, bWithPol, &bWithPol.fakeBackend)

	for name, cliOpts := range map[string]option.OptionLayer{
		"control_master_no": masterNoClearCLI,
		"control_path_none": pathNoneClearCLI,
	} {
		bPlain := &fakeBackend{master: newFakeMaster("/tmp/cm-plain-must-not-start.sock", false, option.IndefiniteControlPersist())}
		assertClearAllMuxDisabledFailClosed(t, name, cliOpts, localSpec, bPlain, bPlain)
	}

	assertClearAllControlMasterNoPreservesTUN(t, masterNoClearCLI, polClear, localSpec)
}

func assertClearAllMuxDisabledFailClosed(
	t *testing.T,
	label string,
	cliOpts option.OptionLayer,
	localSpec engine.ForwardSpec,
	backend daemonBackend,
	counters *fakeBackend,
) {
	t.Helper()
	err := runWithBackend(context.Background(), Config{
		TargetSpec: "deploy@nomux-clear.internal",
		CLIOptions: cliOpts,
		Forwards:   []engine.ForwardSpec{localSpec},
	}, backend)
	if !errors.Is(err, engine.ErrControlMasterDisabled) {
		t.Fatalf("%s: 期望前置 fail-closed ErrControlMasterDisabled，实际=%v", label, err)
	}
	if counters.masterStartCalls.Load() != 0 || counters.startedFwds.Load() != 0 {
		t.Fatalf("%s: 严禁调用 StartMaster 或 StartForward: master=%d fwds=%d",
			label, counters.masterStartCalls.Load(), counters.startedFwds.Load())
	}
}

func assertClearAllControlMasterNoPreservesTUN(
	t *testing.T,
	cliOpts option.OptionLayer,
	polClear option.EffectivePolicy,
	localSpec engine.ForwardSpec,
) {
	t.Helper()
	tunSpec := mustTUNSpec(t)
	tunFwd := newFakeForward(tunSpec, "tun0")
	bTUN := &policyFakeBackend{
		fakeBackend: fakeBackend{
			master:   newFakeMaster("/tmp/cm-tun-must-not-start.sock", false, option.IndefiniteControlPersist()),
			forwards: []*fakeForward{tunFwd},
		},
		resolveFn: func(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, _ option.EffectivePolicy, _ error) {
			return res, polClear, nil
		},
	}
	runCtx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan ReadyInfo, 1)
	var runErr error
	outerErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			runErr = runWithBackend(runCtx, Config{
				TargetSpec: "deploy@tun-only.internal",
				CLIOptions: cliOpts,
				Forwards:   []engine.ForwardSpec{localSpec, tunSpec},
				OnReady:    func(info ReadyInfo) { readyCh <- info },
			}, bTUN)
			return nil
		}); gErr != nil {
			return gErr
		}
		ready := <-readyCh
		cancel()
		if ready.SocketPath != "" || len(ready.Forwards) != 1 || ready.Forwards[0].Spec.Direction() != engine.ForwardTUN {
			return errors.New("expected pure TUN forward without master")
		}
		return nil
	})
	if outerErr != nil || runErr != nil {
		t.Fatalf("ControlMaster=no + ClearAllForwardings=yes + TUN 运行失败: outer=%v run=%v", outerErr, runErr)
	}
	if bTUN.masterStartCalls.Load() != 0 || bTUN.startedFwds.Load() != 1 {
		t.Fatalf("应跳过 StartMaster 且仅启动 TUN: master=%d fwds=%d", bTUN.masterStartCalls.Load(), bTUN.startedFwds.Load())
	}
}

type allFailedPolicyForwardBackend struct {
	fakeBackend
	firstFail error
}

func (b *allFailedPolicyForwardBackend) ActivatePolicyForwards(context.Context, engine.RemoteCall, option.EffectivePolicy) (policyForwardActivation, error) {
	return policyForwardActivation{firstFailErr: b.firstFail}, nil
}

func TestExecuteDaemonStartup_AllPolicyForwardsFailedWithoutMasterReturnsFailure(t *testing.T) {
	defer goleak.VerifyNone(t)

	lfs, err := option.ParseLocalForwardList([]string{"127.0.0.1:18082 127.0.0.1:80"})
	if err != nil {
		t.Fatalf("ParseLocalForwardList: %v", err)
	}
	pol := mustPolicyFromTier2(t, option.UnsetOptionLayer().WithLocalForwards(lfs).WithExitOnForwardFailure(false))
	wantErr := errors.New("port already in use")
	backend := &allFailedPolicyForwardBackend{
		fakeBackend: fakeBackend{masterErr: engine.ErrControlMasterDisabled},
		firstFail:   wantErr,
	}
	var master masterLease
	var forwards []forwardLease
	_, gotErr := executeDaemonStartup(
		context.Background(),
		backend,
		Config{TargetSpec: "bad-fwd"},
		muxStartPlan{allowFwdOnlyFB: true},
		pol,
		&master,
		&forwards,
	)
	if !errors.Is(gotErr, wantErr) {
		t.Fatalf("策略转发全部失败且无主控时期望返回 %v，实际=%v", wantErr, gotErr)
	}
}

type fullParityFakeBackend struct {
	policyFakeBackend
	seenMasterReq    engine.ControlMasterRequest
	policyFwdLeases  []forwardLease
	policyFwdCalls   int
	localCmdCalls    int
	localCmdSawReady bool
}

func (b *fullParityFakeBackend) StartMasterWithOptions(_ context.Context, req engine.ControlMasterRequest) (masterLease, error) {
	b.mu.Lock()
	b.seenMasterReq = req
	b.mu.Unlock()
	b.masterStartCalls.Add(1)
	return b.master, b.masterErr
}

func (b *fullParityFakeBackend) ActivatePolicyForwards(context.Context, engine.RemoteCall, option.EffectivePolicy) (policyForwardActivation, error) {
	b.mu.Lock()
	b.policyFwdCalls++
	out := b.policyFwdLeases
	b.mu.Unlock()
	return policyForwardActivation{started: out}, nil
}

func (b *fullParityFakeBackend) ExecuteLocalCommand(ctx context.Context, req engine.LocalCommandRequest) (res engine.ProcessResult, err error) {
	if req.OnAuthorized != nil {
		if _, err = req.OnAuthorized(ctx); err != nil {
			return res, err
		}
	}
	b.mu.Lock()
	b.localCmdCalls++
	b.localCmdSawReady = b.masterStartCalls.Load() == 1 && b.policyFwdCalls == 1
	b.mu.Unlock()
	return res, nil
}

func TestRunWithBackend_ParityWithDetachedForAgentBindOptsPolicyForwardsAndLocalCommand(t *testing.T) {
	defer goleak.VerifyNone(t)

	lfs, err := option.ParseLocalForwardList([]string{"127.0.0.1:18090 127.0.0.1:80"})
	if err != nil {
		t.Fatalf("ParseLocalForwardList: %v", err)
	}
	lcSpec, err := option.NewLocalSanitizedCmd("/bin/echo connected")
	if err != nil {
		t.Fatalf("NewLocalSanitizedCmd: %v", err)
	}
	tier2 := option.UnsetOptionLayer().
		WithGatewayPorts(option.GatewayPortsYes).
		WithLocalForwards(lfs).
		WithPermitLocalCommand(true).
		WithLocalCommand(lcSpec)
	pol := mustPolicyFromTier2(t, tier2)

	polFwdSpec := mustLocalFwdSpec(t, "127.0.0.1:18090", "127.0.0.1:80")
	master := newFakeMaster("/tmp/cm-parity.sock", false, option.IndefiniteControlPersist())
	backend := &fullParityFakeBackend{
		policyFakeBackend: policyFakeBackend{
			fakeBackend: fakeBackend{master: master},
			resolveFn: func(context.Context, engine.ResolveTargetRequest) (res engine.ResolvedTarget, _ option.EffectivePolicy, _ error) {
				return res, pol, nil
			},
		},
		policyFwdLeases: []forwardLease{newFakeForward(polFwdSpec, "127.0.0.1:18090")},
	}

	runCtx, cancel := context.WithCancel(context.Background())
	readyCh := make(chan ReadyInfo, 1)
	var runErr error
	outerErr := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(context.Context) error {
			runErr = runWithBackend(runCtx, Config{
				TargetSpec:           "deploy@parity.internal",
				ExplicitForwardAgent: true,
				ExplicitForwardX11:   true,
				OnReady:              func(info ReadyInfo) { readyCh <- info },
			}, backend)
			return nil
		}); gErr != nil {
			return gErr
		}
		ready := <-readyCh
		cancel()
		if ready.SocketPath != "/tmp/cm-parity.sock" || len(ready.Forwards) != 1 {
			return errors.New("expected master + 1 policy forward in ReadyInfo")
		}
		return nil
	})
	if outerErr != nil || runErr != nil {
		t.Fatalf("muxdaemon.Run 统一启动失败: outer=%v run=%v", outerErr, runErr)
	}
	bo, hasBO := backend.seenMasterReq.ForwardBindOptions.Get()
	if !backend.seenMasterReq.ExplicitForwardAgent || !backend.seenMasterReq.ExplicitForwardX11 || !hasBO || bo.GatewayPorts() != option.GatewayPortsYes {
		t.Fatalf("ControlMasterRequest 未完整透传 ExplicitForwardAgent/ExplicitForwardX11/ForwardBindOptions: req=%+v", backend.seenMasterReq)
	}
	if backend.policyFwdCalls != 1 || backend.localCmdCalls != 1 || !backend.localCmdSawReady {
		t.Fatalf("策略转发或 LocalCommand 未按预期执行: policyFwd=%d localCmd=%d sawReady=%v",
			backend.policyFwdCalls, backend.localCmdCalls, backend.localCmdSawReady)
	}
}
