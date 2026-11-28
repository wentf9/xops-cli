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

	// 1. ResolveTargetPolicy 失败必须在 StartMaster / StartForward 之前立即 fail-closed。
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

	// 2. ClearAllForwardings=yes 清空全部转发后，不得因原 cfg.Forwards 非空而静默吞掉 ErrControlMasterDisabled。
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
	if bNoFallback.startedFwds.Load() != 0 {
		t.Fatalf("ClearAllForwardings=yes 清空后不得启动端口转发: started=%d", bNoFallback.startedFwds.Load())
	}
}
