package muxdaemon

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
)

// targetResolver / policyForwardsClient / localCommandClient / explicitSessionClient 为可选窄接口，
// 保持公开 DaemonClient 零破坏以兼容既有单测桩；*engine.Engine 原生实现全部方法。
type (
	targetResolver interface {
		ResolveTarget(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, error)
	}
	targetPolicyResolver interface {
		ResolveTargetPolicy(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, option.EffectivePolicy, error)
	}
	policyForwardsClient interface {
		ActivateSSHPolicyForwards(ctx context.Context, req engine.ActivateSSHForwardsRequest) (engine.SSHForwardsActivationResult, error)
	}
	localCommandClient interface {
		ExecuteLocalCommand(ctx context.Context, req engine.LocalCommandRequest) (engine.ProcessResult, error)
	}
	explicitSessionClient interface {
		RunExplicitSSHSession(ctx context.Context, req engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error)
	}
)

// 编译期契约断言：确保 *engine.Engine 原生实现全部可选扩展契约。
var (
	_ targetResolver        = (*engine.Engine)(nil)
	_ policyForwardsClient  = (*engine.Engine)(nil)
	_ localCommandClient    = (*engine.Engine)(nil)
	_ explicitSessionClient = (*engine.Engine)(nil)
)

// masterLease / forwardLease / daemonBackend 与扩展能力窄接口为包内可测试窄缝，
// 生产路径 100% 直接委托给 *engine.Engine、engine.ControlMasterInfo 与 engine.ForwardInfo。
type (
	masterLease interface {
		SocketPath() string
		ReusedExisting() bool
		MasterPID() uint32
		EffectivePersist() option.ControlPersistSpec
		Done() <-chan struct{}
		Wait(ctx context.Context) error
		Stop(ctx context.Context) error
	}
	forwardLease interface {
		Spec() engine.ForwardSpec
		BoundAddr() string
		Done() <-chan struct{}
		Wait(ctx context.Context) error
		Stop(ctx context.Context) error
	}
	daemonBackend interface {
		StartMaster(ctx context.Context, rc engine.RemoteCall) (masterLease, error)
		StartForward(ctx context.Context, rc engine.RemoteCall, spec engine.ForwardSpec, bindOpts algebraic.Option[engine.ForwardBindOptions]) (forwardLease, error)
	}
	backendPolicyResolver interface {
		ResolveTargetPolicy(ctx context.Context, req engine.ResolveTargetRequest) (engine.ResolvedTarget, option.EffectivePolicy, error)
	}
	backendMasterOptions interface {
		StartMasterWithOptions(ctx context.Context, req engine.ControlMasterRequest) (masterLease, error)
	}
	policyForwardActivation struct {
		started      []forwardLease
		firstFailErr error
	}
	backendPolicyForwards interface {
		ActivatePolicyForwards(ctx context.Context, rc engine.RemoteCall, pol option.EffectivePolicy) (policyForwardActivation, error)
	}
	backendLocalCommand interface {
		ExecuteLocalCommand(ctx context.Context, req engine.LocalCommandRequest) (engine.ProcessResult, error)
	}
	backendExplicitSession interface {
		RunExplicitSSHSession(ctx context.Context, req engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error)
	}
)

type engineBackend struct {
	client DaemonClient
}

func (b engineBackend) ResolveTargetPolicy(ctx context.Context, req engine.ResolveTargetRequest) (res engine.ResolvedTarget, pol option.EffectivePolicy, err error) {
	if tpr, ok := b.client.(targetPolicyResolver); ok {
		return tpr.ResolveTargetPolicy(ctx, req)
	}
	resolver, ok := b.client.(targetResolver)
	if !ok {
		return res, pol, nil
	}
	resolved, err := resolver.ResolveTarget(ctx, req)
	if err != nil {
		return res, pol, err
	}
	return resolved, resolved.Policy(), nil
}

func (b engineBackend) StartMaster(ctx context.Context, rc engine.RemoteCall) (masterLease, error) {
	return b.StartMasterWithOptions(ctx, engine.ControlMasterRequest{RemoteCall: rc})
}

func (b engineBackend) StartMasterWithOptions(ctx context.Context, req engine.ControlMasterRequest) (masterLease, error) {
	info, err := b.client.StartControlMaster(ctx, req)
	if err != nil {
		return nil, err
	}
	return engineMasterLease{client: b.client, info: info}, nil
}

func (b engineBackend) StartForward(
	ctx context.Context,
	rc engine.RemoteCall,
	spec engine.ForwardSpec,
	bindOpts algebraic.Option[engine.ForwardBindOptions],
) (forwardLease, error) {
	info, err := b.client.StartForward(ctx, engine.StartForwardRequest{
		RemoteCall:  rc,
		Spec:        spec,
		BindOptions: bindOpts,
	})
	if err != nil {
		return nil, err
	}
	return engineForwardLease{client: b.client, info: info}, nil
}

func (b engineBackend) ActivatePolicyForwards(ctx context.Context, rc engine.RemoteCall, pol option.EffectivePolicy) (policyForwardActivation, error) {
	pc, ok := b.client.(policyForwardsClient)
	if !ok || !pol.IsValid() {
		return policyForwardActivation{}, nil
	}
	res, err := pc.ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall:  rc,
		ExplicitCLI: true,
		Policy:      algebraic.Some(pol),
	})
	if err != nil {
		return policyForwardActivation{}, err
	}
	started := res.Started()
	out := make([]forwardLease, 0, len(started))
	for _, info := range started {
		out = append(out, engineForwardLease{client: b.client, info: info})
	}
	var firstFail error
	if failed := res.Failed(); len(failed) > 0 {
		firstFail = failed[0].Err()
	}
	return policyForwardActivation{started: out, firstFailErr: firstFail}, nil
}

func (b engineBackend) ExecuteLocalCommand(ctx context.Context, req engine.LocalCommandRequest) (res engine.ProcessResult, err error) {
	lc, ok := b.client.(localCommandClient)
	if !ok {
		if req.OnAuthorized != nil {
			_, err = req.OnAuthorized(ctx)
		}
		return res, err
	}
	return lc.ExecuteLocalCommand(ctx, req)
}

func (b engineBackend) RunExplicitSSHSession(ctx context.Context, req engine.ExplicitSSHSessionRequest) (execution.ExecutionOutcome, error) {
	ec, ok := b.client.(explicitSessionClient)
	if !ok {
		return nil, engine.ErrUnsupported
	}
	return ec.RunExplicitSSHSession(ctx, req)
}

type engineMasterLease struct {
	client DaemonClient
	info   engine.ControlMasterInfo
}

func (l engineMasterLease) SocketPath() string { return l.info.SocketPath().String() }
func (l engineMasterLease) ReusedExisting() bool {
	return l.info.ReusedExisting()
}
func (l engineMasterLease) MasterPID() uint32 { return l.info.MasterPID() }
func (l engineMasterLease) EffectivePersist() option.ControlPersistSpec {
	return l.info.EffectivePersist()
}
func (l engineMasterLease) Done() <-chan struct{}          { return l.info.Done() }
func (l engineMasterLease) Wait(ctx context.Context) error { return l.info.Wait(ctx) }
func (l engineMasterLease) Stop(ctx context.Context) error {
	if l.info.ReusedExisting() {
		return nil
	}
	h, ok := l.info.Handle().Get()
	if !ok || !h.IsValid() {
		return nil
	}
	return l.client.StopControlMaster(ctx, h)
}

type engineForwardLease struct {
	client DaemonClient
	info   engine.ForwardInfo
}

func (l engineForwardLease) Spec() engine.ForwardSpec       { return l.info.Spec() }
func (l engineForwardLease) BoundAddr() string              { return l.info.BoundAddr() }
func (l engineForwardLease) Done() <-chan struct{}          { return l.info.Done() }
func (l engineForwardLease) Wait(ctx context.Context) error { return l.info.Wait(ctx) }
func (l engineForwardLease) Stop(ctx context.Context) error {
	h := l.info.Handle()
	if !h.IsValid() {
		return nil
	}
	return l.client.StopForward(ctx, h)
}
