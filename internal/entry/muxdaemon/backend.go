package muxdaemon

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/sshlaunch"
)

type (
	targetResolver        = sshlaunch.TargetResolver
	policyForwardsClient  = sshlaunch.PolicyForwardsClient
	localCommandClient    = sshlaunch.LocalCommandClient
	explicitSessionClient = sshlaunch.ExplicitSessionClient
)

var (
	_ targetResolver        = (*engine.SessionFacade)(nil)
	_ policyForwardsClient  = (*engine.SessionFacade)(nil)
	_ localCommandClient    = (*engine.SessionFacade)(nil)
	_ explicitSessionClient = (*engine.SessionFacade)(nil)
)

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
	return sshlaunch.ResolveTargetPolicy(ctx, b.client, req.Target, req.CLIOptions)
}

func (b engineBackend) StartMaster(ctx context.Context, rc engine.RemoteCall) (masterLease, error) {
	return b.StartMasterWithOptions(ctx, engine.ControlMasterRequest{RemoteCall: rc})
}

func (b engineBackend) StartMasterWithOptions(ctx context.Context, req engine.ControlMasterRequest) (masterLease, error) {
	info, err := sshlaunch.StartControlMaster(ctx, b.client, req)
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
	res, err := sshlaunch.ActivatePolicyForwards(ctx, pc, rc, pol)
	if err != nil {
		return policyForwardActivation{}, err
	}
	out := make([]forwardLease, 0, len(res.Started))
	for _, info := range res.Started {
		out = append(out, engineForwardLease{client: b.client, info: info})
	}
	return policyForwardActivation{started: out, firstFailErr: res.FirstFailErr}, nil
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
