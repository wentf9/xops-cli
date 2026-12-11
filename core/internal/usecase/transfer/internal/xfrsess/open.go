package xfrsess

import (
	"context"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/privpass"
	"github.com/wentf9/xops-cli/core/internal/usecase/transfer/internal/xfrcore"
	"github.com/wentf9/xops-cli/core/ports"
)

//xops:opaque
//xops:failclosed
type SessionLease struct {
	handle plan.ManagedHandle[plan.KindSession]
	obs    Observer
	valid  bool
}

func NewSessionLease(handle plan.ManagedHandle[plan.KindSession], obs Observer) SessionLease {
	if !handle.IsValid() || !obs.IsValid() {
		return SessionLease{}
	}
	return SessionLease{handle: handle, obs: obs, valid: true}
}

func (l SessionLease) IsValid() bool { return l.valid && l.handle.IsValid() && l.obs.IsValid() }

func (l SessionLease) IsZero() bool { return !l.IsValid() }

func (l SessionLease) Handle() plan.ManagedHandle[plan.KindSession] {
	if !l.IsValid() {
		return algebraic.Zero[plan.ManagedHandle[plan.KindSession]]()
	}
	return l.handle
}

func (l SessionLease) Observer() Observer {
	if !l.IsValid() {
		return Observer{}
	}
	return l.obs
}

func (l SessionLease) Disconnected() <-chan struct{} {
	if !l.IsValid() {
		return closedSignalChan()
	}
	return l.obs.Disconnected()
}

func (l SessionLease) DisconnectErr() error {
	if !l.IsValid() {
		return ports.ErrClosed
	}
	return l.obs.DisconnectErr()
}

type OpenParams struct {
	Plan              plan.SealedConnectionPlan
	TargetHop         plan.HopSpec
	NodeID            string
	Privilege         xfrcore.ResolvedTransferPrivilege
	KeepAliveInterval time.Duration
	KeepAliveCountMax uint32
	OnVerifiedSecret  privpass.VerifiedSecretCallback
}

func ResolveKeepAlive(hop plan.HopSpec, overrideInterval time.Duration, overrideCountMax uint32) (time.Duration, uint32, error) {
	if overrideInterval < 0 {
		return 0, 0, domi18n.EF(xfrcore.ErrInvalidRequest, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "KeepAliveInterval"))
	}
	hopInterval := hop.Transport().ServerAliveInterval().Std()
	hopCountMax := hop.Transport().ServerAliveCountMax()
	if overrideInterval > 0 {
		return overrideInterval, pickCountMax(overrideCountMax, hopCountMax), nil
	}
	if hopInterval > 0 {
		if overrideCountMax > 0 {
			return hopInterval, overrideCountMax, nil
		}
		return 0, 0, nil
	}
	return DefaultKeepAliveInterval, pickCountMax(overrideCountMax, hopCountMax), nil
}

func pickCountMax(override, hopCfg uint32) uint32 {
	if override > 0 {
		return override
	}
	if hopCfg > 0 {
		return hopCfg
	}
	return DefaultKeepAliveCountMax
}

func Open(
	ctx context.Context,
	p *pool.Pool,
	pp xfrcore.PrivilegePorts,
	clock ports.Clock,
	binding security.OperationBinding,
	params OpenParams,
) (SessionLease, error) {
	if !params.Privilege.Active {
		lease, _, err := openWithPassword(ctx, p, pp, clock, binding, params, nil, privpass.AttemptInput{})
		return lease, err
	}
	method := params.Privilege.StreamReq.Method()
	spec := privpass.Spec{
		Sources: privpass.CredentialSources{
			RequestRef: params.Privilege.PasswordRef,
			PromptMode: params.Privilege.PromptMode,
			TargetHop:  params.TargetHop,
		},
		NonInteractive:     params.Privilege.NonInteractive,
		AllowLoginFallback: privpass.MethodAllowsLoginFallback(method),
		MethodLabel:        params.Privilege.MethodLabel,
		NodeID:             params.NodeID,
		Vault:              pp.Vault,
		Interaction:        pp.Interaction,
		OnVerifiedSecret:   params.OnVerifiedSecret,
	}
	execRes := privpass.Execute[SessionLease](ctx, spec, func(passBox *secret.SecretBox, in privpass.AttemptInput) privpass.AttemptResult[SessionLease] {
		var effBox *secret.SecretBox
		if privpass.ShouldUseBoxForMethod(method, in.LoginFallbackOnly) {
			effBox = passBox
		}
		lease, streamReq, err := openWithPassword(ctx, p, pp, clock, binding, params, effBox, in)
		effMethod := method
		if streamReq.IsValid() && streamReq.Method().IsValid() {
			effMethod = streamReq.Method()
		}
		return privpass.AttemptResult[SessionLease]{
			Value:        lease,
			ProbedMethod: effMethod,
			Unretryable:  lease.IsValid(),
			Err:          err,
		}
	})
	return execRes.Value, execRes.Err
}

func openWithPassword(
	ctx context.Context,
	p *pool.Pool,
	pp xfrcore.PrivilegePorts,
	clock ports.Clock,
	binding security.OperationBinding,
	params OpenParams,
	//xops:borrowed
	passBox *secret.SecretBox,
	in privpass.AttemptInput,
) (SessionLease, ports.PrivilegeStreamRequest, error) {
	var (
		handle    plan.ManagedHandle[plan.KindSession]
		obs       Observer
		actualReq ports.PrivilegeStreamRequest
	)
	err := p.WithLease(ctx, params.Plan, func(leaseCtx context.Context, lease *pool.Lease) error {
		var regErr error
		handle, regErr = pool.RegisterLeaseHandleWith[plan.KindSession](p, lease, binding, func(revokeCtx context.Context, pinnedConn ports.TransportConn) (*SessionResource, error) {
			rfs, materializedReq, openErr := openInitialRemoteFS(leaseCtx, pp, pinnedConn, params.Privilege, passBox, in)
			actualReq = materializedReq
			if openErr != nil {
				return nil, openErr
			}
			hopDigest := pinnedConn.HopDigest()
			res, newErr := New(Config{
				PlanDigest:            params.Plan.PlanDigest(),
				PinnedConn:            pinnedConn,
				RevokeCtx:             revokeCtx,
				Clock:                 clock,
				RFS:                   rfs,
				Privilege:             params.Privilege,
				MaterializedStreamReq: materializedReq,
				PrivRemoteFS:          pp.PrivRemoteFS,
				KeepAliveInterval:     params.KeepAliveInterval,
				KeepAliveCountMax:     params.KeepAliveCountMax,
				OnDisconnect: func() {
					_ = p.RetireHop(hopDigest)
				},
			})
			if newErr != nil {
				_ = rfs.Close()
				return nil, newErr
			}
			obs = res.Observer()
			return res, nil
		})
		return regErr
	})
	if err != nil {
		return SessionLease{}, actualReq, err
	}
	return NewSessionLease(handle, obs), actualReq, nil
}

func openInitialRemoteFS(
	ctx context.Context,
	pp xfrcore.PrivilegePorts,
	pinnedConn ports.TransportConn,
	priv xfrcore.ResolvedTransferPrivilege,
	//xops:borrowed
	passBox *secret.SecretBox,
	in privpass.AttemptInput,
) (ports.RemoteFSPort, ports.PrivilegeStreamRequest, error) {
	if !priv.Active {
		rfs, err := pinnedConn.OpenRemoteFS(ctx)
		return rfs, algebraic.Zero[ports.PrivilegeStreamRequest](), err
	}
	streamReq, err := xfrcore.MaterializeTransferStreamReq(ctx, pp.ShellProbe, pinnedConn, priv)
	if err != nil {
		return nil, algebraic.Zero[ports.PrivilegeStreamRequest](), err
	}
	if streamReq.NonInteractive() {
		passBox = nil
	}
	rfs, err := xfrcore.OpenPrivilegedRemoteFSWithReady(ctx, pp.PrivRemoteFS, pinnedConn, streamReq, passBox, privpass.BindOnReady(in, streamReq.Method()))
	return rfs, streamReq, err
}
