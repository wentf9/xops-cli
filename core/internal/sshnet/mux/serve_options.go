package mux

import (
	"context"
	"errors"
	"net"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

var _ ports.MuxServeOptionsPort = (*MuxSocket)(nil)

type NativeSessionRequest struct {
	NodeID        string
	TargetBinding algebraic.Option[plan.TargetPolicyBinding]
	Endpoint      algebraic.Option[netaddr.Endpoint]
	PlanDigest    algebraic.Option[plan.PlanDigest]
	Command       string
	Subsystem     bool
	WantTTY       bool
	WantAgent     bool
	Term          string
	Env           map[string]string
}

type NativeStdioFwdRequest struct {
	NodeID        string
	TargetBinding algebraic.Option[plan.TargetPolicyBinding]
	Endpoint      algebraic.Option[netaddr.Endpoint]
	PlanDigest    algebraic.Option[plan.PlanDigest]
	Host          string
	Port          uint16
}

//xops:syncclosure
type NativeSessionScopeFunc func(
	ctx context.Context,
	req NativeSessionRequest,
	run func(authCtx context.Context) (execution.ExecutionOutcome, error),
) error

//xops:syncclosure
type NativeStdioFwdScopeFunc func(
	ctx context.Context,
	req NativeStdioFwdRequest,
	run func(authCtx context.Context) error,
) error

type resolvedServeState struct {
	nodeID             string
	targetBinding      algebraic.Option[plan.TargetPolicyBinding]
	endpoint           netaddr.Endpoint
	planDigest         algebraic.Option[plan.PlanDigest]
	masterMeta         MasterMeta
	forwardAgentPolicy ForwardAgentPolicy
	forwardX11Policy   ForwardX11Policy
	disallowNativeMux  bool
	forwardBindOpts    ports.ForwardBindOptions
}

func (m *MuxSocket) ServeWithOptions(
	ctx context.Context,
	//xops:borrowed
	ln net.Listener,
	upstream ports.TransportConn,
	forwarder ports.ForwarderPort,
	opts ports.MuxServeOptions,
) error {
	if err := m.checkReady(ctx); err != nil {
		return err
	}
	if ln == nil || upstream == nil {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "listener/upstream"))
	}
	if !opts.IsValid() {
		return domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "mux_serve_options"))
	}
	if !upstream.IsAlive() {
		return ports.ErrClosed
	}
	return m.serveResolved(ctx, ln, upstream, forwarder, m.resolveServeState(opts))
}

func (m *MuxSocket) defaultServeState() resolvedServeState {
	return resolvedServeState{
		masterMeta:         m.masterMeta,
		forwardAgentPolicy: m.forwardAgentPolicy,
		forwardX11Policy:   m.forwardX11Policy,
		forwardBindOpts:    ports.DefaultForwardBindOptions(),
	}
}

func (m *MuxSocket) resolveServeState(opts ports.MuxServeOptions) resolvedServeState {
	return resolvedServeState{
		nodeID:        opts.NodeID(),
		targetBinding: opts.TargetBinding(),
		endpoint:      opts.Endpoint(),
		planDigest:    opts.PlanDigest(),
		masterMeta: MasterMeta{
			User:     opts.User(),
			HopCount: opts.HopCount(),
			Persist:  opts.Persist(),
		},
		forwardAgentPolicy: resolveListenerForwardAgentPolicy(m.forwardAgentPolicy, opts),
		forwardX11Policy:   resolveListenerForwardX11Policy(m.forwardX11Policy, opts),
		disallowNativeMux:  opts.DisallowNativeMux(),
		forwardBindOpts:    opts.ForwardBindOptions().OrElse(ports.DefaultForwardBindOptions()),
	}
}

func (st *muxServerState) effectiveEndpoint() netaddr.Endpoint {
	if st.endpoint.IsValid() {
		return st.endpoint
	}
	return st.upstream.Endpoint()
}

func resolveListenerForwardAgentPolicy(engineCeiling ForwardAgentPolicy, opts ports.MuxServeOptions) ForwardAgentPolicy {
	if engineCeiling.DisallowForwardAgent {
		return ForwardAgentPolicy{DisallowForwardAgent: true}
	}
	if !opts.ForwardAgentEnabled() {
		return ForwardAgentPolicy{}
	}
	return ForwardAgentPolicy{
		Enabled:    true,
		BoundAgent: opts.ForwardAgentBound(),
	}
}

func resolveListenerForwardX11Policy(engineCeiling ForwardX11Policy, opts ports.MuxServeOptions) ForwardX11Policy {
	if engineCeiling.DisallowForwardX11 {
		return ForwardX11Policy{DisallowForwardX11: true}
	}
	if !opts.ForwardX11Enabled() {
		return ForwardX11Policy{}
	}
	return ForwardX11Policy{
		Enabled:      true,
		AllowTrusted: opts.ForwardX11Trusted(),
	}
}

func toControlSocketPath(src pathalg.LocalSourcePath) (osfs.ControlSocketPath, error) {
	if !src.IsValid() {
		return algebraic.Zero[osfs.ControlSocketPath](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "control_socket_path"))
	}
	cp, err := osfs.ControlSocketPathFromSource(src)
	if err != nil {
		return algebraic.Zero[osfs.ControlSocketPath](), domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return cp, nil
}

func mapSlotBindError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, osfs.ErrSlotOccupied) {
		return domi18n.WrapSentinel(ports.ErrAlreadyExists, err)
	}
	if errors.Is(err, osfs.ErrNotSocket) || errors.Is(err, osfs.ErrInvalidControlPath) || errors.Is(err, osfs.ErrControlPathTooLong) {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return err
}
