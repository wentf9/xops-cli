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
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

var _ ports.MuxServeOptionsPort = (*MuxSocket)(nil)

// NativeSessionRequest 描述入站原生 OpenSSH MUX_C_NEW_SESSION 的授权校验与目标身份绑定上下文（ADR-019 D3 / v2.2 S3-Q3）。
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

// NativeStdioFwdRequest 描述入站原生 OpenSSH MUX_C_NEW_STDIO_FWD 的授权校验与目标身份绑定上下文（ADR-019 D3 / v2.2 S3-Q3）。
type NativeStdioFwdRequest struct {
	NodeID        string
	TargetBinding algebraic.Option[plan.TargetPolicyBinding]
	Endpoint      algebraic.Option[netaddr.Endpoint]
	PlanDigest    algebraic.Option[plan.PlanDigest]
	Host          string
	Port          uint16
}

// NativeSessionScopeFunc 定义入站原生 OpenSSH MUX_C_NEW_SESSION 的同步作用域授权回调（ADR-019 v2.2 S3-Q3）：
// 在门控授权后同步调用 run(authCtx) 包裹完整 RecvFDs -> OpenSession -> 会话生命周期并回收真实 ExecutionOutcome。
//
//xops:syncclosure
type NativeSessionScopeFunc func(
	ctx context.Context,
	req NativeSessionRequest,
	run func(authCtx context.Context) (execution.ExecutionOutcome, error),
) error

// NativeStdioFwdScopeFunc 定义入站原生 OpenSSH MUX_C_NEW_STDIO_FWD 的同步作用域授权回调（ADR-019 v2.2 S3-Q3）：
// 在门控授权后同步调用 run(authCtx) 包裹完整 RecvFDs -> DialTCP -> stdio 桥接生命周期。
//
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
	disallowNativeMux  bool
	forwardBindOpts    ports.ForwardBindOptions
}

// ServeWithOptions 实现 ports.MuxServeOptionsPort，在借用 net.Listener（//xops:borrowed）上按单实例
// 不可变 ports.MuxServeOptions 运行 ControlMaster 服务端（ADR-019 v2.2 S3-Q1）：
//   - 叠加引擎级 DisallowForwardAgent 不可削弱上限与单实例 ForwardAgentEnabled/ForwardAgentBound；
//   - 独立绑定单实例 NodeID/Endpoint/PlanDigest、-O conninfo 元数据、DisallowNativeMux 与 ForwardBindOptions。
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

func toControlSocketPath(src pathalg.LocalSourcePath) (osfs.ControlSocketPath, error) {
	if !src.IsValid() {
		return muxstream.ZeroVal[osfs.ControlSocketPath](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "control_socket_path"))
	}
	cp, err := osfs.ControlSocketPathFromSource(src)
	if err != nil {
		return muxstream.ZeroVal[osfs.ControlSocketPath](), domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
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
