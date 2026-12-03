//go:build unix

package mux

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
)

type nativeServerState struct {
	nextNativeSessID atomic.Uint32
}

func toNativeSessionReq(req nativemux.SessionRequest, tb algebraic.Option[plan.TargetPolicyBinding]) NativeSessionRequest {
	return NativeSessionRequest{
		NodeID:        req.NodeID,
		TargetBinding: tb,
		Endpoint:      req.Endpoint,
		PlanDigest:    req.PlanDigest,
		Command:       req.Command,
		Subsystem:     req.Subsystem,
		WantTTY:       req.WantTTY,
		WantAgent:     req.WantAgent,
		Term:          req.Term,
		Env:           req.Env,
	}
}

func toNativeStdioReq(req nativemux.StdioFwdRequest, tb algebraic.Option[plan.TargetPolicyBinding]) NativeStdioFwdRequest {
	return NativeStdioFwdRequest{
		NodeID:        req.NodeID,
		TargetBinding: tb,
		Endpoint:      req.Endpoint,
		PlanDigest:    req.PlanDigest,
		Host:          req.Host,
		Port:          req.Port,
	}
}

func (ns *nativeServerState) dispatchPacket(ctx context.Context, st *muxServerState, conn net.Conn, msgType uint32, body []byte) (bool, bool, error) {
	var authSessScope nativemux.AuthorizeSessionScope
	var authSessLegacy func(context.Context, nativemux.SessionRequest) error
	if st.owner.withAuthorizedNativeSess != nil {
		authSessScope = func(c context.Context, req nativemux.SessionRequest, run func(authCtx context.Context) (execution.ExecutionOutcome, error)) error {
			return st.owner.withAuthorizedNativeSess(c, toNativeSessionReq(req, st.targetBinding), run)
		}
	} else if st.owner.onAuthorizeNativeSess != nil {
		authSessLegacy = func(c context.Context, req nativemux.SessionRequest) error {
			return st.owner.onAuthorizeNativeSess(c, toNativeSessionReq(req, st.targetBinding))
		}
	}
	var authStdioScope nativemux.AuthorizeStdioScope
	var authStdioLegacy func(context.Context, nativemux.StdioFwdRequest) error
	if st.owner.withAuthorizedNativeStdio != nil {
		authStdioScope = func(c context.Context, req nativemux.StdioFwdRequest, run func(authCtx context.Context) error) error {
			return st.owner.withAuthorizedNativeStdio(c, toNativeStdioReq(req, st.targetBinding), run)
		}
	} else if st.owner.onAuthorizeNativeStdio != nil {
		authStdioLegacy = func(c context.Context, req nativemux.StdioFwdRequest) error {
			return st.owner.onAuthorizeNativeStdio(c, toNativeStdioReq(req, st.targetBinding))
		}
	}
	return nativemux.DispatchPacket(ctx, conn, msgType, body, nativemux.ServerHooks{
		NodeID:             st.nodeID,
		Endpoint:           st.endpoint,
		PlanDigest:         st.planDigest,
		Upstream:           st.upstream,
		HandshakeTimeout:   st.owner.handshakeTimeout,
		AgentEnabled:       st.forwardAgentPolicy.EffectiveEnabled(),
		BoundAgent:         st.forwardAgentPolicy.EffectiveBoundAgent(),
		DisallowNative:     st.disallowNativeMux,
		AllowUnchecked:     st.owner.allowNativeUnchecked,
		AuthorizeSession:   authSessScope,
		AuthorizeStdio:     authStdioScope,
		OnAuthorizeSession: authSessLegacy,
		OnAuthorizeStdio:   authStdioLegacy,
		NextSessionID:      func() uint32 { return ns.nextNativeSessID.Add(1) },
		OnSessionDelta:     func(delta int64) { st.activeSessions.Add(delta) },
		EmitDiag:           st.owner.emitDiag,
	})
}
