//go:build unix

package mux

import (
	"context"
	"net"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/nativemux"
)

type nativeServerState struct {
	nextNativeSessID atomic.Uint32
}

func (ns *nativeServerState) dispatchPacket(ctx context.Context, st *muxServerState, conn net.Conn, msgType uint32, body []byte) (bool, bool, error) {
	var authSess func(context.Context, nativemux.SessionRequest) error
	if st.owner.onAuthorizeNativeSess != nil {
		authSess = func(c context.Context, req nativemux.SessionRequest) error {
			return st.owner.onAuthorizeNativeSess(c, NativeSessionRequest{
				Command: req.Command, Subsystem: req.Subsystem, WantTTY: req.WantTTY,
				WantAgent: req.WantAgent, Term: req.Term, Env: req.Env,
			})
		}
	}
	var authStdio func(context.Context, nativemux.StdioFwdRequest) error
	if st.owner.onAuthorizeNativeStdio != nil {
		authStdio = func(c context.Context, req nativemux.StdioFwdRequest) error {
			return st.owner.onAuthorizeNativeStdio(c, NativeStdioFwdRequest{Host: req.Host, Port: req.Port})
		}
	}
	return nativemux.DispatchPacket(ctx, conn, msgType, body, nativemux.ServerHooks{
		Upstream:           st.upstream,
		HandshakeTimeout:   st.owner.handshakeTimeout,
		AgentEnabled:       st.owner.forwardAgentPolicy.EffectiveEnabled(),
		BoundAgent:         st.owner.forwardAgentPolicy.EffectiveBoundAgent(),
		AllowUnchecked:     st.owner.allowNativeUnchecked,
		OnAuthorizeSession: authSess,
		OnAuthorizeStdio:   authStdio,
		NextSessionID:      func() uint32 { return ns.nextNativeSessID.Add(1) },
		OnSessionDelta:     func(delta int64) { st.activeSessions.Add(delta) },
		EmitDiag:           st.owner.emitDiag,
	})
}
