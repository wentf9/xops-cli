//go:build unix

package mux_test

import (
	"context"
	"net"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/ports"
)

func mustAdHocMuxTargetBinding(t *testing.T, slotLabel, rawHost string, port uint16) (plan.SealedConnectionPlan, plan.HopSpec, plan.TargetPolicyBinding) {
	t.Helper()
	orig, err := option.ParseOriginalHost(rawHost)
	if err != nil {
		t.Fatalf("ParseOriginalHost: %v", err)
	}
	unset := option.UnsetOptionLayer()
	pol, err := option.ResolveEffectivePolicyWithOriginalHost(option.OriginAdHoc, orig, port, unset, unset, unset, unset)
	if err != nil {
		t.Fatalf("ResolveEffectivePolicyWithOriginalHost: %v", err)
	}
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	hop, err := plan.NewHopSpecFromAuth(0, slotLabel, user, auth, pol)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	cp, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	tb, err := plan.DeriveTargetPolicyBinding(slotLabel, cp)
	if err != nil {
		t.Fatalf("DeriveTargetPolicyBinding: %v", err)
	}
	return cp, hop, tb
}

// TestMuxNativeInbound_PropagatesTargetPolicyBinding 验证方案一原生 Mux 端到端透传：
// ServeWithOptions 携带 AdHoc TargetPolicyBinding 后，入站原生 NEW_SESSION 与 NEW_STDIO_FWD
// 同步作用域回调均收到完全一致的 TargetBinding（含 prod.example.com 策略主体）。
func TestMuxNativeInbound_PropagatesTargetPolicyBinding(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cp, hop, tb := mustAdHocMuxTargetBinding(t, "adhoc-mux-2222", "PROD.EXAMPLE.COM", 2222)
	dig0, _ := cp.HopDigestAt(0)
	up, err := sim.NewSimDialer(nil, nil).DialHop(ctx, hop, dig0, nil)
	if err != nil {
		t.Fatalf("DialHop: %v", err)
	}
	defer func() { _ = up.Close() }()

	dir := shortMuxTempDir(t)
	sock := mustLocalSource(t, filepath.Join(dir, "tb.sock"))
	rec := &nativeScopeRecorder{}
	m := mux.NewMuxSocket(rec.muxConfig())
	opts := mustMuxServeOpts(t, ports.MuxServeOptionsSpec{
		NodeID:        tb.SlotID(),
		TargetBinding: algebraic.Some(tb),
		Endpoint:      hop.Endpoint(),
		PlanDigest:    algebraic.Some(cp.PlanDigest()),
	})

	ready := make(chan struct{})
	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		_ = n.Go(func(c context.Context) error {
			return m.WithListener(c, sock, func(ln net.Listener) error {
				close(ready)
				return m.ServeWithOptions(c, ln, up, nil, opts)
			})
		})
		return n.Go(func(c context.Context) error {
			if wErr := waitSignalOrCancel(c, ready); wErr != nil {
				return wErr
			}
			defer func() { _, _ = m.Control(c, mustControlReq(ports.MuxActionExit, sock)) }()
			if sErr := runNativeScopedSessionOnce(c, sock, "echo tb-ok"); sErr != nil {
				return sErr
			}
			hp, _ := netaddr.ParseHostPort("10.0.0.5:80")
			return runNativeScopedStdioOnce(c, sock, hp)
		})
	})
	if err != nil {
		t.Fatalf("原生 Mux TargetPolicyBinding 端到端透传失败: %v", err)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	sessTB, okS := rec.gotSessReq.TargetBinding.Get()
	stdioTB, okD := rec.gotStdioReq.TargetBinding.Get()
	if !okS || !sessTB.Equal(tb) || !slices.Contains(sessTB.PolicySubjects(), "prod.example.com") {
		t.Fatalf("NativeSessionRequest.TargetBinding 失配: ok=%v got=%+v", okS, sessTB)
	}
	if !okD || !stdioTB.Equal(tb) || !slices.Contains(stdioTB.PolicySubjects(), "prod.example.com") {
		t.Fatalf("NativeStdioFwdRequest.TargetBinding 失配: ok=%v got=%+v", okD, stdioTB)
	}
}
