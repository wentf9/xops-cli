package session_test

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type matrixMasterKind uint8

const (
	matrixMasterUnboundXOps matrixMasterKind = iota
	matrixMasterBoundA
	matrixMasterBoundB
	matrixMasterNative
)

type matrixMuxPort struct {
	mu           sync.Mutex
	kind         matrixMasterKind
	noMaster     bool
	dialMuxCalls int
	lastConn     *matrixMuxConn
}

func (m *matrixMuxPort) Probe(context.Context, pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.noMaster {
		return ports.NewMuxControlResponse(false, 0, "not running")
	}
	return ports.NewMuxControlResponse(true, 4321, "alive")
}
func (m *matrixMuxPort) Control(context.Context, ports.MuxControlRequest) (ports.MuxControlResponse, error) {
	return ports.NewMuxControlResponse(true, 4321, "ok")
}
func (m *matrixMuxPort) OpenProxy(context.Context, pathalg.LocalSourcePath) (net.Conn, error) {
	return nil, ports.ErrUnsupported
}
func (m *matrixMuxPort) Serve(context.Context, net.Listener, ports.TransportConn, ports.ForwarderPort) error {
	return nil
}
func (m *matrixMuxPort) WithListener(context.Context, pathalg.LocalSourcePath, func(net.Listener) error) error {
	return nil
}
func (m *matrixMuxPort) DialMux(_ context.Context, _ pathalg.LocalSourcePath, dig plan.HopDigest, ep netaddr.Endpoint) (ports.TransportConn, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.dialMuxCalls++
	if m.noMaster {
		return nil, ports.ErrMuxUnavailable
	}
	c := &matrixMuxConn{
		s3RuntimeConn: &s3RuntimeConn{dig: dig, ep: ep},
		kind:          m.kind,
	}
	m.lastConn = c
	return c, nil
}

type matrixMuxConn struct {
	*s3RuntimeConn
	kind     matrixMasterKind
	lastSess *s3RuntimeSession
}

func (c *matrixMuxConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	s := &s3RuntimeSession{owner: &s3RuntimeDialer{}, waitCh: make(chan struct{})}
	c.lastSess = s
	return s, nil
}

func (c *matrixMuxConn) CheckForwardAgentCompat(requested algebraic.Option[inventory.AgentSpec]) error {
	req, hasReq := requested.Get()
	if !hasReq || !req.IsValid() {
		return nil
	}
	isDefault := strings.EqualFold(req.String(), "default") || strings.EqualFold(req.String(), "SSH_AUTH_SOCK")
	switch c.kind {
	case matrixMasterNative:
		if isDefault {
			return nil
		}
		return ports.ErrUnsupported
	case matrixMasterUnboundXOps:
		if isDefault {
			return nil
		}
		return ports.ErrPermissionDenied
	case matrixMasterBoundA:
		if req.String() == "/path/a.sock" {
			return nil
		}
		return ports.ErrPermissionDenied
	case matrixMasterBoundB:
		if req.String() == "/path/b.sock" {
			return nil
		}
		return ports.ErrPermissionDenied
	default:
		return ports.ErrPermissionDenied
	}
}

type bastionTrackingDialer struct {
	mu         sync.Mutex
	dialedHops []plan.HopSpec
	dialedDigs []plan.HopDigest
	lastSess   *s3RuntimeSession
}

func (d *bastionTrackingDialer) DialHop(_ context.Context, hop plan.HopSpec, dig plan.HopDigest, _ ports.TransportConn) (ports.TransportConn, error) {
	d.mu.Lock()
	d.dialedHops = append(d.dialedHops, hop)
	d.dialedDigs = append(d.dialedDigs, dig)
	d.mu.Unlock()
	return &bastionTrackingConn{s3RuntimeConn: &s3RuntimeConn{dig: dig, ep: hop.Endpoint()}, owner: d}, nil
}

type bastionTrackingConn struct {
	*s3RuntimeConn
	owner *bastionTrackingDialer
}

func (c *bastionTrackingConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	s := &s3RuntimeSession{owner: &s3RuntimeDialer{}, waitCh: make(chan struct{})}
	c.owner.mu.Lock()
	c.owner.lastSess = s
	c.owner.mu.Unlock()
	return s, nil
}

func mustTwoHopMuxPlan(t *testing.T, mode option.ControlMasterMode) plan.SealedConnectionPlan {
	t.Helper()
	ep0, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	ep1, _ := netaddr.ParseEndpoint("10.0.0.2:22")
	user, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	cpPath, _ := option.ParseControlPath("/tmp/xops-s3q2-%h.sock")
	cp := option.UnsetControlPolicy().WithMaster(mode).WithPath(cpPath).WithPersist(option.DisabledControlPersist())
	eff0, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep0, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(0): %v", err)
	}
	pj, _ := option.ParseProxyJump("ops@10.0.0.1:22")
	cli1 := option.UnsetOptionLayer().WithForwardAgent(true).WithControlPolicy(cp).WithProxyRoute(pj)
	eff1, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep1, cli1, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy(1): %v", err)
	}
	hop0, err := plan.NewHopSpecFromAuth(0, "bastion", user, auth, eff0)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth(0): %v", err)
	}
	hop1, err := plan.NewHopSpecFromAuth(1, "app", user, auth, eff1)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth(1): %v", err)
	}
	pl, err := plan.SealConnectionPlan(hop0, hop1)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return pl
}

func TestSession_CustomPathForwardAgent5x4Matrix(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	faA, _ := option.ParseForwardAgent("/path/a.sock")
	faB, _ := option.ParseForwardAgent("/path/b.sock")

	for _, tc := range []struct {
		name    string
		kind    matrixMasterKind
		wantOK  bool
		wantErr error
	}{
		{"no_vs_unbound", matrixMasterUnboundXOps, false, ports.ErrPermissionDenied},
		{"no_vs_boundA", matrixMasterBoundA, true, nil},
		{"no_vs_boundB", matrixMasterBoundB, false, ports.ErrPermissionDenied},
		{"no_vs_native", matrixMasterNative, false, ports.ErrUnsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			runS3Q2MatrixControlMasterNo(t, ctx, tc.name, tc.kind, tc.wantOK, tc.wantErr, faA)
		})
	}

	for _, mode := range []option.ControlMasterMode{option.ControlMasterAuto, option.ControlMasterAutoAsk} {
		for _, tc := range []struct {
			name      string
			kind      matrixMasterKind
			expectMux bool
		}{
			{"vs_unbound", matrixMasterUnboundXOps, false},
			{"vs_boundA", matrixMasterBoundA, true},
			{"vs_boundB", matrixMasterBoundB, false},
			{"vs_native", matrixMasterNative, false},
		} {
			t.Run(mode.String()+"_"+tc.name, func(t *testing.T) {
				runS3Q2MatrixControlMasterAuto(t, ctx, mode, tc.name, tc.kind, tc.expectMux, faA, faB)
			})
		}
	}
}

func runS3Q2MatrixControlMasterNo(
	t *testing.T,
	ctx context.Context,
	name string,
	kind matrixMasterKind,
	wantOK bool,
	wantErr error,
	faA option.ForwardAgentSpec,
) {
	t.Helper()
	muxPort := &matrixMuxPort{kind: kind}
	dialer := &bastionTrackingDialer{}
	rig := newFullSessionRig(t, fullRigOptions{customDialer: dialer, customMux: muxPort})
	defer rig.close()
	pl := mustTwoHopMuxPlan(t, option.ControlMasterNo)
	_, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: mustCommandPlan(t, "id"), ForwardAgent: algebraic.Some(faA),
	})
	if !wantOK {
		if !errors.Is(err, wantErr) || len(dialer.dialedHops) != 0 {
			t.Fatalf("%s 期望 %v 且 0 直连回退，实际 err=%v dials=%d", name, wantErr, err, len(dialer.dialedHops))
		}
		return
	}
	if err != nil || len(dialer.dialedHops) != 0 || muxPort.lastConn == nil || !muxPort.lastConn.closed.Load() {
		t.Fatalf("%s 期望直走 muxConn 且退出关闭（0 池拨号），实际 err=%v dials=%d", name, err, len(dialer.dialedHops))
	}
	gotFA, ok := muxPort.lastConn.lastSess.lastStreams.ForwardAgent.Get()
	if !ok || gotFA.String() != "/path/a.sock" {
		t.Fatalf("%s ForwardAgent 透传失配: got=(%v,%v)", name, gotFA, ok)
	}
}

func runS3Q2MatrixControlMasterAuto(
	t *testing.T,
	ctx context.Context,
	mode option.ControlMasterMode,
	name string,
	kind matrixMasterKind,
	expectMux bool,
	faA, faB option.ForwardAgentSpec,
) {
	t.Helper()
	muxPort := &matrixMuxPort{kind: kind}
	dialer := &bastionTrackingDialer{}
	inter := sim.NewSimInteractionPort(true)
	rig := newFullSessionRig(t, fullRigOptions{
		customDialer: dialer, customMux: muxPort, customInteraction: inter,
	})
	defer rig.close()
	pl := mustTwoHopMuxPlan(t, mode)
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: mustCommandPlan(t, "id"), ForwardAgent: algebraic.Some(faA),
	}); err != nil {
		t.Fatalf("%s/%s 期望成功，实际=%v", mode, name, err)
	}
	if expectMux {
		if len(dialer.dialedHops) != 0 {
			t.Fatalf("%s/%s 兼容命中期望 0 池拨号，实际=%d", mode, name, len(dialer.dialedHops))
		}
		return
	}
	if len(dialer.dialedHops) != 2 || dialer.dialedHops[1].Transport().ControlPolicy().IsEnabled() {
		t.Fatalf("%s/%s 不兼容回退期望经 WithoutLeafControlPolicy 直连 2 跳且末跳禁用 ControlPolicy，实际=%+v", mode, name, dialer.dialedHops)
	}
	if kind != matrixMasterUnboundXOps {
		return
	}
	dialsBefore := len(dialer.dialedHops)
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: mustCommandPlan(t, "id"), ForwardAgent: algebraic.Some(faB),
	}); err != nil {
		t.Fatalf("二次 /path/b.sock 回退失败: %v", err)
	}
	if len(dialer.dialedHops) != dialsBefore {
		t.Fatalf("二次自定义路径直连回退应 100%% 复用连接池（0 新增拨号），before=%d after=%d", dialsBefore, len(dialer.dialedHops))
	}
}

func TestSession_BraceEnvExpansionAndInheritedForwardAgentRiskDangerous(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	var zeroID ports.LocalIdentityInfo
	envPort := sim.NewSimEnvPort(map[string]string{
		"USER":            "ops",
		"XDG_RUNTIME_DIR": "/run/user/1000",
	}, zeroID)

	d := &s3RuntimeDialer{}
	rig := newFullSessionRig(t, fullRigOptions{customDialer: d, customEnv: envPort})
	defer rig.close()
	pl := mustTestPlan(t, "")
	faBrace, err := option.ParseForwardAgent("${XDG_RUNTIME_DIR}/agent.sock")
	if err != nil {
		t.Fatalf("ParseForwardAgent(${ENV}): %v", err)
	}
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: mustCommandPlan(t, "id"), ForwardAgent: algebraic.Some(faBrace),
	}); err != nil {
		t.Fatalf("Exec(${ENV} ForwardAgent): %v", err)
	}
	if got, ok := d.lastSess.lastStreams.ForwardAgent.Get(); !ok || got.String() != "/run/user/1000/agent.sock" {
		t.Fatalf("${ENV} ForwardAgent 展开失配: got=(%v,%v)", got, ok)
	}

	iaBrace, err := option.ParseIdentityAgent("${XDG_RUNTIME_DIR}/id-agent.sock")
	if err != nil {
		t.Fatalf("ParseIdentityAgent(${ENV}): %v", err)
	}
	faYes := option.DefaultForwardAgent()
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: mustCommandPlan(t, "id"),
		ForwardAgent: algebraic.Some(faYes), IdentityAgent: algebraic.Some(iaBrace),
	}); err != nil {
		t.Fatalf("Exec(ForwardAgent=yes + ${ENV} IdentityAgent): %v", err)
	}
	if got, ok := d.lastSess.lastStreams.ForwardAgent.Get(); !ok || got.String() != "/run/user/1000/id-agent.sock" {
		t.Fatalf("${ENV} IdentityAgent 继承展开失配: got=(%v,%v)", got, ok)
	}

	faMissing, _ := option.ParseForwardAgent("${NO_SUCH_VAR}/a.sock")
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: mustCommandPlan(t, "id"), ForwardAgent: algebraic.Some(faMissing),
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("缺失 ${ENV} 期望 ErrInvalidRequest，实际=%v", err)
	}

	rigStrict := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileStrictOperator,
		approvalThreshold: security.RiskDangerous,
		customDialer:      &s3RuntimeDialer{},
	})
	defer rigStrict.close()

	_, noApprErr := rigStrict.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: mustCommandPlan(t, "id"),
		ForwardAgent: algebraic.Some(faYes), ExplicitForwardAgent: false, Risk: algebraic.Some(security.RiskSafe),
	})
	requireSessApprovalUnavailable(t, "Exec(nil Approver)", noApprErr)

	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)
	assertPromptDangerous := func(label string, err error) {
		t.Helper()
		pr := assertSessPromptRequest(t, err, denyAppr, label)
		if pr.Envelope().Risk() != security.RiskDangerous {
			t.Fatalf("%s 继承 ForwardAgent 期望触发 RiskDangerous 审批，实际 risk=%v", label, pr.Envelope().Risk())
		}
	}
	_, execErr := rigStrict.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: pl, Command: mustCommandPlan(t, "id"),
		ForwardAgent: algebraic.Some(faYes), ExplicitForwardAgent: false, Risk: algebraic.Some(security.RiskSafe),
		Approver: denyAppr,
	})
	assertPromptDangerous("Exec", execErr)

	_, intErr := rigStrict.svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan: pl, ForwardAgent: algebraic.Some(faYes), ExplicitForwardAgent: false, Risk: algebraic.Some(security.RiskSafe),
		Approver: denyAppr,
	})
	assertPromptDangerous("Interactive", intErr)

	_, subErr := rigStrict.svc.RunSubsystem(ctx, ucsess.SubsystemRequest{
		Plan: pl, Subsystem: "sftp",
		ForwardAgent: algebraic.Some(faYes), ExplicitForwardAgent: false, Risk: algebraic.Some(security.RiskSafe),
		Approver: denyAppr,
	})
	assertPromptDangerous("RunSubsystem", subErr)
}
