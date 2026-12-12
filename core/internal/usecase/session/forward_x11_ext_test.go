package session_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/internal/usecase/session/internal/sessrt"
	"github.com/wentf9/xops-cli/core/ports"
)

type x11MuxCompatConn struct {
	*s3RuntimeConn
	x11CompatErr error
	lastSess     *s3RuntimeSession
}

func (c *x11MuxCompatConn) OpenSession(context.Context) (ports.RemoteSession, error) {
	s := &s3RuntimeSession{owner: &s3RuntimeDialer{}, waitCh: make(chan struct{})}
	c.lastSess = s
	return s, nil
}

func (c *x11MuxCompatConn) CheckForwardX11Compat(requested algebraic.Option[ports.X11ForwardSpec]) error {
	if requested.IsNone() {
		return nil
	}
	return c.x11CompatErr
}

type x11RecordingEscalator struct {
	mu      sync.Mutex
	calls   int
	lastX11 algebraic.Option[ports.X11ForwardSpec]
}

func (e *x11RecordingEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	_ ports.PrivilegeRequest,
	//xops:borrowed
	_ *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	sess, err := opener.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = sess.Close() }()
	e.mu.Lock()
	e.calls++
	e.lastX11 = streams.ForwardX11
	e.mu.Unlock()
	return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
}

func (e *x11RecordingEscalator) snapshot() (int, algebraic.Option[ports.X11ForwardSpec]) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.calls, e.lastX11
}

var _ ports.PrivilegeEscalationPort = (*x11RecordingEscalator)(nil)

func mustPlanWithX11Options(t *testing.T, layer option.OptionLayer) (plan.SealedConnectionPlan, option.EffectivePolicy) {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("10.0.2.20:22")
	u, _ := option.ParseUsername("ops")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	eff, err := option.ResolveEffectivePolicy(option.OriginAdHoc, ep, layer, option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())
	if err != nil {
		t.Fatalf("ResolveEffectivePolicy: %v", err)
	}
	hop, err := plan.NewHopSpecFromAuth(0, "x11-node", u, auth, eff)
	if err != nil {
		t.Fatalf("NewHopSpecFromAuth: %v", err)
	}
	pl, err := plan.SealConnectionPlan(hop)
	if err != nil {
		t.Fatalf("SealConnectionPlan: %v", err)
	}
	return pl, eff
}

func newX11TestEnv(vals map[string]string) ports.EnvPort {
	var zeroID ports.LocalIdentityInfo
	return sim.NewSimEnvPort(vals, zeroID)
}

func TestSession_ForwardX11_ExplicitMissingDisplayVsInheritedAndDisallow(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	plX11, _ := mustPlanWithX11Options(t, option.UnsetOptionLayer().WithForwardX11(true))

	diag := &recordingDiagSink{}
	dialer := &s3RuntimeDialer{}
	rigNoDisp := newFullSessionRig(t, fullRigOptions{
		customDialer: dialer,
		customEnv:    newX11TestEnv(map[string]string{"USER": "ops"}),
		diagSink:     diag,
	})
	defer rigNoDisp.close()

	outExp, errExp := rigNoDisp.svc.Exec(ctx, ucsess.ExecRequest{
		Plan:               plX11,
		Command:            mustCommandPlan(t, "xclock"),
		ForwardX11:         algebraic.Some(true),
		ExplicitForwardX11: true,
	})
	if !errors.Is(errExp, ucsess.ErrInvalidRequest) || outExp.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("explicit -X without DISPLAY expected ErrInvalidRequest+NotStarted, got out=%#v err=%v", outExp, errExp)
	}
	if dialer.lastSess != nil || len(rigNoDisp.cluster.Entries()) != 0 {
		t.Fatalf("explicit -X rejection must perform 0 dials/0 audits, audits=%d", len(rigNoDisp.cluster.Entries()))
	}

	if _, err := rigNoDisp.svc.Exec(ctx, ucsess.ExecRequest{
		Plan:               plX11,
		Command:            mustCommandPlan(t, "echo ok"),
		ExplicitForwardX11: false,
	}); err != nil {
		t.Fatalf("inherited ForwardX11 without DISPLAY must succeed with diagnostic, got %v", err)
	}
	if dialer.lastSess == nil || dialer.lastSess.lastStreams.ForwardX11.IsSome() {
		t.Fatalf("inherited ForwardX11 without DISPLAY must not enable X11 stream: %+v", dialer.lastSess)
	}
	if len(diag.recs) == 0 || !strings.Contains(diag.recs[0].Message(), "DISPLAY") {
		t.Fatalf("inherited ForwardX11 missing DISPLAY expected diagnostic, got %+v", diag.recs)
	}

	assertSessionDisallowForwardX11(t, ctx, plX11)
}

func assertSessionDisallowForwardX11(t *testing.T, ctx context.Context, plX11 plan.SealedConnectionPlan) {
	t.Helper()
	diag := &recordingDiagSink{}
	dialer := &s3RuntimeDialer{}
	rigDis := newFullSessionRig(t, fullRigOptions{
		customDialer:       dialer,
		customEnv:          newX11TestEnv(map[string]string{"DISPLAY": ":0"}),
		diagSink:           diag,
		disallowForwardX11: true,
	})
	defer rigDis.close()

	if _, err := rigDis.svc.Exec(ctx, ucsess.ExecRequest{
		Plan:               plX11,
		Command:            mustCommandPlan(t, "xclock"),
		ForwardX11:         algebraic.Some(true),
		ExplicitForwardX11: true,
	}); !errors.Is(err, ucsess.ErrInvalidRequest) || !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("DisallowForwardX11 explicit expected ErrInvalidRequest+ErrUnsupported, got %v", err)
	}
	if dialer.lastSess != nil {
		t.Fatal("DisallowForwardX11 explicit rejection must not dial")
	}

	if _, err := rigDis.svc.Exec(ctx, ucsess.ExecRequest{
		Plan:               plX11,
		Command:            mustCommandPlan(t, "echo ok"),
		ExplicitForwardX11: false,
	}); err != nil {
		t.Fatalf("DisallowForwardX11 inherited clipping must succeed, got %v", err)
	}
	if dialer.lastSess == nil || dialer.lastSess.lastStreams.ForwardX11.IsSome() ||
		len(diag.recs) == 0 || !strings.Contains(diag.recs[0].Message(), "DisallowForwardX11") {
		t.Fatalf("DisallowForwardX11 inherited clipping mismatch: diag=%+v", diag.recs)
	}
}

func TestSession_ForwardX11_TrustedRiskAuditHashAndSubsystemSkip(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	rawDisp := "/private/tmp/launchd-secret-123/org.xquartz:0"
	wantHash := sha256.Sum256([]byte(rawDisp))
	wantDispHash := "sha256:" + hex.EncodeToString(wantHash[:])

	appr := newSessApprover(ports.ApprovalDecisionApproved)
	dialer := &s3RuntimeDialer{}
	rig := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileStrictOperator,
		approvalThreshold: security.RiskDangerous,
		gateApprover:      appr,
		customDialer:      dialer,
		customEnv:         newX11TestEnv(map[string]string{"DISPLAY": rawDisp}),
	})
	defer rig.close()

	plUntrusted, _ := mustPlanWithX11Options(t, option.UnsetOptionLayer().WithForwardX11(true))
	if _, err := rig.svc.Exec(ctx, ucsess.ExecRequest{
		Plan:               plUntrusted,
		Command:            mustCommandPlan(t, "xclock"),
		ForwardX11:         algebraic.Some(true),
		ForwardX11Timeout:  algebraic.Some(algebraic.FromStdDuration(10 * time.Minute)),
		ExplicitForwardX11: true,
	}); err != nil {
		t.Fatalf("untrusted X11 Exec failed: %v", err)
	}
	if appr.PromptCount() != 0 {
		t.Fatalf("untrusted X11 must NOT elevate to RiskDangerous (prompts=%d)", appr.PromptCount())
	}
	gotU, okU := dialer.lastSess.lastStreams.ForwardX11.Get()
	if !okU || gotU.Trusted() || !gotU.Strict() || gotU.Timeout().Std() != 10*time.Minute {
		t.Fatalf("untrusted ExecStreams.ForwardX11 mismatch: ok=%v spec=%+v", okU, gotU)
	}
	entries := rig.cluster.Entries()
	if len(entries) == 0 {
		t.Fatal("expected audit entries for untrusted X11")
	}
	uParams := entries[0].Binding().Parameters()
	if uParams["forward_x11"] != "untrusted" || uParams["forward_x11_timeout"] != (10*time.Minute).String() || uParams["forward_x11_display"] != wantDispHash {
		t.Fatalf("untrusted audit params mismatch: %+v", uParams)
	}

	plTrusted, polTrusted := mustPlanWithX11Options(t, option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true))
	if _, err := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI:        true,
		Plan:               plTrusted,
		Policy:             polTrusted,
		ExplicitCommand:    algebraic.Some(mustCommandPlan(t, "xclock")),
		ExplicitForwardX11: true,
	}); err != nil {
		t.Fatalf("trusted X11 RunExplicitSSHSession failed: %v", err)
	}
	if appr.PromptCount() != 1 || appr.LastRequest().Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("trusted X11 must elevate to RiskDangerous: prompts=%d risk=%v", appr.PromptCount(), appr.LastRequest().Envelope().Risk())
	}
	tParams := appr.LastRequest().Envelope().Binding().Parameters()
	if tParams["forward_x11"] != "trusted" || tParams["forward_x11_timeout"] != "none" || tParams["forward_x11_display"] != wantDispHash {
		t.Fatalf("trusted approval params mismatch: %+v", tParams)
	}
	if strings.Contains(tParams["forward_x11_display"], "launchd-secret") {
		t.Fatalf("raw DISPLAY leaked into approval params: %+v", tParams)
	}

	// Subsystem session MUST skip X11 even when policy has ForwardX11=true and DISPLAY is absent.
	subDialer := &s3RuntimeDialer{subSupport: true}
	rigSub := newFullSessionRig(t, fullRigOptions{
		customDialer: subDialer,
		customEnv:    newX11TestEnv(map[string]string{}),
	})
	defer rigSub.close()
	_, polSub := mustPlanWithX11Options(t, option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true).WithSessionType(option.SessionTypeSubsystem))
	if _, err := rigSub.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI:        true,
		Plan:               plTrusted,
		Policy:             polSub,
		Subsystem:          "sftp",
		ExplicitForwardX11: true,
	}); err != nil {
		t.Fatalf("subsystem session must skip X11 without requiring DISPLAY, got %v", err)
	}
	if subDialer.lastSess.lastStreams.ForwardX11.IsSome() {
		t.Fatalf("subsystem session must not forward X11: %+v", subDialer.lastSess.lastStreams.ForwardX11)
	}
}

func TestSession_ControlMasterForwardX11_HeadlessAndTrustElevation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	cpPath, _ := option.ParseControlPath("/tmp/xops-x11-master-%h.sock")
	cpYes := option.UnsetControlPolicy().WithMaster(option.ControlMasterYes).WithPath(cpPath).WithPersist(option.DisabledControlPersist())

	plTrusted, polTrusted := mustPlanWithX11Options(t, option.UnsetOptionLayer().
		WithControlPolicy(cpYes).WithForwardX11(true).WithForwardX11Trusted(true))
	hopTrusted, _ := plTrusted.Target()

	// BuildMuxServeOptions must succeed WITHOUT $DISPLAY and populate ForwardX11Enabled/Trusted.
	serveRes, err := sessrt.BuildMuxServeOptions(sessrt.MuxServeOptionsInput{
		Plan: plTrusted, TargetHop: hopTrusted, NodeID: "x11-master",
		Policy: algebraic.Some(polTrusted), ExplicitForwardX11: true,
		EffPersist: cpYes.EffectivePersist(), Env: newX11TestEnv(map[string]string{}),
	})
	if err != nil || !serveRes.Options.ForwardX11Enabled() || !serveRes.Options.ForwardX11Trusted() || !serveRes.ForwardX11.ElevateDangerous {
		t.Fatalf("BuildMuxServeOptions(trusted, no DISPLAY) mismatch: res=%+v err=%v", serveRes, err)
	}

	appr := newSessApprover(ports.ApprovalDecisionApproved)
	rig := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileStrictOperator,
		approvalThreshold: security.RiskDangerous,
		gateApprover:      appr,
		customEnv:         newX11TestEnv(map[string]string{}),
	})
	defer rig.close()

	info, err := rig.svc.StartControlMaster(ctx, ucsess.ControlMasterRequest{
		Plan: plTrusted, NodeID: "x11-master", Policy: algebraic.Some(polTrusted), ExplicitForwardX11: true,
	})
	if err != nil {
		t.Fatalf("StartControlMaster(trusted X11, headless no DISPLAY) failed: %v", err)
	}
	if h, ok := info.Handle().Get(); ok {
		_ = rig.svc.StopControlMaster(ctx, h)
	}
	if appr.PromptCount() != 1 || appr.LastRequest().Envelope().Risk() != security.RiskDangerous ||
		appr.LastRequest().Envelope().Binding().Parameters()["forward_x11"] != "trusted" {
		t.Fatalf("trusted StartControlMaster risk/audit mismatch: prompts=%d risk=%v params=%+v",
			appr.PromptCount(), appr.LastRequest().Envelope().Risk(), appr.LastRequest().Envelope().Binding().Parameters())
	}

	rigDis := newFullSessionRig(t, fullRigOptions{disallowForwardX11: true, customEnv: newX11TestEnv(map[string]string{})})
	defer rigDis.close()
	if _, err := rigDis.svc.StartControlMaster(ctx, ucsess.ControlMasterRequest{
		Plan: plTrusted, NodeID: "x11-master", Policy: algebraic.Some(polTrusted), ExplicitForwardX11: true,
	}); !errors.Is(err, ucsess.ErrInvalidRequest) || !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("DisallowForwardX11 explicit StartControlMaster expected ErrUnsupported, got %v", err)
	}
}

func TestSession_MuxForwardX11CompatFallbackAndExplicitReject(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	sockTpl, _ := option.ParseControlPath("/tmp/xops-x11-mux-%h.sock")
	x11Spec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted: true, Strict: true, Display: algebraic.Some(":0"),
	})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec: %v", err)
	}

	cpAuto := option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(sockTpl).WithPersist(option.DisabledControlPersist())
	plAuto, _ := mustPlanWithX11Options(t, option.UnsetOptionLayer().WithControlPolicy(cpAuto).WithForwardX11(true).WithForwardX11Trusted(true))
	hopAuto, _ := plAuto.HopAt(0)
	digAuto, _ := plAuto.HopDigestAt(0)

	// auto + ErrPermissionDenied => fallback to direct (WithoutLeafControlPolicy).
	incompatAuto := &x11MuxCompatConn{s3RuntimeConn: &s3RuntimeConn{dig: digAuto, ep: hopAuto.Endpoint()}, x11CompatErr: ports.ErrPermissionDenied}
	dialerAuto := &bastionTrackingDialer{}
	rigAuto := newFullSessionRig(t, fullRigOptions{
		customDialer: dialerAuto,
		customMux:    &s3MuxSocketStub{dialConn: incompatAuto},
		customEnv:    newX11TestEnv(map[string]string{"DISPLAY": ":0"}),
	})
	defer rigAuto.close()

	if _, err := rigAuto.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: plAuto, Command: mustCommandPlan(t, "xclock"),
		ForwardX11: algebraic.Some(true), ForwardX11Trusted: algebraic.Some(true), ExplicitForwardX11: true,
	}); err != nil {
		t.Fatalf("ControlMaster=auto X11 incompatibility should fall back to direct, got %v", err)
	}
	if !incompatAuto.closed.Load() || len(dialerAuto.dialedHops) != 1 || dialerAuto.dialedHops[0].Transport().ControlPolicy().IsEnabled() {
		t.Fatalf("auto fallback must close mux conn and strip leaf control policy: closed=%v hops=%d", incompatAuto.closed.Load(), len(dialerAuto.dialedHops))
	}

	// ControlMaster=no (explicit -S) + ErrPermissionDenied => fail closed, 0 direct dials.
	cpNo := option.UnsetControlPolicy().WithMaster(option.ControlMasterNo).WithPath(sockTpl).WithPersist(option.DisabledControlPersist())
	plNo, _ := mustPlanWithX11Options(t, option.UnsetOptionLayer().WithControlPolicy(cpNo).WithForwardX11(true).WithForwardX11Trusted(true))
	hopNo, _ := plNo.HopAt(0)
	digNo, _ := plNo.HopDigestAt(0)
	incompatNo := &x11MuxCompatConn{s3RuntimeConn: &s3RuntimeConn{dig: digNo, ep: hopNo.Endpoint()}, x11CompatErr: ports.ErrPermissionDenied}
	dialerNo := &bastionTrackingDialer{}
	rigNo := newFullSessionRig(t, fullRigOptions{
		customDialer: dialerNo,
		customMux:    &s3MuxSocketStub{dialConn: incompatNo},
		customEnv:    newX11TestEnv(map[string]string{"DISPLAY": ":0"}),
	})
	defer rigNo.close()

	if out, err := rigNo.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: plNo, Command: mustCommandPlan(t, "xclock"),
		ForwardX11: algebraic.Some(true), ForwardX11Trusted: algebraic.Some(true), ExplicitForwardX11: true,
	}); !errors.Is(err, ports.ErrPermissionDenied) || out.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("ControlMaster=no incompatible X11 must fail closed: out=%#v err=%v", out, err)
	}
	if !incompatNo.closed.Load() || len(dialerNo.dialedHops) != 0 {
		t.Fatalf("ControlMaster=no fail-closed must close mux conn with 0 direct dials: closed=%v dials=%d", incompatNo.closed.Load(), len(dialerNo.dialedHops))
	}

	// WithMuxConn explicit ForwardX11 mismatch fails closed.
	sockPath, _ := pathalg.ParseLocalSourcePath("/tmp/xops-x11-explicit.sock")
	incompatWith := &x11MuxCompatConn{s3RuntimeConn: &s3RuntimeConn{dig: digNo, ep: hopNo.Endpoint()}, x11CompatErr: ports.ErrUnsupported}
	rigWith := newFullSessionRig(t, fullRigOptions{customMux: &s3MuxSocketStub{dialConn: incompatWith}})
	defer rigWith.close()
	if err := rigWith.svc.WithMuxConn(ctx, ucsess.MuxRequest{
		Plan: plNo, SocketPath: algebraic.Some(sockPath), ForwardX11: algebraic.Some(x11Spec),
	}, func(context.Context, ports.TransportConn) error { return nil }); !errors.Is(err, ports.ErrUnsupported) || !incompatWith.closed.Load() {
		t.Fatalf("WithMuxConn incompatible X11 expected ErrUnsupported + closed, got err=%v closed=%v", err, incompatWith.closed.Load())
	}
}

func TestSession_ExecPrivileged_ForwardX11ValidationBindingAndPropagation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	plX11, _ := mustPlanWithX11Options(t, option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true))
	sudoReq := mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", true)
	x11Spec, err := ports.NewX11ForwardSpec(ports.X11ForwardSpecInput{
		Trusted: true, Strict: true, Display: algebraic.Some(":2.0"),
	})
	if err != nil {
		t.Fatalf("NewX11ForwardSpec: %v", err)
	}

	// Pre-gate rejection under DisallowForwardX11.
	rigDis := newFullSessionRig(t, fullRigOptions{disallowForwardX11: true})
	defer rigDis.close()
	outDis, errDis := rigDis.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: plX11, NodeID: "x11-node", Privilege: sudoReq, ForwardX11: algebraic.Some(x11Spec),
	})
	assertPreGatePrivRejection(t, "ExecPrivileged(DisallowForwardX11)", outDis, errDis, ucsess.ErrInvalidRequest, ports.ErrUnsupported)
	if rigDis.dialer.DialCount() != 0 || len(rigDis.cluster.Entries()) != 0 {
		t.Fatalf("DisallowForwardX11 privileged reject must do 0 dials/0 audits")
	}

	// Invalid zero X11ForwardSpec rejected pre-gate.
	var zeroX11 ports.X11ForwardSpec
	outBad, errBad := rigDis.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: plX11, NodeID: "x11-node", Privilege: sudoReq, ForwardX11: algebraic.Some(zeroX11),
	})
	assertPreGatePrivRejection(t, "ExecPrivileged(zeroX11)", outBad, errBad, ucsess.ErrInvalidRequest)

	// Approved privileged exec propagates ForwardX11 to escalator and binds hashed display in approval.
	esc := &x11RecordingEscalator{}
	appr := newSessApprover(ports.ApprovalDecisionApproved)
	rigOK := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileStrictOperator,
		approvalThreshold: security.RiskDangerous,
		gateApprover:      appr,
		customEscalator:   esc,
	})
	defer rigOK.close()
	var stdout bytes.Buffer
	outOK, errOK := rigOK.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: plX11, NodeID: "x11-node", Privilege: sudoReq,
		ForwardX11: algebraic.Some(x11Spec), Stdout: &stdout, Approver: appr,
	})
	if errOK != nil {
		t.Fatalf("ExecPrivileged with ForwardX11 failed: %v", errOK)
	}
	requireCompletedExitCode(t, outOK, 0)
	calls, gotX11 := esc.snapshot()
	if got, ok := gotX11.Get(); calls != 1 || !ok || !got.Equal(x11Spec) {
		t.Fatalf("Escalator ForwardX11 mismatch: calls=%d spec=%+v", calls, gotX11)
	}
	params := appr.LastRequest().Envelope().Binding().Parameters()
	sum := sha256.Sum256([]byte(":2.0"))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	if params["forward_x11"] != "trusted" || params["forward_x11_timeout"] != "none" || params["forward_x11_display"] != wantHash {
		t.Fatalf("privileged approval params mismatch: %+v", params)
	}

	assertPrivilegedInteractiveAndExplicitCommandX11(t, ctx)
}

type x11StreamSpyEscalator struct {
	*interactiveSpyEscalator
	x11Mu          sync.Mutex
	lastStreamX11  algebraic.Option[ports.X11ForwardSpec]
	lastCommandX11 algebraic.Option[ports.X11ForwardSpec]
}

func (e *x11StreamSpyEscalator) RunPrivileged(
	ctx context.Context,
	opener ports.SessionOpener,
	req ports.PrivilegeRequest,
	//xops:borrowed
	pass *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	e.x11Mu.Lock()
	e.lastCommandX11 = streams.ForwardX11
	e.x11Mu.Unlock()
	return e.interactiveSpyEscalator.RunPrivileged(ctx, opener, req, pass, streams)
}

//xops:syncclosure
func (e *x11StreamSpyEscalator) WithPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	opener ports.SessionOpener,
	req ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	e.x11Mu.Lock()
	e.lastStreamX11 = streams.ForwardX11
	e.x11Mu.Unlock()
	return e.interactiveSpyEscalator.WithPrivilegedStream(ctx, opener, req, password, streams, fn)
}

func assertPrivilegedInteractiveAndExplicitCommandX11(t *testing.T, ctx context.Context) {
	t.Helper()
	pl, pol := mustPlanWithX11Options(t, option.UnsetOptionLayer().WithForwardX11(true).WithForwardX11Trusted(true))
	privPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method: inventory.PrivilegePolicySudo, NonInteractive: true,
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	spyEsc := &x11StreamSpyEscalator{
		interactiveSpyEscalator: &interactiveSpyEscalator{inner: sim.NewSimPrivilegeEscalator(), outPayload: []byte("root-shell\n")},
	}
	appr := newSessApprover(ports.ApprovalDecisionApproved)
	rig := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileStrictOperator,
		approvalThreshold: security.RiskDangerous,
		gateApprover:      appr,
		customEscalator:   spyEsc,
		customEnv:         newX11TestEnv(map[string]string{"DISPLAY": ":9.0"}),
	})
	defer rig.close()

	var cmdOut bytes.Buffer
	outCmd, errCmd := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI:        true,
		Plan:               pl,
		Policy:             pol,
		ExplicitCommand:    algebraic.Some(mustCommandPlan(t, "id")),
		PrivilegePolicy:    algebraic.Some(privPol),
		ExplicitForwardX11: true,
		Stdout:             &cmdOut,
		Approver:           appr,
	})
	if errCmd != nil {
		t.Fatalf("RunExplicitSSHSession(priv cmd + X11) failed: %v", errCmd)
	}
	requireCompletedExitCode(t, outCmd, 0)
	spyEsc.x11Mu.Lock()
	gotCmdX11 := spyEsc.lastCommandX11
	spyEsc.x11Mu.Unlock()
	if spec, ok := gotCmdX11.Get(); !ok || !spec.Trusted() {
		t.Fatalf("RunExplicitSSHSession privileged command missing trusted X11: %+v", gotCmdX11)
	}

	var shellOut bytes.Buffer
	outShell, errShell := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		ExplicitCLI:        true,
		Plan:               pl,
		Policy:             pol,
		PrivilegePolicy:    algebraic.Some(privPol),
		ExplicitForwardX11: true,
		RequestTTY:         ucsess.RequestTTYNo,
		Stdout:             &shellOut,
		Approver:           appr,
	})
	if errShell != nil {
		t.Fatalf("RunExplicitSSHSession(priv interactive + X11) failed: %v", errShell)
	}
	requireCompletedExitCode(t, outShell, 0)
	spyEsc.x11Mu.Lock()
	gotShellX11 := spyEsc.lastStreamX11
	spyEsc.x11Mu.Unlock()
	if spec, ok := gotShellX11.Get(); !ok || !spec.Trusted() {
		t.Fatalf("RunExplicitSSHSession privileged interactive missing trusted X11: %+v", gotShellX11)
	}
	sum := sha256.Sum256([]byte(":9.0"))
	wantHash := "sha256:" + hex.EncodeToString(sum[:])
	if p := appr.LastRequest().Envelope().Binding().Parameters(); p["forward_x11"] != "trusted" || p["forward_x11_display"] != wantHash {
		t.Fatalf("privileged interactive approval params mismatch: %+v", p)
	}
}
