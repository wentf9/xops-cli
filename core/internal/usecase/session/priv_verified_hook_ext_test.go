package session_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type recordedPrivHookCall struct {
	nodeID  string
	method  ports.PrivilegeMethod
	matched bool
}

type recordingPrivHook struct {
	mu      sync.Mutex
	want    string
	retErr  error
	records []recordedPrivHookCall
}

func (h *recordingPrivHook) OnVerifiedPrivilegeSecret(
	_ context.Context,
	nodeID string,
	method ports.PrivilegeMethod,
	_ algebraic.Option[option.Username],
	//xops:borrowed
	secretBox *secret.SecretBox,
) error {
	var matched bool
	if secretBox != nil && secretBox.IsValid() {
		_ = secret.WithBytes([]byte(h.want), func(wantBox *secret.SecretBox) error {
			matched = secretBox.Equal(wantBox)
			return nil
		})
	}
	h.mu.Lock()
	h.records = append(h.records, recordedPrivHookCall{nodeID: nodeID, method: method, matched: matched})
	retErr := h.retErr
	h.mu.Unlock()
	return retErr
}

func (h *recordingPrivHook) snapshot() []recordedPrivHookCall {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]recordedPrivHookCall, len(h.records))
	copy(out, h.records)
	return out
}

type stubPrivStreamEscalator struct {
	wantPass      string
	noPasswd      bool
	exitCode      int32
	enterCallback bool
	runErr        error
	wipedOnBody   bool
}

func (s *stubPrivStreamEscalator) RunPrivileged(
	_ context.Context,
	//xops:borrowed
	_ ports.SessionOpener,
	_ ports.PrivilegeRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
) (execution.ExecutionOutcome, error) {
	if s.noPasswd {
		if streams.OnPrivilegeReady != nil {
			streams.OnPrivilegeReady(false)
		}
		if password != nil {
			s.wipedOnBody = !password.IsValid() && password.IsWiped()
		}
		out, err := execution.NewOutcomeCompleted(execution.NewExitCode(s.exitCode), false)
		return out, err
	}
	if password == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	var ok bool
	if err := secret.WithBytes([]byte(s.wantPass), func(wantBox *secret.SecretBox) error {
		ok = password.Equal(wantBox)
		return nil
	}); err != nil || !ok {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	if s.runErr != nil {
		return nil, s.runErr
	}
	if streams.OnPrivilegeReady != nil {
		streams.OnPrivilegeReady(true)
	}
	s.wipedOnBody = !password.IsValid() && password.IsWiped()
	out, err := execution.NewOutcomeCompleted(execution.NewExitCode(s.exitCode), false)
	return out, err
}

func (s *stubPrivStreamEscalator) WithPrivilegedStream(
	ctx context.Context,
	//xops:borrowed
	_ ports.SessionOpener,
	_ ports.PrivilegeStreamRequest,
	//xops:borrowed
	password *secret.SecretBox,
	streams ports.ExecStreams,
	fn func(ctx context.Context, stream ports.PrivilegedStreamHandle) error,
) (execution.ExecutionOutcome, error) {
	if s.noPasswd {
		if streams.OnPrivilegeReady != nil {
			streams.OnPrivilegeReady(false)
		}
		if password != nil {
			s.wipedOnBody = !password.IsValid() && password.IsWiped()
		}
		if err := fn(ctx, &stubPrivStreamHandle{exitCode: s.exitCode}); err != nil {
			return nil, err
		}
		out, err := execution.NewOutcomeCompleted(execution.NewExitCode(s.exitCode), false)
		return out, err
	}
	if password == nil {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivPasswordRequired)
	}
	var ok bool
	if err := secret.WithBytes([]byte(s.wantPass), func(wantBox *secret.SecretBox) error {
		ok = password.Equal(wantBox)
		return nil
	}); err != nil || !ok {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	if !s.enterCallback {
		return nil, domi18n.EF(ports.ErrAuthFailed, domi18n.KeyPrivAuthRejected)
	}
	if streams.OnPrivilegeReady != nil {
		streams.OnPrivilegeReady(true)
	}
	s.wipedOnBody = !password.IsValid() && password.IsWiped()
	if err := fn(ctx, &stubPrivStreamHandle{exitCode: s.exitCode}); err != nil {
		return nil, err
	}
	out, err := execution.NewOutcomeCompleted(execution.NewExitCode(s.exitCode), false)
	return out, err
}

func (s *stubPrivStreamEscalator) OpenPrivilegedStream(
	context.Context,
	ports.SessionOpener,
	ports.PrivilegeStreamRequest,
	*secret.SecretBox,
	ports.ExecStreams,
) (ports.OwnedPrivilegedStream, error) {
	return nil, ports.ErrUnsupported
}

type stubPrivStreamHandle struct{ exitCode int32 }

func (h *stubPrivStreamHandle) Stdin() io.WriteCloser { return nopWriteCloser{} }
func (h *stubPrivStreamHandle) Stdout() io.Reader     { return strings.NewReader("") }
func (h *stubPrivStreamHandle) Stderr() io.Reader     { return strings.NewReader("") }
func (h *stubPrivStreamHandle) ResizePTY(context.Context, ports.TerminalSize) error {
	return nil
}
func (h *stubPrivStreamHandle) Signal(context.Context, string) error { return nil }
func (h *stubPrivStreamHandle) Wait(context.Context) (execution.ExecutionOutcome, error) {
	return execution.NewOutcomeCompleted(execution.NewExitCode(h.exitCode), false)
}

type nopWriteCloser struct{}

func (nopWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (nopWriteCloser) Close() error                { return nil }

func newPrivHookSessionService(
	t *testing.T,
	esc ports.PrivilegeEscalationPort,
	ui ports.InteractionPort,
	hook ucsess.VerifiedPrivilegeHook,
) (*ucsess.Service, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(9901)
	cluster := sim.NewSimAuditCluster()
	sink, err := cluster.NewSinkFromEntropy(rng)
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 16})
	if err != nil {
		t.Fatalf("NewSystemBus: %v", err)
	}
	dialer := sim.NewSimDialer(clk, rng.Fork())
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork(), Bus: bus})
	if err != nil {
		bus.Close()
		t.Fatalf("NewPool: %v", err)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	if err != nil {
		_ = p.Close()
		bus.Close()
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, AuditSink: sink, Clock: clk, Entropy: rng.Fork(), SystemBus: bus,
	})
	if err != nil {
		_ = p.Close()
		bus.Close()
		t.Fatalf("NewGate: %v", err)
	}
	svc, err := ucsess.NewService(ucsess.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, Escalator: esc, Interaction: ui,
		VerifiedPrivilegeHook: hook,
	})
	if err != nil {
		_ = p.Close()
		bus.Close()
		t.Fatalf("NewService: %v", err)
	}
	return svc, func() { _ = p.Close(); bus.Close(); _ = sink.Close() }
}

func TestSession_VerifiedPrivilegeHook_ExecAndInteractive(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	connPlan := mustPlanWithAuth(t, agentAuth, false)

	escNonZero := &stubPrivStreamEscalator{wantPass: "sudo-ok-pw", exitCode: 7}
	ui := sim.NewSimInteractionPort(true)
	ui.SetReplies("", []byte("sudo-ok-pw"))
	hook := &recordingPrivHook{want: "sudo-ok-pw", retErr: errors.New("non-fatal hook error")}
	svc, cleanup := newPrivHookSessionService(t, escNonZero, ui, hook)
	defer cleanup()

	out, err := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan:      connPlan,
		NodeID:    "web-priv",
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "false", "root", false),
	})
	if err != nil {
		t.Fatalf("ExecPrivileged(exit 7): %v", err)
	}
	comp, ok := out.(*execution.OutcomeCompleted)
	if !ok || comp.Succeeded() {
		t.Fatalf("期望非零退出码 OutcomeCompleted，实际=%#v", out)
	}
	recs := hook.snapshot()
	if len(recs) != 1 || recs[0].nodeID != "web-priv" || recs[0].method != ports.PrivilegeMethodSudo || !recs[0].matched || !escNonZero.wipedOnBody {
		t.Fatalf("READY 后非零退出码必须立即零化明文盒并触发 VerifiedPrivilegeHook: wiped=%v got=%+v", escNonZero.wipedOnBody, recs)
	}

	ui.SetReplies("", []byte("wrong-pw"))
	if _, err := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan:      connPlan,
		NodeID:    "web-priv",
		Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
	}); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("口令错误期望 ErrAuthFailed，实际=%v", err)
	}
	if len(hook.snapshot()) != 1 {
		t.Fatalf("启动前口令被拒不应再次触发 VerifiedPrivilegeHook: got=%+v", hook.snapshot())
	}

	assertInteractivePrivHookBehavior(t, ctx, connPlan)

	assertNoPasswdWipesAndSkipsHook(t, ctx, connPlan)

	assertInteractiveNoneRejectsOrphanModifiers(t, ctx, connPlan)
}

func assertNoPasswdWipesAndSkipsHook(t *testing.T, ctx context.Context, connPlan plan.SealedConnectionPlan) {
	t.Helper()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	escNoPass := &stubPrivStreamEscalator{noPasswd: true, exitCode: 0, enterCallback: true}
	ui := sim.NewSimInteractionPort(true)
	hook := &recordingPrivHook{want: "unverified-input"}
	svc, cleanup := newPrivHookSessionService(t, escNoPass, ui, hook)
	defer cleanup()

	ui.SetReplies("", []byte("unverified-input"))
	outExec, err := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan:       connPlan,
		NodeID:     "web-priv",
		Privilege:  mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
		PromptMode: ports.PrivilegePromptForce,
	})
	if err != nil || outExec == nil || !outExec.IsValid() {
		t.Fatalf("ExecPrivileged(NOPASSWD) 失败: out=%#v err=%v", outExec, err)
	}
	if !escNoPass.wipedOnBody || len(hook.snapshot()) != 0 {
		t.Fatalf("ExecPrivileged(NOPASSWD) 须在 READY 瞬间零化明文盒且 0 触发 hook: wiped=%v hooks=%+v",
			escNoPass.wipedOnBody, hook.snapshot())
	}

	escNoPass.wipedOnBody = false
	ui.SetReplies("", []byte("unverified-input"))
	var stdout bytes.Buffer
	outShell, err := svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:            connPlan,
		NodeID:          "web-priv",
		PrivilegePolicy: algebraic.Some(sudoPol),
		PromptMode:      ports.PrivilegePromptForce,
		Stdout:          &stdout,
		RequestTTY:      ucsess.RequestTTYNo,
	})
	if err != nil || outShell == nil || !outShell.IsValid() {
		t.Fatalf("Interactive(NOPASSWD) 失败: out=%#v err=%v", outShell, err)
	}
	if !escNoPass.wipedOnBody || len(hook.snapshot()) != 0 {
		t.Fatalf("Interactive(NOPASSWD) 须在 READY 瞬间零化明文盒且 0 触发 hook: wiped=%v hooks=%+v",
			escNoPass.wipedOnBody, hook.snapshot())
	}
}

func assertInteractiveNoneRejectsOrphanModifiers(t *testing.T, ctx context.Context, connPlan plan.SealedConnectionPlan) {
	t.Helper()
	nonePol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	userOps, _ := option.ParseUsername("ops")
	svc, cleanup := newPrivHookSessionService(t, sim.NewSimPrivilegeEscalator(), sim.NewSimInteractionPort(true), nil)
	defer cleanup()

	if _, err := svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:                connPlan,
		NodeID:              "web-priv",
		PrivilegePolicy:     algebraic.Some(nonePol),
		PrivilegeTargetUser: algebraic.Some(userOps),
		RequestTTY:          ucsess.RequestTTYNo,
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("PrivilegePolicyNone + TargetUser 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:             connPlan,
		NodeID:           "web-priv",
		PrivilegePolicy:  algebraic.Some(nonePol),
		PrivilegeTimeout: algebraic.Some(algebraic.FromStdDuration(5 * time.Second)),
		RequestTTY:       ucsess.RequestTTYNo,
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("PrivilegePolicyNone + Timeout 期望 ErrInvalidRequest，实际=%v", err)
	}
}

func assertInteractivePrivHookBehavior(t *testing.T, ctx context.Context, connPlan plan.SealedConnectionPlan) {
	t.Helper()
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	escStream := &stubPrivStreamEscalator{wantPass: "shell-sudo-pw", exitCode: 2, enterCallback: true}
	ui := sim.NewSimInteractionPort(true)
	ui.SetReplies("", []byte("shell-sudo-pw"))
	hook := &recordingPrivHook{want: "shell-sudo-pw"}
	svc, cleanup := newPrivHookSessionService(t, escStream, ui, hook)
	defer cleanup()

	var stdout bytes.Buffer
	out, err := svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:            connPlan,
		NodeID:          "web-priv",
		PrivilegePolicy: algebraic.Some(sudoPol),
		Stdout:          &stdout,
		RequestTTY:      ucsess.RequestTTYNo,
	})
	if err != nil {
		t.Fatalf("Interactive(priv exit 2): %v", err)
	}
	if _, ok := out.(*execution.OutcomeCompleted); !ok {
		t.Fatalf("期望 OutcomeCompleted，实际=%#v", out)
	}
	recs := hook.snapshot()
	if len(recs) != 1 || recs[0].nodeID != "web-priv" || recs[0].method != ports.PrivilegeMethodSudo || !recs[0].matched || !escStream.wipedOnBody {
		t.Fatalf("Interactive 提权观测 READY 后必须立即零化明文盒并触发 hook: wiped=%v got=%+v", escStream.wipedOnBody, recs)
	}

	escStream.enterCallback = false
	ui.SetReplies("", []byte("shell-sudo-pw"))
	if _, err := svc.Interactive(ctx, ucsess.InteractiveRequest{
		Plan:            connPlan,
		NodeID:          "web-priv",
		PrivilegePolicy: algebraic.Some(sudoPol),
		Stdout:          &stdout,
		RequestTTY:      ucsess.RequestTTYNo,
	}); !errors.Is(err, ports.ErrAuthFailed) {
		t.Fatalf("未进入 READY 回调期望 ErrAuthFailed，实际=%v", err)
	}
	if len(hook.snapshot()) != 1 {
		t.Fatalf("未观测 READY 帧绝不触发 hook: got=%+v", hook.snapshot())
	}
}
