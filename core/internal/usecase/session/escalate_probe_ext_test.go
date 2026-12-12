package session_test

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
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

var (
	_ ports.PrivilegeEscalationPort = (*sim.SimPrivilegeEscalator)(nil)
	_ ports.ShellProbePort          = (*sim.SimShellProbe)(nil)
	_ ports.ForwarderPort           = (*sim.SimForwarder)(nil)
	_ ports.TUNDevicePort           = (*sim.SimTUNDevicePort)(nil)
	_ ports.MuxSocketPort           = (*sim.SimMuxSocket)(nil)
	_ ports.ShellProbePort          = (*corruptShellProbeStub)(nil)
)

type fullSessionRig struct {
	clk         *sim.SimClock
	rng         *sim.SeededRand
	cluster     *sim.SimAuditCluster
	bus         *events.SystemBus
	dialer      *sim.SimDialer
	pool        *pool.Pool
	gate        *gate.Gate
	env         *sim.SimEnvPort
	term        *sim.SimTerminalPort
	escalator   *sim.SimPrivilegeEscalator
	vault       *sim.SimVault
	interaction *sim.SimInteractionPort
	shellProbe  *sim.SimShellProbe
	forwarder   *sim.SimForwarder
	tunDevice   *sim.SimTUNDevicePort
	muxSocket   *sim.SimMuxSocket
	svc         *ucsess.Service
}

type fullRigOptions struct {
	profile              gate.PolicyProfileKind
	approvalThreshold    security.RiskLevel
	protectedPatterns    []string
	blockedPatterns      []string
	interactive          bool
	disableEnv           bool
	customEnv            ports.EnvPort
	customTerminal       ports.TerminalPort
	customProcess        ports.ProcessPort
	customDialer         ports.DialerPort
	customAuditSink      func(ports.AuditSink) ports.AuditSink
	customInteraction    ports.InteractionPort
	gateApprover         ports.ApprovalPort
	customProbe          ports.ShellProbePort
	customForwarder      ports.ForwarderPort
	disableForwarder     bool
	customMux            ports.MuxSocketPort
	customTUN            ports.TUNDevicePort
	disableTUN           bool
	diagSink             ports.DiagnosticSink
	disallowForwardAgent bool
	disallowForwardX11   bool
	customEscalator      ports.PrivilegeEscalationPort
}

func newFullSessionRig(t *testing.T, opt fullRigOptions) *fullSessionRig {
	t.Helper()
	if !opt.profile.IsValid() {
		opt.profile = gate.PolicyProfileDirectOperator
	}
	if !opt.approvalThreshold.IsValid() {
		opt.approvalThreshold = security.RiskDangerous
	}
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(3022)
	cluster := sim.NewSimAuditCluster()
	var sink ports.AuditSink
	baseSink, err := cluster.NewSinkFromEntropy(rng)
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	sink = baseSink
	if opt.customAuditSink != nil {
		sink = opt.customAuditSink(baseSink)
	}
	bus, err := events.NewSystemBus(events.SystemBusConfig{DefaultSubscriberBuffer: 32})
	if err != nil {
		t.Fatalf("NewSystemBus: %v", err)
	}
	simDial := sim.NewSimDialer(clk, rng.Fork())
	var dialerPort ports.DialerPort = simDial
	if opt.customDialer != nil {
		dialerPort = opt.customDialer
	}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialerPort, Clock: clk, Entropy: rng.Fork(), Bus: bus})
	if err != nil {
		bus.Close()
		t.Fatalf("NewPool: %v", err)
	}
	var pol gate.GuardrailPolicy
	if len(opt.blockedPatterns) > 0 {
		pol, err = gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
			ApprovalThreshold: opt.approvalThreshold,
			BlockedPatterns:   opt.blockedPatterns,
		})
	} else {
		pol, err = gate.NewGuardrailPolicyFromPatterns(opt.approvalThreshold, opt.protectedPatterns)
	}
	if err != nil {
		_ = p.Close()
		bus.Close()
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: opt.profile, Policy: pol, AuditSink: sink, Reconciler: cluster,
		Approver: opt.gateApprover,
		Clock:    clk, Entropy: rng.Fork(), SystemBus: bus,
		OnHalt: func(info gate.HaltInfo) { p.GateHalted(info.Cause()) },
	})
	if err != nil {
		_ = p.Close()
		bus.Close()
		t.Fatalf("NewGate: %v", err)
	}
	id, err := ports.NewLocalIdentityInfo(ports.LocalIdentityInfoSpec{LocalHost: "workstation", LocalUser: "alice", LocalUID: "1001", HomeDir: "/home/alice"})
	if err != nil {
		t.Fatalf("NewLocalIdentityInfo: %v", err)
	}
	var zeroProbeRes ports.ShellProbeResult
	rig := &fullSessionRig{
		clk: clk, rng: rng, cluster: cluster, bus: bus, dialer: simDial, pool: p, gate: g,
		env:         sim.NewSimEnvPort(map[string]string{"LANG": "en_US.UTF-8", "TERM": "xterm-256color"}, id),
		term:        sim.NewSimTerminalPort(opt.interactive, 100, 30),
		escalator:   sim.NewSimPrivilegeEscalator(),
		vault:       sim.NewSimVault(rng.Fork()),
		interaction: sim.NewSimInteractionPort(opt.interactive),
		shellProbe:  sim.NewSimShellProbe(zeroProbeRes),
		forwarder:   sim.NewSimForwarder(),
		tunDevice:   sim.NewSimTUNDevicePort(),
		muxSocket:   sim.NewSimMuxSocket(simDial),
	}
	svc, err := ucsess.NewService(buildRigServiceConfig(rig, opt))
	if err != nil {
		_ = p.Close()
		bus.Close()
		t.Fatalf("NewService: %v", err)
	}
	rig.svc = svc
	return rig
}

func buildRigServiceConfig(r *fullSessionRig, opt fullRigOptions) ucsess.ServiceConfig {
	cfg := ucsess.ServiceConfig{
		Gate: r.gate, Pool: r.pool, Clock: r.clk, Env: r.env, Terminal: r.term,
		Escalator: r.escalator, Vault: r.vault, Interaction: r.interaction,
		ShellProbe: r.shellProbe, Forwarder: r.forwarder, TUNDevice: r.tunDevice, MuxSocket: r.muxSocket,
		Process: opt.customProcess, DiagnosticSink: opt.diagSink,
		DisallowForwardAgent: opt.disallowForwardAgent, DisallowForwardX11: opt.disallowForwardX11,
	}
	if opt.customEscalator != nil {
		cfg.Escalator = opt.customEscalator
	}
	if opt.disableEnv {
		cfg.Env = nil
	} else if opt.customEnv != nil {
		cfg.Env = opt.customEnv
	}
	if opt.customTerminal != nil {
		cfg.Terminal = opt.customTerminal
	}
	if opt.customInteraction != nil {
		cfg.Interaction = opt.customInteraction
	}
	if opt.customProbe != nil {
		cfg.ShellProbe = opt.customProbe
	}
	if opt.disableForwarder {
		cfg.Forwarder = nil
	} else if opt.customForwarder != nil {
		cfg.Forwarder = opt.customForwarder
	}
	if opt.disableTUN {
		cfg.TUNDevice = nil
	} else if opt.customTUN != nil {
		cfg.TUNDevice = opt.customTUN
	}
	if opt.customMux != nil {
		cfg.MuxSocket = opt.customMux
	}
	return cfg
}

func (r *fullSessionRig) close() {
	if r == nil {
		return
	}
	_ = r.pool.Close()
	r.bus.Close()
}

func mustPutVaultSecret(t *testing.T, v *sim.SimVault, rawRef string, plain []byte) secret.Ref {
	t.Helper()
	ref, err := secret.ParseRef(rawRef)
	if err != nil {
		t.Fatalf("ParseRef(%q): %v", rawRef, err)
	}
	if err := secret.WithBytes(plain, func(box *secret.SecretBox) error {
		return v.PutAndVerify(context.Background(), ref, box)
	}); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	return ref
}

func mustPrivilegeReq(t *testing.T, method ports.PrivilegeMethod, cmdStr string, targetUser string, nonInteractive bool) ports.PrivilegeRequest {
	t.Helper()
	var tu algebraic.Option[option.Username]
	if targetUser != "" {
		u, err := option.ParseUsername(targetUser)
		if err != nil {
			t.Fatalf("ParseUsername: %v", err)
		}
		tu = algebraic.Some(u)
	}
	req, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{
		Method: method, Command: mustCommandPlan(t, cmdStr), TargetUser: tu, NonInteractive: nonInteractive,
	})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest: %v", err)
	}
	return req
}

func newSessApprover(decision ports.ApprovalDecisionKind) *sim.SimApprovalPort {
	ap := sim.NewSimApprovalPort(true, ports.ApprovalChannelTTY)
	ap.SetDecision(decision)
	ap.SetComment("approved in test")
	return ap
}

func requireSessApprovalUnavailable(t *testing.T, label string, err error) {
	t.Helper()
	if !errors.Is(err, gate.ErrApprovalRequired) || !errors.Is(err, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("%s: 期望 ErrApprovalRequired+ErrApprovalChannelUnavailable，实际=%v", label, err)
	}
}

func TestSessionExecPrivileged_MethodsVaultAndInteractivePassword(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator, interactive: true})
	defer rig.close()
	pl := mustTestPlan(t, "LANG")
	rig.dialer.SetDefaultProfile(sim.HopFaultProfile{SessionOutput: "root-ok\n"})
	rig.escalator.SetRequiredPassword([]byte("s3cr3t-pass"))
	goodRef := mustPutVaultSecret(t, rig.vault, "vault/sudo-web01", []byte("s3cr3t-pass"))
	badRef := mustPutVaultSecret(t, rig.vault, "vault/sudo-wrong", []byte("wrong-pass"))

	t.Run("sudo_with_vault_secret_and_stream_eof", func(t *testing.T) {
		var outBuf bytes.Buffer
		stream := mustTestOperationStream(t, rig.rng)
		out, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
			Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", false),
			PasswordRef: algebraic.Some(goodRef), Stdout: &outBuf, OperationStream: stream,
		})
		if err != nil {
			t.Fatalf("ExecPrivileged(sudo+vault): %v", err)
		}
		assertSucceededOutcome(t, out)
		if outBuf.String() != "root-ok\n" {
			t.Fatalf("提权输出失配: got=%q", outBuf.String())
		}
		assertStreamHasCompletedEvent(t, stream, true)
	})
	t.Run("wrong_missing_and_locked_vault_classified_not_started", func(t *testing.T) {
		assertPrivAuthAndVaultFailures(t, rig, pl, goodRef, badRef)
	})
	t.Run("su_prompt_force_and_doas_non_interactive_skip_vault", func(t *testing.T) {
		assertPrivSuPromptAndDoasNonInteractive(t, rig, pl, goodRef)
	})
	t.Run("privilege_option_conflict_rejections", func(t *testing.T) {
		assertPrivilegeConflictRejections(t, rig, pl, goodRef)
	})
}

func assertPrivAuthAndVaultFailures(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan, goodRef, badRef secret.Ref) {
	t.Helper()
	out, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "", false),
		PasswordRef: algebraic.Some(badRef),
	})
	if !errors.Is(err, ports.ErrAuthFailed) || out.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("错误口令期望 ErrAuthFailed + NotStarted，实际 out=%#v err=%v", out, err)
	}
	missingRef, err := secret.ParseRef("vault/sudo-missing")
	if err != nil {
		t.Fatalf("ParseRef(missing): %v", err)
	}
	if _, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "", false),
		PasswordRef: algebraic.Some(missingRef),
	}); !errors.Is(err, ports.ErrSecretNotFound) {
		t.Fatalf("缺失凭据期望 ErrSecretNotFound，实际=%v", err)
	}
	if err := rig.vault.Lock(context.Background()); err != nil {
		t.Fatalf("vault.Lock: %v", err)
	}
	if _, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "", false),
		PasswordRef: algebraic.Some(goodRef),
	}); !errors.Is(err, ports.ErrVaultLocked) {
		t.Fatalf("锁定凭据库期望 ErrVaultLocked，实际=%v", err)
	}
}

func assertPrivSuPromptAndDoasNonInteractive(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan, goodRef secret.Ref) {
	t.Helper()
	rig.interaction.SetReplies("", []byte("s3cr3t-pass"))
	out, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSu, "whoami", "postgres", false),
		PromptMode: ports.PrivilegePromptForce,
	})
	if err != nil {
		t.Fatalf("ExecPrivileged(su+prompt): %v", err)
	}
	assertSucceededOutcome(t, out)

	rig.escalator.SetRequiredPassword(nil)
	out, err = rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodDoas, "uname", "", true),
		PasswordRef: algebraic.Some(goodRef),
	})
	if err != nil {
		t.Fatalf("ExecPrivileged(doas+noninteractive): %v", err)
	}
	assertSucceededOutcome(t, out)
}

func assertPrivilegeConflictRejections(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan, goodRef secret.Ref) {
	t.Helper()
	if _, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "", false),
		PasswordRef: algebraic.Some(goodRef), PromptMode: ports.PrivilegePromptForce,
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("PasswordRef+PrivilegePromptForce 期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "", true), PromptMode: ports.PrivilegePromptForce,
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("NonInteractive+PrivilegePromptForce 期望 ErrInvalidRequest，实际=%v", err)
	}
	if outDeny, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodDoas, "uname", "", true),
		PasswordRef: algebraic.Some(goodRef), PromptMode: ports.PrivilegePromptDeny,
	}); err != nil {
		t.Fatalf("NonInteractive+PasswordRef+PrivilegePromptDeny 应允许执行，实际=%v", err)
	} else {
		assertSucceededOutcome(t, outDeny)
	}
	if outDenyEmpty, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "", false),
		PromptMode: ports.PrivilegePromptDeny,
	}); err != nil {
		t.Fatalf("空凭据+PrivilegePromptDeny（免密主机）应允许执行，实际=%v", err)
	} else {
		assertSucceededOutcome(t, outDenyEmpty)
	}
	shProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectPOSIX), Interpreter: execution.InterpreterSH, Login: execution.LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile: %v", err)
	}
	scriptPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{Kind: execution.PlanKindScript, Profile: shProf, Command: "echo hi\n"})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	scriptPriv, err := ports.NewPrivilegeRequest(ports.PrivilegeRequestSpec{Method: ports.PrivilegeMethodSudo, Command: scriptPlan})
	if err != nil {
		t.Fatalf("NewPrivilegeRequest(script): %v", err)
	}
	if _, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: scriptPriv, RequestTTY: ucsess.RequestTTYForce,
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("提权脚本+TTYForce 期望 ErrInvalidRequest，实际=%v", err)
	}
}

func TestSessionExecPrivileged_GuardrailApprovalAndCanonicalScopeEscalated(t *testing.T) {
	defer goleak.VerifyNone(t)
	pl := mustTestPlan(t, "")
	privReq := mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "systemctl restart nginx", "root", true)

	t.Run("strict_agent_enforces_dangerous_risk_floor_and_approval", func(t *testing.T) {
		assertStrictAgentPrivRiskFloor(t, pl, privReq)
	})

	directRig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator})
	defer directRig.close()

	t.Run("direct_operator_lexical_scope_drift_and_escalation", func(t *testing.T) {
		assertDirectOperatorPrivLexicalScope(t, directRig, pl, privReq)
	})
	t.Run("outcome_unknown_preserved", func(t *testing.T) {
		unk, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "sudo_lost", "transport dropped")
		directRig.escalator.SetOutcome(unk)
		out, err := directRig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{Plan: pl, Privilege: privReq})
		if err != nil || out.Kind() != execution.OutcomeKindUnknown {
			t.Fatalf("OutcomeUnknown 必须原样保留: out=%#v err=%v", out, err)
		}
	})
}

func assertStrictAgentPrivRiskFloor(t *testing.T, pl plan.SealedConnectionPlan, privReq ports.PrivilegeRequest) {
	t.Helper()
	strictRig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
	})
	defer strictRig.close()

	out, err := strictRig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: privReq, Risk: algebraic.Some(security.RiskSafe),
	})
	if out.Kind() != execution.OutcomeKindNotStarted || strictRig.dialer.DialCount() != 0 {
		t.Fatalf("StrictAgent 未审批禁止拨号: out=%#v dials=%d err=%v", out, strictRig.dialer.DialCount(), err)
	}
	requireSessApprovalUnavailable(t, "StrictAgent ExecPrivileged(RiskSafe)", err)
	apprStrict := newSessApprover(ports.ApprovalDecisionApproved)
	out, err = strictRig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: privReq, Risk: algebraic.Some(security.RiskSafe), Approver: apprStrict,
	})
	if err != nil {
		t.Fatalf("审批后 ExecPrivileged 失败: %v", err)
	}
	if apprStrict.LastRequest().Envelope().Risk() != security.RiskDangerous {
		t.Fatalf("提权风险期望 RiskDangerous，实际=%v", apprStrict.LastRequest().Envelope().Risk())
	}
	assertSucceededOutcome(t, out)
}

func assertDirectOperatorPrivLexicalScope(t *testing.T, directRig *fullSessionRig, pl plan.SealedConnectionPlan, privReq ports.PrivilegeRequest) {
	t.Helper()
	targetHop, _ := pl.Target()
	driftLex, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: security.CapabilityExecute, TargetNode: "other-node", Endpoint: algebraic.Some(targetHop.Endpoint()),
		Verdict: security.VerdictAllow, Risk: security.RiskModerate, Decision: security.NewDecisionAllow("lexical"),
	})
	if err != nil {
		t.Fatalf("NewScopeSnapshot(drift): %v", err)
	}
	if _, err := directRig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: privReq, LexicalScope: algebraic.Some(driftLex),
	}); !errors.Is(err, ucsess.ErrEscalationScopeChanged) || directRig.dialer.DialCount() != 0 {
		t.Fatalf("身份漂移期望 ErrEscalationScopeChanged 且 0 拨号，实际 err=%v dials=%d", err, directRig.dialer.DialCount())
	}

	unprivLex, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: security.CapabilityExecute, TargetNode: targetHop.NodeID(), Endpoint: algebraic.Some(targetHop.Endpoint()),
		Verdict: security.VerdictAllow, Risk: security.RiskModerate, Decision: security.NewDecisionAllow("lexical"),
	})
	if err != nil {
		t.Fatalf("NewScopeSnapshot(unpriv): %v", err)
	}
	_, err = directRig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: privReq, LexicalScope: algebraic.Some(unprivLex),
	})
	requireSessApprovalUnavailable(t, "DirectOperator 作用域升级无通道", err)
	if directRig.dialer.DialCount() != 0 {
		t.Fatalf("作用域升级审批前禁止拨号: dials=%d", directRig.dialer.DialCount())
	}
	out, err := directRig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: privReq, LexicalScope: algebraic.Some(unprivLex), Approver: newSessApprover(ports.ApprovalDecisionApproved),
	})
	if err != nil {
		t.Fatalf("作用域升级审批通过后应成功: %v", err)
	}
	assertSucceededOutcome(t, out)
}

func TestSessionExecPrivileged_LatticeMonotonicityProtectedPathsAndPreStartIsolation(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newFullSessionRig(t, fullRigOptions{
		profile:           gate.PolicyProfileDirectOperator,
		protectedPatterns: []string{"/etc/**", "/root/**"},
	})
	defer rig.close()
	pl := mustTestPlan(t, "")
	targetHop, _ := pl.Target()
	privReq := mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "cat /etc/sudoers", "root", true)

	assertLexicalDenyNeverRelaxed(t, rig, pl, targetHop, privReq)
	assertLexicalCriticalAndProtectedPathCaught(t, rig, pl, targetHop, privReq)
	assertPreStartSecretFailureZeroDialNotStarted(t, pl)
}

func assertLexicalDenyNeverRelaxed(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan, targetHop plan.HopSpec, privReq ports.PrivilegeRequest) {
	t.Helper()
	denyVerdictLex, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: security.CapabilityExecute, TargetNode: targetHop.NodeID(), Endpoint: algebraic.Some(targetHop.Endpoint()),
		Verdict: security.VerdictDeny, Risk: security.RiskDangerous, Decision: security.NewDecisionDeny("lexical deny"),
	})
	if err != nil {
		t.Fatalf("NewScopeSnapshot(verdictDeny): %v", err)
	}
	if _, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: privReq, LexicalScope: algebraic.Some(denyVerdictLex),
	}); !errors.Is(err, ucsess.ErrEscalationScopeChanged) || rig.dialer.DialCount() != 0 {
		t.Fatalf("VerdictDeny 必须被阻断且 0 拨号: err=%v dials=%d", err, rig.dialer.DialCount())
	}
	denyDecLex, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
		Capability: security.CapabilityExecute, TargetNode: targetHop.NodeID(), Endpoint: algebraic.Some(targetHop.Endpoint()),
		Verdict: security.VerdictAllow, Risk: security.RiskDangerous, Decision: security.NewDecisionDeny("policy deny"),
	})
	if err != nil {
		t.Fatalf("NewScopeSnapshot(decDeny): %v", err)
	}
	if _, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: privReq, LexicalScope: algebraic.Some(denyDecLex),
	}); !errors.Is(err, ucsess.ErrEscalationScopeChanged) || rig.dialer.DialCount() != 0 {
		t.Fatalf("DecisionDeny 必须被阻断且 0 拨号: err=%v dials=%d", err, rig.dialer.DialCount())
	}
}

func assertLexicalCriticalAndProtectedPathCaught(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan, targetHop plan.HopSpec, privReq ports.PrivilegeRequest) {
	t.Helper()
	dangDec, _ := security.NewDecisionNeedApproval(security.RiskDangerous, "lexical approval floor")

	t.Run("lexical_need_approval_floor_never_relaxed", func(t *testing.T) {
		floorLex, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
			Capability: security.CapabilityExecute, TargetNode: targetHop.NodeID(), Endpoint: algebraic.Some(targetHop.Endpoint()),
			Verdict: security.VerdictAllow, Risk: security.RiskDangerous, Decision: dangDec,
		})
		if err != nil {
			t.Fatalf("NewScopeSnapshot(floor): %v", err)
		}
		denyAppr := newSessApprover(ports.ApprovalDecisionDenied)
		_, err = rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
			Plan: pl, Privilege: privReq, LexicalScope: algebraic.Some(floorLex), Approver: denyAppr,
		})
		if !errors.Is(err, gate.ErrApprovalRejected) || denyAppr.LastRequest().Envelope().Risk() != security.RiskDangerous || rig.dialer.DialCount() != 0 {
			t.Fatalf("词法 NeedApproval 下限不可放松为 Allow: err=%v risk=%v dials=%d", err, denyAppr.LastRequest().Envelope().Risk(), rig.dialer.DialCount())
		}
	})

	t.Run("protected_path_transition_and_cross_zone_replacement_require_approval", func(t *testing.T) {
		benignPath, _ := security.NewScopedPath("/tmp/benign", false)
		pathLex, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
			Capability: security.CapabilityExecute, TargetNode: targetHop.NodeID(), Endpoint: algebraic.Some(targetHop.Endpoint()),
			Verdict: security.VerdictAllow, Risk: security.RiskDangerous, Decision: dangDec, Paths: []security.ScopedPath{benignPath},
		})
		if err != nil {
			t.Fatalf("NewScopeSnapshot(benignPath): %v", err)
		}
		_, err = rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
			Plan: pl, Privilege: privReq, Paths: []string{"/etc/sudoers"}, LexicalScope: algebraic.Some(pathLex),
		})
		requireSessApprovalUnavailable(t, "/tmp/benign -> /etc/sudoers", err)
		if rig.dialer.DialCount() != 0 {
			t.Fatalf("/tmp/benign -> /etc/sudoers 受保护替换前禁止拨号: dials=%d", rig.dialer.DialCount())
		}
		etcPath, _ := security.NewScopedPath("/etc/a", false, "/etc/**")
		etcLex, err := security.NewScopeSnapshot(security.ScopeSnapshotSpec{
			Capability: security.CapabilityExecute, TargetNode: targetHop.NodeID(), Endpoint: algebraic.Some(targetHop.Endpoint()),
			Verdict: security.VerdictAllow, Risk: security.RiskDangerous, Decision: dangDec, Paths: []security.ScopedPath{etcPath},
		})
		if err != nil {
			t.Fatalf("NewScopeSnapshot(etcPath): %v", err)
		}
		_, err = rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
			Plan: pl, Privilege: privReq, Paths: []string{"/root/b"}, LexicalScope: algebraic.Some(etcLex),
		})
		requireSessApprovalUnavailable(t, "/etc/a -> /root/b", err)
		if rig.dialer.DialCount() != 0 {
			t.Fatalf("/etc/a -> /root/b 跨受保护分区替换前禁止拨号: dials=%d", rig.dialer.DialCount())
		}
	})
}

func assertPreStartSecretFailureZeroDialNotStarted(t *testing.T, pl plan.SealedConnectionPlan) {
	t.Helper()
	rig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator})
	defer rig.close()
	ref := mustPutVaultSecret(t, rig.vault, "vault/sudo-locked", []byte("pw"))
	if err := rig.vault.Lock(context.Background()); err != nil {
		t.Fatalf("vault.Lock: %v", err)
	}
	out, err := rig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
		Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "", false),
		PasswordRef: algebraic.Some(ref),
	})
	if !errors.Is(err, ports.ErrVaultLocked) || out.Kind() != execution.OutcomeKindNotStarted || rig.dialer.DialCount() != 0 {
		t.Fatalf("取密阶段 Vault 锁定必须 0 拨号且返回 NotStarted: out=%#v err=%v dials=%d", out, err, rig.dialer.DialCount())
	}
}

type panicShellProbeStub struct{}

func (panicShellProbeStub) ProbeShell(context.Context, ports.SessionOpener) (ports.ShellProbeResult, error) {
	panic("injected synchronous probe panic")
}

func TestSessionRunAuthorized_PanicEmitsCompletedEventOnStream(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newFullSessionRig(t, fullRigOptions{customProbe: panicShellProbeStub{}})
	defer rig.close()
	stream := mustTestOperationStream(t, rig.rng)
	panicked := false
	func() {
		defer func() {
			if recover() != nil {
				panicked = true
			}
		}()
		_, _ = rig.svc.ProbeShell(context.Background(), ucsess.ProbeShellRequest{
			Plan: mustTestPlan(t, ""), OperationStream: stream,
		})
	}()
	if !panicked {
		t.Fatal("期望 panic 向上传播")
	}
	assertStreamHasCompletedEvent(t, stream, false)
}

type corruptShellProbeStub struct{}

func (c *corruptShellProbeStub) ProbeShell(context.Context, ports.SessionOpener) (ports.ShellProbeResult, error) {
	var zero ports.ShellProbeResult
	return zero, nil
}

func TestSessionProbeShell_TwoStageAndFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator})
	defer rig.close()
	pl := mustTestPlan(t, "")

	t.Run("stage1_posix_probe_with_stream_eof", func(t *testing.T) {
		assertProbeShellStage1(t, rig, pl)
	})
	t.Run("stage2_powershell_probe", func(t *testing.T) {
		assertProbeShellStage2PowerShell(t, rig, pl)
	})
	t.Run("corrupt_zero_probe_result_fails_closed", func(t *testing.T) {
		corruptRig := newFullSessionRig(t, fullRigOptions{customProbe: &corruptShellProbeStub{}})
		defer corruptRig.close()
		if _, err := corruptRig.svc.ProbeShell(context.Background(), ucsess.ProbeShellRequest{Plan: pl}); !errors.Is(err, ucsess.ErrInvalidProbeResult) {
			t.Fatalf("非法探测快照期望 ErrInvalidProbeResult，实际=%v", err)
		}
	})
	t.Run("missing_port_non_positive_timeout_and_gate_deny", func(t *testing.T) {
		assertProbeShellRejections(t, rig, pl)
	})
	t.Run("privileged_dial_failure_classified_as_start_phase_dial", func(t *testing.T) {
		dialFailRig := newFullSessionRig(t, fullRigOptions{profile: gate.PolicyProfileDirectOperator})
		defer dialFailRig.close()
		dialFailRig.dialer.Faults().InjectOnce("dial.hop", errors.New("injected dial failure"))
		out, err := dialFailRig.svc.ExecPrivileged(context.Background(), ucsess.PrivilegeExecRequest{
			Plan: pl, Privilege: mustPrivilegeReq(t, ports.PrivilegeMethodSudo, "id", "root", true),
		})
		ns, ok := out.(*execution.OutcomeNotStarted)
		if err == nil || !ok || ns.Phase() != execution.StartPhaseDial {
			t.Fatalf("提权拨号失败期望 OutcomeNotStarted(StartPhaseDial)，实际 out=%#v err=%v", out, err)
		}
	})
}

func assertProbeShellStage1(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan) {
	t.Helper()
	stream := mustTestOperationStream(t, rig.rng)
	res1, err := rig.svc.ProbeShell(context.Background(), ucsess.ProbeShellRequest{
		Plan: pl, Timeout: algebraic.Some(algebraic.FromStdDuration(5 * time.Second)), OperationStream: stream,
	})
	if err != nil {
		t.Fatalf("ProbeShell(stage1): %v", err)
	}
	if !res1.IsValid() || res1.ProbeStage() != 1 || res1.Dialect() != execution.DialectPOSIX {
		t.Fatalf("阶段 1 探测结果失配: %#v", res1)
	}
	assertStreamHasCompletedEvent(t, stream, true)
}

func assertProbeShellStage2PowerShell(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan) {
	t.Helper()
	stage2, err := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPowerShell, Interpreter: execution.InterpreterPwsh,
		OSFamily: "windows", ProbeStage: 2, RawBanner: "PowerShell 7.4",
	})
	if err != nil {
		t.Fatalf("NewShellProbeResult(stage2): %v", err)
	}
	rig.shellProbe.SetResult(stage2)
	res2, err := rig.svc.ProbeShell(context.Background(), ucsess.ProbeShellRequest{Plan: pl})
	if err != nil || res2.ProbeStage() != 2 || res2.Dialect() != execution.DialectPowerShell || res2.Interpreter() != execution.InterpreterPwsh {
		t.Fatalf("阶段 2 探测失配: res=%#v err=%v", res2, err)
	}
}

func assertProbeShellRejections(t *testing.T, rig *fullSessionRig, pl plan.SealedConnectionPlan) {
	t.Helper()
	baseRig := newTestRig(t, gate.PolicyProfileDirectOperator, false)
	defer baseRig.close()
	if _, err := baseRig.svc.ProbeShell(context.Background(), ucsess.ProbeShellRequest{Plan: pl}); !errors.Is(err, ucsess.ErrPortUnavailable) {
		t.Fatalf("未注入 ShellProbePort 期望 ErrPortUnavailable，实际=%v", err)
	}
	if _, err := rig.svc.ProbeShell(context.Background(), ucsess.ProbeShellRequest{
		Plan: pl, Timeout: algebraic.Some(algebraic.ZeroDuration()),
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("非正超时期望 ErrInvalidRequest，实际=%v", err)
	}
	strictRig := newFullSessionRig(t, fullRigOptions{
		profile: gate.PolicyProfileStrictAgent, approvalThreshold: security.RiskDangerous,
	})
	defer strictRig.close()
	if _, err := strictRig.svc.ProbeShell(context.Background(), ucsess.ProbeShellRequest{
		Plan: pl, Risk: algebraic.Some(security.RiskDangerous),
	}); err == nil || strictRig.dialer.DialCount() != 0 {
		t.Fatalf("门控阻断下严禁拨号: err=%v dials=%d", err, strictRig.dialer.DialCount())
	}
}
