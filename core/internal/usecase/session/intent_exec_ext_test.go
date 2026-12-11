package session_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sim"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func newIntentSessionRig(t *testing.T, shellProbe ports.ShellProbePort, defaultExec algebraic.Option[execution.LaunchProfile]) (*ucsess.Service, *capturingDialer, *spyEscalator, func()) {
	t.Helper()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(20261204)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	pol, _ := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{ApprovalThreshold: security.RiskDangerous})
	g, err := gate.NewGate(gate.GateConfig{
		Profile: gate.PolicyProfileDirectOperator, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	dialer := &capturingDialer{}
	p, err := pool.NewPool(context.Background(), pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	esc := &spyEscalator{inner: sim.NewSimPrivilegeEscalator()}
	svc, err := ucsess.NewService(ucsess.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, DefaultExecution: defaultExec,
		ShellProbe: shellProbe, Escalator: esc,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return svc, dialer, esc, func() {
		_ = p.Close()
		_ = auditSink.Close()
	}
}

func TestSession_CommandIntentDeferredBinding(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	connPlan := mustTestPlan(t, "")
	wdPOSIX, _ := pathalg.ParseAbsRemotePath("/srv/app")
	wdWin, _ := pathalg.ParseRemotePath("C:/Users/ops")

	posixIntent, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "pwd",
		WorkDir: algebraic.Some(wdPOSIX), Env: map[string]string{"APP_ENV": "prod"},
	})
	if err != nil {
		t.Fatalf("NewCommandIntent(posix): %v", err)
	}
	winIntent, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand, Command: "cd",
		WorkDir: algebraic.Some(wdWin), Env: map[string]string{"APP_ENV": "win"},
	})
	if err != nil {
		t.Fatalf("NewCommandIntent(win): %v", err)
	}

	assertSessionIntentWithoutProbe(t, ctx, connPlan, posixIntent, winIntent)
	assertSessionIntentWithProbe(t, ctx, connPlan, posixIntent, winIntent)
}

func assertSessionIntentWithoutProbe(t *testing.T, ctx context.Context, connPlan plan.SealedConnectionPlan, posixIntent, winIntent execution.CommandIntent) {
	t.Helper()
	posixProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: execution.InterpreterServer,
		Login:       execution.LoginModeInherit,
	})
	cmdProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(execution.DialectCmd), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit})
	rawProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{Dialect: algebraic.Some(execution.DialectRaw), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit})

	svc, dialer, esc, closeFn := newIntentSessionRig(t, nil, algebraic.None[execution.LaunchProfile]())
	defer closeFn()

	if _, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: connPlan, CommandIntent: algebraic.Some(posixIntent), NodeExecution: algebraic.Some(posixProf),
		Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("Exec(CommandIntent+POSIX) 失败: %v", err)
	}
	if rendered, _ := dialer.lastCmd.RenderCommand(); !strings.Contains(rendered, "cd -- '/srv/app'") || !strings.Contains(rendered, "export APP_ENV='prod'") {
		t.Fatalf("POSIX 渲染未携带 WorkDir/Env: %q", rendered)
	}

	if _, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: connPlan, CommandIntent: algebraic.Some(winIntent), NodeExecution: algebraic.Some(cmdProf),
		Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("Exec(CommandIntent+Cmd) 失败: %v", err)
	}
	if rendered, _ := dialer.lastCmd.RenderCommand(); !strings.Contains(rendered, "(cd /d C:/Users/ops || exit 1)") || !strings.Contains(rendered, `(set "APP_ENV=win" || exit 1)`) {
		t.Fatalf("Cmd 渲染未携带 WorkDir/Env: %q", rendered)
	}

	assertSessionIntentErrorsWithoutProbe(t, ctx, svc, connPlan, posixIntent, rawProf)

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	if _, err := svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, Policy: algebraic.Some(sudoPol), CommandIntent: algebraic.Some(posixIntent),
		NodeExecution: algebraic.Some(posixProf), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("ExecPrivileged(CommandIntent+POSIX) 失败: %v", err)
	}
	if lastReq, cnt := esc.snapshot(); cnt != 1 || lastReq.Command().Profile().Dialect() != execution.DialectPOSIX {
		t.Fatalf("提权端口未收到已绑定 POSIX 命令: cnt=%d dialect=%v", cnt, lastReq.Command().Profile().Dialect())
	}
}

func assertSessionIntentErrorsWithoutProbe(
	t *testing.T,
	ctx context.Context,
	svc *ucsess.Service,
	connPlan plan.SealedConnectionPlan,
	posixIntent execution.CommandIntent,
	rawProf execution.LaunchProfile,
) {
	t.Helper()
	if _, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: connPlan, CommandIntent: algebraic.Some(posixIntent), NodeExecution: algebraic.Some(rawProf),
	}); !errors.Is(err, execution.ErrUnsupportedExecutionCombination) || !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("Raw+WorkDir 期望 ErrInvalidRequest+ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	if _, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: connPlan, CommandIntent: algebraic.Some(posixIntent),
	}); !errors.Is(err, execution.ErrUnsupportedExecutionCombination) {
		t.Fatalf("无 ShellProbe 且方言未知携带 WorkDir 期望 ErrUnsupportedExecutionCombination，实际=%v", err)
	}
	plainCmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: execution.DefaultServerLaunchProfile(), Command: "id",
	})
	if _, err := svc.Exec(ctx, ucsess.ExecRequest{
		Plan: connPlan, Command: plainCmd, CommandIntent: algebraic.Some(posixIntent),
	}); !errors.Is(err, ucsess.ErrInvalidRequest) {
		t.Fatalf("Command 与 CommandIntent 同时传入期望 ErrInvalidRequest，实际=%v", err)
	}
}

func assertSessionIntentWithProbe(t *testing.T, ctx context.Context, connPlan plan.SealedConnectionPlan, posixIntent, winIntent execution.CommandIntent) {
	t.Helper()
	posixProbeRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectPOSIX, Interpreter: execution.InterpreterSH, OSFamily: "linux", ProbeStage: 1,
	})
	svcProbe, dialerProbe, escProbe, closeProbe := newIntentSessionRig(t, sim.NewSimShellProbe(posixProbeRes), algebraic.None[execution.LaunchProfile]())
	defer closeProbe()

	if _, err := svcProbe.Exec(ctx, ucsess.ExecRequest{
		Plan: connPlan, CommandIntent: algebraic.Some(posixIntent), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("Exec(ShellProbe 自动探测绑定) 失败: %v", err)
	}
	if rendered, _ := dialerProbe.lastCmd.RenderCommand(); !strings.Contains(rendered, "cd -- '/srv/app'") || !strings.Contains(rendered, "export APP_ENV='prod'") {
		t.Fatalf("探测绑定后 POSIX 渲染失配: %q", rendered)
	}

	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	if _, err := svcProbe.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, Policy: algebraic.Some(sudoPol), CommandIntent: algebraic.Some(posixIntent),
		Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); err != nil {
		t.Fatalf("ExecPrivileged(ShellProbe 自动探测绑定) 失败: %v", err)
	}
	if lastReq, cnt := escProbe.snapshot(); cnt != 1 || lastReq.Command().Profile().Dialect() != execution.DialectPOSIX {
		t.Fatalf("提权探测绑定后未传 POSIX 命令: cnt=%d dialect=%v", cnt, lastReq.Command().Profile().Dialect())
	}

	cmdProbeRes, _ := ports.NewShellProbeResult(ports.ShellProbeResultSpec{
		Dialect: execution.DialectCmd, Interpreter: execution.InterpreterCmd, OSFamily: "windows", ProbeStage: 2,
	})
	svcWinProbe, _, _, closeWinProbe := newIntentSessionRig(t, sim.NewSimShellProbe(cmdProbeRes), algebraic.None[execution.LaunchProfile]())
	defer closeWinProbe()
	if _, err := svcWinProbe.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, Policy: algebraic.Some(sudoPol), CommandIntent: algebraic.Some(winIntent),
		Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{},
	}); !errors.Is(err, ports.ErrUnsupported) {
		t.Fatalf("提权探测到 Windows Cmd 期望 ports.ErrUnsupported，实际=%v", err)
	}
}

type workDirRFSWrapper struct {
	ports.RemoteFSPort
	homeDir      pathalg.RemotePath
	onAfterClose func()
}

func (w *workDirRFSWrapper) RealPath(ctx context.Context, p pathalg.RemotePath) (pathalg.RemotePath, error) {
	if p.String() == "." && w.homeDir.IsValid() {
		return w.homeDir, nil
	}
	return w.RemoteFSPort.RealPath(ctx, p)
}

func (w *workDirRFSWrapper) Close() error {
	if w.onAfterClose != nil {
		w.onAfterClose()
	}
	return nil
}

type workDirTestDialer struct {
	mu           sync.Mutex
	inner        *sim.SimDialer
	rfs          *sim.SimRemoteFS
	homeDir      pathalg.RemotePath
	failOpenRFS  bool
	openRFSCount atomic.Int32
	execCount    atomic.Int32
	onRFSClose   func(openIdx int32)
}

func (d *workDirTestDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	base, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &workDirTestConn{TransportConn: base, d: d}, nil
}

type workDirTestConn struct {
	ports.TransportConn
	d *workDirTestDialer
}

func (c *workDirTestConn) OpenRemoteFS(context.Context) (ports.RemoteFSPort, error) {
	idx := c.d.openRFSCount.Add(1)
	c.d.mu.Lock()
	fail, rfs, home, hook := c.d.failOpenRFS, c.d.rfs, c.d.homeDir, c.d.onRFSClose
	c.d.mu.Unlock()
	if fail || rfs == nil {
		return nil, ports.ErrUnsupported
	}
	return &workDirRFSWrapper{
		RemoteFSPort: rfs,
		homeDir:      home,
		onAfterClose: func() {
			if hook != nil {
				hook(idx)
			}
		},
	}, nil
}
func (c *workDirTestConn) OpenSession(ctx context.Context) (ports.RemoteSession, error) {
	sess, err := c.TransportConn.OpenSession(ctx)
	if err != nil {
		return nil, err
	}
	return &workDirTestSession{RemoteSession: sess, d: c.d}, nil
}

type workDirTestSession struct {
	ports.RemoteSession
	d *workDirTestDialer
}

func (s *workDirTestSession) Start(ctx context.Context, cmd execution.CommandPlan, streams ports.ExecStreams) error {
	s.d.execCount.Add(1)
	return s.RemoteSession.Start(ctx, cmd, streams)
}

type strictWorkDirRig struct {
	svc    *ucsess.Service
	dialer *workDirTestDialer
	esc    *spyEscalator
	rfs    *sim.SimRemoteFS
	close  func()
}

func newStrictWorkDirRig(t *testing.T, prof gate.PolicyProfileKind, thresh security.RiskLevel) *strictWorkDirRig {
	t.Helper()
	ctx := context.Background()
	clk := sim.NewSimClock(sim.DefaultBaseTime())
	rng := sim.NewSeededRand(202612049)
	auditSink, err := sim.NewSimAuditCluster().NewSinkFromEntropy(rng.Fork())
	if err != nil {
		t.Fatalf("NewSinkFromEntropy: %v", err)
	}
	var protRules []pathalg.ProtectedRule
	for _, pat := range gate.StrictDefaultProtectedPatterns() {
		r, rErr := pathalg.ParseProtectedRule(pat)
		if rErr != nil {
			t.Fatalf("ParseProtectedRule(%q): %v", pat, rErr)
		}
		protRules = append(protRules, r)
	}
	pol, err := gate.NewGuardrailPolicy(gate.GuardrailPolicySpec{
		ApprovalThreshold: thresh, ProtectedRules: protRules,
	})
	if err != nil {
		t.Fatalf("NewGuardrailPolicy: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile: prof, Policy: pol, AuditSink: auditSink, Clock: clk, Entropy: rng.Fork(),
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	rfs := sim.NewSimRemoteFS(clk)
	homeDir, _ := pathalg.ParseAbsRemotePath("/home/ops")
	etcDir, _ := pathalg.ParseAbsRemotePath("/etc")
	tmpWork, _ := pathalg.ParseAbsRemotePath("/tmp/work")
	_ = rfs.MkdirAll(ctx, homeDir, 0o755)
	_ = rfs.MkdirAll(ctx, etcDir, 0o755)
	_ = rfs.MkdirAll(ctx, tmpWork, 0o755)
	linkPath, _ := pathalg.ParseAbsRemotePath("/tmp/link")
	if err := rfs.PutSymlink(linkPath, "/etc"); err != nil {
		t.Fatalf("PutSymlink: %v", err)
	}
	dialer := &workDirTestDialer{inner: sim.NewSimDialer(clk, rng.Fork()), rfs: rfs, homeDir: homeDir}
	p, err := pool.NewPool(ctx, pool.PoolConfig{Dialer: dialer, Clock: clk, Entropy: rng.Fork()})
	if err != nil {
		t.Fatalf("NewPool: %v", err)
	}
	posixProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectPOSIX), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	esc := &spyEscalator{inner: sim.NewSimPrivilegeEscalator()}
	svc, err := ucsess.NewService(ucsess.ServiceConfig{
		Gate: g, Pool: p, Clock: clk, DefaultExecution: algebraic.Some(posixProf), Escalator: esc,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	return &strictWorkDirRig{
		svc: svc, dialer: dialer, esc: esc, rfs: rfs,
		close: func() { _ = p.Close(); _ = auditSink.Close() },
	}
}

func assertSessPromptRequest(t *testing.T, err error, appr *sim.SimApprovalPort, label string) ports.ApprovalPromptRequest {
	t.Helper()
	if !errors.Is(err, gate.ErrApprovalRejected) {
		t.Fatalf("%s: 期望 gate.ErrApprovalRejected，实际=%v", label, err)
	}
	req := appr.LastRequest()
	if !req.IsValid() {
		t.Fatalf("%s: 期望审批通道收到有效 ApprovalPromptRequest", label)
	}
	return req
}

func mustWorkDirPlan(t *testing.T, rawWD string, dialect execution.LaunchDialect) execution.CommandPlan {
	t.Helper()
	wd, err := pathalg.ParseRemotePath(rawWD)
	if err != nil {
		t.Fatalf("ParseRemotePath(%q): %v", rawWD, err)
	}
	prof, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(dialect), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile: %v", err)
	}
	cp, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: prof, Command: "ls", WorkDir: algebraic.Some(wd),
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	return cp
}

func TestSession_WorkDirGateProtectionAndTOCTOU(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertSessionWorkDirRound1Protected(t)
	assertSessionWorkDirRound2SymlinkAndSpill(t)
	assertSessionWorkDirTOCTOUBlocked(t)
	assertSessionWorkDirSFTPUnavailableBehavior(t)
}

func assertSessionWorkDirRound1Protected(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	rig := newStrictWorkDirRig(t, gate.PolicyProfileStrictAgent, security.RiskDangerous)
	defer rig.close()
	connPlan := mustTestPlan(t, "")
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	spillOn := ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 64}
	hop, _ := connPlan.Target()
	effPol, _ := option.ResolveEffectivePolicy(option.OriginManaged, hop.Endpoint(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())

	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)
	for _, tc := range []struct {
		wd      string
		dialect execution.LaunchDialect
	}{
		{"/etc", execution.DialectPOSIX},
		{"C:/Windows/System32", execution.DialectCmd},
	} {
		cmd := mustWorkDirPlan(t, tc.wd, tc.dialect)
		_, eNoCh := rig.svc.Exec(ctx, ucsess.ExecRequest{Plan: connPlan, Command: cmd})
		requireSessApprovalUnavailable(t, "Exec("+tc.wd+") no approver", eNoCh)

		_, e1 := rig.svc.Exec(ctx, ucsess.ExecRequest{Plan: connPlan, Command: cmd, Approver: denyAppr})
		p1 := assertSessPromptRequest(t, e1, denyAppr, "Exec("+tc.wd+")")
		_, e2 := rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{Plan: connPlan, Command: cmd, Approver: denyAppr}, spillOn)
		p2 := assertSessPromptRequest(t, e2, denyAppr, "ExecWithSpill("+tc.wd+")")
		_, e3 := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
			Plan: connPlan, Policy: effPol, ExplicitCLI: true, ExplicitCommand: algebraic.Some(cmd), Approver: denyAppr,
		})
		p3 := assertSessPromptRequest(t, e3, denyAppr, "RunExplicitSSHSession("+tc.wd+")")
		for _, pr := range []ports.ApprovalPromptRequest{p1, p2, p3} {
			if pr.Envelope().Risk() != security.RiskDangerous {
				t.Fatalf("WorkDir=%q 必须抬升 RiskDangerous，实际=%v", tc.wd, pr.Envelope().Risk())
			}
		}
		if tc.dialect == execution.DialectPOSIX {
			_, e4 := rig.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{Plan: connPlan, Policy: algebraic.Some(sudoPol), Command: algebraic.Some(cmd), Approver: denyAppr})
			p4 := assertSessPromptRequest(t, e4, denyAppr, "ExecPrivileged("+tc.wd+")")
			_, e5 := rig.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{Plan: connPlan, Policy: algebraic.Some(sudoPol), Command: algebraic.Some(cmd), Approver: denyAppr}, spillOn)
			p5 := assertSessPromptRequest(t, e5, denyAppr, "ExecPrivilegedWithSpill("+tc.wd+")")
			if p4.Envelope().Risk() != security.RiskDangerous || p5.Envelope().Risk() != security.RiskDangerous {
				t.Fatalf("提权 WorkDir=%q 必须为 RiskDangerous: %v / %v", tc.wd, p4.Envelope().Risk(), p5.Envelope().Risk())
			}
		}
	}
	if rig.dialer.execCount.Load() != 0 {
		t.Fatalf("受保护 WorkDir 未审批不得执行任何命令，实际 execCount=%d", rig.dialer.execCount.Load())
	}
}

func assertSessionWorkDirRound2SymlinkAndSpill(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	rig := newStrictWorkDirRig(t, gate.PolicyProfileStrictAgent, security.RiskDangerous)
	defer rig.close()
	connPlan := mustTestPlan(t, "")
	linkCmd := mustWorkDirPlan(t, "/tmp/link", execution.DialectPOSIX)
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	spillOn := ucsess.RemoteSpillSpec{Enabled: true, MaxInlineBytes: 64}
	hop, _ := connPlan.Target()
	effPol, _ := option.ResolveEffectivePolicy(option.OriginManaged, hop.Endpoint(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer(), option.UnsetOptionLayer())

	denyAppr := newSessApprover(ports.ApprovalDecisionDenied)

	_, err := rig.svc.Exec(ctx, ucsess.ExecRequest{Plan: connPlan, Command: linkCmd, Approver: denyAppr})
	prExec := assertSessPromptRequest(t, err, denyAppr, "Exec Round-2")
	if !prExec.Escalated() || !slices.Contains(prExec.Envelope().Binding().CanonicalPaths(), "/etc") {
		t.Fatalf("Exec Round-2 未捕获软链 /tmp/link -> /etc: escalated=%v paths=%v", prExec.Escalated(), prExec.Envelope().Binding().CanonicalPaths())
	}

	rig.dialer.openRFSCount.Store(0)
	_, errSpill := rig.svc.ExecWithSpill(ctx, ucsess.ExecRequest{Plan: connPlan, Command: linkCmd, Approver: denyAppr}, spillOn)
	prSpill := assertSessPromptRequest(t, errSpill, denyAppr, "ExecWithSpill Round-2")
	canPaths := prSpill.Envelope().Binding().CanonicalPaths()
	if rig.dialer.openRFSCount.Load() != 1 || !slices.Contains(canPaths, "/etc") || !slices.Contains(canPaths, "/home/ops/.cache/xops-mcp") {
		t.Fatalf("ExecWithSpill Round-2 须单租约组合解析 WorkDir+Spill: opens=%d paths=%v", rig.dialer.openRFSCount.Load(), canPaths)
	}

	rig.dialer.openRFSCount.Store(0)
	_, errPrivSpill := rig.svc.ExecPrivilegedWithSpill(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, Policy: algebraic.Some(sudoPol), Command: algebraic.Some(linkCmd), Approver: denyAppr,
	}, spillOn)
	prPrivSpill := assertSessPromptRequest(t, errPrivSpill, denyAppr, "ExecPrivilegedWithSpill Round-2")
	privPaths := prPrivSpill.Envelope().Binding().CanonicalPaths()
	if rig.dialer.openRFSCount.Load() != 1 || !slices.Contains(privPaths, "/etc") || !slices.Contains(privPaths, "/home/ops/.cache/xops-mcp") {
		t.Fatalf("ExecPrivilegedWithSpill Round-2 须单租约组合解析 WorkDir+Spill: opens=%d paths=%v", rig.dialer.openRFSCount.Load(), privPaths)
	}

	_, errExplicit := rig.svc.RunExplicitSSHSession(ctx, ucsess.ExplicitSSHSessionRequest{
		Plan: connPlan, Policy: effPol, ExplicitCLI: true, ExplicitCommand: algebraic.Some(linkCmd), Approver: denyAppr,
	})
	prExplicit := assertSessPromptRequest(t, errExplicit, denyAppr, "RunExplicitSSHSession Round-2")
	if !prExplicit.Escalated() || !slices.Contains(prExplicit.Envelope().Binding().CanonicalPaths(), "/etc") {
		t.Fatalf("RunExplicitSSHSession Round-2 未捕获软链 /tmp/link -> /etc: escalated=%v paths=%v", prExplicit.Escalated(), prExplicit.Envelope().Binding().CanonicalPaths())
	}
}

func assertSessionWorkDirTOCTOUBlocked(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	connPlan := mustTestPlan(t, "")
	workCmd := mustWorkDirPlan(t, "/tmp/work", execution.DialectPOSIX)
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	workPath, _ := pathalg.ParseAbsRemotePath("/tmp/work")

	rig1 := newStrictWorkDirRig(t, gate.PolicyProfileStrictAgent, security.RiskModerate)
	defer rig1.close()
	rig1.dialer.openRFSCount.Store(0)
	rig1.dialer.mu.Lock()
	rig1.dialer.onRFSClose = func(openIdx int32) {
		if openIdx == 2 {
			_ = rig1.rfs.RemoveDir(ctx, workPath)
			_ = rig1.rfs.PutSymlink(workPath, "/etc")
		}
	}
	rig1.dialer.mu.Unlock()
	if _, err := rig1.svc.Exec(ctx, ucsess.ExecRequest{
		Plan: connPlan, Command: workCmd, Approver: newSessApprover(ports.ApprovalDecisionApproved),
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("Exec 审批后 TOCTOU 软链替换期望 gate.ErrScopeEscalated，实际=%v", err)
	}
	if rig1.dialer.execCount.Load() != 0 {
		t.Fatalf("Exec TOCTOU 命中后不得启动远端会话，实际 execCount=%d", rig1.dialer.execCount.Load())
	}

	rig2 := newStrictWorkDirRig(t, gate.PolicyProfileStrictAgent, security.RiskDangerous)
	defer rig2.close()
	rig2.dialer.openRFSCount.Store(0)
	rig2.dialer.mu.Lock()
	rig2.dialer.onRFSClose = func(openIdx int32) {
		if openIdx == 2 {
			_ = rig2.rfs.RemoveDir(ctx, workPath)
			_ = rig2.rfs.PutSymlink(workPath, "/etc")
		}
	}
	rig2.dialer.mu.Unlock()
	if _, err := rig2.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, Policy: algebraic.Some(sudoPol), Command: algebraic.Some(workCmd), Approver: newSessApprover(ports.ApprovalDecisionApproved),
	}); !errors.Is(err, gate.ErrScopeEscalated) {
		t.Fatalf("ExecPrivileged 审批后 TOCTOU 软链替换期望 gate.ErrScopeEscalated，实际=%v", err)
	}
	if _, cnt := rig2.esc.snapshot(); cnt != 0 {
		t.Fatalf("ExecPrivileged TOCTOU 命中后不得调用提权端口，实际 cnt=%d", cnt)
	}
}

func assertSessionWorkDirSFTPUnavailableBehavior(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	connPlan := mustTestPlan(t, "")
	workCmd := mustWorkDirPlan(t, "/tmp/work", execution.DialectPOSIX)
	sudoPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	rigStrict := newStrictWorkDirRig(t, gate.PolicyProfileStrictAgent, security.RiskDangerous)
	defer rigStrict.close()
	rigStrict.dialer.mu.Lock()
	rigStrict.dialer.failOpenRFS = true
	rigStrict.dialer.mu.Unlock()
	if _, err := rigStrict.svc.Exec(ctx, ucsess.ExecRequest{Plan: connPlan, Command: workCmd}); err == nil || rigStrict.dialer.execCount.Load() != 0 {
		t.Fatalf("StrictAgent 下 SFTP 不可用携带 WorkDir 必须失败关闭且 0 执行: err=%v exec=%d", err, rigStrict.dialer.execCount.Load())
	}
	if _, err := rigStrict.svc.ExecPrivileged(ctx, ucsess.PrivilegeExecRequest{
		Plan: connPlan, Policy: algebraic.Some(sudoPol), Command: algebraic.Some(workCmd),
	}); err == nil {
		t.Fatalf("StrictAgent 下 ExecPrivileged 携带 WorkDir 且 SFTP 不可用必须失败关闭")
	}

	rigDirect := newStrictWorkDirRig(t, gate.PolicyProfileDirectOperator, security.RiskDangerous)
	defer rigDirect.close()
	rigDirect.dialer.mu.Lock()
	rigDirect.dialer.failOpenRFS = true
	rigDirect.dialer.mu.Unlock()
	if _, err := rigDirect.svc.Exec(ctx, ucsess.ExecRequest{Plan: connPlan, Command: workCmd}); err != nil || rigDirect.dialer.openRFSCount.Load() != 0 {
		t.Fatalf("DirectOperator 下无 SFTP 设备携带 WorkDir 应直接执行且 0 SFTP 调用: err=%v opens=%d", err, rigDirect.dialer.openRFSCount.Load())
	}
}
