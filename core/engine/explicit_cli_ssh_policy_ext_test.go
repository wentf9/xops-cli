package engine_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

type failNthForwarder struct {
	inner   ports.ForwarderPort
	failHit int32
	calls   atomic.Int32
}

func (f *failNthForwarder) StartForward(ctx context.Context, tr ports.TunnelTransport, spec ports.ForwardSpec, opts ports.ForwardBindOptions) (ports.ForwardHandle, error) {
	if n := f.calls.Add(1); f.failHit > 0 && n == f.failHit {
		return nil, ports.ErrDialFailed
	}
	return f.inner.StartForward(ctx, tr, spec, opts)
}

func TestEngine_ExplicitCLISSHPolicyAndSSHFPLookup(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	assertExplicitCLISSHPolicyEndToEnd(t, ctx)
	assertRealDialerSSHFPLookupEndToEnd(t, ctx)
}

func assertExplicitCLISSHPolicyEndToEnd(t *testing.T, ctx context.Context) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261205)
	fwd := &failNthForwarder{inner: sim.NewSimForwarder()}
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.BlockedPatterns = []string{"evil*"}

	var lastCmd string
	dialer.onCmd = func(_ context.Context, cmd execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		lastCmd = cmd.Command()
		_, _ = io.WriteString(stdout, "rc-ok\n")
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	var zeroLocalID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:    clk,
			Entropy:  rng.Fork(),
			ScopedFS: scopedFS,
			Env:      sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust: sim.NewSimHostTrust(),
			Forwarder: fwd,
			Dialer:    dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	defer closeEngineChecked(t, eng)

	lfs, _ := option.ParseLocalForwardList([]string{"127.0.0.1:8080 10.0.0.5:80", "127.0.0.1:8081 10.0.0.6:80"})
	rcOK, _ := option.ParseRemoteCommand("echo hello-%h")
	escChar, _ := option.ParseEscapeChar("^a")
	cliOpts := option.UnsetOptionLayer().WithLocalForwards(lfs).WithRemoteCommand(rcOK).WithRequestTTY(option.RequestTTYNo).WithEscapeChar(escChar)
	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "ops@10.62.0.10:22", CLIOptions: cliOpts})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}

	assertSSHPolicyPlanAndNonCLIReject(t, ctx, eng, resolved, cliOpts, escChar, fwd)
	assertSSHPolicyForwardsAndRemoteCommand(t, ctx, eng, resolved, cliOpts, fwd, &lastCmd)
}

func assertSSHPolicyPlanAndNonCLIReject(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	resolved engine.ResolvedTarget,
	cliOpts option.OptionLayer,
	escChar option.EscapeCharSpec,
	fwd *failNthForwarder,
) {
	t.Helper()
	planSSH, err := eng.Session().PlanSSHPolicyActivation(resolved.Policy(), false)
	if err != nil || !planSSH.IsValid() || len(planSSH.Forwards()) != 2 || planSSH.RequestTTY() != engine.RequestTTYNo || !planSSH.EscapeChar().Equal(escChar) {
		t.Fatalf("PlanSSHPolicyActivation 失配: plan=%+v esc=%v err=%v", planSSH, planSSH.EscapeChar(), err)
	}
	cpSpec, _ := option.ParseControlPath("/tmp/xops-m1t4-%C.sock")
	persSpec, _ := option.ParseControlPersist("10m")
	ctrlPol := option.UnsetControlPolicy().WithMaster(option.ControlMasterAuto).WithPath(cpSpec).WithPersist(persSpec)
	forkRes, _ := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target:     "ops@10.62.0.10:22",
		CLIOptions: cliOpts.WithForkAfterAuthentication(true).WithControlPolicy(ctrlPol),
	})
	forkPlan, err := engine.PlanSSHPolicyActivation(forkRes.Policy(), false)
	if err != nil || !forkPlan.IsValid() || !forkPlan.ForkAfterAuth() || !forkPlan.AutoSpawnControlMaster() {
		t.Fatalf("ADR-019 D1 fork_after_authentication=true 与 ControlMaster=auto+ControlPersist 期望合法投影，实际 plan=%+v err=%v", forkPlan, err)
	}

	s1, _ := eng.NewOperationStream(ctx, 8)
	if _, err := eng.Session().ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}, CallOptions: engine.CallOptions{OperationStream: s1}},
		ExplicitCLI: false,
	}); !errors.Is(err, engine.ErrInvalidRequest) {
		t.Fatalf("ExplicitCLI=false 转发激活期望 ErrInvalidRequest，实际=%v", err)
	}
	assertStreamClosedEOF(t, ctx, s1)

	s2, _ := eng.NewOperationStream(ctx, 8)
	if out, err := eng.Session().RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI: false, Target: resolved, OperationStream: s2,
	}); !errors.Is(err, engine.ErrInvalidRequest) || out.Kind() != execution.OutcomeKindNotStarted {
		t.Fatalf("ExplicitCLI=false 会话期望 ErrInvalidRequest+NotStarted，实际 out=%#v err=%v", out, err)
	}
	assertStreamClosedEOF(t, ctx, s2)
	if fwd.calls.Load() != 0 {
		t.Fatalf("ExplicitCLI=false 不得启动任何转发，实际=%d", fwd.calls.Load())
	}
}

func assertSSHPolicyForwardsAndRemoteCommand(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	resolved engine.ResolvedTarget,
	cliOpts option.OptionLayer,
	fwd *failNthForwarder,
	lastCmd *string,
) {
	t.Helper()
	exitFailRes, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "ops@10.62.0.10:22", CLIOptions: cliOpts.WithExitOnForwardFailure(true),
	})
	if err != nil {
		t.Fatalf("ResolveTarget(ExitOnForwardFailure=true): %v", err)
	}
	fwd.calls.Store(0)
	fwd.failHit = 2
	if _, err := eng.Session().ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{Target: exitFailRes}}, ExplicitCLI: true,
	}); !errors.Is(err, engine.ErrDialFailed) {
		t.Fatalf("ExitOnForwardFailure=true 部分转发失败期望 ErrDialFailed，实际=%v", err)
	}
	fwd.calls.Store(0)
	fwd.failHit = 2
	partRes, err := eng.Session().ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}}, ExplicitCLI: true,
	})
	if err != nil || !partRes.IsValid() || len(partRes.Started()) != 1 || len(partRes.Failed()) != 1 || !errors.Is(partRes.Failed()[0].Err(), ports.ErrDialFailed) {
		t.Fatalf("ExitOnForwardFailure=false 期望 1 成功 + 1 失败，实际 started=%d failed=%d err=%v", len(partRes.Started()), len(partRes.Failed()), err)
	}
	for _, info := range partRes.Started() {
		if err := eng.Session().StopForward(ctx, info.Handle()); err != nil {
			t.Fatalf("StopForward(partial): %v", err)
		}
	}
	fwd.failHit = 0
	actRes, err := eng.Session().ActivateSSHPolicyForwards(ctx, engine.ActivateSSHForwardsRequest{
		RemoteCall: engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}}, ExplicitCLI: true,
	})
	if err != nil || !actRes.IsValid() || len(actRes.Started()) != 2 || len(actRes.Failed()) != 0 {
		t.Fatalf("ActivateSSHPolicyForwards 期望 2 条转发 0 失败，实际 started=%d failed=%d err=%v", len(actRes.Started()), len(actRes.Failed()), err)
	}
	for _, info := range actRes.Started() {
		if err := eng.Session().StopForward(ctx, info.Handle()); err != nil {
			t.Fatalf("StopForward: %v", err)
		}
	}

	var outBuf bytes.Buffer
	if out, err := eng.Session().RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Target: resolved, Stdout: &outBuf,
	}); err != nil || out.Kind() != execution.OutcomeKindCompleted || *lastCmd != "echo hello-10.62.0.10" {
		t.Fatalf("RunExplicitSSHSession(remote_command) 失配: cmd=%q out=%#v err=%v", *lastCmd, out, err)
	}
	rcBlocked, _ := option.ParseRemoteCommand("evil-script")
	badRes, _ := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{
		Target: "ops@10.62.0.10:22", CLIOptions: option.UnsetOptionLayer().WithRemoteCommand(rcBlocked),
	})
	if _, err := eng.Session().RunExplicitSSHSession(ctx, engine.ExplicitSSHSessionRequest{
		ExplicitCLI: true, Target: badRes,
	}); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("命中黑名单的 remote_command 期望 ErrAuthorizationDenied，实际=%v", err)
	}
}

func assertStreamClosedEOF(t *testing.T, ctx context.Context, s *events.OperationStream) {
	t.Helper()
	if !s.IsClosed() {
		t.Fatalf("OperationStream 未按契约闭合")
	}
	for {
		_, ok, err := s.Next(ctx)
		if err != nil {
			t.Fatalf("OperationStream.Next 错误: %v", err)
		}
		if !ok {
			return
		}
	}
}

func assertRealDialerSSHFPLookupEndToEnd(t *testing.T, ctx context.Context) {
	t.Helper()
	rig := newLoopbackRigBase(t, false)
	clientPub, keyPath := writeTestKeyInRoot(t, rig.rootFS, rig.sshDir, "id_sshfp")
	srv := newRealSSHNetStub(t, "unused", clientPub)

	sum := sha256.Sum256(srv.hostSigner.PublicKey().Marshal())
	rec, err := ports.NewSSHFPRecord(ports.SSHFPRecordSpec{
		Algorithm: 4, FingerprintType: 2, Digest: sum[:], Authenticated: true,
	})
	if err != nil {
		t.Fatalf("NewSSHFPRecord: %v", err)
	}
	hostName, err := netaddr.ParseCanonicalHost("sshfp.example.test")
	if err != nil {
		t.Fatalf("ParseCanonicalHost: %v", err)
	}
	sshfp := sim.NewSimDNSResolver(nil)
	sshfp.SetRecords(hostName, rec)

	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  engine.DefaultGuardrailConfig(),
			AuditSink:  rig.auditSink,
			Reconciler: rig.cluster,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          rig.clk,
			Entropy:        rig.rng.Fork(),
			ScopedFS:       rig.rootFS,
			OperatorReadFS: rig.readFS,
			Env:            rig.env,
		},
		Network: engine.NetworkConfig{
			DNSResolver: sshfp,
			DialContext: srv.dialFunc(),
		},
	})
	if err != nil {
		t.Fatalf("engine.New(sshfp): %v", err)
	}
	defer closeEngineChecked(t, eng)

	cliOpts := option.UnsetOptionLayer().
		WithIdentityFiles(mustIdentityPathList(t, keyPath)).
		WithIdentitiesOnly(true).
		WithStrictHostKeyChecking(option.StrictHostKeyCheckingYes).
		WithVerifyHostKeyDNS(option.VerifyHostKeyDNSYes)
	var stdout bytes.Buffer
	out, err := eng.Session().Exec(ctx, engine.ExecRequest{
		TargetSpec: "deploy@sshfp.example.test:22100", CLIOptions: cliOpts,
		Command: "hostname", Stdout: &stdout,
	})
	if err != nil || out.Kind() != execution.OutcomeKindCompleted || stdout.String() != "real-exec:hostname\n" {
		t.Fatalf("VerifyHostKeyDNS=yes 经 SSHFPLookup 放行失败: out=%#v stdout=%q err=%v", out, stdout.String(), err)
	}
}
