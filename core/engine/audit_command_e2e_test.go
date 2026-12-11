package engine_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/internal/sim"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestEngine_AuditCommandModesPlaybookAndPTYWrite(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	redactedEntries := runAuditCommandModeScenario(t, ctx, algebraic.None[engine.AuditCommandMode]())
	assertNeverContains(t, redactedEntries, "VaultSudoPass99!", "EnvSecret33", "inlineJwt11", "urlSec22", "pbTok44", "scriptSecret88", "ptySec55")
	assertHasActionCommand(t, redactedEntries, "exec", "Authorization: Bearer [REDACTED]", "https://u:[REDACTED]@h/api", "env=[DB_PASS]", "flag-segment-flag-segment-")
	assertHasActionCommand(t, redactedEntries, "exec_privileged", "systemctl reload nginx")
	assertHasActionCommand(t, redactedEntries, "playbook", "restart[shell]: systemctl restart app --token [REDACTED]", "deploy[script]: /ops/deploy.sh --prod")
	assertHasActionCommand(t, redactedEntries, "pty_write", "echo pty-cmd --password [REDACTED]")
	assertHasActionCommand(t, redactedEntries, "pty_write", "rm -rf /")
	assertPTYTraceIDCorrelation(t, redactedEntries)

	fullEntries := runAuditCommandModeScenario(t, ctx, algebraic.Some(engine.AuditCommandModeFull))
	assertNeverContains(t, fullEntries, "VaultSudoPass99!", "EnvSecret33")
	assertHasActionCommand(t, fullEntries, "exec", "inlineJwt11", "urlSec22")
	assertHasActionCommand(t, fullEntries, "pty_write", "ptySec55")

	offEntries := runAuditCommandModeScenario(t, ctx, algebraic.Some(engine.AuditCommandModeOff))
	assertNeverContains(t, offEntries, "VaultSudoPass99!", "EnvSecret33", "inlineJwt11", "systemctl reload nginx", "pty-cmd", "rm -rf /")
	for _, e := range offEntries {
		if e.Command() != "" {
			t.Fatalf("off 模式禁止写入 Command 字段: action=%s cmd=%q", e.Binding().Action(), e.Command())
		}
	}
}

func runAuditCommandModeScenario(t *testing.T, ctx context.Context, mode algebraic.Option[engine.AuditCommandMode]) []ports.AuditEntry {
	t.Helper()
	eng, auditClust, scriptPath, privRef := newAuditCommandTestEngine(t, ctx, mode)
	defer closeEngineChecked(t, eng)

	resolved, err := eng.Session().ResolveTarget(ctx, engine.ResolveTargetRequest{Target: "ops@10.88.0.10:22"})
	if err != nil {
		t.Fatalf("ResolveTarget: %v", err)
	}
	runAuditExecAndPrivCases(t, ctx, eng, resolved, privRef)
	runAuditPlaybookAndPTYCases(t, ctx, eng, resolved, scriptPath)
	return auditClust.Entries()
}

func newAuditCommandTestEngine(
	t *testing.T,
	ctx context.Context,
	mode algebraic.Option[engine.AuditCommandMode],
) (*engine.Engine, *sim.SimAuditCluster, pathalg.LocalSourcePath, secret.Ref) {
	t.Helper()
	clk, rng, auditClust, auditSink, scopedFS, invStore, dialer := mustM1T4SimBase(t, 20261207)
	opReadFS := sim.NewSimOperatorReadFS()
	scriptPath, _ := pathalg.ParseLocalSourcePath("/ops/deploy.sh")
	if err := opReadFS.PutFile(scriptPath, []byte("#!/bin/sh\necho deploy --token scriptSecret88\n")); err != nil {
		t.Fatalf("PutFile: %v", err)
	}
	vault := sim.NewSimVault(rng.Fork())
	privRef, _ := secret.NewRef("default", "sudo-pw")
	if err := secret.WithBytes([]byte("VaultSudoPass99!"), func(box *secret.SecretBox) error {
		return vault.PutAndVerify(ctx, privRef, box)
	}); err != nil {
		t.Fatalf("PutAndVerify: %v", err)
	}
	simEsc := sim.NewSimPrivilegeEscalator()
	simEsc.SetRequiredPassword([]byte("VaultSudoPass99!"))
	dialer.onCmd = func(_ context.Context, _ execution.CommandPlan, stdout, _ io.Writer) (execution.ExecutionOutcome, error) {
		_, _ = io.WriteString(stdout, "ok\n")
		return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	}
	gCfg := engine.DefaultGuardrailConfig()
	gCfg.AuditCommandMode = mode
	gCfg.BlockedPatterns = []string{"*rm -rf /*"}
	var zeroLocalID ports.LocalIdentityInfo
	eng, err := engine.New(engine.Config{
		Security: engine.SecurityConfig{
			Profile:    engine.PolicyProfileDirectOperator,
			Guardrail:  gCfg,
			AuditSink:  auditSink,
			Reconciler: auditClust,
		},
		Runtime: engine.RuntimeConfig{
			Clock:          clk,
			Entropy:        rng.Fork(),
			ScopedFS:       scopedFS,
			OperatorReadFS: opReadFS,
			Env:            sim.NewSimEnvPort(map[string]string{"USER": "ops"}, zeroLocalID),
		},
		Vault: engine.VaultConfig{
			Vault: vault,
		},
		Storage: engine.StorageConfig{
			InventoryStore: invStore,
		},
		Network: engine.NetworkConfig{
			HostTrust:           sim.NewSimHostTrust(),
			PrivilegeEscalation: simEsc,
			Dialer:              dialer,
		},
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return eng, auditClust, scriptPath, privRef
}

func runAuditExecAndPrivCases(t *testing.T, ctx context.Context, eng *engine.Engine, resolved engine.ResolvedTarget, privRef secret.Ref) {
	t.Helper()
	longPadding := strings.Repeat("flag-segment-", 15)
	shProf, _ := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	cmdPlan, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf,
		Command: "curl -H 'Authorization: Bearer inlineJwt11' https://u:urlSec22@h/api " + longPadding,
		Env:     map[string]string{"DB_PASS": "EnvSecret33"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan: %v", err)
	}
	var outBuf bytes.Buffer
	if _, err := eng.Session().Exec(ctx, engine.ExecRequest{Target: resolved, CommandPlan: algebraic.Some(cmdPlan), Stdout: &outBuf}); err != nil {
		t.Fatalf("Exec: %v", err)
	}
	privCmd, _ := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf, Command: "systemctl reload nginx",
	})
	privReq, _ := engine.NewPrivilegeRequest(engine.PrivilegeRequestSpec{Method: engine.PrivilegeMethodSudo, Command: privCmd})
	if _, err := eng.Session().ExecPrivileged(ctx, engine.PrivilegeExecRequest{
		RemoteCall:  engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}},
		Privilege:   privReq,
		PasswordRef: algebraic.Some(privRef),
	}); err != nil {
		t.Fatalf("ExecPrivileged: %v", err)
	}
}

func runAuditPlaybookAndPTYCases(t *testing.T, ctx context.Context, eng *engine.Engine, resolved engine.ResolvedTarget, scriptPath pathalg.LocalSourcePath) {
	t.Helper()
	shStepAct, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "systemctl restart app --token pbTok44"})
	scStepAct, _ := playbook.NewStepScript(playbook.StepScriptSpec{Source: scriptPath, SymlinkPolicy: pathalg.SymlinkReject, Args: []string{"--prod"}})
	s1, _ := playbook.NewStep(playbook.StepSpec{ID: mustPBStepID(t, "restart"), Name: "restart", Action: shStepAct})
	s2, _ := playbook.NewStep(playbook.StepSpec{ID: mustPBStepID(t, "deploy"), Name: "deploy", Action: scStepAct})
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pbID, _ := playbook.ParsePlaybookID("deploy-audit-test")
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "deploy audit", Target: sel,
		Steps: algebraic.NewNonEmpty(s1, s2), OnError: playbook.OnErrorFailFast,
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	if _, err := eng.Automation().RunPlaybook(ctx, engine.PlaybookRequest{Playbook: pb, Targets: []engine.ResolvedTarget{resolved}}); err != nil {
		t.Fatalf("RunPlaybook: %v", err)
	}
	rc := engine.RemoteCall{TargetInput: engine.TargetInput{Target: resolved}}
	ptyH, err := eng.Session().OpenPTY(ctx, engine.OpenPTYRequest{RemoteCall: rc, Term: "xterm"})
	if err != nil {
		t.Fatalf("OpenPTY: %v", err)
	}
	if _, err := eng.Session().WritePTY(ctx, ptyH, []byte("echo pty-cmd --password ptySec55\n")); err != nil {
		t.Fatalf("WritePTY: %v", err)
	}
	if _, err := eng.Session().WritePTY(ctx, ptyH, []byte("rm -rf /\n")); !errors.Is(err, engine.ErrAuthorizationDenied) {
		t.Fatalf("WritePTY(blocked) 期望 ErrAuthorizationDenied，实际=%v", err)
	}
	_ = eng.Session().ClosePTY(ctx, ptyH)
}

func mustPBStepID(t *testing.T, raw string) playbook.StepID {
	t.Helper()
	id, err := playbook.ParseStepID(raw)
	if err != nil {
		t.Fatalf("ParseStepID(%q): %v", raw, err)
	}
	return id
}

func assertNeverContains(t *testing.T, entries []ports.AuditEntry, forbidden ...string) {
	t.Helper()
	for _, e := range entries {
		raw, err := jsonv2.Marshal(e)
		if err != nil {
			t.Fatalf("Marshal(AuditEntry): %v", err)
		}
		line := string(raw)
		for _, secretStr := range forbidden {
			if strings.Contains(line, secretStr) {
				t.Fatalf("审计记录严禁包含 %q: %s", secretStr, line)
			}
		}
	}
}

func assertHasActionCommand(t *testing.T, entries []ports.AuditEntry, action string, wants ...string) {
	t.Helper()
	for _, e := range entries {
		if e.Binding().Action() != action {
			continue
		}
		ok := true
		for _, w := range wants {
			if !strings.Contains(e.Command(), w) {
				ok = false
				break
			}
		}
		if ok {
			return
		}
	}
	t.Fatalf("未找到 action=%q 且 Command 包含 %v 的审计记录", action, wants)
}

func assertPTYTraceIDCorrelation(t *testing.T, entries []ports.AuditEntry) {
	t.Helper()
	var openTrace string
	writeCount := 0
	for _, e := range entries {
		switch e.Binding().Action() {
		case "pty_open":
			openTrace = e.TraceID().String()
		case "pty_write":
			writeCount++
			if openTrace == "" || e.TraceID().String() != openTrace {
				t.Fatalf("pty_write TraceID=%q 与 pty_open TraceID=%q 不一致", e.TraceID().String(), openTrace)
			}
		}
	}
	if openTrace == "" || writeCount < 3 {
		t.Fatalf("期望至少 1 条 pty_open 与 3 条 pty_write（Authorized+Finalized+Denied），实际 open=%q writes=%d", openTrace, writeCount)
	}
}
