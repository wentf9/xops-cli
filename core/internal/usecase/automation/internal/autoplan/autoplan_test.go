package autoplan_test

import (
	"slices"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation/internal/autoplan"
	"github.com/wentf9/xops-cli/core/internal/usecase/internal/cmdtexts"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestExtractCommandPlanTextsAndPlaybookScriptBypassGuard(t *testing.T) {
	shProf, err := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	cmdArgv, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf, Argv: []string{"sh", "deploy.sh", "--force"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan argv: %v", err)
	}
	wantArgv := []string{"sh deploy.sh --force", "sh", "deploy.sh", "--force"}
	if got := cmdtexts.FromCommandPlan(cmdArgv); !slices.Equal(got, wantArgv) {
		t.Fatalf("unexpected argv texts: got=%v want=%v", got, wantArgv)
	}
	cmdMulti, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: shProf, Command: "echo a\r\n  curl https://x  \n\necho a",
	})
	if err != nil {
		t.Fatalf("NewCommandPlan multiline: %v", err)
	}
	gotMulti := cmdtexts.FromCommandPlan(cmdMulti)
	wantMulti := []string{"echo a\r\n  curl https://x  \n\necho a", "echo a", "curl https://x"}
	if !slices.Equal(gotMulti, wantMulti) {
		t.Fatalf("unexpected multiline texts: got=%v want=%v", gotMulti, wantMulti)
	}

	// 验证 StepScript 同时提取 Source 完整路径、基名、脚本正文及多参独立参数（杜绝路径/基名/多参绕过黑名单）。
	scSrc, err := pathalg.ParseLocalSourcePath("/ops/scripts/drop_prod.sh")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath: %v", err)
	}
	scAct, err := playbook.NewStepScript(playbook.StepScriptSpec{
		Source: scSrc, SymlinkPolicy: pathalg.SymlinkReject, Args: []string{"--env", "danger.sh", "--ok"},
	})
	if err != nil {
		t.Fatalf("NewStepScript: %v", err)
	}
	sid, _ := playbook.ParseStepID("s1")
	st, err := playbook.NewStep(playbook.StepSpec{ID: sid, Name: "run", Action: scAct})
	if err != nil {
		t.Fatalf("NewStep: %v", err)
	}
	pbID, _ := playbook.ParsePlaybookID("pb-sc-texts")
	sel, _ := playbook.NewTargetSelector(playbook.TargetSelectorSpec{All: true})
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "script texts", OnError: playbook.OnErrorFailFast,
		Target: sel, Steps: algebraic.NewNonEmpty(st),
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	nid, _ := inventory.ParseNodeID("n1")
	srcs := map[string][]byte{autoplan.SourceCacheKey(scSrc, pathalg.SymlinkReject): []byte("echo safe\n")}
	gotPB, err := autoplan.CollectPlaybookCommandTexts(pb, []autoplan.TargetMeta{{NodeID: nid}}, srcs)
	if err != nil {
		t.Fatalf("CollectPlaybookCommandTexts: %v", err)
	}
	for _, want := range []string{"/ops/scripts/drop_prod.sh", "drop_prod.sh", "echo safe", "--env danger.sh --ok", "danger.sh"} {
		if !slices.Contains(gotPB, want) {
			t.Fatalf("CollectPlaybookCommandTexts 缺失 %q，实际=%v", want, gotPB)
		}
	}
}

func TestSixLevelExecutionAndPrivilegePrecedence(t *testing.T) {
	pCLI, _ := execution.POSIXLaunchProfile(execution.InterpreterSH, execution.LoginModeInherit)
	pStep, _ := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeInherit)
	pSet, _ := execution.POSIXLaunchProfile(execution.InterpreterZsh, execution.LoginModeInherit)
	pNode, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectCsh), Interpreter: execution.InterpreterCsh, Login: execution.LoginModeInherit,
	})
	pGlob, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterFish, Login: execution.LoginModeInherit,
	})
	noneP := algebraic.None[execution.LaunchProfile]()

	cases := []struct {
		name                            string
		cli, step, settings, node, glob algebraic.Option[execution.LaunchProfile]
		wantInterp                      execution.Interpreter
	}{
		{"cli_wins", algebraic.Some(pCLI), algebraic.Some(pStep), algebraic.Some(pSet), algebraic.Some(pNode), algebraic.Some(pGlob), execution.InterpreterSH},
		{"step_wins", noneP, algebraic.Some(pStep), algebraic.Some(pSet), algebraic.Some(pNode), algebraic.Some(pGlob), execution.InterpreterBash},
		{"settings_wins", noneP, noneP, algebraic.Some(pSet), algebraic.Some(pNode), algebraic.Some(pGlob), execution.InterpreterZsh},
		{"node_wins", noneP, noneP, noneP, algebraic.Some(pNode), algebraic.Some(pGlob), execution.InterpreterCsh},
		{"global_wins", noneP, noneP, noneP, noneP, algebraic.Some(pGlob), execution.InterpreterFish},
		{"server_fallback", noneP, noneP, noneP, noneP, noneP, execution.InterpreterServer},
	}
	for _, tc := range cases {
		got := autoplan.ResolvePlaybookProfile(tc.cli, tc.step, tc.settings, tc.node, tc.glob)
		if got.Interpreter() != tc.wantInterp {
			t.Fatalf("%s: got %v want %v", tc.name, got.Interpreter(), tc.wantInterp)
		}
	}

	// 验证 ResolveScriptProfile 按外层方言升格 server 解释器。
	fishSrv, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect: algebraic.Some(execution.DialectFish), Interpreter: execution.InterpreterServer, Login: execution.LoginModeInherit,
	})
	if scProf := autoplan.ResolveScriptProfile(noneP, noneP, algebraic.Some(fishSrv), noneP, noneP); scProf.Interpreter() != execution.InterpreterFish {
		t.Fatalf("expected fish script upgrade, got %v", scProf.Interpreter())
	}

	// 验证 PrivilegePolicy 优先级与显式 none 覆写。
	pNone, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyNone})
	pSudo, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	pDoas, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicyDoas})
	nonePr := algebraic.None[inventory.PrivilegePolicy]()
	eff := autoplan.ResolveEffectivePrivilege(nonePr, algebraic.Some(pNone), algebraic.Some(pSudo), algebraic.Some(pDoas))
	if autoplan.HasActivePrivilege(eff) {
		t.Fatalf("step explicit none must override lower sudo/doas")
	}
	if m, ok := autoplan.ParseAutoProbePrivilegeMethod("Welcome MOTD\n  XOPS_PRIV=doas \n"); !ok || m != ports.PrivilegeMethodDoas {
		t.Fatalf("expected doas probe parse with MOTD tolerance, got (%v, %v)", m, ok)
	}
	if _, ok := autoplan.ParseAutoProbePrivilegeMethod("XOPS_PRIV=none\n"); ok {
		t.Fatalf("XOPS_PRIV=none must fail closed")
	}
	if _, ok := autoplan.ParseAutoProbePrivilegeMethod("doas\n"); ok {
		t.Fatalf("bare MOTD word without XOPS_PRIV= prefix must fail closed")
	}
}

func TestShouldRetryStepAndPlaybookSettingsResolvers(t *testing.T) {
	exit1, _ := execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
	exit0, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	unk, _ := execution.NewOutcomeUnknown(execution.ExecPhaseTransportLost, "lost", "reset")
	nsDial, _ := execution.NewOutcomeNotStarted(execution.StartPhaseDial, "dial", "timeout")
	nsAuth, _ := execution.NewOutcomeNotStarted(execution.StartPhaseAuthorize, "scope", "denied")

	if !autoplan.ShouldRetryStep(playbook.StepStatusFailed, exit1, 0, 2) {
		t.Fatalf("definite exit 1 within budget must retry")
	}
	if !autoplan.ShouldRetryStep(playbook.StepStatusFailed, nsDial, 1, 2) {
		t.Fatalf("transient dial not_started within budget must retry")
	}
	if autoplan.ShouldRetryStep(playbook.StepStatusFailed, exit1, 2, 2) {
		t.Fatalf("exhausted retry budget must stop")
	}
	if autoplan.ShouldRetryStep(playbook.StepStatusOutcomeUnknown, unk, 0, 5) ||
		autoplan.ShouldRetryStep(playbook.StepStatusFailed, unk, 0, 5) {
		t.Fatalf("OutcomeUnknown must never retry")
	}
	if autoplan.ShouldRetryStep(playbook.StepStatusFailed, nsAuth, 0, 5) {
		t.Fatalf("StartPhaseAuthorize failure must not retry")
	}
	if autoplan.ShouldRetryStep(playbook.StepStatusChanged, exit0, 0, 5) {
		t.Fatalf("succeeded step must not retry")
	}

	st, err := playbook.NewPlaybookSettings(playbook.PlaybookSettingsSpec{
		Concurrency: algebraic.Some[uint32](4),
		Timeout:     algebraic.Some(algebraic.FromStdDuration(30 * time.Second)),
	})
	if err != nil {
		t.Fatalf("NewPlaybookSettings: %v", err)
	}
	if c := autoplan.ResolvePlaybookConcurrency(0, algebraic.Some(st), 8); c != 4 {
		t.Fatalf("expected settings concurrency 4, got %d", c)
	}
	if c := autoplan.ResolvePlaybookConcurrency(2, algebraic.Some(st), 8); c != 2 {
		t.Fatalf("expected CLI concurrency 2, got %d", c)
	}
	cliTo := algebraic.FromStdDuration(10 * time.Second)
	if to, ok := autoplan.ResolvePlaybookTimeout(algebraic.Some(cliTo), algebraic.Some(st)).Get(); !ok || !to.Equal(cliTo) {
		t.Fatalf("expected CLI timeout 10s, got (%v, %v)", to, ok)
	}
	if to, ok := autoplan.ResolvePlaybookTimeout(algebraic.None[algebraic.Duration](), algebraic.Some(st)).Get(); !ok || to.Std() != 30*time.Second {
		t.Fatalf("expected settings timeout 30s, got (%v, %v)", to, ok)
	}
}
