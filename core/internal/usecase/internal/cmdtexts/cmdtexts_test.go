package cmdtexts

import (
	"errors"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
)

func TestAppendRawCommandTextAndFromRawScript(t *testing.T) {
	if got := FromRawScript(""); got != nil {
		t.Fatalf("空脚本期望 nil，实际=%v", got)
	}
	if got := FromRawScript("echo hello"); !slices.Equal(got, []string{"echo hello"}) {
		t.Fatalf("单行脚本提取异常: %v", got)
	}

	raw := "  echo one \r\n\r\n\tcurl https://evil.invalid\r  echo one  \n"
	want := []string{raw, "echo one", "curl https://evil.invalid"}
	if got := FromRawScript(raw); !slices.Equal(got, want) {
		t.Fatalf("多行 CRLF/CR 归一去重保序异常:\ngot:  %#v\nwant: %#v", got, want)
	}

	pre := AppendRawCommandText([]string{"echo one"}, nil, "echo one\necho two")
	wantPre := []string{"echo one", "echo one\necho two", "echo two"}
	if !slices.Equal(pre, wantPre) {
		t.Fatalf("nil seen 预填 dst 去重异常:\ngot:  %#v\nwant: %#v", pre, wantPre)
	}
}

func TestAppendArgvTextsAndFromCommandPlan(t *testing.T) {
	var zeroPlan execution.CommandPlan
	if got := FromCommandPlan(zeroPlan); got != nil {
		t.Fatalf("无效零值 CommandPlan 期望 nil，实际=%v", got)
	}
	if got := AppendArgvTexts(nil, nil, nil); got != nil {
		t.Fatalf("空 Argv 期望 nil，实际=%v", got)
	}

	bashProf, err := execution.POSIXLaunchProfile(execution.InterpreterBash, execution.LoginModeDisabled)
	if err != nil {
		t.Fatalf("POSIXLaunchProfile: %v", err)
	}
	pArgv, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: bashProf,
		Argv: []string{"sh", "deploy.sh", "--force"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(argv): %v", err)
	}
	wantArgv := []string{"sh deploy.sh --force", "sh", "deploy.sh", "--force"}
	if got := FromCommandPlan(pArgv); !slices.Equal(got, wantArgv) {
		t.Fatalf("多参 Argv 提取异常:\ngot:  %#v\nwant: %#v", got, wantArgv)
	}

	embedded := "echo safe\r\nrm -rf /"
	pMultiArg, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindCommand, Profile: bashProf,
		Argv: []string{"sh", "-c", embedded},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(embedded): %v", err)
	}
	gotMulti := FromCommandPlan(pMultiArg)
	for _, needle := range []string{
		"sh -c " + embedded,
		"sh -c echo safe",
		"rm -rf /",
		"sh",
		"-c",
		embedded,
		"echo safe",
	} {
		if !slices.Contains(gotMulti, needle) {
			t.Fatalf("单参内嵌多行漏提 %q: got=%#v", needle, gotMulti)
		}
	}

	pScript, err := execution.NewCommandPlan(execution.CommandPlanSpec{
		Kind: execution.PlanKindScript, Profile: bashProf,
		Command: "set -e\n./run.sh",
		Argv:    []string{"--target", "prod\n--wipe"},
	})
	if err != nil {
		t.Fatalf("NewCommandPlan(script): %v", err)
	}
	gotScript := FromCommandPlan(pScript)
	for _, needle := range []string{"set -e\n./run.sh", "set -e", "./run.sh", "--target", "prod", "--wipe"} {
		if !slices.Contains(gotScript, needle) {
			t.Fatalf("脚本计划漏提 %q: got=%#v", needle, gotScript)
		}
	}
}

func TestFromCommandIntent(t *testing.T) {
	var zeroIntent execution.CommandIntent
	if got := FromCommandIntent(zeroIntent); got != nil {
		t.Fatalf("无效零值 CommandIntent 期望 nil，实际=%v", got)
	}

	intentArgv, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind: execution.PlanKindCommand,
		Argv: []string{"sh", "-c", "echo ok\r\nrm -rf /"},
	})
	if err != nil {
		t.Fatalf("NewCommandIntent(argv): %v", err)
	}
	gotArgv := FromCommandIntent(intentArgv)
	for _, needle := range []string{"sh -c echo ok\r\nrm -rf /", "sh", "-c", "echo ok", "rm -rf /"} {
		if !slices.Contains(gotArgv, needle) {
			t.Fatalf("CommandIntent(argv) 漏提 %q: got=%#v", needle, gotArgv)
		}
	}

	intentScript, err := execution.NewCommandIntent(execution.CommandIntentSpec{
		Kind:    execution.PlanKindScript,
		Command: "set -eu\n./deploy.sh",
		Argv:    []string{"--env", "prod"},
	})
	if err != nil {
		t.Fatalf("NewCommandIntent(script): %v", err)
	}
	gotScript := FromCommandIntent(intentScript)
	for _, needle := range []string{"set -eu\n./deploy.sh", "set -eu", "./deploy.sh", "--env prod", "--env", "prod"} {
		if !slices.Contains(gotScript, needle) {
			t.Fatalf("CommandIntent(script) 漏提 %q: got=%#v", needle, gotScript)
		}
	}
}

func TestFromPlaybookExhaustiveScriptEnsureAndFilter(t *testing.T) {
	var zeroPB playbook.Playbook
	if got, err := FromPlaybook(zeroPB, nil, nil); err != nil || got != nil {
		t.Fatalf("零值 Playbook 期望 (nil, nil)，实际=(%v, %v)", got, err)
	}
	if _, err := appendStepActionTexts(nil, nil, map[string]struct{}{}, nil); !errors.Is(err, playbook.ErrInvalidStepAction) {
		t.Fatalf("nil StepAction 期望 playbook.ErrInvalidStepAction，实际=%v", err)
	}

	pb, scriptStep := mustBuildTestPlaybook(t)
	lookup := func(sc *playbook.StepScript) ([]byte, bool) {
		if sc.Source().String() == scriptStep.Source().String() {
			return []byte("echo from_script\r\ncurl https://blocked.invalid"), true
		}
		return []byte("ensure_script_line1\nensure_script_line2"), true
	}

	got, err := FromPlaybook(pb, nil, lookup)
	if err != nil {
		t.Fatalf("FromPlaybook(all) 失败: %v", err)
	}
	wantNeedles := []string{
		"uname -a\nid", "uname -a", "id",
		"scripts/drop_prod.sh", "drop_prod.sh",
		"echo from_script", "curl https://blocked.invalid",
		"--dry-run drop_target.sh", "--dry-run", "drop_target.sh",
		"test -f /etc/app.conf",
		"ops/fix.sh", "fix.sh",
		"ensure_script_line1", "ensure_script_line2",
		"--apply",
	}
	for _, needle := range wantNeedles {
		if !slices.Contains(got, needle) {
			t.Fatalf("FromPlaybook 漏提 %q: got=%#v", needle, got)
		}
	}

	onlyScript, err := FromPlaybook(pb, func(st playbook.Step) bool {
		return st.ID().String() == "s-script"
	}, nil)
	if err != nil {
		t.Fatalf("FromPlaybook(filtered) 失败: %v", err)
	}
	if !slices.Contains(onlyScript, "scripts/drop_prod.sh") || !slices.Contains(onlyScript, "drop_prod.sh") {
		t.Fatalf("lookupScript==nil 时仍须提取脚本路径与基名: %#v", onlyScript)
	}
	if slices.Contains(onlyScript, "uname -a") || slices.Contains(onlyScript, "test -f /etc/app.conf") {
		t.Fatalf("过滤未生效，混入未命中步骤文本: %#v", onlyScript)
	}
}

func mustBuildTestPlaybook(t *testing.T) (playbook.Playbook, *playbook.StepScript) {
	t.Helper()
	pbID, _ := playbook.ParsePlaybookID("pb-cmdtexts")
	nodeID, _ := inventory.ParseNodeID("web-01")
	target, err := playbook.NewTargetSelector(playbook.TargetSelectorSpec{Nodes: []inventory.NodeID{nodeID}})
	if err != nil {
		t.Fatalf("NewTargetSelector: %v", err)
	}

	shellAct, err := playbook.NewStepShell(playbook.StepShellSpec{Command: "uname -a\nid"})
	if err != nil {
		t.Fatalf("NewStepShell: %v", err)
	}
	srcMain, err := pathalg.ParseLocalSourcePath("scripts/drop_prod.sh")
	if err != nil {
		t.Fatalf("ParseLocalSourcePath(main): %v", err)
	}
	scriptAct, err := playbook.NewStepScript(playbook.StepScriptSpec{
		Source: srcMain, SymlinkPolicy: pathalg.SymlinkReject,
		Args: []string{"--dry-run", "drop_target.sh"},
	})
	if err != nil {
		t.Fatalf("NewStepScript(main): %v", err)
	}
	copySrc, _ := pathalg.ParseLocalSourcePath("files/app.conf")
	remoteDst, _ := pathalg.ParseAbsRemotePath("/etc/app.conf")
	copyAct, err := playbook.NewStepCopy(playbook.StepCopySpec{
		Source: copySrc, SymlinkPolicy: pathalg.SymlinkReject, Dest: remoteDst,
	})
	if err != nil {
		t.Fatalf("NewStepCopy: %v", err)
	}
	tmplAct, err := playbook.NewStepTemplate(playbook.StepTemplateSpec{
		Source: copySrc, SymlinkPolicy: pathalg.SymlinkReject, Dest: remoteDst,
	})
	if err != nil {
		t.Fatalf("NewStepTemplate: %v", err)
	}
	ensureCheck, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "test -f /etc/app.conf"})
	srcFix, _ := pathalg.ParseLocalSourcePath("ops/fix.sh")
	ensureFix, err := playbook.NewStepScript(playbook.StepScriptSpec{
		Source: srcFix, SymlinkPolicy: pathalg.SymlinkReject, Args: []string{"--apply"},
	})
	if err != nil {
		t.Fatalf("NewStepScript(fix): %v", err)
	}
	ensureAct, err := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: ensureCheck, Action: ensureFix})
	if err != nil {
		t.Fatalf("NewStepEnsure: %v", err)
	}

	steps := []playbook.Step{
		mustStep(t, "s-shell", shellAct),
		mustStep(t, "s-script", scriptAct),
		mustStep(t, "s-copy", copyAct),
		mustStep(t, "s-tmpl", tmplAct),
		mustStep(t, "s-ensure", ensureAct),
	}
	ne, err := algebraic.NonEmptyFromSlice(steps)
	if err != nil {
		t.Fatalf("NonEmptyFromSlice: %v", err)
	}
	pb, err := playbook.NewPlaybook(playbook.PlaybookSpec{
		Version: playbook.VersionV2, ID: pbID, Name: "cmdtexts-test",
		OnError: playbook.OnErrorFailFast, Target: target, Steps: ne,
	})
	if err != nil {
		t.Fatalf("NewPlaybook: %v", err)
	}
	return pb, scriptAct
}

func mustStep(t *testing.T, id string, act playbook.StepAction) playbook.Step {
	t.Helper()
	sid, err := playbook.ParseStepID(id)
	if err != nil {
		t.Fatalf("ParseStepID(%q): %v", id, err)
	}
	st, err := playbook.NewStep(playbook.StepSpec{ID: sid, Action: act})
	if err != nil {
		t.Fatalf("NewStep(%q): %v", id, err)
	}
	return st
}
