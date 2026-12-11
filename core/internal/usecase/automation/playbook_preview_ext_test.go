package automation_test

import (
	"context"
	"errors"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestRunPlaybook_StepOutputPreviews_ShellScriptEnsureAndCopy(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newAutoRig(t, autoRigOpts{})
	defer rig.close()

	scriptSrc, _ := pathalg.ParseLocalSourcePath("/ops/check.sh")
	copySrc, _ := pathalg.ParseLocalSourcePath("/ops/app.conf")
	mustOK(t, rig.opReadFS.PutFile(scriptSrc, []byte("#!/bin/sh\necho sc\n")), "PutFile script")
	mustOK(t, rig.opReadFS.PutFile(copySrc, []byte("k=v\n")), "PutFile copy")
	srvDir, _ := pathalg.ParseRemotePath("/srv")
	copyDest, _ := pathalg.ParseRemotePath("/srv/app.conf")
	mustOK(t, rig.dialer.rfsFor("web-1", rig.clock).MkdirAll(context.Background(), srvDir, 0o755), "MkdirAll")

	var ensured atomic.Bool
	rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, stderr io.Writer) (execution.ExecutionOutcome, error) {
		switch {
		case cmd.Kind() == execution.PlanKindScript:
			_, _ = io.WriteString(stdout, "script-out-ok\n")
			_, _ = io.WriteString(stderr, "script-warn\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		case cmd.Command() == "echo shell-step":
			_, _ = io.WriteString(stdout, "hello-shell\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		case cmd.Command() == "check-already-ok":
			_, _ = io.WriteString(stdout, "already-converged\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		case cmd.Command() == "check-needs-apply":
			if ensured.Load() {
				return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
			}
			_, _ = io.WriteString(stderr, "not-yet-installed\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
		case cmd.Command() == "apply-install":
			ensured.Store(true)
			_, _ = io.WriteString(stdout, "installed-package-v2\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		default:
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		}
	}

	sh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "echo shell-step"})
	sc, _ := playbook.NewStepScript(playbook.StepScriptSpec{Source: scriptSrc})
	cp, _ := playbook.NewStepCopy(playbook.StepCopySpec{Source: copySrc, Dest: copyDest, Overwrite: true, Atomic: true})
	chkOK, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "check-already-ok"})
	chkNeed, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "check-needs-apply"})
	actApply, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "apply-install"})
	ensUnchanged, _ := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: chkOK, Action: actApply})
	ensChanged, _ := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: chkNeed, Action: actApply})

	pb := mustPlaybookFromSteps(t, "pb-preview", playbook.OnErrorContinue, nil,
		mustStep(t, "s-shell", sh),
		mustStep(t, "s-script", sc),
		mustStep(t, "s-copy", cp),
		mustStep(t, "s-ens-ok", ensUnchanged),
		mustStep(t, "s-ens-chg", ensChanged),
	)
	res, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{makeTargetNode(t, "web-1", "10.1.0.1:22", "web")},
	})
	mustOK(t, err, "RunPlaybook")

	byStep := indexNodeSteps(t, res.Report(), "web-1")
	if byStep["s-shell"].StdoutPreview() != "hello-shell\n" || byStep["s-shell"].StderrPreview() != "" {
		t.Fatalf("s-shell 预览失配: out=%q err=%q", byStep["s-shell"].StdoutPreview(), byStep["s-shell"].StderrPreview())
	}
	if byStep["s-script"].StdoutPreview() != "script-out-ok\n" || byStep["s-script"].StderrPreview() != "script-warn\n" {
		t.Fatalf("s-script 预览失配: out=%q err=%q", byStep["s-script"].StdoutPreview(), byStep["s-script"].StderrPreview())
	}
	if byStep["s-copy"].StdoutPreview() != "" || byStep["s-copy"].StderrPreview() != "" {
		t.Fatalf("s-copy 不应产生命令输出预览: out=%q err=%q", byStep["s-copy"].StdoutPreview(), byStep["s-copy"].StderrPreview())
	}
	if byStep["s-ens-ok"].StdoutPreview() != "already-converged\n" {
		t.Fatalf("s-ens-ok(unchanged) 预览失配: out=%q", byStep["s-ens-ok"].StdoutPreview())
	}
	if byStep["s-ens-chg"].StdoutPreview() != "installed-package-v2\n" || byStep["s-ens-chg"].StderrPreview() != "" {
		t.Fatalf("s-ens-chg(changed + silent post-check) 应保留 apply 输出: out=%q err=%q", byStep["s-ens-chg"].StdoutPreview(), byStep["s-ens-chg"].StderrPreview())
	}
}

func TestRunPlaybook_StepOutputPreviews_BoundedUTF8AndFailureStderr(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newAutoRig(t, autoRigOpts{})
	defer rig.close()

	longPrefix := "START:" + strings.Repeat("中文日志内容\n", 220)
	longTail := "END:final-diagnostic-line\n"
	rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, stderr io.Writer) (execution.ExecutionOutcome, error) {
		switch cmd.Command() {
		case "big-out":
			_, _ = io.WriteString(stdout, longPrefix+longTail)
			_, _ = stderr.Write([]byte("bad-utf8:\xff\xfe:tail\n"))
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		case "fail-cmd":
			_, _ = io.WriteString(stdout, "partial-progress\n")
			_, _ = io.WriteString(stderr, "fatal: nginx.conf line 42 syntax error\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(2), false)
		case "ens-chk-fail":
			_, _ = io.WriteString(stderr, "still-unhealthy-after-apply\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
		case "ens-apply-ok":
			_, _ = io.WriteString(stdout, "restarted-service\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		default:
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		}
	}

	shBig, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "big-out"})
	shFail, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "fail-cmd"})
	chkFail, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "ens-chk-fail"})
	actOK, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "ens-apply-ok"})
	ensFailPost, _ := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: chkFail, Action: actOK})

	pb := mustPlaybookFromSteps(t, "pb-fail-prev", playbook.OnErrorContinue, nil,
		mustStep(t, "s-big", shBig),
		mustStep(t, "s-fail", shFail),
		mustStep(t, "s-ens-fail", ensFailPost),
	)
	res, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{makeTargetNode(t, "web-1", "10.1.0.1:22", "web")},
	})
	if !errors.Is(err, automation.ErrPlaybookFailed) || !res.IsValid() {
		t.Fatalf("期望 ErrPlaybookFailed 且返回有效报表，实际 err=%v valid=%v", err, res.IsValid())
	}

	byStep := indexNodeSteps(t, res.Report(), "web-1")
	bigOut := byStep["s-big"].StdoutPreview()
	bigErr := byStep["s-big"].StderrPreview()
	if len(bigOut) > playbook.MaxStepOutputPreviewBytes || !utf8.ValidString(bigOut) ||
		!strings.HasPrefix(bigOut, "START:") || !strings.Contains(bigOut, "[truncated]") || !strings.HasSuffix(bigOut, longTail) {
		t.Fatalf("超长 UTF-8 头尾折叠失配: len=%d valid=%v out=%q", len(bigOut), utf8.ValidString(bigOut), bigOut)
	}
	if !utf8.ValidString(bigErr) || !strings.Contains(bigErr, "\uFFFD") || !strings.HasSuffix(bigErr, ":tail\n") {
		t.Fatalf("非法 UTF-8 stderr 降级失配: %q", bigErr)
	}
	if byStep["s-fail"].StdoutPreview() != "partial-progress\n" || !strings.Contains(byStep["s-fail"].StderrPreview(), "nginx.conf line 42") {
		t.Fatalf("失败步骤输出预览丢失: out=%q err=%q", byStep["s-fail"].StdoutPreview(), byStep["s-fail"].StderrPreview())
	}
	if byStep["s-ens-fail"].StderrPreview() != "still-unhealthy-after-apply\n" {
		t.Fatalf("Ensure post-check 失败应捕获 post-check stderr，实际=%q", byStep["s-ens-fail"].StderrPreview())
	}
	if _, jErr := res.Report().CanonicalJSON(); jErr != nil {
		t.Fatalf("含多字节与降级预览的 PlaybookReport.CanonicalJSON 失败: %v", jErr)
	}
}

func indexNodeSteps(t *testing.T, rep playbook.PlaybookReport, nodeName string) map[string]playbook.StepExecutionRecord {
	t.Helper()
	for _, nr := range rep.Nodes() {
		if nr.NodeID().String() == nodeName {
			out := make(map[string]playbook.StepExecutionRecord, len(nr.Steps()))
			for _, st := range nr.Steps() {
				out[st.StepID().String()] = st
			}
			return out
		}
	}
	t.Fatalf("报表中未找到节点 %q", nodeName)
	return nil
}

func TestRunPlaybook_StepEnsurePreviewTransitions_NoStalePreCheckLeak(t *testing.T) {
	defer goleak.VerifyNone(t)
	rig := newAutoRig(t, autoRigOpts{})
	defer rig.close()

	copySrc, _ := pathalg.ParseLocalSourcePath("/ops/ensure.conf")
	mustOK(t, rig.opReadFS.PutFile(copySrc, []byte("ok=1\n")), "PutFile ensure.conf")
	srvDir, _ := pathalg.ParseRemotePath("/srv")
	copyDestOK, _ := pathalg.ParseRemotePath("/srv/ensure.conf")
	copyDestConflict, _ := pathalg.ParseRemotePath("/srv/existing.conf")
	rfs := rig.dialer.rfsFor("web-1", rig.clock)
	mustOK(t, rfs.MkdirAll(context.Background(), srvDir, 0o755), "MkdirAll")
	writeSpec, _ := ports.NewRemoteWriteSpec(ports.RemoteWriteSpecInput{Perm: 0o644, AtomicRename: true})
	_, wErr := rfs.WriteFileAtomic(context.Background(), copyDestConflict, writeSpec, strings.NewReader("locked"))
	mustOK(t, wErr, "seed existing.conf")

	var copyDone, silentShellDone, silentPostApplied atomic.Bool
	rig.dialer.onCmd = func(_ context.Context, _ string, cmd execution.CommandPlan, _ []byte, stdout, stderr io.Writer) (execution.ExecutionOutcome, error) {
		switch cmd.Command() {
		case "chk-copy-ok":
			if copyDone.Swap(true) {
				return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
			}
			_, _ = io.WriteString(stderr, "stale-precheck-copy-missing\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
		case "chk-silent-shell":
			if silentShellDone.Load() {
				return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
			}
			_, _ = io.WriteString(stderr, "stale-precheck-shell-missing\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
		case "apply-silent-shell":
			silentShellDone.Store(true)
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		case "chk-copy-fail":
			_, _ = io.WriteString(stderr, "stale-precheck-before-copy-fail\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
		case "chk-silent-post-fail":
			if silentPostApplied.Load() {
				return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
			}
			_, _ = io.WriteString(stderr, "initial-precheck-miss\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(1), false)
		case "apply-with-stdout":
			silentPostApplied.Store(true)
			_, _ = io.WriteString(stdout, "apply-succeeded-stdout\n")
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		default:
			return execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
		}
	}

	ensCopyOK := mustBuildEnsureCopyStep(t, "chk-copy-ok", copySrc, copyDestOK, true)
	ensCopyFail := mustBuildEnsureCopyStep(t, "chk-copy-fail", copySrc, copyDestConflict, false)
	chkSilentSh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "chk-silent-shell"})
	actSilentSh, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "apply-silent-shell"})
	ensSilentSh, _ := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: chkSilentSh, Action: actSilentSh})
	chkPostFail, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "chk-silent-post-fail"})
	actWithOut, _ := playbook.NewStepShell(playbook.StepShellSpec{Command: "apply-with-stdout"})
	ensSilentPostFail, _ := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: chkPostFail, Action: actWithOut})

	pb := mustPlaybookFromSteps(t, "pb-ensure-clean", playbook.OnErrorContinue, nil,
		mustStep(t, "s-ens-copy-ok", ensCopyOK),
		mustStep(t, "s-ens-silent-sh", ensSilentSh),
		mustStep(t, "s-ens-copy-fail", ensCopyFail),
		mustStep(t, "s-ens-silent-post-fail", ensSilentPostFail),
	)
	res, err := rig.svc.RunPlaybook(context.Background(), automation.PlaybookRequest{
		Playbook: pb, Targets: []automation.TargetNode{makeTargetNode(t, "web-1", "10.1.0.1:22", "web")},
	})
	if !errors.Is(err, automation.ErrPlaybookFailed) || !res.IsValid() {
		t.Fatalf("期望 ErrPlaybookFailed 且返回有效报表: err=%v valid=%v", err, res.IsValid())
	}
	byStep := indexNodeSteps(t, res.Report(), "web-1")
	assertEnsureStepCleanPreview(t, byStep["s-ens-copy-ok"], playbook.StepStatusChanged)
	assertEnsureStepCleanPreview(t, byStep["s-ens-silent-sh"], playbook.StepStatusChanged)
	assertEnsureStepCleanPreview(t, byStep["s-ens-copy-fail"], playbook.StepStatusFailed)
	assertEnsureStepCleanPreview(t, byStep["s-ens-silent-post-fail"], playbook.StepStatusFailed)
}

func mustBuildEnsureCopyStep(t *testing.T, checkCmd string, src pathalg.LocalSourcePath, dest pathalg.RemotePath, overwrite bool) *playbook.StepEnsure {
	t.Helper()
	chk, err := playbook.NewStepShell(playbook.StepShellSpec{Command: checkCmd})
	mustOK(t, err, "NewStepShell")
	cp, err := playbook.NewStepCopy(playbook.StepCopySpec{Source: src, Dest: dest, Overwrite: overwrite, Atomic: true})
	mustOK(t, err, "NewStepCopy")
	ens, err := playbook.NewStepEnsure(playbook.StepEnsureSpec{Check: chk, Action: cp})
	mustOK(t, err, "NewStepEnsure")
	return ens
}

func assertEnsureStepCleanPreview(t *testing.T, rec playbook.StepExecutionRecord, wantStatus playbook.StepStatus) {
	t.Helper()
	if rec.Status() != wantStatus || rec.StdoutPreview() != "" || rec.StderrPreview() != "" {
		t.Fatalf("步骤 %s 状态或摘要异常: status=%s(want=%s) out=%q err=%q",
			rec.StepID(), rec.Status(), wantStatus, rec.StdoutPreview(), rec.StderrPreview())
	}
}
