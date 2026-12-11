package cmdops

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

func TestRenderPlaybookTree_BilingualBadgesDurationsStderrAndNoPrefix(t *testing.T) {
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	yamlDoc := "version: 2\nid: deploy-app\nname: Deploy\non_error: fail_fast\ntarget:\n  nodes: [ubuntu]\n" +
		"steps:\n  - id: check\n    action:\n      kind: shell\n      command: uname -a\n" +
		"  - id: fail-step\n    action:\n      kind: shell\n      command: exit 2\n" +
		"  - id: after\n    action:\n      kind: shell\n      command: echo never\n"
	pb, err := DecodePlaybookDocument([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("DecodePlaybookDocument: %v", err)
	}
	nodeID, _ := inventory.ParseNodeID("node-ubuntu-1")
	s1, _ := playbook.ParseStepID("check")
	s2, _ := playbook.ParseStepID("fail-step")
	s3, _ := playbook.ParseStepID("after")
	outOK, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	outFail, _ := execution.NewOutcomeCompleted(execution.NewExitCode(2), false)
	r1, _ := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
		NodeID: nodeID, StepID: s1, Status: playbook.StepStatusChanged,
		Outcome: algebraic.Some[execution.ExecutionOutcome](outOK), Duration: algebraic.FromStdDuration(97017021 * time.Nanosecond),
	})
	r2, _ := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
		NodeID: nodeID, StepID: s2, Status: playbook.StepStatusFailed,
		Outcome: algebraic.Some[execution.ExecutionOutcome](outFail), Duration: algebraic.FromStdDuration(12450000 * time.Nanosecond),
		Message: "non-zero exit status", StderrPreview: "permission denied on /etc/app.conf\nline 2",
	})
	r3, _ := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
		NodeID: nodeID, StepID: s3, Status: playbook.StepStatusAborted,
		Duration: algebraic.ZeroDuration(), Message: "aborted after fail_fast on fail-step",
	})
	rep, err := playbook.FoldPlaybookReport(pb, []playbook.StepExecutionRecord{r1, r2, r3})
	if err != nil {
		t.Fatalf("FoldPlaybookReport: %v", err)
	}
	aliases := map[inventory.NodeID]string{nodeID: "ubuntu"}
	runErr := errors.New("usecase/automation: one or more playbook steps failed")

	var outZH, errZH bytes.Buffer
	rtZH := &clikit.Runtime{Stdout: &outZH, Stderr: &errZH, Catalog: cat, Localizer: cat.For(domi18n.LocaleZh)}
	renderPlaybookTree(rtZH, pb, playbookArgs{}, aliases, rep, 110123456*time.Nanosecond, false, runErr)
	gotZH := outZH.String()
	for _, want := range []string{"ubuntu (node-ubuntu-1)", "97ms", "110ms", "[变更]", "[失败]", "[已中止]", "退出码=2", "stderr: permission denied on /etc/app.conf", "0 节点成功 · 1 节点失败"} {
		if !strings.Contains(gotZH, want) {
			t.Fatalf("ZH tree missing %q:\n%s", want, gotZH)
		}
	}
	if strings.Contains(gotZH, "97.017021ms") || strings.Contains(gotZH, "{") || strings.Contains(errZH.String(), "usecase/automation:") {
		t.Fatalf("raw duration, unresolved placeholder, or package prefix leaked: out=%q err=%q", gotZH, errZH.String())
	}

	var outEN, errEN bytes.Buffer
	rtEN := &clikit.Runtime{Stdout: &outEN, Stderr: &errEN, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn)}
	renderPlaybookTree(rtEN, pb, playbookArgs{}, aliases, rep, 110123456*time.Nanosecond, false, runErr)
	gotEN := outEN.String()
	for _, want := range []string{"ubuntu (node-ubuntu-1)", "[CHANGED]", "[FAILED]", "[ABORTED]", "exit=2", "stderr: permission denied on /etc/app.conf", "0 succeeded · 1 failed"} {
		if !strings.Contains(gotEN, want) {
			t.Fatalf("EN tree missing %q:\n%s", want, gotEN)
		}
	}
	if strings.Contains(gotEN, "{") || strings.Contains(errEN.String(), "usecase/automation:") {
		t.Fatalf("EN leaked unresolved placeholder or internal prefix: out=%q err=%q", gotEN, errEN.String())
	}
}

func buildAllStatusPlaybookFixture(t *testing.T) (playbook.Playbook, playbook.PlaybookReport, map[inventory.NodeID]string) {
	t.Helper()
	yamlDoc := `version: 2
id: color-pb
name: Color Playbook
on_error: continue
target:
  nodes: [web-1]
steps:
  - id: st-ok
    action: {kind: shell, command: echo ok}
  - id: st-chg
    action: {kind: shell, command: echo changed}
  - id: st-skip
    action: {kind: shell, command: echo skip}
  - id: st-fail
    action: {kind: copy, source: a.conf, dest: /etc/a.conf}
  - id: st-abort
    action: {kind: shell, command: echo abort}
  - id: st-unk
    action: {kind: shell, command: echo unknown}
`
	pb, err := DecodePlaybookDocument([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("DecodePlaybookDocument: %v", err)
	}
	nodeID, _ := inventory.ParseNodeID("node-web-1")
	outOK, _ := execution.NewOutcomeCompleted(execution.NewExitCode(0), false)
	outFail, _ := execution.NewOutcomeCompleted(execution.NewExitCode(2), false)
	specs := []struct {
		id     string
		status playbook.StepStatus
		out    algebraic.Option[execution.ExecutionOutcome]
		dur    time.Duration
		msg    string
		stderr string
	}{
		{"st-ok", playbook.StepStatusSucceeded, algebraic.Some[execution.ExecutionOutcome](outOK), 12 * time.Millisecond, "", ""},
		{"st-chg", playbook.StepStatusChanged, algebraic.Some[execution.ExecutionOutcome](outOK), 34 * time.Millisecond, "", ""},
		{"st-skip", playbook.StepStatusSkipped, algebraic.None[execution.ExecutionOutcome](), 0, "tag mismatch", ""},
		{
			"st-fail", playbook.StepStatusFailed, algebraic.Some[execution.ExecutionOutcome](outFail), 56 * time.Millisecond,
			"remote file already exists; no such file \x1b[31mINJ\x1b[0m",
			"\x1b[32mSPOOF\x1b[0m\x1b]52;c;ZXZpbA==\x07boom\u202e",
		},
		{"st-abort", playbook.StepStatusAborted, algebraic.None[execution.ExecutionOutcome](), 0, "aborted after fail_fast", ""},
		{"st-unk", playbook.StepStatusOutcomeUnknown, algebraic.None[execution.ExecutionOutcome](), 78 * time.Millisecond, "connection dropped", ""},
	}
	recs := make([]playbook.StepExecutionRecord, 0, len(specs))
	for _, sp := range specs {
		sid, _ := playbook.ParseStepID(sp.id)
		r, rErr := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
			NodeID: nodeID, StepID: sid, Status: sp.status, Outcome: sp.out,
			Duration: algebraic.FromStdDuration(sp.dur), Message: sp.msg, StderrPreview: sp.stderr,
		})
		if rErr != nil {
			t.Fatalf("NewStepExecutionRecord(%s): %v", sp.id, rErr)
		}
		recs = append(recs, r)
	}
	rep, err := playbook.FoldPlaybookReport(pb, recs)
	if err != nil {
		t.Fatalf("FoldPlaybookReport: %v", err)
	}
	aliases := map[inventory.NodeID]string{nodeID: "\x1b[31mweb\x1b[0m\x1b]52;c;bad\x07-prod\u202e"}
	return pb, rep, aliases
}

func TestRenderPlaybookTree_ColorParityCJKAlignmentAndSanitize(t *testing.T) {
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	pb, rep, aliases := buildAllStatusPlaybookFixture(t)
	runErr := errors.New("usecase/automation: playbook failed")
	ttyCaps := termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}
	noColorCaps := ttyCaps
	noColorCaps.Env.NoColor = "1"

	renderMode := func(locale domi18n.Locale, host termstyle.HostCaps, mode algebraic.Option[termstyle.Mode]) (string, string) {
		var out, errBuf bytes.Buffer
		rt := &clikit.Runtime{
			Stdout: &out, Stderr: &errBuf, Catalog: cat, Localizer: cat.For(locale),
			HostColor: host, PreScannedColor: mode,
		}
		renderPlaybookTree(rt, pb, playbookArgs{}, aliases, rep, 180*time.Millisecond, true, runErr)
		return out.String(), errBuf.String()
	}

	plainOut, plainErr := renderMode(domi18n.LocaleZh, termstyle.HostCaps{}, algebraic.None[termstyle.Mode]())
	neverOut, neverErr := renderMode(domi18n.LocaleZh, ttyCaps, algebraic.Some(termstyle.ModeNever))
	noColOut, noColErr := renderMode(domi18n.LocaleZh, noColorCaps, algebraic.None[termstyle.Mode]())
	alwaysOut, alwaysErr := renderMode(domi18n.LocaleZh, termstyle.HostCaps{}, algebraic.Some(termstyle.ModeAlways))

	if plainOut != neverOut || plainOut != noColOut || plainErr != neverErr || plainErr != noColErr {
		t.Fatalf("disabled modes must be byte-for-byte identical:\nplainOut=%q\nneverOut=%q\nnoColOut=%q", plainOut, neverOut, noColOut)
	}
	if strings.Contains(plainOut, "\x1b") || strings.Contains(plainErr, "\x1b") {
		t.Fatalf("disabled mode must emit zero ANSI: out=%q err=%q", plainOut, plainErr)
	}
	if strings.Contains(plainOut, "52;c") || strings.ContainsRune(plainOut, '\u202e') {
		t.Fatalf("disabled mode must strip injected OSC/Bidi: %q", plainOut)
	}
	assertPlaybookColoredSanitizedAndAligned(t, alwaysOut, alwaysErr, plainOut, plainErr)
}

func assertPlaybookColoredSanitizedAndAligned(t *testing.T, alwaysOut, alwaysErr, plainOut, plainErr string) {
	t.Helper()
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	for _, want := range []string{
		st.Accent("web-prod (node-web-1)"),
		st.Success("[成功]"),
		st.Changed("[变更]"),
		st.Muted("[跳过]"),
		st.Error("[失败]"),
		st.Warn("[已中止]"),
		st.Warn("[终态未知]"),
		st.Label("stderr:"),
		st.Error("SPOOFboom"),
		st.Muted("(12ms)"),
	} {
		if !strings.Contains(alwaysOut, want) {
			t.Fatalf("--color=always playbook stdout missing %q:\n%q", want, alwaysOut)
		}
	}
	if strings.Contains(alwaysOut, "\x1b[32mSPOOF") || strings.Contains(alwaysOut, "52;c") || strings.ContainsRune(alwaysOut, '\u202e') {
		t.Fatalf("--color=always leaked injected escape sequences: %q", alwaysOut)
	}
	if !strings.Contains(alwaysErr, "\x1b[33mxops:") || !strings.Contains(alwaysErr, st.ErrorStrong("xops:")) {
		t.Fatalf("--color=always stderr missing styled warn/err: %q", alwaysErr)
	}
	assertPlaybookStripParity(t, alwaysOut, plainOut)
	assertPlaybookStripParity(t, alwaysErr, plainErr)
	assertPlaybookCJKStepAlignment(t, alwaysOut)
	assertPlaybookCJKStepAlignment(t, plainOut)
}

func assertPlaybookStripParity(t *testing.T, colored, plain string) {
	t.Helper()
	cLines := strings.Split(colored, "\n")
	pLines := strings.Split(plain, "\n")
	if len(cLines) != len(pLines) {
		t.Fatalf("line count mismatch: colored=%d plain=%d", len(cLines), len(pLines))
	}
	for i := range cLines {
		if got := termkit.SanitizeDisplay(cLines[i]); got != pLines[i] {
			t.Fatalf("line %d stripped mismatch:\ngot =%q\nwant=%q", i, got, pLines[i])
		}
	}
}

func assertPlaybookCJKStepAlignment(t *testing.T, rendered string) {
	t.Helper()
	stepIDs := []string{"st-ok", "st-chg", "st-skip", "st-fail", "st-abort", "st-unk"}
	wantCol := -1
	matched := 0
	for _, line := range strings.Split(rendered, "\n") {
		for _, sid := range stepIDs {
			idx := strings.Index(line, sid)
			if idx < 0 {
				continue
			}
			col := termkit.VisibleWidth(line[:idx])
			if wantCol < 0 {
				wantCol = col
			} else if col != wantCol {
				t.Fatalf("CJK step badge misalignment for %s: col=%d want=%d line=%q", sid, col, wantCol, line)
			}
			matched++
		}
	}
	if matched != len(stepIDs) {
		t.Fatalf("expected %d aligned step rows, matched %d in:\n%s", len(stepIDs), matched, rendered)
	}
}

func TestRenderPlaybookResult_VaultLockedHintAndJSONIsolation(t *testing.T) {
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	pb, lockedRep, aliases := buildVaultLockedPlaybookFixture(t, "vault_locked")
	_, normalFailRep, _ := buildVaultLockedPlaybookFixture(t, "lease_failed")
	lockedErr := errors.Join(engine.ErrAuthFailed, engine.ErrVaultLocked)

	for _, tc := range []struct {
		name   string
		locale domi18n.Locale
	}{
		{"en", domi18n.LocaleEn},
		{"zh", domi18n.LocaleZh},
	} {
		loc := cat.For(tc.locale)
		wantHint := loc.T(i18n.KeyCLIHintVaultLocked)

		assertInvalidPlaybookVaultLockedHintAndJSON(t, cat, loc, pb, aliases, lockedErr, wantHint, tc.name)
		assertValidPlaybookStepVaultLockedHint(t, cat, loc, pb, aliases, lockedRep, normalFailRep, wantHint, tc.name)
	}
}

func assertInvalidPlaybookVaultLockedHintAndJSON(
	t *testing.T,
	cat *i18n.Catalog,
	loc *i18n.Localizer,
	pb playbook.Playbook,
	aliases map[inventory.NodeID]string,
	lockedErr error,
	wantHint, label string,
) {
	t.Helper()
	var zeroRes engine.PlaybookRunResult
	var outInv, errInv bytes.Buffer
	rtInv := &clikit.Runtime{Stdout: &outInv, Stderr: &errInv, Catalog: cat, Localizer: loc}
	if code := renderPlaybookRunResult(rtInv, pb, playbookArgs{}, aliases, zeroRes, lockedErr, false, clikit.OperationTrace{}); code != clikit.ExitGeneral {
		t.Fatalf("%s invalid result code=%d want %d", label, code, clikit.ExitGeneral)
	}
	if !strings.Contains(errInv.String(), wantHint) {
		t.Fatalf("%s invalid result stderr missing vault-locked hint: %q", label, errInv.String())
	}

	var outJ, errJ bytes.Buffer
	rtJ := &clikit.Runtime{Stdout: &outJ, Stderr: &errJ, Catalog: cat, Localizer: loc}
	if code := renderPlaybookRunResult(rtJ, pb, playbookArgs{}, aliases, zeroRes, lockedErr, true, clikit.OperationTrace{}); code != clikit.ExitGeneral {
		t.Fatalf("%s json code=%d want %d", label, code, clikit.ExitGeneral)
	}
	if errJ.Len() != 0 || strings.Contains(outJ.String(), wantHint) {
		t.Fatalf("%s json polluted: stdout=%q stderr=%q", label, outJ.String(), errJ.String())
	}
}

func assertValidPlaybookStepVaultLockedHint(
	t *testing.T,
	cat *i18n.Catalog,
	loc *i18n.Localizer,
	pb playbook.Playbook,
	aliases map[inventory.NodeID]string,
	lockedRep, normalFailRep playbook.PlaybookReport,
	wantHint, label string,
) {
	t.Helper()
	// Realistic Engine.RunPlaybook error: ErrPlaybookFailed (does NOT wrap ErrVaultLocked) + step OutcomeNotStarted{Code: "vault_locked"}
	pbFailedErr := domi18n.Sentinel(domi18n.KeyUCAutoPlaybookFailed)
	var outTree, errTree bytes.Buffer
	rtTree := &clikit.Runtime{Stdout: &outTree, Stderr: &errTree, Catalog: cat, Localizer: loc}
	renderPlaybookTree(rtTree, pb, playbookArgs{}, aliases, lockedRep, 10*time.Millisecond, false, pbFailedErr)
	if cnt := strings.Count(errTree.String(), wantHint); cnt != 1 {
		t.Fatalf("%s tree stderr want exactly 1 vault-locked hint, got %d: %q", label, cnt, errTree.String())
	}

	// Non-vault step failure (e.g. lease_failed) with ErrPlaybookFailed must NOT emit vault-locked hint
	var outNorm, errNorm bytes.Buffer
	rtNorm := &clikit.Runtime{Stdout: &outNorm, Stderr: &errNorm, Catalog: cat, Localizer: loc}
	renderPlaybookTree(rtNorm, pb, playbookArgs{}, aliases, normalFailRep, 10*time.Millisecond, false, pbFailedErr)
	if strings.Contains(errNorm.String(), wantHint) {
		t.Fatalf("%s non-vault failure must not emit vault-locked hint: %q", label, errNorm.String())
	}
}

func buildVaultLockedPlaybookFixture(t *testing.T, stepCode string) (playbook.Playbook, playbook.PlaybookReport, map[inventory.NodeID]string) {
	t.Helper()
	yamlDoc := `version: 2
id: locked-pb
name: Locked Vault Playbook
on_error: continue
target:
  nodes: [web-1, web-2]
steps:
  - id: st-1
    action: {kind: shell, command: uname -a}
`
	pb, err := DecodePlaybookDocument([]byte(yamlDoc))
	if err != nil {
		t.Fatalf("DecodePlaybookDocument: %v", err)
	}
	n1, _ := inventory.ParseNodeID("web-1")
	n2, _ := inventory.ParseNodeID("web-2")
	st1, _ := playbook.ParseStepID("st-1")
	nsOut, err := execution.NewOutcomeNotStarted(execution.StartPhaseDial, stepCode, "secret vault is locked")
	if err != nil {
		t.Fatalf("NewOutcomeNotStarted: %v", err)
	}
	r1, _ := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
		NodeID: n1, StepID: st1, Status: playbook.StepStatusFailed,
		Outcome: algebraic.Some[execution.ExecutionOutcome](nsOut), Message: "secret vault is locked",
	})
	r2, _ := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
		NodeID: n2, StepID: st1, Status: playbook.StepStatusFailed,
		Outcome: algebraic.Some[execution.ExecutionOutcome](nsOut), Message: "secret vault is locked",
	})
	rep, err := playbook.FoldPlaybookReport(pb, []playbook.StepExecutionRecord{r1, r2})
	if err != nil {
		t.Fatalf("FoldPlaybookReport: %v", err)
	}
	return pb, rep, map[inventory.NodeID]string{n1: "web-1", n2: "web-2"}
}
