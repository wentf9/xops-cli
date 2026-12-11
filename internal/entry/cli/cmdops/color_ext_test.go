package cmdops_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type colorRunFunc func(rt *clikit.Runtime, extraArgs []string) int

func newColorOpsRuntime(
	t *testing.T,
	locale domi18n.Locale,
	host termstyle.HostCaps,
	stdin string,
	runner any,
) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{
		Stdin:           strings.NewReader(stdin),
		Stdout:          &out,
		Stderr:          &errBuf,
		ShutdownTimeout: time.Second,
		Catalog:         cat,
		Localizer:       cat.For(locale),
		HostColor:       host,
	}
	if runner != nil {
		rt.EngineFactory = func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return opsHandle(runner), nil
		}
	}
	return rt, &out, &errBuf
}

func assertStripLinesParity(t *testing.T, label, colored, plain string) {
	t.Helper()
	cLines := strings.Split(colored, "\n")
	pLines := strings.Split(plain, "\n")
	if len(cLines) != len(pLines) {
		t.Fatalf("%s 行数不一致: colored=%d plain=%d\ncolored=%q\nplain=%q", label, len(cLines), len(pLines), colored, plain)
	}
	for i := range cLines {
		if got := termkit.SanitizeDisplay(cLines[i]); got != pLines[i] {
			t.Fatalf("%s 第 %d 行去色后与素文本不等:\ngot =%q\nwant=%q", label, i, got, pLines[i])
		}
	}
}

func assertValidNoANSIJSON(t *testing.T, label, rawOut, rawErr string) {
	t.Helper()
	if strings.Contains(rawOut, "\x1b") || strings.Contains(rawErr, "\x1b") {
		t.Fatalf("%s --json --color=always 不得含任何 ANSI 字节: out=%q err=%q", label, rawOut, rawErr)
	}
	var anyVal any
	if err := jsonv2.Unmarshal([]byte(rawOut), &anyVal); err != nil {
		t.Fatalf("%s --json --color=always 输出不是合法 JSON: %v\nraw=%q", label, err, rawOut)
	}
}

type colorMatrixSpec struct {
	label     string
	wantCode  int
	buildRT   func(host termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer)
	run       colorRunFunc
	wantANSI  []string
	checkJSON bool
}

func assertColorMatrix(t *testing.T, spec colorMatrixSpec) (alwaysOut, plainOut string) {
	t.Helper()
	tty := termstyle.HostCaps{
		Stdout: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
		Stderr: termstyle.StreamCaps{IsTTY: true, VTEnabled: true},
	}
	plainOut, plainErr := runColorMatrixMode(t, spec.label+" plain", spec, termstyle.HostCaps{}, nil)
	if strings.Contains(plainOut, "\x1b") || strings.Contains(plainErr, "\x1b") {
		t.Fatalf("%s non-TTY 禁用态不得输出 ANSI: out=%q err=%q", spec.label, plainOut, plainErr)
	}
	assertDisabledParity(t, spec, tty, plainOut, plainErr)
	alwaysOut, _ = runColorMatrixMode(t, spec.label+" --color=always", spec, termstyle.HostCaps{}, []string{"--color=always"})
	for _, want := range spec.wantANSI {
		if !strings.Contains(alwaysOut, want) {
			t.Fatalf("%s --color=always 缺少着色片段 %q:\n%q", spec.label, want, alwaysOut)
		}
	}
	assertStripLinesParity(t, spec.label, alwaysOut, plainOut)
	if spec.checkJSON {
		outJSON, errJSON := runColorMatrixMode(t, spec.label+" --json --color=always", spec, tty, []string{"--json", "--color=always"})
		assertValidNoANSIJSON(t, spec.label, outJSON, errJSON)
	}
	return alwaysOut, plainOut
}

func runColorMatrixMode(t *testing.T, tag string, spec colorMatrixSpec, host termstyle.HostCaps, extra []string) (string, string) {
	t.Helper()
	rt, out, errBuf := spec.buildRT(host)
	if code := spec.run(rt, extra); code != spec.wantCode {
		t.Fatalf("%s exit=%d want=%d err=%q", tag, code, spec.wantCode, errBuf.String())
	}
	return out.String(), errBuf.String()
}

func assertDisabledParity(t *testing.T, spec colorMatrixSpec, tty termstyle.HostCaps, plainOut, plainErr string) {
	t.Helper()
	neverOut, neverErr := runColorMatrixMode(t, spec.label+" --color=never", spec, tty, []string{"--color=never"})
	if neverOut != plainOut || neverErr != plainErr {
		t.Fatalf("%s --color=never (TTY) 必须与非 TTY 逐字节一致:\ngot =%q\nwant=%q", spec.label, neverOut, plainOut)
	}
	noColorTTY := tty
	noColorTTY.Env.NoColor = "1"
	noColOut, noColErr := runColorMatrixMode(t, spec.label+" NO_COLOR=1", spec, noColorTTY, nil)
	if noColOut != plainOut || noColErr != plainErr {
		t.Fatalf("%s NO_COLOR=1 (TTY) 必须与非 TTY 逐字节一致:\ngot =%q\nwant=%q", spec.label, noColOut, plainOut)
	}
}

func TestColor_PlaybookValidateInitSchemaAndRunWarnings(t *testing.T) {
	defer goleak.VerifyNone(t)
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	yamlDoc := "version: 2\nid: deploy-web\nname: Deploy Web\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    action:\n      kind: shell\n      command: uname -a\n"

	assertColorMatrix(t, colorMatrixSpec{
		label: "playbook validate", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: func(host termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
			return newColorOpsRuntime(t, domi18n.LocaleEn, host, yamlDoc, nil)
		},
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunPlaybook(context.Background(), rt, append([]string{"validate", "--stdin"}, extra...))
		},
		wantANSI: []string{st.Success("playbook valid:"), st.Accent("deploy-web")},
	})

	alwaysInit, _ := assertColorMatrix(t, colorMatrixSpec{
		label: "playbook init file", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: func(host termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
			rt, out, errBuf := newColorOpsRuntime(t, domi18n.LocaleEn, host, "", nil)
			rt.Hooks.WriteOperatorFile = func(context.Context, string, []byte) error { return nil }
			return rt, out, errBuf
		},
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunPlaybook(context.Background(), rt, append([]string{"init", "deploy\x1b[31mINJ\x1b[0m.yaml"}, extra...))
		},
		wantANSI: []string{st.Success("Created playbook template: deployINJ.yaml"), st.Hint("Hint: run 'xops playbook validate deployINJ.yaml' to verify syntax.")},
	})
	if strings.Contains(alwaysInit, "\x1b[31mINJ") {
		t.Fatalf("playbook init 泄露注入转义: %q", alwaysInit)
	}
	rtInitOut, outInit, _ := newColorOpsRuntime(t, domi18n.LocaleEn, termstyle.HostCaps{}, "", nil)
	if code := cmdops.RunPlaybook(context.Background(), rtInitOut, []string{"init", "--color=always"}); code != clikit.ExitOK || strings.Contains(outInit.String(), "\x1b") {
		t.Fatalf("playbook init 输出到 stdout 的原始 YAML 严禁注入 ANSI: code=%d out=%q", code, outInit.String())
	}

	assertColorMatrix(t, colorMatrixSpec{
		label: "playbook schema", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: func(host termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
			return newColorOpsRuntime(t, domi18n.LocaleEn, host, "", nil)
		},
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunPlaybook(context.Background(), rt, append([]string{"schema"}, extra...))
		},
		wantANSI: []string{
			st.Heading("XOps Playbook v2 Schema Reference"),
			st.Heading("Top-Level Fields:"),
			st.Hint("Tip: run 'xops playbook schema --json' for machine-readable JSON Schema, or 'xops playbook init' for a starter YAML."),
		},
	})

	assertPlaybookRunInvalidColor(t, st)
}

func assertPlaybookRunInvalidColor(t *testing.T, st termstyle.Styler) {
	t.Helper()
	copyYAML := "version: 2\nid: cp\nname: cp\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    action:\n      kind: copy\n      source: app.conf\n      dest: /tmp/app.conf\n"
	stub := &playbookTreeStub{runErr: engine.ErrNotFound}

	rtWarn, _, errWarn := newColorOpsRuntime(t, domi18n.LocaleEn, termstyle.HostCaps{}, copyYAML, stub)
	if code := cmdops.RunPlaybook(context.Background(), rtWarn, []string{"run", "--stdin", "--color=always"}); code != clikit.ExitGeneral {
		t.Fatalf("expected ExitGeneral, got %d", code)
	}
	if !strings.Contains(errWarn.String(), st.ErrorStrong("xops:")) || !strings.Contains(errWarn.String(), "\x1b[33mxops: Hint:") {
		t.Fatalf("playbook run stderr 应同时包含粗红错误前缀与黄色提示: %q", errWarn.String())
	}

	rtJSON, outJSON, errJSON := newColorOpsRuntime(t, domi18n.LocaleEn, termstyle.HostCaps{}, copyYAML, stub)
	if code := cmdops.RunPlaybook(context.Background(), rtJSON, []string{"run", "--stdin", "--json", "--color=always"}); code != clikit.ExitGeneral {
		t.Fatalf("expected ExitGeneral for json error, got %d", code)
	}
	assertValidNoANSIJSON(t, "playbook run invalid json", outJSON.String(), errJSON.String())
}

func buildColorDoctorStub(t *testing.T) *m2DoctorStub {
	t.Helper()
	stUnlocked := mustDecodeVaultStatus(t, `{"state":"unlocked","known_stores":["primary"],"unlock_mode":"passphrase"}`)
	stLocked := mustDecodeVaultStatus(t, `{"state":"locked","known_stores":["backup"],"detail":"sealed on disk"}`)
	stUninit := mustDecodeVaultStatus(t, `{"state":"uninitialized","known_stores":["offline"]}`)
	stStandby := mustDecodeVaultStatus(t, `{"state":"locked","known_stores":["ci"],"unlock_mode":"key_file","non_interactive":true}`)
	return &m2DoctorStub{
		invRep: engine.InventoryDoctorRep{
			Healthy:    true,
			HostCount:  1,
			ErrorCount: 0,
			WarnCount:  1,
			Findings: []engine.DoctorFinding{
				{Severity: engine.DoctorSeverityInfo, Code: "unused_host", Subject: "\x1b[31mhost-a\x1b[0m\x1b]52;c;bad\x07\u202e", Message: "unused \x1b[32mSPOOF\x1b[0m"},
				{Severity: engine.DoctorSeverityWarn, Code: "vault_uninitialized", Subject: "offline", Message: "vault not initialized"},
			},
		},
		vaultRep: engine.CredentialDoctorRep{
			Healthy: false,
			StoreStatuses: map[string]engine.VaultStatus{
				"primary":                     stUnlocked,
				"\x1b[31mbackup\x1b[0m\u202e": stLocked,
				"offline":                     stUninit,
				"ci":                          stStandby,
			},
			Findings: []engine.DoctorFinding{
				{Severity: engine.DoctorSeverityError, Code: "secret_missing", Subject: "offline/sec-1", Message: "missing secret"},
				{Severity: engine.DoctorSeverityWarn, Code: "vault_uninitialized", Subject: "offline", Message: "vault not initialized"},
			},
		},
	}
}

func TestColor_DoctorAndDoctorFix(t *testing.T) {
	defer goleak.VerifyNone(t)
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	docStub := buildColorDoctorStub(t)

	alwaysDoc, _ := assertColorMatrix(t, colorMatrixSpec{
		label: "doctor all", wantCode: clikit.ExitGeneral, checkJSON: true,
		buildRT: func(host termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
			return newColorOpsRuntime(t, domi18n.LocaleEn, host, "", docStub)
		},
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunDoctor(context.Background(), rt, append([]string{"--scope", "all"}, extra...))
		},
		wantANSI: []string{
			st.ErrorStrong("issues found"),
			st.Success("healthy"),
			st.Success("unlocked"),
			st.Warn("locked"),
			st.Warn("uninitialized"),
			st.Info("ready (auto-unlock via key_file)"),
			st.Muted(" unlock_mode=passphrase"),
			st.ErrorStrong("error"),
			st.Warn("warn"),
			st.Info("info"),
			st.Accent("backup"),
			st.Accent("host-a"),
			st.Accent("offline/sec-1"),
			st.Hint("    Hint: run 'xops creds init --store offline' to initialize the offline vault"),
		},
	})
	if strings.Contains(alwaysDoc, "\x1b[31mhost-a") || strings.Contains(alwaysDoc, "52;c") || strings.Contains(alwaysDoc, "\x1b[32mSPOOF") || strings.ContainsRune(alwaysDoc, '\u202e') {
		t.Fatalf("doctor 泄露未净化转义或 Bidi: %q", alwaysDoc)
	}

	assertColorDoctorFixMatrix(t, st)
}

func assertColorDoctorFixMatrix(t *testing.T, st termstyle.Styler) {
	t.Helper()
	var rep engine.DoctorFixReport
	rep.DryRun = false
	rep.RecordAction(engine.DoctorFixAction{Class: engine.DoctorFixClassPermissions, Status: engine.DoctorFixStatusPlanned, Subject: "/tmp/p", Message: "plan"})
	rep.RecordAction(engine.DoctorFixAction{Class: engine.DoctorFixClassPermissions, Status: engine.DoctorFixStatusApplied, Subject: "/tmp/a\x1b[31mINJ\x1b[0m", Message: "applied ok"})
	rep.RecordAction(engine.DoctorFixAction{Class: engine.DoctorFixClassAuditReconcile, Status: engine.DoctorFixStatusNoOp, Subject: "audit", Message: "clean"})
	rep.RecordAction(engine.DoctorFixAction{Class: engine.DoctorFixClassVaultPrune, Status: engine.DoctorFixStatusSkipped, Subject: "offline", Message: "vault locked"})
	rep.RecordAction(engine.DoctorFixAction{Class: engine.DoctorFixClassVaultPrune, Status: engine.DoctorFixStatusFailed, Subject: "offline\u202e", Message: "\x1b]52;c;bad\x07corrupt store"})
	fixStub := &doctorFixStub{fixRep: rep}

	alwaysFix, _ := assertColorMatrix(t, colorMatrixSpec{
		label: "doctor fix", wantCode: clikit.ExitGeneral, checkJSON: true,
		buildRT: func(host termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
			return newColorOpsRuntime(t, domi18n.LocaleEn, host, "", fixStub)
		},
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunDoctor(context.Background(), rt, append([]string{"--fix", "--yes"}, extra...))
		},
		wantANSI: []string{
			st.Accent("apply"),
			st.Changed("planned"),
			st.Success("applied"),
			st.Muted("noop"),
			st.Warn("skipped"),
			st.ErrorStrong("failed"),
			st.Accent("/tmp/aINJ"),
			st.Error("corrupt store"),
		},
	})
	if strings.Contains(alwaysFix, "\x1b[31mINJ") || strings.Contains(alwaysFix, "52;c") || strings.ContainsRune(alwaysFix, '\u202e') {
		t.Fatalf("doctor --fix 泄露注入转义或 Bidi: %q", alwaysFix)
	}
}

func buildColorAuditEntries(t *testing.T) []clikit.AuditRecordView {
	t.Helper()
	tr, _ := security.ParseTraceID("11111111111111111111111111111111")
	op1, _ := security.ParseOperationID("aaaa1111000000000000000000000001")
	op2, _ := security.ParseOperationID("bbbb2222000000000000000000000002")
	op3, _ := security.ParseOperationID("cccc3333000000000000000000000003")
	op4, _ := security.ParseOperationID("dddd4444000000000000000000000004")
	t0 := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	return []clikit.AuditRecordView{
		{
			ProcessID: "p1", TraceID: tr, OperationID: op1, Phase: "finalized", Outcome: "succeeded",
			Risk: security.RiskSafe, Decision: security.DecisionKindAllow, Capability: security.CapabilityExecute,
			Tool: "exec", Action: "run", NodeID: "\x1b[31mweb-1\x1b[0m\u202e", Timestamp: t0,
			Duration: algebraic.Some(algebraic.FromStdDuration(42 * time.Millisecond)),
			Command:  "uptime \x1b]52;c;ZXZpbA==\x07ok",
		},
		{
			ProcessID: "p2", TraceID: tr, OperationID: op2, Phase: "finalized", Outcome: "failed",
			Risk: security.RiskDangerous, Decision: security.DecisionKindAllow, Capability: security.CapabilityMutate,
			Tool: "playbook", Action: "run", NodeID: "db-1", Timestamp: t0.Add(time.Second),
			Duration:  algebraic.Some(algebraic.FromStdDuration(310 * time.Millisecond)),
			ErrorCode: "step_failed", Reason: "usecase/automation: \x1b[32mSPOOF\x1b[0m disk full",
			Command: "rm -rf /tmp/x",
		},
		{
			ProcessID: "p3", TraceID: tr, OperationID: op3, Phase: "authorized", Outcome: "pending",
			Risk: security.RiskModerate, Decision: security.DecisionKindAllow, Capability: security.CapabilityExecute,
			Tool: "ssh", Action: "shell", NodeID: "edge-1", Timestamp: t0.Add(2 * time.Second),
		},
		{
			ProcessID: "p4", TraceID: tr, OperationID: op4, Phase: "finalized", Outcome: "escalated",
			Risk: security.RiskModerate, Decision: security.DecisionKindAllow, Capability: security.CapabilityExecute,
			Tool: "exec", Action: "sudo", NodeID: "app-1", Timestamp: t0.Add(3 * time.Second),
		},
	}
}

func makeAuditColorRTBuilder(t *testing.T, loc domi18n.Locale, items []clikit.AuditRecordView) func(termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	return func(host termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
		rt, out, errBuf := newColorOpsRuntime(t, loc, host, "", nil)
		rt.Hooks.ReadAuditLog = func(_ context.Context, req clikit.AuditQueryRequest) (clikit.AuditQueryResult, error) {
			return filterAuditColorEntries(items, req), nil
		}
		return rt, out, errBuf
	}
}

func filterAuditColorEntries(items []clikit.AuditRecordView, req clikit.AuditQueryRequest) clikit.AuditQueryResult {
	wantOp, ok := req.OperationID.Get()
	if !ok {
		return clikit.AuditQueryResult{TotalMatched: len(items), Entries: items}
	}
	var matched []clikit.AuditRecordView
	for _, e := range items {
		if e.OperationID.Equal(wantOp) {
			matched = append(matched, e)
		}
	}
	return clikit.AuditQueryResult{TotalMatched: len(matched), Entries: matched}
}

func TestColor_AuditListRawInspectAndEmpty(t *testing.T) {
	defer goleak.VerifyNone(t)
	st := termstyle.NewStyler(termstyle.ProfileANSI16)
	entries := buildColorAuditEntries(t)

	alwaysList, _ := assertColorMatrix(t, colorMatrixSpec{
		label: "audit list", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: makeAuditColorRTBuilder(t, domi18n.LocaleEn, entries),
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunAudit(context.Background(), rt, append([]string{"list"}, extra...))
		},
		wantANSI: []string{
			st.TableHeader("TIME"),
			st.Accent("aaaa1111"),
			st.Success("succeeded"),
			st.Error("failed"),
			st.Warn("pending"),
			st.Changed("escalated"),
			st.Success("safe"),
			st.Warn("moderate"),
			st.ErrorStrong("dangerous"),
			st.Muted("42ms"),
		},
	})
	if strings.Contains(alwaysList, "\x1b[31mweb-1") || strings.Contains(alwaysList, "52;c") || strings.ContainsRune(alwaysList, '\u202e') {
		t.Fatalf("audit list 泄露未净化转义或 Bidi: %q", alwaysList)
	}

	assertColorMatrix(t, colorMatrixSpec{
		label: "audit raw zh", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: makeAuditColorRTBuilder(t, domi18n.LocaleZh, entries),
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunAudit(context.Background(), rt, append([]string{"tail", "--all-phases"}, extra...))
		},
		wantANSI: []string{st.TableHeader("阶段"), st.Success("成功"), st.Error("失败"), st.ErrorStrong("高危")},
	})

	alwaysInsp, _ := assertColorMatrix(t, colorMatrixSpec{
		label: "audit inspect", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: makeAuditColorRTBuilder(t, domi18n.LocaleEn, entries),
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunAudit(context.Background(), rt, append([]string{"inspect", "bbbb2222"}, extra...))
		},
		wantANSI: []string{
			st.Label("Operation ID"),
			st.Accent("bbbb2222000000000000000000000002"),
			st.Accent("db-1"),
			st.Error("failed"),
			st.Error("step_failed"),
			st.ErrorStrong("dangerous"),
			st.Error("SPOOF disk full"),
		},
	})
	if strings.Contains(alwaysInsp, "\x1b[32mSPOOF") {
		t.Fatalf("audit inspect 泄露注入转义: %q", alwaysInsp)
	}

	assertColorMatrix(t, colorMatrixSpec{
		label: "audit empty", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: makeAuditColorRTBuilder(t, domi18n.LocaleEn, nil),
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunAudit(context.Background(), rt, append([]string{"list"}, extra...))
		},
		wantANSI: []string{st.Muted("No audit records found.")},
	})
}

func TestColor_UpgradeCheckUpToDateAndUpgraded(t *testing.T) {
	defer goleak.VerifyNone(t)
	st := termstyle.NewStyler(termstyle.ProfileANSI16)

	buildUpgradeRT := func(res clikit.UpgradeResult) func(termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
		return func(host termstyle.HostCaps) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
			rt, out, errBuf := newColorOpsRuntime(t, domi18n.LocaleEn, host, "", nil)
			rt.Hooks.RunUpgrade = func(context.Context, clikit.UpgradeRequest) (clikit.UpgradeResult, error) {
				return res, nil
			}
			return rt, out, errBuf
		}
	}

	alwaysAvail, _ := assertColorMatrix(t, colorMatrixSpec{
		label: "upgrade check available", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: buildUpgradeRT(clikit.UpgradeResult{
			Action:                "check",
			Channel:               "homebrew",
			CurrentVersion:        "v2.0.0",
			TargetVersion:         "v2.1.0",
			UpdateAvailable:       true,
			Repo:                  "wentf9/xops-cli",
			AssetName:             "xops.tar.gz",
			SHA256:                strings.Repeat("a", 64),
			ReleaseURL:            "https://example.com/\x1b[31mINJ\x1b[0m/v2.1.0\u202e",
			PackageManagerCommand: "brew upgrade \x1b]52;c;bad\x07xops",
		}),
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunUpgrade(context.Background(), rt, append([]string{"--check"}, extra...))
		},
		wantANSI: []string{
			st.Success("Update available:"),
			st.Muted("v2.0.0"),
			st.Accent("v2.1.0"),
			st.Label("Release:"),
			st.Accent("https://example.com/INJ/v2.1.0"),
			st.Accent("brew upgrade xops"),
		},
	})
	if strings.Contains(alwaysAvail, "\x1b[31mINJ") || strings.Contains(alwaysAvail, "52;c") || strings.ContainsRune(alwaysAvail, '\u202e') {
		t.Fatalf("upgrade --check 泄露注入转义或 Bidi: %q", alwaysAvail)
	}

	assertColorMatrix(t, colorMatrixSpec{
		label: "upgrade up_to_date", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: buildUpgradeRT(clikit.UpgradeResult{
			Action: "up_to_date", Channel: "script", CurrentVersion: "v2.1.0", TargetVersion: "v2.1.0",
		}),
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunUpgrade(context.Background(), rt, extra)
		},
		wantANSI: []string{st.Muted("xops is already up to date (v2.1.0, channel: script)")},
	})

	assertColorMatrix(t, colorMatrixSpec{
		label: "upgrade upgraded", wantCode: clikit.ExitOK, checkJSON: true,
		buildRT: buildUpgradeRT(clikit.UpgradeResult{
			Action: "upgraded", Channel: "script", CurrentVersion: "v2.0.0", TargetVersion: "v2.1.0",
			BinaryPath: "/usr/local/bin/xops", ReleaseURL: "https://example.com/releases/v2.1.0",
		}),
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunUpgrade(context.Background(), rt, extra)
		},
		wantANSI: []string{
			st.Success("Upgraded xops:"),
			st.Accent("v2.1.0"),
			st.Accent("https://example.com/releases/v2.1.0"),
		},
	})

	assertColorMatrix(t, colorMatrixSpec{
		label: "upgrade check unknown", wantCode: clikit.ExitOK, checkJSON: false,
		buildRT: buildUpgradeRT(clikit.UpgradeResult{
			Action: "check", Channel: "unknown", CurrentVersion: "v2.0.0", TargetVersion: "v2.1.0",
			UpdateAvailable: true, Repo: "wentf9/xops-cli",
		}),
		run: func(rt *clikit.Runtime, extra []string) int {
			return cmdops.RunUpgrade(context.Background(), rt, append([]string{"--check"}, extra...))
		},
		wantANSI: []string{st.Success("Update available:"), "\x1b[33mInstallation channel is unknown"},
	})
}

func TestRunTUI_ColorModePropagation(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name        string
		globalColor algebraic.Option[termstyle.Mode]
		args        []string
		wantMode    termstyle.Mode
	}{
		{name: "unset_default", args: nil, wantMode: termstyle.ModeUnset},
		{name: "cli_never", args: []string{"--color=never"}, wantMode: termstyle.ModeNever},
		{name: "cli_always", args: []string{"--color=always"}, wantMode: termstyle.ModeAlways},
		{name: "cli_auto", args: []string{"--color=auto"}, wantMode: termstyle.ModeAuto},
		{name: "global_never", globalColor: algebraic.Some(termstyle.ModeNever), args: nil, wantMode: termstyle.ModeNever},
		{name: "local_always_overrides_global_never", globalColor: algebraic.Some(termstyle.ModeNever), args: []string{"--color=always"}, wantMode: termstyle.ModeAlways},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt, _, errBuf := newColorOpsRuntime(t, domi18n.LocaleEn, termstyle.HostCaps{}, "", nil)
			rt.Global.Color = tc.globalColor
			var got clikit.TUIStartRequest
			called := false
			rt.Hooks.RunTUI = func(_ context.Context, req clikit.TUIStartRequest) error {
				called = true
				got = req
				return nil
			}
			if code := cmdops.RunTUI(context.Background(), rt, tc.args); code != clikit.ExitOK {
				t.Fatalf("RunTUI(%v) exit=%d want=0 stderr=%q", tc.args, code, errBuf.String())
			}
			if !called {
				t.Fatal("RunTUI hook 未被调用")
			}
			if got.ColorMode != tc.wantMode || got.InitOptions.ColorMode != tc.wantMode {
				t.Fatalf("ColorMode 透传失配: req=%v initOpts=%v want=%v", got.ColorMode, got.InitOptions.ColorMode, tc.wantMode)
			}
		})
	}
}
