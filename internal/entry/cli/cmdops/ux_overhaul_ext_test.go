package cmdops_test

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdops"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestPlaybookInitSchemaAndHelpUX(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}

	var out, errBuf bytes.Buffer
	rt := &clikit.Runtime{Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf, Catalog: cat, Localizer: cat.For(domi18n.LocaleEn)}
	if code := cmdops.RunPlaybook(context.Background(), rt, []string{"init"}); code != clikit.ExitOK {
		t.Fatalf("playbook init stdout failed: code=%d err=%q", code, errBuf.String())
	}
	if _, err := cmdops.DecodePlaybookDocument(out.Bytes()); err != nil {
		t.Fatalf("playbook init generated invalid YAML: %v\n%s", err, out.String())
	}

	var writtenPath string
	var writtenBytes []byte
	out.Reset()
	errBuf.Reset()
	rt.Localizer = cat.For(domi18n.LocaleZh)
	rt.Hooks.WriteOperatorFile = func(_ context.Context, path string, data []byte) error {
		writtenPath = path
		writtenBytes = append([]byte(nil), data...)
		return nil
	}
	if code := cmdops.RunPlaybook(context.Background(), rt, []string{"init", "deploy.yaml"}); code != clikit.ExitOK {
		t.Fatalf("playbook init file failed: code=%d err=%q", code, errBuf.String())
	}
	if writtenPath != "deploy.yaml" || len(writtenBytes) == 0 {
		t.Fatalf("WriteOperatorFile mismatch: path=%q len=%d", writtenPath, len(writtenBytes))
	}
	if !strings.Contains(out.String(), "deploy.yaml") {
		t.Fatalf("expected written confirmation, got: %q", out.String())
	}

	assertPlaybookSchemaOutput(t, rt, &out)
	assertPlaybookHelpContent(t, cat)
}

func assertPlaybookSchemaOutput(t *testing.T, rt *clikit.Runtime, out *bytes.Buffer) {
	t.Helper()
	out.Reset()
	if code := cmdops.RunPlaybook(context.Background(), rt, []string{"schema"}); code != clikit.ExitOK {
		t.Fatalf("playbook schema zh failed: code=%d", code)
	}
	for _, want := range []string{"fail_fast", "shell", "script", "copy", "template", "ensure"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("playbook schema missing %q:\n%s", want, out.String())
		}
	}
	out.Reset()
	if code := cmdops.RunPlaybook(context.Background(), rt, []string{"schema", "--json"}); code != clikit.ExitOK {
		t.Fatalf("playbook schema --json failed: code=%d", code)
	}
	var schema map[string]any
	if err := jsonv2.Unmarshal(out.Bytes(), &schema); err != nil {
		t.Fatalf("playbook schema --json invalid JSON: %v", err)
	}
	if schema["$schema"] == nil || schema["properties"] == nil {
		t.Fatalf("JSON Schema missing $schema or properties: %v", schema)
	}
}

func assertPlaybookHelpContent(t *testing.T, cat *i18n.Catalog) {
	t.Helper()
	for _, loc := range []*i18n.Localizer{cat.For(domi18n.LocaleEn), cat.For(domi18n.LocaleZh)} {
		help := cmdops.PlaybookHelpText(loc)
		for _, want := range []string{"version: 2", "fail_fast", "ensure", "--local-root", "--password-ref", "--prompt-password", "init", "schema"} {
			if !strings.Contains(help, want) {
				t.Fatalf("playbook help missing %q:\n%s", want, help)
			}
		}
		for _, forbid := range []string{"--scoped-root", "--privilege-password-ref", "--prompt-privilege-password"} {
			if strings.Contains(help, forbid) {
				t.Fatalf("playbook help must not mention dropped legacy flag %q", forbid)
			}
		}
	}
}

func TestPlaybookDecodeDiagnosticsAndDroppedFlags(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	enLoc := cat.For(domi18n.LocaleEn)
	zhLoc := cat.For(domi18n.LocaleZh)

	cases := []struct {
		name    string
		yaml    string
		wantEN  []string
		wantZH  []string
		forbids []string
	}{
		{
			name:    "missing_exact_top_fields",
			yaml:    "version: 2\nid: demo\nname: Demo\nsteps:\n  - id: s1\n    action:\n      kind: shell\n      command: id\n",
			wantEN:  []string{"on_error", "target"},
			wantZH:  []string{"缺少必填字段", "on_error", "target"},
			forbids: []string{"version/id/name/on_error/target", "stepActionWire", "after offset"},
		},
		{
			name:    "invalid_action_kind_with_line_col_and_allowed",
			yaml:    "version: 2\nid: demo\nname: Demo\non_error: fail_fast\ntarget:\n  nodes: [ubuntu]\nsteps:\n  - id: s1\n    action:\n      kind: exec\n      command: uname -a\n",
			wantEN:  []string{"line 10", "steps[0].action.kind", `"exec"`, "shell, script, copy, template, ensure"},
			wantZH:  []string{"第 10 行", "steps[0].action.kind", `"exec"`, "shell, script, copy, template, ensure"},
			forbids: []string{"stepActionWire", "after offset"},
		},
		{
			name:    "disallowed_field_for_shell_action",
			yaml:    "version: 2\nid: demo\nname: Demo\non_error: fail_fast\ntarget:\n  nodes: [ubuntu]\nsteps:\n  - id: s1\n    action:\n      kind: shell\n      cmd: uname -a\n",
			wantEN:  []string{"line 11", "steps[0].action.cmd", "shell", "command"},
			wantZH:  []string{"第 11 行", "steps[0].action.cmd", "shell", "command"},
			forbids: []string{"stepActionWire", "after offset"},
		},
		{
			name:    "missing_dest_on_copy",
			yaml:    "version: 2\nid: demo\nname: Demo\non_error: fail_fast\ntarget:\n  nodes: [ubuntu]\nsteps:\n  - id: s1\n    action:\n      kind: copy\n      source: a.txt\n",
			wantEN:  []string{"steps[0].action", "dest"},
			wantZH:  []string{"steps[0].action", "dest"},
			forbids: []string{"stepActionWire", "after offset"},
		},
	}

	for _, tc := range cases {
		assertDecodeDiagnosticCase(t, enLoc, zhLoc, tc.name, tc.yaml, tc.wantEN, tc.wantZH, tc.forbids)
	}

	validYAML := "version: 2\nid: pb\nname: pb\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    action:\n      kind: shell\n      command: id\n"
	for _, legacyArgs := range [][]string{
		{"run", "--stdin", "--scoped-root", "/tmp"},
		{"run", "--stdin", "--privilege-password-ref", "offline/pw"},
		{"run", "--stdin", "--prompt-privilege-password"},
	} {
		rt, _, _ := newOpsRuntime(&opsStub{}, validYAML)
		if code := cmdops.RunPlaybook(context.Background(), rt, legacyArgs); code != clikit.ExitUsage {
			t.Fatalf("legacy flag %v expected ExitUsage, got=%d", legacyArgs, code)
		}
	}
}

func assertDecodeDiagnosticCase(t *testing.T, enLoc, zhLoc *i18n.Localizer, name, doc string, wantEN, wantZH, forbids []string) {
	t.Helper()
	_, err := cmdops.DecodePlaybookDocument([]byte(doc))
	if err == nil {
		t.Fatalf("%s: expected decode error", name)
	}
	gotEN := enLoc.RenderError(err)
	gotZH := zhLoc.RenderError(err)
	assertSubstringsPresent(t, name+" EN", gotEN, wantEN)
	assertSubstringsPresent(t, name+" ZH", gotZH, wantZH)
	for _, f := range forbids {
		if strings.Contains(gotEN, f) || strings.Contains(gotZH, f) {
			t.Fatalf("%s leaked %q: EN=%q ZH=%q", name, f, gotEN, gotZH)
		}
	}
}

func assertSubstringsPresent(t *testing.T, label, got string, wants []string) {
	t.Helper()
	for _, w := range wants {
		if !strings.Contains(got, w) {
			t.Fatalf("%s missing %q, got: %s", label, w, got)
		}
	}
}

type playbookTreeStub struct {
	opsStub
	runRes engine.PlaybookRunResult
	runErr error
	nodes  []inventory.Node
}

func (s *playbookTreeStub) RunPlaybook(_ context.Context, req engine.PlaybookRequest) (engine.PlaybookRunResult, error) {
	s.lastPlaybookReq = req
	return s.runRes, s.runErr
}

func (s *playbookTreeStub) ListNodes(_ context.Context, _ engine.InventoryQueryRequest) (nodes []inventory.Node, rev engine.Revision, err error) {
	return s.nodes, rev, nil
}

func TestPlaybookRunLocalRootHintOnMissingSource(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	copyYAML := "version: 2\nid: cp\nname: cp\non_error: fail_fast\ntarget:\n  all: true\nsteps:\n  - id: s1\n    action:\n      kind: copy\n      source: app.conf\n      dest: /tmp/app.conf\n"
	missingStub := &playbookTreeStub{runErr: engine.ErrNotFound}
	var outHint, errHint bytes.Buffer
	rtHint := &clikit.Runtime{
		Stdin: strings.NewReader(copyYAML), Stdout: &outHint, Stderr: &errHint,
		Catalog: cat, Localizer: cat.For(domi18n.LocaleEn), ShutdownTimeout: time.Second,
		EngineFactory: func(context.Context, clikit.EngineInitOptions) (clikit.EngineHandle, error) {
			return opsHandle(missingStub), nil
		},
	}
	if c := cmdops.RunPlaybook(context.Background(), rtHint, []string{"run", "--stdin"}); c != clikit.ExitGeneral {
		t.Fatalf("expected ExitGeneral on missing source, got %d", c)
	}
	if !strings.Contains(errHint.String(), "--local-root") {
		t.Fatalf("expected --local-root hint on stderr, got: %q", errHint.String())
	}
	_ = errors.Is
}

func TestAuditAggregationAllPhasesJSONAndInspect(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	tr1, _ := security.ParseTraceID("11111111111111111111111111111111")
	op1, _ := security.ParseOperationID("aaaa1111bbbb2222cccc3333dddd4444")
	op2, _ := security.ParseOperationID("aaaa1111ffff9999eeee888877776666")
	t0 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	entries := []clikit.AuditRecordView{
		{
			ProcessID: "p1", TraceID: tr1, OperationID: op1, Phase: "authorized", Outcome: "pending",
			Risk: security.RiskModerate, Decision: security.DecisionKindAllow, Capability: security.CapabilityExecute,
			Tool: "exec", Action: "run", NodeID: "ubuntu", Timestamp: t0,
		},
		{
			ProcessID: "p1", TraceID: tr1, OperationID: op1, Phase: "finalized", Outcome: "succeeded",
			Risk: security.RiskModerate, Decision: security.DecisionKindAllow, Capability: security.CapabilityExecute,
			Tool: "exec", Action: "run", NodeID: "ubuntu", Timestamp: t0.Add(245 * time.Millisecond),
		},
		{
			ProcessID: "p2", TraceID: tr1, OperationID: op2, Phase: "finalized", Outcome: "failed",
			Risk: security.RiskDangerous, Decision: security.DecisionKindAllow, Capability: security.CapabilityMutate,
			Tool: "playbook", Action: "run", NodeID: "", Timestamp: t0.Add(2 * time.Second),
			Duration:  algebraic.Some(algebraic.FromStdDuration(1200 * time.Millisecond)),
			ErrorCode: "step_failed", Reason: "usecase/automation: step failed",
		},
	}

	newRT := func(loc domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		rt := &clikit.Runtime{
			Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf,
			Catalog: cat, Localizer: cat.For(loc), ShutdownTimeout: time.Second,
		}
		rt.Hooks.ReadAuditLog = func(_ context.Context, req clikit.AuditQueryRequest) (clikit.AuditQueryResult, error) {
			if wantOp, ok := req.OperationID.Get(); ok {
				var matched []clikit.AuditRecordView
				for _, e := range entries {
					if e.OperationID.Equal(wantOp) {
						matched = append(matched, e)
					}
				}
				return clikit.AuditQueryResult{TotalMatched: len(matched), Entries: matched}, nil
			}
			return clikit.AuditQueryResult{TotalMatched: len(entries), Entries: entries}, nil
		}
		return rt, &out, &errBuf
	}

	assertAuditTailModes(t, newRT)
	assertAuditInspectModes(t, newRT, op1, op2)
}

func assertAuditTailModes(t *testing.T, newRT func(domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer)) {
	t.Helper()
	rt, out, errBuf := newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"tail"}); code != clikit.ExitOK {
		t.Fatalf("audit tail failed: %d %s", code, errBuf.String())
	}
	assertSubstringsPresent(t, "audit tail aggregated", out.String(), []string{"aaaa1111", "245ms", "Audit operations: 2 shown"})

	rt, out, _ = newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"tail", "--all-phases"}); code != clikit.ExitOK {
		t.Fatalf("audit tail --all-phases failed: %d", code)
	}
	assertSubstringsPresent(t, "audit --all-phases", out.String(), []string{"PHASE", "authorized", "Audit entries: 3 shown"})

	rt, out, _ = newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"tail", "--json"}); code != clikit.ExitOK {
		t.Fatalf("audit tail --json failed: %d", code)
	}
	if !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("audit --json missing ok:true: %s", out.String())
	}
}

func assertAuditInspectModes(t *testing.T, newRT func(domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer), op1, op2 security.OperationID) {
	t.Helper()
	rt, out, errBuf := newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"inspect", "aaaa1111ffff"}); code != clikit.ExitOK {
		t.Fatalf("audit inspect unique prefix failed: code=%d err=%q", code, errBuf.String())
	}
	assertSubstringsPresent(t, "audit inspect card", out.String(), []string{
		"aaaa1111ffff9999eeee888877776666", "11111111111111111111111111111111",
		"playbook/run", "capability: mutate", "risk: dangerous", "error_code: step_failed", "step failed",
	})
	if strings.Contains(out.String(), "usecase/automation:") || strings.Contains(out.String(), "{") {
		t.Fatalf("audit inspect leaked internal prefix or unresolved placeholder:\n%s", out.String())
	}

	rt, _, errBuf = newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"inspect", "aaaa1111"}); code != clikit.ExitGeneral {
		t.Fatalf("ambiguous prefix expected ExitGeneral(1), got %d", code)
	}
	if !strings.Contains(errBuf.String(), op1.String()) || !strings.Contains(errBuf.String(), op2.String()) {
		t.Fatalf("ambiguous prefix should list both candidates, got: %q", errBuf.String())
	}

	rt, _, _ = newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"inspect", "deadbeefcafebabe"}); code != clikit.ExitGeneral {
		t.Fatalf("not-found inspect expected ExitGeneral(1), got %d", code)
	}

	rt, _, _ = newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"inspect", "aaaa"}); code != clikit.ExitUsage {
		t.Fatalf("short prefix expected ExitUsage(2), got %d", code)
	}
}

func TestDoctorDedupVaultUninitAndCleanFixOutput(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	uninitFinding := engine.DoctorFinding{
		Severity:  engine.DoctorSeverityWarn,
		Code:      "vault_uninitialized",
		Subject:   "offline",
		Message:   "vault is not initialized",
		Localized: algebraic.Some(domi18n.NewMessage(domi18n.KeyUCDoctorVaultUninit)),
	}
	stub := &doctorStub{
		invRep:   engine.InventoryDoctorRep{Healthy: true, WarnCount: 1, Findings: []engine.DoctorFinding{uninitFinding}},
		vaultRep: engine.CredentialDoctorRep{Healthy: true, Findings: []engine.DoctorFinding{uninitFinding}},
	}
	code, outZH := runDoctorWithLocale(t, stub, cat.For(domi18n.LocaleZh), []string{"--scope", "all"})
	if code != clikit.ExitOK {
		t.Fatalf("doctor expected ExitOK, got %d", code)
	}
	if strings.Count(outZH, "vault_uninitialized") != 1 {
		t.Fatalf("vault_uninitialized should be deduplicated to 1 line, got:\n%s", outZH)
	}
	if !strings.Contains(outZH, "xops creds init") {
		t.Fatalf("doctor missing xops creds init hint:\n%s", outZH)
	}

	var rep engine.DoctorFixReport
	rep.DryRun = true
	rep.RecordAction(engine.NewLocalizedDoctorFixAction(
		engine.DoctorFixClassKeyFingerprint, engine.DoctorFixStatusNoOp, "key_fingerprint",
		domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFingerprint, domi18n.BoundStr("identity", "none")), nil,
	))
	rep.RecordAction(engine.NewLocalizedDoctorFixAction(
		engine.DoctorFixClassKeyFingerprint, engine.DoctorFixStatusPlanned, "id-prod",
		domi18n.NewMessage(domi18n.KeyUCCredDoctorFixFingerprint, domi18n.BoundStr("identity", "id-prod")), nil,
	))
	rep.RecordAction(engine.NewLocalizedDoctorFixAction(
		engine.DoctorFixClassPermissions, engine.DoctorFixStatusNoOp, "/tmp/xops/config.yaml",
		domi18n.NewMessage(domi18n.KeyUCCredDoctorFixTighten, domi18n.BoundStr("path", "/tmp/xops/config.yaml")), nil,
	))
	fixStub := &doctorFixStub{fixRep: rep}
	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		rt, out, _ := newDoctorFixRuntime(t, fixStub, loc)
		if c := cmdops.RunDoctor(context.Background(), rt, []string{"--fix", "--dry-run"}); c != clikit.ExitOK {
			t.Fatalf("doctor --fix --dry-run (%s) failed: %d", loc, c)
		}
		got := out.String()
		for _, forbid := range []string{"INV-F1", "for identity none", "key_fingerprint (key_fingerprint)"} {
			if strings.Contains(got, forbid) {
				t.Fatalf("doctor --fix (%s) leaked %q:\n%s", loc, forbid, got)
			}
		}
	}
}

func TestDoctorSuppressesStandbyKeyFileVaultLockedWarning(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	var stStandby engine.VaultStatus
	if err := jsonv2.Unmarshal([]byte(`{"state":"locked","known_stores":["file"],"unlock_mode":"key_file","non_interactive":true}`), &stStandby); err != nil {
		t.Fatalf("unmarshal VaultStatus: %v", err)
	}
	lockedFinding := engine.DoctorFinding{
		Severity:  engine.DoctorSeverityWarn,
		Code:      "vault_locked",
		Subject:   "file",
		Message:   "vault is locked; skipping read-only secret probe",
		Localized: algebraic.Some(domi18n.NewMessage(domi18n.KeyUCDoctorVaultLockedSkip)),
	}
	stub := &doctorStub{
		invRep: engine.InventoryDoctorRep{Healthy: true},
		vaultRep: engine.CredentialDoctorRep{
			Healthy:       true,
			VaultStatus:   algebraic.Some(stStandby),
			StoreStatuses: map[string]engine.VaultStatus{"file": stStandby},
			Findings:      []engine.DoctorFinding{lockedFinding},
		},
	}

	codeEN, outEN := runDoctorWithLocale(t, stub, cat.For(domi18n.LocaleEn), []string{"--scope", "all"})
	if codeEN != clikit.ExitOK {
		t.Fatalf("doctor (en) expected ExitOK, got %d:\n%s", codeEN, outEN)
	}
	assertSubstringsPresent(t, "doctor standby key_file en", outEN, []string{
		"ready (auto-unlock via key_file)",
		"findings=0",
	})
	for _, forbid := range []string{"vault_locked", "unlock_mode=key_file"} {
		if strings.Contains(outEN, forbid) {
			t.Fatalf("doctor (en) should suppress %q for key_file standby:\n%s", forbid, outEN)
		}
	}

	codeZH, outZH := runDoctorWithLocale(t, stub, cat.For(domi18n.LocaleZh), []string{"--scope", "all"})
	if codeZH != clikit.ExitOK {
		t.Fatalf("doctor (zh) expected ExitOK, got %d:\n%s", codeZH, outZH)
	}
	assertSubstringsPresent(t, "doctor standby key_file zh", outZH, []string{
		"待机（使用密钥文件按需自动解锁）",
		"发现项=0",
	})
	if strings.Contains(outZH, "vault_locked") {
		t.Fatalf("doctor (zh) should suppress vault_locked for key_file standby:\n%s", outZH)
	}

	codeJSON, outJSON := runDoctorWithLocale(t, stub, cat.For(domi18n.LocaleEn), []string{"--scope", "all", "--json"})
	if codeJSON != clikit.ExitOK || !strings.Contains(outJSON, `"code":"vault_locked"`) {
		t.Fatalf("doctor --json must preserve raw vault_locked finding: code=%d raw=%s", codeJSON, outJSON)
	}
}

func TestAuditRender_PlaybookIDAndMultiNodeIDs(t *testing.T) {
	defer goleak.VerifyNone(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	tr, _ := security.ParseTraceID("11111111111111111111111111111111")
	op, _ := security.ParseOperationID("deadbeef111122223333444455556666")
	t0 := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	pbDigest := "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	rec := clikit.AuditRecordView{
		ProcessID: "p1", TraceID: tr, OperationID: op, Phase: "finalized", Outcome: "succeeded",
		Risk: security.RiskModerate, Decision: security.DecisionKindAllow, Capability: security.CapabilityExecute,
		Tool: "automation", Action: "playbook", NodeIDs: []string{"bsd", "ubuntu"}, PlaybookID: "health-check", PlaybookDigest: pbDigest,
		Timestamp: t0,
	}

	newRT := func(loc domi18n.Locale) (*clikit.Runtime, *bytes.Buffer, *bytes.Buffer) {
		var out, errBuf bytes.Buffer
		rt := &clikit.Runtime{
			Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errBuf,
			Catalog: cat, Localizer: cat.For(loc), ShutdownTimeout: time.Second,
		}
		rt.Hooks.ReadAuditLog = func(_ context.Context, _ clikit.AuditQueryRequest) (clikit.AuditQueryResult, error) {
			return clikit.AuditQueryResult{TotalMatched: 1, Entries: []clikit.AuditRecordView{rec}}, nil
		}
		return rt, &out, &errBuf
	}

	rt, out, errBuf := newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"tail"}); code != clikit.ExitOK {
		t.Fatalf("audit tail failed: %d %q", code, errBuf.String())
	}
	assertSubstringsPresent(t, "audit tail playbook", out.String(), []string{"automation/playbook(health-check)", "bsd,ubuntu"})

	rt, out, _ = newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"inspect", "deadbeef"}); code != clikit.ExitOK {
		t.Fatalf("audit inspect (en) failed: %d", code)
	}
	assertSubstringsPresent(t, "audit inspect en", out.String(), []string{"Playbook", "health-check", pbDigest, "bsd,ubuntu"})

	rt, out, _ = newRT(domi18n.LocaleZh)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"inspect", "deadbeef"}); code != clikit.ExitOK {
		t.Fatalf("audit inspect (zh) failed: %d", code)
	}
	assertSubstringsPresent(t, "audit inspect zh", out.String(), []string{"编排剧本", "health-check", pbDigest, "bsd,ubuntu"})

	rt, out, _ = newRT(domi18n.LocaleEn)
	if code := cmdops.RunAudit(context.Background(), rt, []string{"tail", "--json"}); code != clikit.ExitOK {
		t.Fatalf("audit tail --json failed: %d", code)
	}
	assertSubstringsPresent(t, "audit tail json", out.String(), []string{`"playbook_id":"health-check"`, `"playbook_digest":"` + pbDigest + `"`, `"node_ids":["bsd","ubuntu"]`})
}
