package main

import (
	"bytes"
	"context"
	jsonv2 "encoding/json/v2"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestExecJSONOperationIDLinksDirectlyToAuditInspect(t *testing.T) {
	defer goleak.VerifyNone(t)
	setupInitializedRootEnv(t)
	ctx := context.Background()

	var execOut, execErr bytes.Buffer
	code := runProcessWithContext(
		ctx,
		[]string{"--policy", "strict_agent", "exec", "--json", "127.0.0.1", "--", "uname", "-a"},
		strings.NewReader(""),
		&execOut,
		&execErr,
	)
	if code != 255 {
		t.Fatalf("strict_agent exec --json exit=%d, want 255; stdout=%q stderr=%q", code, execOut.String(), execErr.String())
	}
	if execErr.Len() != 0 {
		t.Fatalf("strict_agent exec --json stderr must be empty, got: %q", execErr.String())
	}
	var execEnv struct {
		OK              bool   `json:"ok"`
		ExitCode        int    `json:"exit_code"`
		OutcomeKind     string `json:"outcome_kind"`
		Phase           string `json:"phase"`
		Diagnostic      string `json:"diagnostic"`
		ErrorCode       string `json:"error_code"`
		OperationID     string `json:"operation_id"`
		TraceID         string `json:"trace_id"`
		ApprovalContext *struct {
			Risk       string `json:"risk"`
			Capability string `json:"capability"`
			Reason     string `json:"reason"`
		} `json:"approval_context"`
	}
	if err := jsonv2.Unmarshal(execOut.Bytes(), &execEnv); err != nil {
		t.Fatalf("unmarshal exec json: %v raw=%q", err, execOut.String())
	}
	if execEnv.OK || execEnv.ErrorCode != "approval_required" || execEnv.OutcomeKind != "not_started" ||
		execEnv.OperationID == "" || execEnv.TraceID == "" {
		t.Fatalf("unexpected strict_agent exec json envelope: %+v", execEnv)
	}
	if execEnv.ApprovalContext == nil ||
		execEnv.ApprovalContext.Risk != "moderate" ||
		execEnv.ApprovalContext.Capability != "execute" ||
		execEnv.ApprovalContext.Reason != "operation risk meets or exceeds approval threshold" {
		t.Fatalf("unexpected approval_context in strict_agent exec json: %+v raw=%q", execEnv.ApprovalContext, execOut.String())
	}
	if !strings.Contains(execEnv.Diagnostic, "risk=moderate") || !strings.Contains(execEnv.Diagnostic, "capability=execute") {
		t.Fatalf("strict_agent exec diagnostic missing risk/capability context: %q", execEnv.Diagnostic)
	}

	var inspectOut, inspectErr bytes.Buffer
	iCode := runProcessWithContext(
		ctx,
		[]string{"audit", "inspect", execEnv.OperationID, "--json"},
		strings.NewReader(""),
		&inspectOut,
		&inspectErr,
	)
	if iCode != 0 {
		t.Fatalf("audit inspect %s exit=%d stderr=%q stdout=%q", execEnv.OperationID, iCode, inspectErr.String(), inspectOut.String())
	}
	var inspectEnv struct {
		OK           bool   `json:"ok"`
		OperationID  string `json:"operation_id"`
		TotalMatched int    `json:"total_matched"`
		Entries      []struct {
			OperationID   string `json:"operation_id"`
			TraceID       string `json:"trace_id"`
			Outcome       string `json:"outcome"`
			Summary       string `json:"summary"`
			Command       string `json:"command"`
			CommandDigest string `json:"command_digest"`
		} `json:"entries"`
	}
	if err := jsonv2.Unmarshal(inspectOut.Bytes(), &inspectEnv); err != nil {
		t.Fatalf("unmarshal audit inspect json: %v raw=%q", err, inspectOut.String())
	}
	if !inspectEnv.OK || inspectEnv.TotalMatched < 1 || len(inspectEnv.Entries) < 1 ||
		inspectEnv.Entries[0].OperationID != execEnv.OperationID ||
		inspectEnv.Entries[0].TraceID != execEnv.TraceID ||
		inspectEnv.Entries[0].Command != "uname -a" ||
		inspectEnv.Entries[0].CommandDigest == "" ||
		!strings.Contains(inspectEnv.Entries[0].Summary, "uname -a") {
		t.Fatalf("audit inspect mismatch: got=%+v want op=%s trace=%s cmd=uname -a", inspectEnv, execEnv.OperationID, execEnv.TraceID)
	}

	assertAuditInspectTextAndSearch(t, ctx, execEnv.OperationID, inspectEnv.Entries[0].CommandDigest)
}

func assertAuditInspectTextAndSearch(t *testing.T, ctx context.Context, opID, cmdDigest string) {
	t.Helper()
	var humanInspectOut, humanInspectErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"audit", "inspect", opID, "--lang", "en"}, strings.NewReader(""), &humanInspectOut, &humanInspectErr); code != 0 {
		t.Fatalf("audit inspect text exit=%d stderr=%q", code, humanInspectErr.String())
	}
	for _, want := range []string{"Command", "uname -a", "Command Digest", cmdDigest} {
		if !strings.Contains(humanInspectOut.String(), want) {
			t.Fatalf("audit inspect text missing %q:\n%s", want, humanInspectOut.String())
		}
	}
	var searchOut, searchErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"audit", "tail", "--search", "UNAME", "--lang", "en"}, strings.NewReader(""), &searchOut, &searchErr); code != 0 {
		t.Fatalf("audit tail --search exit=%d stderr=%q", code, searchErr.String())
	}
	if !strings.Contains(searchOut.String(), "uname -a") || !strings.Contains(searchOut.String(), "DETAIL") {
		t.Fatalf("audit tail --search missing command detail:\n%s", searchOut.String())
	}
	var missOut, missErr bytes.Buffer
	if code := runProcessWithContext(ctx, []string{"audit", "tail", "--search", "definitely-not-present-xyz", "--lang", "en"}, strings.NewReader(""), &missOut, &missErr); code != 0 {
		t.Fatalf("audit tail --search miss exit=%d stderr=%q", code, missErr.String())
	}
	if !strings.Contains(missOut.String(), "No audit records found.") {
		t.Fatalf("audit tail --search miss expected empty summary:\n%s", missOut.String())
	}
}

func TestAuditEntryToView_PreservesPlaybookIDAndNodeIDs(t *testing.T) {
	defer goleak.VerifyNone(t)
	procID, err := ports.ParseProcessInstanceID("proc-playbook-audit-1")
	if err != nil {
		t.Fatalf("ParseProcessInstanceID: %v", err)
	}
	tr, _ := security.ParseTraceID("11111111111111111111111111111122")
	op, _ := security.ParseOperationID("aaaa1111bbbb2222cccc3333dddd4455")
	b, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute,
		Tool:       "automation",
		Action:     "playbook",
		NodeIDs:    []string{"bsd", "ubuntu"},
		Parameters: map[string]string{
			"playbook_id":     "deploy-app",
			"playbook_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		},
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	entry, err := ports.NewAuditEntry(ports.AuditEntrySpec{
		ProcessID: procID, TraceID: tr, OperationID: op,
		Phase: ports.AuditPhaseFinalized, Outcome: ports.AuditOutcomeSucceeded,
		Risk: security.RiskModerate, Decision: security.DecisionKindAllow,
		Binding: b, Timestamp: time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC),
	})
	if err != nil {
		t.Fatalf("NewAuditEntry: %v", err)
	}
	view := auditEntryToView(entry)
	wantDigest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	if view.PlaybookID != "deploy-app" || view.PlaybookDigest != wantDigest || !slices.Equal(view.NodeIDs, []string{"bsd", "ubuntu"}) {
		t.Fatalf("auditEntryToView lost playbook metadata: %+v", view)
	}
}
