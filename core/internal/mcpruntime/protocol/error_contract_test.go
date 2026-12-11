package protocol_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	"github.com/wentf9/xops-cli/core/internal/usecase/resolver"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

func TestMCPProtocol_ErrorClassificationContract(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name     string
		err      error
		wantRPC  int
		wantCode string
	}{
		{"gate.ErrGateHalted", gate.ErrGateHalted, protocol.CodeGateHalted, "gate_halted"},
		{"ports.ErrAuditPostWrite", ports.ErrAuditPostWrite, protocol.CodeGateHalted, "audit_post_write_error"},
		{"ports.ErrApprovalChannelUnavailable", ports.ErrApprovalChannelUnavailable, protocol.CodeApprovalRequired, "elicitation_unsupported"},
		{"gate.ErrApprovalRequired", gate.ErrApprovalRequired, protocol.CodeApprovalRequired, "elicitation_unsupported"},
		{"protocol.ErrElicitationUnsupported", protocol.ErrElicitationUnsupported, protocol.CodeApprovalRequired, "elicitation_unsupported"},
		{"protocol.ErrElicitationInvalid", protocol.ErrElicitationInvalid, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"protocol.ErrServerBusy", protocol.ErrServerBusy, protocol.CodeServerBusy, "server_busy"},
		{"protocol.ErrBatchForbidden", protocol.ErrBatchForbidden, protocol.CodeInvalidRequest, "invalid_request"},
		{"protocol.ErrDuplicateRequestID", protocol.ErrDuplicateRequestID, protocol.CodeInvalidRequest, "invalid_request"},
		{"protocol.ErrNotInitialized", protocol.ErrNotInitialized, protocol.CodeInvalidRequest, "invalid_request"},
		{"protocol.ErrReinitForbidden", protocol.ErrReinitForbidden, protocol.CodeInvalidRequest, "invalid_request"},
		{"protocol.ErrResponseUnknown", protocol.ErrResponseUnknown, protocol.CodeInvalidRequest, "invalid_request"},
		{"protocol.ErrInvalidJSONRPC", protocol.ErrInvalidJSONRPC, protocol.CodeInvalidRequest, "invalid_request"},
		{"gate.ErrApprovalCanceled", gate.ErrApprovalCanceled, protocol.CodeAuthorizationDenied, "approval_canceled"},
		{"gate.ErrApprovalExpired", gate.ErrApprovalExpired, protocol.CodeAuthorizationDenied, "approval_expired"},
		{"gate.ErrApprovalRejected", gate.ErrApprovalRejected, protocol.CodeAuthorizationDenied, "approval_rejected"},
		{"gate.ErrScopeEscalated", gate.ErrScopeEscalated, protocol.CodeAuthorizationDenied, "scope_escalated"},
		{"ucsess.ErrEscalationScopeChanged", ucsess.ErrEscalationScopeChanged, protocol.CodeAuthorizationDenied, "scope_escalated"},
		{"gate.ErrPendingLimitExceeded", gate.ErrPendingLimitExceeded, protocol.CodeAuthorizationDenied, "approval_queue_full"},
		{"gate.ErrAuthorizationDenied", gate.ErrAuthorizationDenied, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrApprovalReplayed", gate.ErrApprovalReplayed, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrApprovalMismatch", gate.ErrApprovalMismatch, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrApprovalInvalidated", gate.ErrApprovalInvalidated, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"uctrans.ErrSymlinkPolicyDenied", uctrans.ErrSymlinkPolicyDenied, protocol.CodeAuthorizationDenied, "symlink_policy_denied"},
		{"ucauto.ErrSymlinkPolicyDenied", ucauto.ErrSymlinkPolicyDenied, protocol.CodeAuthorizationDenied, "symlink_policy_denied"},
		{"ucobs.ErrSymlinkPolicyDenied", ucobs.ErrSymlinkPolicyDenied, protocol.CodeAuthorizationDenied, "symlink_policy_denied"},
		{"ports.ErrSymlinkRejected", ports.ErrSymlinkRejected, protocol.CodeAuthorizationDenied, "symlink_policy_denied"},
		{"uctrans.ErrOperatorReadUnavailable", uctrans.ErrOperatorReadUnavailable, protocol.CodeAuthorizationDenied, "sandbox_policy_denied"},
		{"ucauto.ErrOperatorReadUnavailable", ucauto.ErrOperatorReadUnavailable, protocol.CodeAuthorizationDenied, "sandbox_policy_denied"},
		{"uctrans.ErrUncertainCommit", uctrans.ErrUncertainCommit, protocol.CodeUncertainOutcome, "transfer_uncertain_commit"},
		{"protocol.ErrOutcomeUnknown", protocol.ErrOutcomeUnknown, protocol.CodeUncertainOutcome, "uncertain_outcome"},
		{"ucauto.ErrUncertainOutcome", ucauto.ErrUncertainOutcome, protocol.CodeUncertainOutcome, "uncertain_outcome"},
		{"ucauto.ErrUncertainDurability", ucauto.ErrUncertainDurability, protocol.CodeUncertainOutcome, "uncertain_outcome"},
		{"ucobs.ErrUncertainOutcome", ucobs.ErrUncertainOutcome, protocol.CodeUncertainOutcome, "uncertain_outcome"},
		{"ucinv.ErrUncertainDurability", ucinv.ErrUncertainDurability, protocol.CodeUncertainOutcome, "uncertain_outcome"},
		{"ucinv.ErrCommitOutcomeUnknown", ucinv.ErrCommitOutcomeUnknown, protocol.CodeUncertainOutcome, "uncertain_outcome"},
		{"ucinv.ErrEnrollmentUncertain", ucinv.ErrEnrollmentUncertain, protocol.CodeUncertainOutcome, "uncertain_outcome"},
		{"uccred.ErrUncertainDurability", uccred.ErrUncertainDurability, protocol.CodeUncertainOutcome, "uncertain_outcome"},
		{"uccred.ErrSagaUncertain", uccred.ErrSagaUncertain, protocol.CodeUncertainOutcome, "uncertain_outcome"},
		{"ucauto.ErrNoTargets", ucauto.ErrNoTargets, protocol.CodeInvalidParams, "no_targets"},
		{"resolver.ErrNoTargets", resolver.ErrNoTargets, protocol.CodeInvalidParams, "no_targets"},
		{"fsm.ErrInvalidChunkOffset", fsm.ErrInvalidChunkOffset, protocol.CodeInvalidParams, "invalid_chunk_offset"},
		{"fsm.ErrTransferSizeExceeded", fsm.ErrTransferSizeExceeded, protocol.CodeInvalidParams, "transfer_size_exceeded"},
		{"ucinv.ErrMissingUsername", ucinv.ErrMissingUsername, protocol.CodeInvalidParams, "invalid_params"},
		{"ucinv.ErrProxyJumpCycle", ucinv.ErrProxyJumpCycle, protocol.CodeInvalidParams, "invalid_params"},
		{"ucinv.ErrProxyJumpDepthExceeded", ucinv.ErrProxyJumpDepthExceeded, protocol.CodeInvalidParams, "invalid_params"},
		{"ucinv.ErrUnsupportedOrigin", ucinv.ErrUnsupportedOrigin, protocol.CodeInvalidParams, "invalid_params"},
		{"ucinv.ErrUnknownImportFormat", ucinv.ErrUnknownImportFormat, protocol.CodeInvalidParams, "invalid_params"},
		{"ucinv.ErrInvalidTarget", ucinv.ErrInvalidTarget, protocol.CodeInvalidParams, "invalid_params"},
		{"ucinv.ErrAmbiguousTarget", ucinv.ErrAmbiguousTarget, protocol.CodeInvalidParams, "invalid_params"},
		{"ucobs.ErrInvalidLogTarget", ucobs.ErrInvalidLogTarget, protocol.CodeInvalidParams, "invalid_params"},
		{"ucobs.ErrInvalidGUIInput", ucobs.ErrInvalidGUIInput, protocol.CodeInvalidParams, "invalid_params"},
		{"ucobs.ErrPOSIXShellRequired", ucobs.ErrPOSIXShellRequired, protocol.CodeInvalidParams, "invalid_params"},
		{"ucauto.ErrTemplateRender", ucauto.ErrTemplateRender, protocol.CodeInvalidParams, "invalid_params"},
		{"uctrans.ErrTransferHandleMismatch", uctrans.ErrTransferHandleMismatch, protocol.CodeInvalidParams, "invalid_params"},
		{"ucsess.ErrHandleBindingMismatch", ucsess.ErrHandleBindingMismatch, protocol.CodeInvalidParams, "invalid_params"},
		{"uctrans.ErrPatchConflict", uctrans.ErrPatchConflict, protocol.CodeInvalidState, "patch_conflict"},
		{"uctrans.ErrPatchNoMatch", uctrans.ErrPatchNoMatch, protocol.CodeInvalidState, "patch_conflict"},
		{"uctrans.ErrPatchAmbiguous", uctrans.ErrPatchAmbiguous, protocol.CodeInvalidState, "patch_conflict"},
		{"uctrans.ErrDigestMismatch", uctrans.ErrDigestMismatch, protocol.CodeInvalidState, "digest_mismatch"},
		{"ports.ErrAlreadyExists", ports.ErrAlreadyExists, protocol.CodeInvalidState, "already_exists"},
		{"ucinv.ErrAssetAlreadyExists", ucinv.ErrAssetAlreadyExists, protocol.CodeInvalidState, "already_exists"},
		{"protocol.ErrHandleNotFound", protocol.ErrHandleNotFound, protocol.CodeInvalidState, "handle_not_found"},
		{"ucsess.ErrHandleNotFound", ucsess.ErrHandleNotFound, protocol.CodeInvalidState, "handle_not_found"},
		{"ucsess.ErrHandleRevoked", ucsess.ErrHandleRevoked, protocol.CodeInvalidState, "handle_not_found"},
		{"ucsess.ErrHandleGenerationMismatch", ucsess.ErrHandleGenerationMismatch, protocol.CodeInvalidState, "handle_not_found"},
		{"protocol.ErrSandboxNotConfigured", protocol.ErrSandboxNotConfigured, protocol.CodeInvalidState, "sandbox_unconfigured"},
		{"uctrans.ErrScopedFSUnavailable", uctrans.ErrScopedFSUnavailable, protocol.CodeInvalidState, "sandbox_unconfigured"},
		{"ucauto.ErrScopedFSUnavailable", ucauto.ErrScopedFSUnavailable, protocol.CodeInvalidState, "sandbox_unconfigured"},
		{"ucobs.ErrScopedFSUnavailable", ucobs.ErrScopedFSUnavailable, protocol.CodeInvalidState, "sandbox_unconfigured"},
		{"ports.ErrRemoteAnchorMismatch", ports.ErrRemoteAnchorMismatch, protocol.CodeInvalidState, "anchor_mismatch"},
		{"ports.ErrNotFound", ports.ErrNotFound, protocol.CodeInvalidState, "not_found"},
		{"ucinv.ErrAssetNotFound", ucinv.ErrAssetNotFound, protocol.CodeInvalidState, "not_found"},
		{"uctrans.ErrTransferNotFound", uctrans.ErrTransferNotFound, protocol.CodeInvalidState, "not_found"},
		{"ucsess.ErrPTYClosed", ucsess.ErrPTYClosed, protocol.CodeInvalidState, "invalid_state"},
		{"ucsess.ErrControlMasterDisabled", ucsess.ErrControlMasterDisabled, protocol.CodeInvalidState, "invalid_state"},
		{"fsm.ErrIllegalTransition", fsm.ErrIllegalTransition, protocol.CodeInvalidState, "invalid_state"},
		{"uctrans.ErrCorruptJournal", uctrans.ErrCorruptJournal, protocol.CodeInvalidState, "invalid_state"},
	}

	for _, tc := range cases {
		code, payload := protocol.ClassifyError(tc.err)
		if code == protocol.CodeInternalError || payload.Code == "execution_error" {
			t.Errorf("%s 退化为默认内部错误: code=%d payload=%+v", tc.name, code, payload)
		}
		if code != tc.wantRPC || payload.Code != tc.wantCode {
			t.Errorf("%s 分类失配: got=(%d, %q) want=(%d, %q)", tc.name, code, payload.Code, tc.wantRPC, tc.wantCode)
		}
	}
	if busyCode, busyPayload := protocol.ClassifyError(protocol.ErrServerBusy); busyCode != protocol.CodeServerBusy || !busyPayload.Retryable || protocol.CodeURLElicitationRequired != -32042 {
		t.Errorf("ErrServerBusy/CodeURLElicitationRequired 契约失配: code=%d payload=%+v urlCode=%d", busyCode, busyPayload, protocol.CodeURLElicitationRequired)
	}
}

func TestMCPProtocol_CanonicalizeProbeErrorAndElicitationUnsupported(t *testing.T) {
	defer goleak.VerifyNone(t)

	probeCases := []struct {
		name     string
		err      error
		wantRPC  int
		wantCode string
	}{
		{
			name:     "probe_invalid_argument",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, ports.ErrInvalidArgument),
			wantRPC:  protocol.CodeInvalidParams,
			wantCode: "invalid_params",
		},
		{
			name:     "probe_symlink_rejected",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, ports.ErrSymlinkRejected),
			wantRPC:  protocol.CodeAuthorizationDenied,
			wantCode: "symlink_policy_denied",
		},
		{
			name:     "probe_symlink_policy_denied",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, uctrans.ErrSymlinkPolicyDenied),
			wantRPC:  protocol.CodeAuthorizationDenied,
			wantCode: "symlink_policy_denied",
		},
		{
			name:     "probe_scope_escalated",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, gate.ErrScopeEscalated),
			wantRPC:  protocol.CodeAuthorizationDenied,
			wantCode: "scope_escalated",
		},
		{
			name:     "probe_compound_scope_escalated_over_invalid_arg",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, fmt.Errorf("%w: %w", gate.ErrScopeEscalated, ports.ErrInvalidArgument)),
			wantRPC:  protocol.CodeAuthorizationDenied,
			wantCode: "scope_escalated",
		},
		{
			name:     "probe_approval_invalidated",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, gate.ErrApprovalInvalidated),
			wantRPC:  protocol.CodeAuthorizationDenied,
			wantCode: "authorization_denied",
		},
		{
			name:     "probe_authorization_denied",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, gate.ErrAuthorizationDenied),
			wantRPC:  protocol.CodeAuthorizationDenied,
			wantCode: "authorization_denied",
		},
		{
			name:     "probe_corrupt_journal",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, uctrans.ErrCorruptJournal),
			wantRPC:  protocol.CodeInvalidState,
			wantCode: "invalid_state",
		},
		{
			name:     "probe_not_found",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, ports.ErrNotFound),
			wantRPC:  protocol.CodeInvalidState,
			wantCode: "not_found",
		},
		{
			name:     "probe_scoped_fs_unavailable",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, uctrans.ErrScopedFSUnavailable),
			wantRPC:  protocol.CodeInvalidState,
			wantCode: "sandbox_unconfigured",
		},
		{
			name:     "probe_operator_read_unavailable",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, uctrans.ErrOperatorReadUnavailable),
			wantRPC:  protocol.CodeAuthorizationDenied,
			wantCode: "sandbox_policy_denied",
		},
		{
			name:     "probe_network_dial_error",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, errors.New("dial tcp4: no route to host")),
			wantRPC:  protocol.CodeInternalError,
			wantCode: "execution_error",
		},
		{
			name:     "probe_ports_dial_failed",
			err:      fmt.Errorf("%w: %w", gate.ErrCanonicalizeProbeFailed, ports.ErrDialFailed),
			wantRPC:  protocol.CodeInternalError,
			wantCode: "execution_error",
		},
	}
	for _, tc := range probeCases {
		code, payload := protocol.ClassifyError(tc.err)
		if code != tc.wantRPC || payload.Code != tc.wantCode {
			t.Errorf("%s 分类失配: got=(%d, %q) want=(%d, %q)", tc.name, code, payload.Code, tc.wantRPC, tc.wantCode)
		}
	}

	assertNoChannelApprovalDenied(t, gate.PolicyProfileStrictAgent, security.RiskModerate, "proto-hint-01", 41)
}

func assertNoChannelApprovalDenied(t *testing.T, profile gate.PolicyProfileKind, risk security.RiskLevel, pidRaw string, seed byte) {
	t.Helper()
	pid, err := ports.ParseProcessInstanceID(pidRaw)
	if err != nil {
		t.Fatalf("ParseProcessInstanceID: %v", err)
	}
	pol, err := gate.NewGuardrailPolicyFromPatterns(risk, nil)
	if err != nil {
		t.Fatalf("NewGuardrailPolicyFromPatterns: %v", err)
	}
	g, err := gate.NewGate(gate.GateConfig{
		Profile:   profile,
		Policy:    pol,
		AuditSink: protoTestAuditSink{id: pid},
		Clock:     protoTestClock{},
		Entropy:   &protoTestEntropy{seed: seed},
	})
	if err != nil {
		t.Fatalf("NewGate: %v", err)
	}
	bind, err := security.NewOperationBinding(security.OperationBindingSpec{
		Capability: security.CapabilityExecute, Tool: "terminal_exec", Action: "exec", NodeID: "n1",
	})
	if err != nil {
		t.Fatalf("NewOperationBinding: %v", err)
	}
	req, err := gate.NewGateRequest(gate.GateRequestSpec[security.CapExecute]{
		Binding:  bind,
		Risk:     risk,
		Approver: ports.DeniedApprovalPort(),
	})
	if err != nil {
		t.Fatalf("NewGateRequest: %v", err)
	}
	authErr := gate.WithAuthorized(context.Background(), g, req, func(context.Context, gate.Authorized[security.CapExecute]) error {
		return nil
	})
	if !errors.Is(authErr, gate.ErrApprovalRequired) && !errors.Is(authErr, ports.ErrApprovalChannelUnavailable) {
		t.Fatalf("无审批通道期望返回 ErrApprovalRequired/ErrApprovalChannelUnavailable，实际=%v", authErr)
	}
	code, payload := protocol.ClassifyError(authErr)
	if code != protocol.CodeApprovalRequired || payload.Code != "elicitation_unsupported" {
		t.Fatalf("ClassifyError 失配: code=%d payload=%+v", code, payload)
	}
	raw, err := protocol.MarshalCanonical(payload)
	if err != nil {
		t.Fatalf("MarshalCanonical(payload): %v", err)
	}
	for _, forbidden := range []string{"approval_challenge", "envelope_digest", "sha256:"} {
		if strings.Contains(string(raw), forbidden) {
			t.Fatalf("ADR-023 错误载荷不得泄露 %q: %s", forbidden, raw)
		}
	}
}

func TestMCPProtocol_StrictOperatorNoChannelFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	assertNoChannelApprovalDenied(t, gate.PolicyProfileStrictOperator, security.RiskDangerous, "proto-vis-02", 73)
}

func TestMCPProtocol_UnmarshalStrictInvalidDigestAndUnknownApproval(t *testing.T) {
	defer goleak.VerifyNone(t)

	type nestedPayload struct {
		Verdict        security.Verdict `json:"verdict,omitzero"`
		EnvelopeDigest security.Digest  `json:"envelope_digest"`
	}
	type wrappedArgs struct {
		Action  string                          `json:"action"`
		Payload algebraic.Option[nestedPayload] `json:"payload,omitzero"`
	}
	type digestOnlyArgs struct {
		CommandDigest security.Digest `json:"command_digest"`
	}

	for _, tc := range []struct {
		name      string
		raw       string
		newDst    func() any
		wantField string
	}{
		{
			name:      "nested_bad_string",
			raw:       `{"action":"exec","payload":{"verdict":"allow","envelope_digest":"not-a-digest"}}`,
			newDst:    func() any { return &wrappedArgs{} },
			wantField: "payload.envelope_digest",
		},
		{
			name:      "nested_uppercase_hex",
			raw:       `{"action":"exec","payload":{"verdict":"allow","envelope_digest":"SHA256:` + strings.Repeat("A", 64) + `"}}`,
			newDst:    func() any { return &wrappedArgs{} },
			wantField: "payload.envelope_digest",
		},
		{
			name:      "nested_empty_string",
			raw:       `{"action":"exec","payload":{"verdict":"allow","envelope_digest":""}}`,
			newDst:    func() any { return &wrappedArgs{} },
			wantField: "payload.envelope_digest",
		},
		{
			name:      "nested_non_string_number",
			raw:       `{"action":"exec","payload":{"verdict":"allow","envelope_digest":12345}}`,
			newDst:    func() any { return &wrappedArgs{} },
			wantField: "payload.envelope_digest",
		},
		{
			name:      "top_level_nested_dto",
			raw:       `{"verdict":"allow","envelope_digest":"deadbeef"}`,
			newDst:    func() any { return &nestedPayload{} },
			wantField: "envelope_digest",
		},
		{
			name:      "other_digest_field",
			raw:       `{"command_digest":"bad"}`,
			newDst:    func() any { return &digestOnlyArgs{} },
			wantField: "command_digest",
		},
		{
			name:      "bare_digest_root",
			raw:       `"bad"`,
			newDst:    func() any { var d security.Digest; return &d },
			wantField: "digest",
		},
	} {
		err := protocol.UnmarshalStrict([]byte(tc.raw), tc.newDst())
		if !errors.Is(err, protocol.ErrInvalidParams) {
			t.Fatalf("%s 期望 ErrInvalidParams，实际=%v", tc.name, err)
		}
		rpcCode, payload := protocol.ClassifyError(err)
		if rpcCode != protocol.CodeInvalidParams || payload.Code != "invalid_params" {
			t.Fatalf("%s 分类失配: rpc=%d payload=%+v", tc.name, rpcCode, payload)
		}
		wantMsg := "invalid SHA-256 digest for " + tc.wantField + " (expected sha256:<64 hex chars>)"
		if payload.Message != wantMsg {
			t.Fatalf("%s 错误消息失配:\ngot =%q\nwant=%q", tc.name, payload.Message, wantMsg)
		}
		if strings.Contains(payload.Message, "Go security.Digest") || strings.Contains(payload.Message, "cannot unmarshal") {
			t.Fatalf("%s 泄漏内部 Go 类型信息: %q", tc.name, payload.Message)
		}
	}
	assertBadVerdictAndUnknownApprovalRejected(t, &wrappedArgs{})
}

func assertBadVerdictAndUnknownApprovalRejected(t *testing.T, dst any) {
	t.Helper()
	verdictErr := protocol.UnmarshalStrict([]byte(`{"action":"exec","payload":{"verdict":"maybe","envelope_digest":"sha256:`+strings.Repeat("a", 64)+`"}}`), dst)
	if !errors.Is(verdictErr, protocol.ErrInvalidParams) {
		t.Fatalf("非法 verdict 期望 ErrInvalidParams，实际=%v", verdictErr)
	}
	if strings.Contains(verdictErr.Error(), "expected sha256:<64 hex chars>") {
		t.Fatalf("非法 verdict 不得被误判为摘要格式错误: %v", verdictErr)
	}

	approvalErr := protocol.UnmarshalStrict([]byte(`{"action":"exec","approval":{"verdict":"allow"}}`), dst)
	if !errors.Is(approvalErr, protocol.ErrInvalidParams) {
		t.Fatalf("未知 approval 字段期望 ErrInvalidParams，实际=%v", approvalErr)
	}
	rpcCode, payload := protocol.ClassifyError(approvalErr)
	if rpcCode != protocol.CodeInvalidParams || payload.Code != "invalid_params" {
		t.Fatalf("未知 approval 字段分类失配: rpc=%d payload=%+v", rpcCode, payload)
	}
}

type protoTestAuditSink struct{ id ports.ProcessInstanceID }

func (s protoTestAuditSink) ProcessInstanceID() ports.ProcessInstanceID                 { return s.id }
func (s protoTestAuditSink) StageOperation(context.Context, security.OperationID) error { return nil }
func (s protoTestAuditSink) Record(context.Context, ports.AuditEntry) error             { return nil }
func (s protoTestAuditSink) UnstageOperation(context.Context, security.OperationID) error {
	return nil
}
func (s protoTestAuditSink) Close() error { return nil }

type protoTestClock struct{}

func (protoTestClock) Now() time.Time                             { return time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC) }
func (protoTestClock) Since(time.Time) time.Duration              { return 10 * time.Millisecond }
func (protoTestClock) NewTimer(time.Duration) ports.Timer         { return nil }
func (protoTestClock) Sleep(context.Context, time.Duration) error { return nil }

type protoTestEntropy struct{ seed byte }

func (e *protoTestEntropy) Read(p []byte) (int, error) {
	for i := range p {
		e.seed++
		if e.seed == 0 {
			e.seed = 1
		}
		p[i] = e.seed
	}
	return len(p), nil
}
