package protocol_test

import (
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/fsm"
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

// TestMCPProtocol_ErrorClassificationContract 是方案四第 2 道错误边界机械守卫：
// 验证 MCP 全部关键运行期哨兵精准归类至对应 JSON-RPC 错误码与机器可读子码，绝不退化为 -32603 execution_error。
func TestMCPProtocol_ErrorClassificationContract(t *testing.T) {
	defer goleak.VerifyNone(t)

	cases := []struct {
		name     string
		err      error
		wantRPC  int
		wantCode string
	}{
		// 熔断与终态审计失败
		{"gate.ErrGateHalted", gate.ErrGateHalted, protocol.CodeGateHalted, "gate_halted"},
		{"ports.ErrAuditPostWrite", ports.ErrAuditPostWrite, protocol.CodeGateHalted, "audit_post_write_error"},
		// 授权、审批与提权作用域变更
		{"gate.ErrAuthorizationDenied", gate.ErrAuthorizationDenied, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrApprovalRequired", gate.ErrApprovalRequired, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrApprovalRejected", gate.ErrApprovalRejected, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrApprovalExpired", gate.ErrApprovalExpired, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrApprovalReplayed", gate.ErrApprovalReplayed, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrApprovalMismatch", gate.ErrApprovalMismatch, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrApprovalInvalidated", gate.ErrApprovalInvalidated, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrScopeEscalated", gate.ErrScopeEscalated, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"gate.ErrPendingLimitExceeded", gate.ErrPendingLimitExceeded, protocol.CodeAuthorizationDenied, "authorization_denied"},
		{"ucsess.ErrEscalationScopeChanged", ucsess.ErrEscalationScopeChanged, protocol.CodeAuthorizationDenied, "authorization_denied"},
		// 软链策略与沙箱拒载
		{"uctrans.ErrSymlinkPolicyDenied", uctrans.ErrSymlinkPolicyDenied, protocol.CodeAuthorizationDenied, "symlink_policy_denied"},
		{"ucauto.ErrSymlinkPolicyDenied", ucauto.ErrSymlinkPolicyDenied, protocol.CodeAuthorizationDenied, "symlink_policy_denied"},
		{"ucobs.ErrSymlinkPolicyDenied", ucobs.ErrSymlinkPolicyDenied, protocol.CodeAuthorizationDenied, "symlink_policy_denied"},
		{"ports.ErrSymlinkRejected", ports.ErrSymlinkRejected, protocol.CodeAuthorizationDenied, "symlink_policy_denied"},
		{"uctrans.ErrOperatorReadUnavailable", uctrans.ErrOperatorReadUnavailable, protocol.CodeAuthorizationDenied, "sandbox_policy_denied"},
		{"ucauto.ErrOperatorReadUnavailable", ucauto.ErrOperatorReadUnavailable, protocol.CodeAuthorizationDenied, "sandbox_policy_denied"},
		// 不确定终态与持久性未决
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
		// 空目标与入参非法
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
		{"ucauto.ErrTemplateRender", ucauto.ErrTemplateRender, protocol.CodeInvalidParams, "invalid_params"},
		{"uctrans.ErrTransferHandleMismatch", uctrans.ErrTransferHandleMismatch, protocol.CodeInvalidParams, "invalid_params"},
		// 状态/冲突/缺失
		{"uctrans.ErrPatchConflict", uctrans.ErrPatchConflict, protocol.CodeInvalidState, "patch_conflict"},
		{"uctrans.ErrPatchNoMatch", uctrans.ErrPatchNoMatch, protocol.CodeInvalidState, "patch_conflict"},
		{"uctrans.ErrPatchAmbiguous", uctrans.ErrPatchAmbiguous, protocol.CodeInvalidState, "patch_conflict"},
		{"uctrans.ErrDigestMismatch", uctrans.ErrDigestMismatch, protocol.CodeInvalidState, "digest_mismatch"},
		{"ports.ErrNotFound", ports.ErrNotFound, protocol.CodeInvalidState, "invalid_state"},
		{"ucinv.ErrAssetNotFound", ucinv.ErrAssetNotFound, protocol.CodeInvalidState, "invalid_state"},
		{"uctrans.ErrTransferNotFound", uctrans.ErrTransferNotFound, protocol.CodeInvalidState, "invalid_state"},
		{"ucsess.ErrPTYClosed", ucsess.ErrPTYClosed, protocol.CodeInvalidState, "invalid_state"},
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
}
