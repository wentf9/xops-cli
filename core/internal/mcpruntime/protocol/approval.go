package protocol

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

const maxErrorMessageBytes = 1024

func ClassifyError(err error) (int, ToolErrorPayload) {
	if err == nil {
		return CodeInternalError, ToolErrorPayload{Code: "internal_error", Message: "unknown empty error"}
	}
	msg := sanitizeErrorText(err.Error())
	if code, payload, matched := classifyGateAndApprovalError(err, msg); matched {
		return code, payload
	}
	if code, payload, matched := classifyUncertainError(err, msg); matched {
		return code, payload
	}
	return classifyDomainAndPortError(err, msg)
}

func classifyGateAndApprovalError(err error, msg string) (int, ToolErrorPayload, bool) {
	switch {
	case errors.Is(err, gate.ErrGateHalted):
		return CodeGateHalted, ToolErrorPayload{Code: "gate_halted", Message: msg, Halted: true}, true
	case errors.Is(err, ports.ErrAuditPostWrite):
		code, _ := ports.ClassifyErrorCode(ports.ErrAuditPostWrite)
		return CodeGateHalted, ToolErrorPayload{Code: code, Message: msg, Halted: true}, true
	case matchesAnyError(err, ports.ErrApprovalChannelUnavailable, gate.ErrApprovalRequired, ErrElicitationUnsupported):
		return CodeApprovalRequired, ToolErrorPayload{Code: "elicitation_unsupported", Message: msg}, true
	default:
		return classifyAuthorizationError(err, msg)
	}
}

func classifyAuthorizationError(err error, msg string) (int, ToolErrorPayload, bool) {
	switch {
	case errors.Is(err, gate.ErrApprovalCanceled):
		return CodeAuthorizationDenied, ToolErrorPayload{Code: "approval_canceled", Message: msg}, true
	case errors.Is(err, gate.ErrApprovalExpired):
		return CodeAuthorizationDenied, ToolErrorPayload{Code: "approval_expired", Message: msg}, true
	case errors.Is(err, gate.ErrApprovalRejected):
		return CodeAuthorizationDenied, ToolErrorPayload{Code: "approval_rejected", Message: msg}, true
	case matchesAnyError(err, gate.ErrScopeEscalated, ucsess.ErrEscalationScopeChanged):
		return CodeAuthorizationDenied, ToolErrorPayload{Code: "scope_escalated", Message: msg}, true
	case errors.Is(err, gate.ErrPendingLimitExceeded):
		return CodeAuthorizationDenied, ToolErrorPayload{Code: "approval_queue_full", Message: msg}, true
	case isAuthorizationFailure(err):
		return CodeAuthorizationDenied, ToolErrorPayload{Code: "authorization_denied", Message: msg}, true
	default:
		return 0, ToolErrorPayload{}, false
	}
}

func isSymlinkPolicyError(err error) bool {
	return matchesAnyError(err,
		uctrans.ErrSymlinkPolicyDenied,
		ucauto.ErrSymlinkPolicyDenied,
		ucobs.ErrSymlinkPolicyDenied,
		ports.ErrSymlinkRejected,
	)
}

func matchesAnyError(err error, targets ...error) bool {
	for _, target := range targets {
		if errors.Is(err, target) {
			return true
		}
	}
	return false
}

func isAuthorizationFailure(err error) bool {
	return matchesAnyError(err,
		gate.ErrAuthorizationDenied,
		gate.ErrApprovalReplayed,
		gate.ErrApprovalMismatch,
		gate.ErrApprovalInvalidated,
		ErrElicitationInvalid,
	)
}

func classifyUncertainError(err error, msg string) (int, ToolErrorPayload, bool) {
	switch {
	case errors.Is(err, uctrans.ErrUncertainCommit):
		return CodeUncertainOutcome, ToolErrorPayload{
			Code: "transfer_uncertain_commit", Message: msg, Uncertain: true,
		}, true
	case matchesAnyError(err,
		ErrOutcomeUnknown,
		ucauto.ErrUncertainOutcome,
		ucauto.ErrUncertainDurability,
		ucobs.ErrUncertainOutcome,
		ucinv.ErrUncertainDurability,
		ucinv.ErrCommitOutcomeUnknown,
		uccred.ErrUncertainDurability,
		uccred.ErrSagaUncertain,
		ucinv.ErrEnrollmentUncertain,
	):
		return CodeUncertainOutcome, ToolErrorPayload{
			Code: "uncertain_outcome", Message: msg, Uncertain: true,
		}, true
	default:
		return 0, ToolErrorPayload{}, false
	}
}

func classifyDomainAndPortError(err error, msg string) (int, ToolErrorPayload) {
	if code, payload, matched := classifyParamOrRouteError(err, msg); matched {
		return code, payload
	}
	if code, payload, matched := classifyStateError(err, msg); matched {
		return code, payload
	}
	switch {
	case isSymlinkPolicyError(err):
		return CodeAuthorizationDenied, ToolErrorPayload{Code: "symlink_policy_denied", Message: msg}
	case matchesAnyError(err, uctrans.ErrOperatorReadUnavailable, ucauto.ErrOperatorReadUnavailable):
		return CodeAuthorizationDenied, ToolErrorPayload{Code: "sandbox_policy_denied", Message: msg}
	default:
		return CodeInternalError, ToolErrorPayload{Code: "execution_error", Message: msg}
	}
}

func classifyParamOrRouteError(err error, msg string) (int, ToolErrorPayload, bool) {
	switch {
	case errors.Is(err, ErrParseJSON):
		return CodeParseError, ToolErrorPayload{Code: "parse_error", Message: msg}, true
	case errors.Is(err, ErrServerBusy):
		return CodeServerBusy, ToolErrorPayload{Code: "server_busy", Message: msg, Retryable: true}, true
	case isInvalidRequestError(err):
		return CodeInvalidRequest, ToolErrorPayload{Code: "invalid_request", Message: msg}, true
	case errors.Is(err, fsm.ErrInvalidChunkOffset):
		return CodeInvalidParams, ToolErrorPayload{Code: "invalid_chunk_offset", Message: msg}, true
	case errors.Is(err, fsm.ErrTransferSizeExceeded):
		return CodeInvalidParams, ToolErrorPayload{Code: "transfer_size_exceeded", Message: msg}, true
	case errors.Is(err, ucauto.ErrNoTargets):
		return CodeInvalidParams, ToolErrorPayload{Code: "no_targets", Message: msg}, true
	case isInvalidParamsError(err):
		return CodeInvalidParams, ToolErrorPayload{Code: "invalid_params", Message: msg}, true
	case errors.Is(err, ErrToolNotFound):
		return CodeMethodNotFound, ToolErrorPayload{Code: "tool_not_found", Message: msg}, true
	default:
		return 0, ToolErrorPayload{}, false
	}
}

func isInvalidRequestError(err error) bool {
	return matchesAnyError(err,
		ErrInvalidJSONRPC,
		ErrBatchForbidden,
		ErrDuplicateRequestID,
		ErrNotInitialized,
		ErrReinitForbidden,
		ErrResponseUnknown,
	)
}

func classifyStateError(err error, msg string) (int, ToolErrorPayload, bool) {
	switch {
	case matchesAnyError(err, uctrans.ErrPatchConflict, uctrans.ErrPatchNoMatch, uctrans.ErrPatchAmbiguous):
		return CodeInvalidState, ToolErrorPayload{Code: "patch_conflict", Message: msg}, true
	case errors.Is(err, uctrans.ErrDigestMismatch):
		return CodeInvalidState, ToolErrorPayload{Code: "digest_mismatch", Message: msg}, true
	case matchesAnyError(err, ports.ErrAlreadyExists, ucinv.ErrAssetAlreadyExists):
		code, _ := ports.ClassifyErrorCode(ports.ErrAlreadyExists)
		return CodeInvalidState, ToolErrorPayload{Code: code, Message: msg}, true
	case matchesAnyError(err,
		ErrHandleNotFound,
		ucsess.ErrHandleNotFound,
		ucsess.ErrHandleRevoked,
		ucsess.ErrHandleGenerationMismatch,
	):
		return CodeInvalidState, ToolErrorPayload{Code: "handle_not_found", Message: msg}, true
	case matchesAnyError(err,
		ErrSandboxNotConfigured,
		uctrans.ErrScopedFSUnavailable,
		ucauto.ErrScopedFSUnavailable,
		ucobs.ErrScopedFSUnavailable,
	):
		return CodeInvalidState, ToolErrorPayload{Code: "sandbox_unconfigured", Message: msg}, true
	case errors.Is(err, ports.ErrRemoteAnchorMismatch):
		return CodeInvalidState, ToolErrorPayload{Code: "anchor_mismatch", Message: msg}, true
	case matchesAnyError(err, ports.ErrNotFound, ucinv.ErrAssetNotFound, uctrans.ErrTransferNotFound):
		code, _ := ports.ClassifyErrorCode(ports.ErrNotFound)
		return CodeInvalidState, ToolErrorPayload{Code: code, Message: msg}, true
	case isInvalidStateError(err):
		return CodeInvalidState, ToolErrorPayload{Code: "invalid_state", Message: msg}, true
	default:
		return 0, ToolErrorPayload{}, false
	}
}

func isInvalidParamsError(err error) bool {
	return matchesAnyError(err,
		ErrInvalidParams,
		ErrInvalidMCPMessage,
		ports.ErrInvalidArgument,
		ucinv.ErrInvalidRequest,
		ucinv.ErrInvalidTarget,
		ucinv.ErrAmbiguousTarget,
		ucinv.ErrMissingUsername,
		ucinv.ErrProxyJumpCycle,
		ucinv.ErrProxyJumpDepthExceeded,
		ucinv.ErrUnsupportedOrigin,
		ucinv.ErrUnknownImportFormat,
		ucsess.ErrInvalidRequest,
		ucsess.ErrHandleBindingMismatch,
		uctrans.ErrInvalidRequest,
		uctrans.ErrTransferHandleMismatch,
		ucauto.ErrInvalidRequest,
		ucauto.ErrTemplateRender,
		ucobs.ErrInvalidRequest,
		ucobs.ErrInvalidGUIInput,
		ucobs.ErrInvalidLogTarget,
		ucobs.ErrPOSIXShellRequired,
	)
}

func isInvalidStateError(err error) bool {
	return matchesAnyError(err,
		ucsess.ErrPTYClosed,
		ucsess.ErrControlMasterDisabled,
		fsm.ErrIllegalTransition,
		uctrans.ErrCorruptJournal,
	)
}

func SanitizeErrorMessage(raw string) string { return sanitizeErrorText(raw) }

func NewToolSuccessResult(payload any, extraBlocks ...ContentBlock) (CallToolResult, error) {
	raw, err := MarshalCanonical(payload)
	if err != nil {
		return CallToolResult{}, fmt.Errorf("failed to marshal MCP tool_result: %w", err)
	}
	blocks := make([]ContentBlock, 0, 1+len(extraBlocks))
	blocks = append(blocks, NewTextContent(string(raw)))
	blocks = append(blocks, extraBlocks...)
	return CallToolResult{
		Content:           blocks,
		StructuredContent: jsontext.Value(raw),
		IsError:           false,
	}, nil
}

func NewToolErrorResult(err error) (CallToolResult, int, error) {
	code, payload := ClassifyError(err)
	raw, mErr := MarshalCanonical(payload)
	if mErr != nil {
		return CallToolResult{}, CodeInternalError, fmt.Errorf("failed to marshal MCP tool_error: %w", mErr)
	}
	return CallToolResult{
		Content:           []ContentBlock{NewTextContent(string(raw))},
		StructuredContent: jsontext.Value(raw),
		IsError:           true,
	}, code, nil
}

func sanitizeErrorText(raw string) string {
	clean := security.SanitizePromptText(raw)
	if len(clean) <= maxErrorMessageBytes {
		return clean
	}
	return clean[:maxErrorMessageBytes] + "...(truncated)"
}
