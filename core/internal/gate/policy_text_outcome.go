package gate

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/ports"
)

func isValidRFC3339Time(t time.Time) bool {
	return security.IsValidRFC3339Time(t)
}

func optInvalid[T interface{ IsValid() bool }](opt algebraic.Option[T]) bool {
	v, ok := opt.Get()
	return ok && !v.IsValid()
}

func sanitizeReason(raw, fallback string) string {
	cleaned := strings.TrimSpace(security.SanitizePromptText(raw))
	if cleaned == "" {
		return fallback
	}
	return security.TruncateUTF8Bytes(cleaned, maxReasonBytes)
}

func truncateUTF8WithEllipsis(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return security.TruncateUTF8Bytes(s, maxBytes)
	}
	if maxBytes <= 3 {
		return security.TruncateUTF8Bytes(s, maxBytes)
	}
	return security.TruncateUTF8Bytes(s, maxBytes-3) + "..."
}

func formatAuditTexts(mode security.AuditCommandMode, rawSummary, rawCommand string, hasCommand bool) (summary, command string) {
	sanitize := func(raw string, maxBytes int) string {
		cleaned := strings.TrimSpace(security.SanitizePromptText(raw))
		if cleaned == "" {
			return ""
		}
		return truncateUTF8WithEllipsis(cleaned, maxBytes)
	}
	capScan := func(raw string) string {
		if len(raw) <= maxAuditRedactScanBytes {
			return raw
		}
		return security.TruncateUTF8Bytes(raw, maxAuditRedactScanBytes)
	}
	switch mode {
	case security.AuditCommandModeOff:
		if hasCommand {
			return "", ""
		}
		return sanitize(security.RedactInlineSecrets(rawSummary), maxSummaryBytes), ""
	case security.AuditCommandModeRedacted:
		return sanitize(security.RedactInlineSecrets(rawSummary), maxSummaryBytes),
			sanitize(security.RedactInlineSecrets(capScan(rawCommand)), maxAuditCommandBytes)
	case security.AuditCommandModeFull:
		return sanitize(rawSummary, maxSummaryBytes), sanitize(capScan(rawCommand), maxAuditCommandBytes)
	default:
		return "", ""
	}
}

func normalizeAuditErrorCode(raw, fallback string) string {
	if raw == "" {
		return fallback
	}
	var buf [maxAuditErrorCodeLen]byte
	n := 0
	for i := 0; i < len(raw) && n < maxAuditErrorCodeLen; i++ {
		if b := raw[i]; b >= 0x21 && b <= 0x7E {
			buf[n] = b
			n++
		}
	}
	if n == 0 {
		return fallback
	}
	return string(buf[:n])
}

func unionPaths(bound, explicit []string) []string {
	total := len(bound) + len(explicit)
	if total == 0 {
		return nil
	}
	seen := make(map[string]struct{}, total)
	out := make([]string, 0, total)
	for _, group := range [2][]string{bound, explicit} {
		for _, p := range group {
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

func buildScopeSummary(raw string, b security.OperationBinding) string {
	clean := sanitizeReason(raw, "")
	if clean != "" {
		return security.TruncateUTF8Bytes(clean, maxSummaryBytes)
	}
	node := b.NodeID()
	if node == "" {
		node = "global"
	}
	return security.TruncateUTF8Bytes(b.Tool()+"."+b.Action()+" capability="+b.Capability().String()+" node="+node, maxSummaryBytes)
}

func alignIDsWithOperationStream(
	tid algebraic.Option[security.TraceID],
	opID algebraic.Option[security.OperationID],
	opStream *events.OperationStream,
) (algebraic.Option[security.TraceID], algebraic.Option[security.OperationID], error) {
	noneT, noneO := algebraic.None[security.TraceID](), algebraic.None[security.OperationID]()
	if opStream.IsClosed() {
		return noneT, noneO, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "operation_stream"))
	}
	streamTID, streamOpID := opStream.TraceID(), opStream.OperationID()
	if !streamTID.IsValid() || !streamOpID.IsValid() {
		return noneT, noneO, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "operation_stream"))
	}
	if explicitT, ok := tid.Get(); ok && !explicitT.Equal(streamTID) {
		return noneT, noneO, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "trace_id"),
			domi18n.Str("expected", streamTID.String()),
			domi18n.Str("actual", explicitT.String()),
		)
	}
	if explicitO, ok := opID.Get(); ok && !explicitO.Equal(streamOpID) {
		return noneT, noneO, domi18n.EF(
			ErrInvalidRequest,
			domi18n.KeyCommonMismatch,
			domi18n.Str("field", "operation_id"),
			domi18n.Str("expected", streamOpID.String()),
			domi18n.Str("actual", explicitO.String()),
		)
	}
	return algebraic.Some(streamTID), algebraic.Some(streamOpID), nil
}

func approvalDecisionKind(viaChallenge bool) security.DecisionKind {
	if viaChallenge {
		return security.DecisionKindNeedApproval
	}
	return security.DecisionKindAllow
}

func ensureAuditPostWriteError(opID security.OperationID, writeErr error) error {
	if pw, ok := errors.AsType[*ports.AuditPostWriteError](writeErr); ok && pw.IsValid() {
		return writeErr
	}
	pw, err := ports.NewAuditPostWriteError(opID, writeErr)
	if err != nil {
		return domi18n.WrapSentinel(ports.ErrAuditPostWrite, writeErr)
	}
	return pw
}

func outcomeSeverityRank(out execution.ExecutionOutcome) int {
	if out == nil || !out.IsValid() {
		return 0
	}
	switch v := out.(type) {
	case *execution.OutcomeUnknown:
		return 4
	case *execution.OutcomeCompleted:
		if !v.Succeeded() {
			return 3
		}
		return 1
	case *execution.OutcomeNotStarted:
		return 2
	default:
		return 2
	}
}

func selectEffectiveOutcome(recorded, fromErr execution.ExecutionOutcome) execution.ExecutionOutcome {
	recRank := outcomeSeverityRank(recorded)
	errRank := outcomeSeverityRank(fromErr)
	if errRank == 0 && recRank == 0 {
		return nil
	}
	if errRank >= recRank {
		return fromErr
	}
	return recorded
}

func classifyFinalAuditOutcome(out execution.ExecutionOutcome, runErr error) (ports.AuditOutcome, string, string) {
	if out != nil {
		return classifyTypedOutcome(out, runErr)
	}
	if runErr == nil {
		return ports.AuditOutcomeSucceeded, "", "operation succeeded"
	}
	switch {
	case errors.Is(runErr, ErrOperationPanicked):
		return ports.AuditOutcomeFailed, "operation_panicked", sanitizeReason(runErr.Error(), "operation panicked")
	case errors.Is(runErr, ErrOperationAborted):
		return ports.AuditOutcomeCanceled, "operation_aborted", sanitizeReason(runErr.Error(), "operation aborted")
	case errors.Is(runErr, ErrGateHalted):
		return ports.AuditOutcomeCanceled, "gate_halted", sanitizeReason(runErr.Error(), "gate halted")
	case errors.Is(runErr, ErrScopeEscalated):
		return ports.AuditOutcomeEscalated, "scope_escalated", sanitizeReason(runErr.Error(), "scope escalated")
	case isContextCancelErr(runErr):
		return ports.AuditOutcomeCanceled, "context_canceled", sanitizeReason(runErr.Error(), "context canceled")
	default:
		return ports.AuditOutcomeFailed, "operation_failed", sanitizeReason(runErr.Error(), "operation failed")
	}
}

func classifyTypedOutcome(out execution.ExecutionOutcome, runErr error) (ports.AuditOutcome, string, string) {
	switch v := out.(type) {
	case *execution.OutcomeUnknown:
		code := normalizeAuditErrorCode(v.Code(), "outcome_unknown")
		return ports.AuditOutcomeUnknown, code, sanitizeReason(v.Reason(), "execution outcome unknown")
	case *execution.OutcomeCompleted:
		return classifyCompletedOutcome(v, runErr)
	case *execution.OutcomeNotStarted:
		return classifyNotStartedOutcome(v, runErr)
	default:
		return ports.AuditOutcomeFailed, "invalid_outcome", "unexpected execution outcome variant"
	}
}

func classifyCompletedOutcome(v *execution.OutcomeCompleted, runErr error) (ports.AuditOutcome, string, string) {
	if v.Succeeded() && runErr == nil {
		return ports.AuditOutcomeSucceeded, "", "operation completed"
	}
	if !v.Succeeded() {
		if runErr != nil && !isContextCancelErr(runErr) {
			return ports.AuditOutcomeFailed, "operation_failed", sanitizeReason(runErr.Error(), "operation failed")
		}
		return ports.AuditOutcomeFailed, "non_zero_exit", "operation completed with non-zero status"
	}
	if isContextCancelErr(runErr) {
		return ports.AuditOutcomeCanceled, "context_canceled", sanitizeReason(runErr.Error(), "context canceled")
	}
	return ports.AuditOutcomeFailed, "operation_failed", sanitizeReason(runErr.Error(), "operation failed")
}

func classifyNotStartedOutcome(v *execution.OutcomeNotStarted, runErr error) (ports.AuditOutcome, string, string) {
	code := normalizeAuditErrorCode(v.Code(), "not_started")
	if isContextCancelErr(runErr) {
		return ports.AuditOutcomeCanceled, code, sanitizeReason(v.Reason(), "operation not started (canceled)")
	}
	return ports.AuditOutcomeFailed, code, sanitizeReason(v.Reason(), "operation not started")
}

func isContextCancelErr(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func joinRunAndAuditErr(runErr, auditErr error) error {
	if runErr == nil {
		return auditErr
	}
	if auditErr == nil {
		return runErr
	}
	return errors.Join(runErr, auditErr)
}
