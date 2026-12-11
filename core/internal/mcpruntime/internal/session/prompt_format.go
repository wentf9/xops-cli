package session

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	maxPromptHeaderBytes    = 280
	maxPromptOperationBytes = 256
	maxPromptTargetBytes    = 384
	maxPromptPolicyBytes    = 160
	maxPromptReasonBytes    = 512
	maxPromptPathsBytes     = 768
	maxPromptRecPathsBytes  = 512
	maxPromptSummaryBytes   = 768
	maxDisplayedNodes       = 8
	maxDisplayedPaths       = 16
	truncationEllipsis      = "..."
)

func FormatApprovalPromptMessage(req ports.ApprovalPromptRequest) (string, error) {
	if !req.IsValid() {
		return "", fmt.Errorf("%w: approval_prompt_request is invalid", ports.ErrInvalidArgument)
	}
	env := req.Envelope()
	binding := env.Binding()
	exp, okExp := env.ExpiresAt()
	if !okExp {
		return "", fmt.Errorf("%w: expires_at is invalid", ports.ErrInvalidArgument)
	}

	head := []string{
		formatHeaderLine(req, env),
		formatOperationLine(env, binding),
		formatTargetLine(binding),
		formatPolicyLine(req),
	}
	middle := buildOptionalMiddleLines(req, env, binding)
	tail := []string{
		"ExpiresAt: " + exp.UTC().Format(time.RFC3339),
		"Digest: " + req.EnvelopeDigest().String(),
	}
	return assembleBoundedPrompt(head, middle, tail)
}

func formatHeaderLine(req ports.ApprovalPromptRequest, env security.ApprovalEnvelope) string {
	base := "XOps Guardrail Approval Required [" + strings.ToUpper(env.Risk().String()) + "]"
	if !req.Escalated() {
		return base
	}
	reasons := req.EscalationReasons()
	parts := make([]string, 0, len(reasons))
	for _, r := range reasons {
		if s := sanitizeInline(r.String()); s != "" {
			parts = append(parts, s)
		}
	}
	tag := " [SCOPE ESCALATED]"
	if len(parts) > 0 {
		tag = " [SCOPE ESCALATED: " + strings.Join(parts, ", ") + "]"
	}
	return truncateUTF8(base+tag, maxPromptHeaderBytes)
}

func formatOperationLine(env security.ApprovalEnvelope, binding security.OperationBinding) string {
	line := "Operation: " + sanitizeInline(binding.Tool()) + " / " + sanitizeInline(binding.Action()) +
		" (capability=" + sanitizeInline(binding.Capability().String()) +
		", op_id=" + sanitizeInline(env.OperationID().String()) + ")"
	return truncateUTF8(line, maxPromptOperationBytes)
}

func formatTargetLine(binding security.OperationBinding) string {
	primary := sanitizeInline(binding.NodeID())
	details := make([]string, 0, 2)
	if ep, ok := binding.Endpoint().Get(); ok {
		details = append(details, "endpoint="+sanitizeInline(ep.String()))
	}
	if summary := formatNodeIDsSummary(binding.NodeIDs(), binding.NodeID()); summary != "" {
		details = append(details, "node_ids="+summary)
	}
	if primary == "" {
		if len(details) == 0 {
			return "Target: <global>"
		}
		return truncateUTF8("Target: "+strings.Join(details, ", "), maxPromptTargetBytes)
	}
	if len(details) == 0 {
		return truncateUTF8("Target: "+primary, maxPromptTargetBytes)
	}
	return truncateUTF8("Target: "+primary+" ("+strings.Join(details, ", ")+")", maxPromptTargetBytes)
}

func formatNodeIDsSummary(nodeIDs []string, primary string) string {
	if len(nodeIDs) == 0 {
		return ""
	}
	if len(nodeIDs) == 1 && nodeIDs[0] == primary {
		return ""
	}
	limit := min(len(nodeIDs), maxDisplayedNodes)
	shown := make([]string, 0, limit)
	for i := range limit {
		shown = append(shown, sanitizeInline(nodeIDs[i]))
	}
	joined := "[" + strings.Join(shown, ", ") + "]"
	if extra := len(nodeIDs) - limit; extra > 0 {
		joined += " (+" + strconv.Itoa(extra) + " more)"
	}
	return joined
}

func formatPolicyLine(req ports.ApprovalPromptRequest) string {
	line := "Policy: " + sanitizeInline(req.PolicyProfile()) +
		" (threshold=" + sanitizeInline(req.ApprovalThreshold().String()) + ")"
	return truncateUTF8(line, maxPromptPolicyBytes)
}

func buildOptionalMiddleLines(req ports.ApprovalPromptRequest, env security.ApprovalEnvelope, binding security.OperationBinding) []string {
	lines := make([]string, 0, 6)
	if reason := sanitizeInline(req.Reason()); reason != "" {
		lines = append(lines, truncateUTF8("Reason: "+reason, maxPromptReasonBytes))
	}
	if paths := binding.CanonicalPaths(); len(paths) > 0 {
		lines = append(lines, truncateUTF8("Paths: "+formatBoundedList(paths, maxDisplayedPaths), maxPromptPathsBytes))
	}
	if recPaths := binding.RecursivePaths(); len(recPaths) > 0 {
		lines = append(lines, truncateUTF8("RecursivePaths: "+formatBoundedList(recPaths, maxDisplayedPaths), maxPromptRecPathsBytes))
	}
	if cmdDig, ok := binding.CommandDigest().Get(); ok {
		lines = append(lines, "CommandSHA: "+cmdDig.String())
	}
	if planDig, ok := binding.PlanDigest().Get(); ok {
		lines = append(lines, "PlanSHA: "+planDig.String())
	}
	if summary := sanitizeInline(env.ScopeSummary()); summary != "" {
		lines = append(lines, truncateUTF8("Summary: "+summary, maxPromptSummaryBytes))
	}
	return lines
}

func formatBoundedList(items []string, maxItems int) string {
	limit := min(len(items), maxItems)
	shown := make([]string, 0, limit)
	for i := range limit {
		shown = append(shown, sanitizeInline(items[i]))
	}
	joined := strings.Join(shown, ", ")
	if extra := len(items) - limit; extra > 0 {
		joined += " (+" + strconv.Itoa(extra) + " more)"
	}
	return joined
}

func assembleBoundedPrompt(head, middle, tail []string) (string, error) {
	all := make([]string, 0, len(head)+len(middle)+len(tail))
	all = append(all, head...)
	all = append(all, middle...)
	all = append(all, tail...)
	full := strings.Join(all, "\n")
	if len(full) <= protocol.MaxElicitMessageBytes {
		return full, nil
	}
	headText := strings.Join(head, "\n")
	tailText := strings.Join(tail, "\n")
	budget := protocol.MaxElicitMessageBytes - len(headText) - len(tailText) - 2
	if budget <= 0 {
		return "", fmt.Errorf("%w: message size %d exceeds limit %d",
			protocol.ErrElicitationInvalid, len(full), protocol.MaxElicitMessageBytes)
	}
	trimmedMid := truncateUTF8(strings.Join(middle, "\n"), budget)
	return headText + "\n" + trimmedMid + "\n" + tailText, nil
}

func sanitizeInline(raw string) string {
	return strings.TrimSpace(security.SanitizePromptText(raw))
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(truncationEllipsis) {
		return security.TruncateUTF8Bytes(s, maxBytes)
	}
	return security.TruncateUTF8Bytes(s, maxBytes-len(truncationEllipsis)) + truncationEllipsis
}
