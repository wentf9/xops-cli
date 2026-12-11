package autoplan

import (
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/playbook"
)

const stepPreviewTruncMarker = "\n... [truncated] ...\n"

type StepOutputPreview struct {
	Stdout string
	Stderr string
}

func (p StepOutputPreview) HasOutput() bool {
	return p.Stdout != "" || p.Stderr != ""
}

type StepExecResult struct {
	Status  playbook.StepStatus
	Outcome execution.ExecutionOutcome
	Message string
	Preview StepOutputPreview
}

func CaptureStepOutputPreview(outW, errW *BoundedCaptureWriter) StepOutputPreview {
	var preview StepOutputPreview
	if outW != nil {
		raw, trunc := outW.Snapshot()
		preview.Stdout = FormatStepOutputPreview(raw, trunc)
	}
	if errW != nil {
		raw, trunc := errW.Snapshot()
		preview.Stderr = FormatStepOutputPreview(raw, trunc)
	}
	return preview
}

func FormatStepOutputPreview(raw []byte, truncated bool) string {
	if len(raw) == 0 {
		return ""
	}
	text := bytesToValidUTF8Preview(raw)
	limit := playbook.MaxStepOutputPreviewBytes
	if len(text) <= limit {
		return text
	}
	if truncated {
		head := trimUTF8PrefixStr(text, limit-len(stepPreviewTruncMarker))
		return head + stepPreviewTruncMarker
	}
	half := (limit - len(stepPreviewTruncMarker)) / 2
	head := trimUTF8PrefixStr(text, half)
	tail := trimUTF8SuffixStr(text, half)
	return head + stepPreviewTruncMarker + tail
}

func bytesToValidUTF8Preview(raw []byte) string {
	if utf8.Valid(raw) {
		return string(raw)
	}
	maxDrop := min(utf8.UTFMax-1, len(raw)-1)
	for drop := 1; drop <= maxDrop; drop++ {
		cut := len(raw) - drop
		if utf8.RuneStart(raw[cut]) && !utf8.FullRune(raw[cut:]) && utf8.Valid(raw[:cut]) {
			return string(raw[:cut])
		}
	}
	return strings.ToValidUTF8(string(raw), "\uFFFD")
}

func trimUTF8PrefixStr(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func trimUTF8SuffixStr(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func MapOutcomeToStepResult(
	outcome execution.ExecutionOutcome,
	execErr error,
	successStatus playbook.StepStatus,
	preview StepOutputPreview,
) StepExecResult {
	status, out, msg := MapOutcomeToStepStatus(outcome, execErr, successStatus)
	return StepExecResult{Status: status, Outcome: out, Message: msg, Preview: preview}
}

func BuildStepRecord(
	nodeID inventory.NodeID,
	stepID playbook.StepID,
	status playbook.StepStatus,
	outcome algebraic.Option[execution.ExecutionOutcome],
	dur algebraic.Duration,
	msg string,
	preview StepOutputPreview,
) playbook.StepExecutionRecord {
	rec, err := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
		NodeID: nodeID, StepID: stepID, Status: status, Outcome: outcome, Duration: dur,
		Message: strings.TrimSpace(msg), StdoutPreview: preview.Stdout, StderrPreview: preview.Stderr,
	})
	if err == nil {
		return rec
	}
	fallback, _ := playbook.NewStepExecutionRecord(playbook.StepExecutionRecordSpec{
		NodeID: nodeID, StepID: stepID, Status: status, Duration: algebraic.ZeroDuration(),
		Message: msg, StdoutPreview: preview.Stdout, StderrPreview: preview.Stderr,
	})
	return fallback
}
