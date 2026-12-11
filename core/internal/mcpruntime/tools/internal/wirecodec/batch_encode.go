package wirecodec

import (
	"cmp"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"slices"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	DefaultBatchMaxInlinePerNode uint64 = 4 * 1024
	MinBatchMaxInlinePerNode     uint64 = 1024
	MaxBatchMaxInlinePerNode     uint64 = 256 * 1024
	MaxBatchTotalInlineBytes     int    = 256 * 1024

	batchFoldSeparator = "\n... [output folded] ...\n"
)

func ResolveBatchMaxInline(opt algebraic.Option[uint64]) (uint64, error) {
	v, ok := opt.Get()
	if !ok {
		return DefaultBatchMaxInlinePerNode, nil
	}
	if v < MinBatchMaxInlinePerNode || v > MaxBatchMaxInlinePerNode {
		return 0, fmt.Errorf("%w: max_inline_bytes value %d is out of range [%d, %d]", protocol.ErrInvalidParams, v, MinBatchMaxInlinePerNode, MaxBatchMaxInlinePerNode)
	}
	return v, nil
}

type batchNodeInput struct {
	nodeID     inventory.NodeID
	outcome    execution.ExecutionOutcome
	stdout     []byte
	stderr     []byte
	succeeded  bool
	truncated  bool
	duration   algebraic.Duration
	stdoutFile algebraic.Option[pathalg.LocalRootedDest]
	stderrFile algebraic.Option[pathalg.LocalRootedDest]
	errMsg     string
}

type batchReportSummary struct {
	succeededCount    int
	failedCount       int
	unknownCount      int
	notStartedCount   int
	hasUnknownOutcome bool
	duration          algebraic.Duration
	valid             bool
}

type batchNodeWire struct {
	NodeID         inventory.NodeID                          `json:"node_id"`
	OutcomeKind    execution.OutcomeKind                     `json:"outcome_kind"`
	ExitCode       algebraic.Option[int32]                   `json:"exit_code,omitzero"`
	Succeeded      bool                                      `json:"succeeded"`
	Truncated      bool                                      `json:"truncated"`
	Duration       algebraic.Duration                        `json:"duration"`
	StdoutBytes    int                                       `json:"stdout_bytes"`
	StderrBytes    int                                       `json:"stderr_bytes"`
	Stdout         string                                    `json:"stdout,omitzero"`
	Stderr         string                                    `json:"stderr,omitzero"`
	StdoutEncoding string                                    `json:"stdout_encoding,omitzero"`
	StderrEncoding string                                    `json:"stderr_encoding,omitzero"`
	StdoutLossy    bool                                      `json:"stdout_lossy,omitzero"`
	StderrLossy    bool                                      `json:"stderr_lossy,omitzero"`
	StdoutFile     algebraic.Option[pathalg.LocalRootedDest] `json:"stdout_file,omitzero"`
	StderrFile     algebraic.Option[pathalg.LocalRootedDest] `json:"stderr_file,omitzero"`
	ErrorMessage   string                                    `json:"error_message,omitzero"`
}

type batchExecSuccessPayload struct {
	Results           []batchNodeWire    `json:"results"`
	SucceededCount    int                `json:"succeeded_count"`
	FailedCount       int                `json:"failed_count"`
	UnknownCount      int                `json:"unknown_count"`
	NotStartedCount   int                `json:"not_started_count"`
	HasUnknownOutcome bool               `json:"has_unknown_outcome"`
	Duration          algebraic.Duration `json:"duration"`
}

type batchExecErrorPayload struct {
	Code              string             `json:"code"`
	Message           string             `json:"message"`
	Retryable         bool               `json:"retryable"`
	Uncertain         bool               `json:"uncertain,omitzero"`
	Results           []batchNodeWire    `json:"results"`
	SucceededCount    int                `json:"succeeded_count"`
	FailedCount       int                `json:"failed_count"`
	UnknownCount      int                `json:"unknown_count"`
	NotStartedCount   int                `json:"not_started_count"`
	HasUnknownOutcome bool               `json:"has_unknown_outcome"`
	Duration          algebraic.Duration `json:"duration"`
}

func EncodeBatchExecResult(rep ucauto.BatchExecReport, maxInlinePerNode uint64, runErr error) (protocol.CallToolResult, int, error) {
	if isGateHaltedErr(runErr) {
		return protocol.CallToolResult{}, protocol.CodeGateHalted, runErr
	}
	if !rep.IsValid() {
		return encodeInvalidReportResult(runErr)
	}
	rawNodes := rep.Results()
	inputs := make([]batchNodeInput, len(rawNodes))
	for i, n := range rawNodes {
		inputs[i] = batchNodeInput{
			nodeID: n.NodeID(), outcome: n.Outcome(), stdout: n.Stdout(), stderr: n.Stderr(),
			succeeded: n.Succeeded(), truncated: n.Truncated(), duration: n.Duration(),
			stdoutFile: n.StdoutFile(), stderrFile: n.StderrFile(), errMsg: n.ErrorMessage(),
		}
	}
	summary := batchReportSummary{
		succeededCount: rep.SucceededCount(), failedCount: rep.FailedCount(),
		unknownCount: rep.UnknownCount(), notStartedCount: rep.NotStartedCount(),
		hasUnknownOutcome: rep.HasUnknownOutcome(), duration: rep.Duration(), valid: true,
	}
	return encodeBatchExecNodes(inputs, summary, maxInlinePerNode, runErr)
}

func encodeBatchExecNodes(inputs []batchNodeInput, summary batchReportSummary, maxInlinePerNode uint64, runErr error) (protocol.CallToolResult, int, error) {
	if isGateHaltedErr(runErr) {
		return protocol.CallToolResult{}, protocol.CodeGateHalted, runErr
	}
	if !summary.valid {
		return encodeInvalidReportResult(runErr)
	}
	nodes := buildBatchNodeWires(inputs, maxInlinePerNode)
	if errors.Is(runErr, ucauto.ErrUncertainOutcome) || summary.hasUnknownOutcome {
		msg := firstNonEmptyErr(runErr, "batch execution contains uncertain node outcome; automatic retry is forbidden")
		return newErrorPayloadResult(makeBatchErrorPayload("uncertain_outcome", msg, true, nodes, summary), protocol.CodeUncertainOutcome)
	}
	if errors.Is(runErr, ucauto.ErrBatchFailed) {
		return newErrorPayloadResult(makeBatchErrorPayload("batch_failed", runErr.Error(), false, nodes, summary), protocol.CodeInternalError)
	}
	if runErr != nil {
		return protocol.CallToolResult{}, 0, runErr
	}
	res, err := protocol.NewToolSuccessResult(batchExecSuccessPayload{
		Results: nodes, SucceededCount: summary.succeededCount, FailedCount: summary.failedCount,
		UnknownCount: summary.unknownCount, NotStartedCount: summary.notStartedCount,
		HasUnknownOutcome: summary.hasUnknownOutcome, Duration: summary.duration,
	})
	return res, 0, err
}

func makeBatchErrorPayload(code, msg string, uncertain bool, nodes []batchNodeWire, s batchReportSummary) batchExecErrorPayload {
	return batchExecErrorPayload{
		Code: code, Message: protocol.SanitizeErrorMessage(msg), Retryable: false, Uncertain: uncertain,
		Results: nodes, SucceededCount: s.succeededCount, FailedCount: s.failedCount,
		UnknownCount: s.unknownCount, NotStartedCount: s.notStartedCount,
		HasUnknownOutcome: s.hasUnknownOutcome, Duration: s.duration,
	}
}

func firstNonEmptyErr(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

func encodeInvalidReportResult(runErr error) (protocol.CallToolResult, int, error) {
	if runErr != nil {
		return protocol.CallToolResult{}, 0, runErr
	}
	return protocol.CallToolResult{}, 0, ucauto.ErrInvalidRequest
}

func isGateHaltedErr(err error) bool {
	return errors.Is(err, gate.ErrGateHalted) || errors.Is(err, ports.ErrAuditPostWrite)
}

func newErrorPayloadResult(payload any, rpcCode int) (protocol.CallToolResult, int, error) {
	raw, err := protocol.MarshalCanonical(payload)
	if err != nil {
		return protocol.CallToolResult{}, protocol.CodeInternalError, fmt.Errorf("failed to marshal MCP tool_error: %w", err)
	}
	return protocol.CallToolResult{
		Content:           []protocol.ContentBlock{protocol.NewTextContent(string(raw))},
		StructuredContent: jsontext.Value(raw),
		IsError:           true,
	}, rpcCode, nil
}

type decodedBatchNode struct {
	input  batchNodeInput
	outDec WireTextResult
	errDec WireTextResult
}

// 完整流直走 DecodeWireText，避免末尾合法 2 字节 GBK 汉字（0xE0..0xF4×0x80..0xBF）被 DecodeWirePrefix 误判为残缺 UTF-8 剥离。
func decodeBatchStream(raw []byte, truncated bool) WireTextResult {
	if truncated {
		return DecodeWirePrefix(raw)
	}
	return DecodeWireText(raw)
}

func buildBatchNodeWires(inputs []batchNodeInput, maxInlinePerNode uint64) []batchNodeWire {
	if maxInlinePerNode == 0 {
		maxInlinePerNode = DefaultBatchMaxInlinePerNode
	}
	perNodeCap := int(min(maxInlinePerNode, uint64(MaxBatchTotalInlineBytes)))
	decoded := make([]decodedBatchNode, len(inputs))
	demands := make([]int, len(inputs))
	for i, in := range inputs {
		outDec := decodeBatchStream(in.stdout, in.truncated)
		errDec := decodeBatchStream(in.stderr, in.truncated)
		decoded[i] = decodedBatchNode{input: in, outDec: outDec, errDec: errDec}
		demands[i] = min(len(outDec.Text)+len(errDec.Text), perNodeCap)
	}
	budgets := allocateBatchNodeBudgetsTotal(demands, perNodeCap, MaxBatchTotalInlineBytes)
	out := make([]batchNodeWire, len(decoded))
	for i, d := range decoded {
		outPrev, errPrev, folded := foldBatchNodeStreams(d.outDec.Text, d.errDec.Text, budgets[i])
		errMsg := ""
		if d.input.errMsg != "" {
			errMsg = protocol.SanitizeErrorMessage(d.input.errMsg)
		}
		out[i] = batchNodeWire{
			NodeID:         d.input.nodeID,
			OutcomeKind:    outcomeKindOf(d.input.outcome),
			ExitCode:       extractExitCode(d.input.outcome),
			Succeeded:      d.input.succeeded,
			Truncated:      d.input.truncated || folded,
			Duration:       d.input.duration,
			StdoutBytes:    len(d.input.stdout),
			StderrBytes:    len(d.input.stderr),
			Stdout:         outPrev,
			Stderr:         errPrev,
			StdoutEncoding: d.outDec.Encoding,
			StderrEncoding: d.errDec.Encoding,
			StdoutLossy:    d.outDec.Lossy,
			StderrLossy:    d.errDec.Lossy,
			StdoutFile:     d.input.stdoutFile,
			StderrFile:     d.input.stderrFile,
			ErrorMessage:   errMsg,
		}
	}
	return out
}

func allocateBatchNodeBudgetsTotal(demands []int, perNodeCap, totalLimit int) []int {
	budgets := make([]int, len(demands))
	totalDemand := 0
	var active []int
	for i, d := range demands {
		if d > 0 {
			totalDemand += d
			active = append(active, i)
		}
	}
	if totalDemand <= totalLimit {
		for _, idx := range active {
			budgets[idx] = perNodeCap
		}
		return budgets
	}
	slices.SortFunc(active, func(a, b int) int {
		if c := cmp.Compare(demands[a], demands[b]); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	remaining := totalLimit
	for k, idx := range active {
		fairShare := remaining / (len(active) - k)
		grant := min(demands[idx], fairShare)
		budgets[idx] = grant
		remaining -= grant
	}
	return budgets
}

func foldBatchNodeStreams(outText, errText string, nodeBudget int) (string, string, bool) {
	outBudget, errBudget := allocateBatchNodeStreamBudgets(len(outText), len(errText), nodeBudget)
	outPrev, outFolded := foldBatchStream(outText, outBudget)
	errPrev, errFolded := foldBatchStream(errText, errBudget)
	return outPrev, errPrev, outFolded || errFolded
}

func allocateBatchNodeStreamBudgets(outLen, errLen, nodeBudget int) (int, int) {
	if nodeBudget <= 0 || (outLen == 0 && errLen == 0) {
		return 0, 0
	}
	if errLen == 0 {
		return nodeBudget, 0
	}
	if outLen == 0 {
		return 0, nodeBudget
	}
	if outLen+errLen <= nodeBudget {
		return outLen, errLen
	}
	half := nodeBudget / 2
	if outLen <= half {
		return outLen, nodeBudget - outLen
	}
	if errLen <= half {
		return nodeBudget - errLen, errLen
	}
	return half, nodeBudget - half
}

func foldBatchStream(text string, budget int) (string, bool) {
	if len(text) == 0 {
		return "", false
	}
	if len(text) <= budget {
		return text, false
	}
	if budget <= 0 {
		return "", true
	}
	if budget < len(batchFoldSeparator)+2 {
		return trimBatchUTF8Prefix(text, budget), true
	}
	half := (budget - len(batchFoldSeparator)) / 2
	head := trimBatchUTF8Prefix(text, half)
	tail := trimBatchUTF8Suffix(text, half)
	return head + batchFoldSeparator + tail, true
}

func trimBatchUTF8Prefix(s string, maxBytes int) string {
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

func trimBatchUTF8Suffix(s string, maxBytes int) string {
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

func outcomeKindOf(out execution.ExecutionOutcome) execution.OutcomeKind {
	if out == nil {
		return execution.OutcomeKindInvalid
	}
	return out.Kind()
}

func extractExitCode(out execution.ExecutionOutcome) algebraic.Option[int32] {
	if out == nil || !out.IsValid() {
		return algebraic.None[int32]()
	}
	switch v := out.(type) {
	case *execution.OutcomeCompleted:
		return extractCompletedExitCode(v.Status())
	case *execution.OutcomeNotStarted, *execution.OutcomeUnknown:
		return algebraic.None[int32]()
	default:
		return algebraic.None[int32]()
	}
}

func extractCompletedExitCode(st execution.ExitStatus) algebraic.Option[int32] {
	if st == nil || !st.IsValid() {
		return algebraic.None[int32]()
	}
	switch v := st.(type) {
	case *execution.ExitCode:
		if code, ok := v.Code(); ok {
			return algebraic.Some(code)
		}
		return algebraic.None[int32]()
	case *execution.ExitSignal, *execution.ExitUnknown:
		return algebraic.None[int32]()
	default:
		return algebraic.None[int32]()
	}
}
