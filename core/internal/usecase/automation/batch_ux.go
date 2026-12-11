package automation

import (
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"
	"unicode/utf8"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
)

type batchNodeJSONSpec struct {
	NodeID          inventory.NodeID
	DisplayTarget   string
	Outcome         execution.ExecutionOutcome
	Succeeded       bool
	Truncated       bool
	StdoutTruncated bool
	StderrTruncated bool
	Duration        algebraic.Duration
	Stdout          []byte
	Stderr          []byte
	StdoutFile      algebraic.Option[pathalg.LocalRootedDest]
	StderrFile      algebraic.Option[pathalg.LocalRootedDest]
	ErrorMessage    string
}

type batchNodeResultWire struct {
	NodeID          inventory.NodeID                          `json:"node_id"`
	DisplayTarget   string                                    `json:"display_target,omitzero"`
	OutcomeKind     execution.OutcomeKind                     `json:"outcome_kind"`
	Succeeded       bool                                      `json:"succeeded"`
	ExitCode        *int                                      `json:"exit_code,omitzero"`
	Signal          string                                    `json:"signal,omitzero"`
	Truncated       bool                                      `json:"truncated,omitzero"`
	StdoutTruncated bool                                      `json:"stdout_truncated,omitzero"`
	StderrTruncated bool                                      `json:"stderr_truncated,omitzero"`
	Duration        algebraic.Duration                        `json:"duration"`
	Stdout          string                                    `json:"stdout,omitzero"`
	Stderr          string                                    `json:"stderr,omitzero"`
	StdoutBytes     int                                       `json:"stdout_bytes"`
	StderrBytes     int                                       `json:"stderr_bytes"`
	StdoutFile      algebraic.Option[pathalg.LocalRootedDest] `json:"stdout_file,omitzero"`
	StderrFile      algebraic.Option[pathalg.LocalRootedDest] `json:"stderr_file,omitzero"`
	ErrorMessage    string                                    `json:"error_message,omitzero"`
}

func marshalBatchNodeResultJSON(enc *jsontext.Encoder, spec batchNodeJSONSpec) error {
	var exitCodePtr *int
	if code, ok := extractOutcomeExitCode(true, spec.Outcome); ok {
		c := code
		exitCodePtr = &c
	}
	sig, _ := extractOutcomeExitSignal(true, spec.Outcome)
	return jsonv2.MarshalEncode(enc, batchNodeResultWire{
		NodeID: spec.NodeID, DisplayTarget: spec.DisplayTarget, OutcomeKind: spec.Outcome.Kind(), Succeeded: spec.Succeeded,
		ExitCode: exitCodePtr, Signal: sig, Truncated: spec.Truncated, StdoutTruncated: spec.StdoutTruncated, StderrTruncated: spec.StderrTruncated,
		Duration: spec.Duration, Stdout: safeJSONUTF8String(spec.Stdout), Stderr: safeJSONUTF8String(spec.Stderr),
		StdoutBytes: len(spec.Stdout), StderrBytes: len(spec.Stderr), StdoutFile: spec.StdoutFile, StderrFile: spec.StderrFile, ErrorMessage: spec.ErrorMessage,
	})
}

func resolveDisplayTarget(rawInput string, aliases, hostAliases []inventory.Alias) string {
	if s := strings.TrimSpace(rawInput); s != "" {
		return s
	}
	if len(aliases) > 0 {
		return aliases[0].String()
	}
	if len(hostAliases) > 0 {
		return hostAliases[0].String()
	}
	return ""
}

func resolveLabelsAndFileStems(ids []inventory.NodeID, labels []string) (map[inventory.NodeID]string, map[inventory.NodeID]string) {
	labelMap := make(map[inventory.NodeID]string, len(ids))
	counts := make(map[string]int, len(ids))
	cands := make([]string, len(ids))
	for i, nid := range ids {
		lbl := nid.String()
		if i < len(labels) && labels[i] != "" {
			lbl = labels[i]
		}
		labelMap[nid] = lbl
		cand := lbl
		if !isSafeBatchFileStem(cand) {
			cand = nid.String()
		}
		cands[i] = cand
		counts[strings.ToLower(cand)]++
	}
	fileMap := make(map[inventory.NodeID]string, len(ids))
	for i, nid := range ids {
		stem := cands[i]
		if counts[strings.ToLower(stem)] > 1 {
			stem = nid.String()
		}
		fileMap[nid] = stem
	}
	return labelMap, fileMap
}

func isSafeBatchFileStem(stem string) bool {
	if stem == "" || len(stem) > 64 || stem[0] == '.' {
		return false
	}
	for i := range len(stem) {
		if !isSafeBatchFileStemByte(stem[i]) {
			return false
		}
	}
	return true
}

func isSafeBatchFileStemByte(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-'
}

func safeJSONUTF8String(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	if utf8.Valid(raw) {
		return string(raw)
	}
	return strings.ToValidUTF8(string(raw), "\uFFFD")
}

func extractOutcomeExitCode(valid bool, out execution.ExecutionOutcome) (int, bool) {
	if !valid {
		return 0, false
	}
	c, ok := out.(*execution.OutcomeCompleted)
	if !ok {
		return 0, false
	}
	ec, ok := c.Status().(*execution.ExitCode)
	if !ok {
		return 0, false
	}
	code, ok := ec.Code()
	return int(code), ok
}

func extractOutcomeExitSignal(valid bool, out execution.ExecutionOutcome) (string, bool) {
	if !valid {
		return "", false
	}
	c, ok := out.(*execution.OutcomeCompleted)
	if !ok {
		return "", false
	}
	es, ok := c.Status().(*execution.ExitSignal)
	if !ok || !es.IsValid() {
		return "", false
	}
	return es.Signal(), true
}
