package sshfmt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const defaultNodeStreamBuffer = 128

type batchExecJSONEnvelope struct {
	OK          bool                   `json:"ok"`
	OperationID security.OperationID   `json:"operation_id,omitzero"`
	TraceID     security.TraceID       `json:"trace_id,omitzero"`
	Error       string                 `json:"error,omitzero"`
	ErrorCode   string                 `json:"error_code,omitzero"`
	Report      engine.BatchExecReport `json:"report"`
}

type nodeStreamSink struct {
	outMu              *sync.Mutex
	stdout, stderr     io.Writer
	outStyle, errStyle termstyle.Styler
	streamedChunks     *atomic.Bool
	labelMap           *NodeLabelMap
}

func NewNodeStreamFactory(n *conc.Nursery, outMu *sync.Mutex, stdout, stderr io.Writer, streamedChunks *atomic.Bool, labelMap *NodeLabelMap) engine.NodeStreamFactory {
	return NewNodeStreamFactoryStyled(n, outMu, stdout, stderr, termstyle.Disabled(), termstyle.Disabled(), streamedChunks, labelMap)
}

func NewNodeStreamFactoryStyled(
	n *conc.Nursery,
	outMu *sync.Mutex,
	stdout, stderr io.Writer,
	outStyle, errStyle termstyle.Styler,
	streamedChunks *atomic.Bool,
	labelMap *NodeLabelMap,
) engine.NodeStreamFactory {
	sink := nodeStreamSink{
		outMu: outMu, stdout: stdout, stderr: stderr,
		outStyle: outStyle, errStyle: errStyle,
		streamedChunks: streamedChunks, labelMap: labelMap,
	}
	return func(nodeID inventory.NodeID, traceID security.TraceID, opID security.OperationID) (*events.OperationStream, error) {
		st, err := events.NewOperationStream(events.OperationStreamConfig{
			TraceID: traceID, OperationID: opID, OperationBuffer: defaultNodeStreamBuffer,
		})
		if err != nil {
			return nil, err
		}
		if gErr := n.Go(func(c context.Context) error {
			drainStreamOutput(c, st, nodeID, sink)
			return nil
		}); gErr != nil {
			st.Close()
			return nil, gErr
		}
		return st, nil
	}
}

type streamLineFramer struct {
	w       io.Writer
	outMu   *sync.Mutex
	style   termstyle.Styler
	pending []byte
}

func (f *streamLineFramer) WriteChunk(label string, data []byte) {
	if len(data) == 0 {
		return
	}
	f.pending = append(f.pending, data...)
	for {
		nl := bytes.IndexByte(f.pending, '\n')
		if nl < 0 {
			break
		}
		line := bytes.TrimSuffix(f.pending[:nl], []byte{'\r'})
		f.pending = f.pending[nl+1:]
		f.emitLine(label, line)
	}
	if len(f.pending) == 0 {
		f.pending = f.pending[:0]
	}
}

func (f *streamLineFramer) Flush(label string) {
	if len(f.pending) == 0 {
		return
	}
	line := bytes.TrimSuffix(f.pending, []byte{'\r'})
	f.pending = nil
	if len(line) > 0 {
		f.emitLine(label, line)
	}
}

func (f *streamLineFramer) emitLine(label string, line []byte) {
	var prefix string
	if p := f.style.HostPrefix(label); p != "" {
		prefix = p + " "
	}
	buf := make([]byte, 0, len(prefix)+len(line)+1)
	buf = append(buf, prefix...)
	buf = append(buf, line...)
	buf = append(buf, '\n')
	f.outMu.Lock()
	_, _ = f.w.Write(buf)
	f.outMu.Unlock()
}

func drainStreamOutput(ctx context.Context, stream *events.OperationStream, fallbackNode inventory.NodeID, sink nodeStreamSink) {
	outFramer := &streamLineFramer{w: sink.stdout, outMu: sink.outMu, style: sink.outStyle}
	errFramer := &streamLineFramer{w: sink.stderr, outMu: sink.outMu, style: sink.errStyle}
	lastLabel := sink.labelMap.Label(fallbackNode)
	defer func() {
		outFramer.Flush(lastLabel)
		errFramer.Flush(lastLabel)
	}()
	for {
		ev, ok, err := stream.Next(ctx)
		if err != nil || !ok {
			return
		}
		chunk, isChunk := ev.(*events.OutputChunkEvent)
		if !isChunk || !chunk.IsValid() {
			continue
		}
		sink.streamedChunks.Store(true)
		nodeID := fallbackNode
		if evNode, hasNode := chunk.Meta().NodeID().Get(); hasNode && evNode.IsValid() {
			nodeID = evNode
		}
		lastLabel = sink.labelMap.Label(nodeID)
		if chunk.Stream() == events.OutputStreamStderr {
			errFramer.WriteChunk(lastLabel, chunk.Data())
		} else {
			outFramer.WriteChunk(lastLabel, chunk.Data())
		}
	}
}

func RenderBatchExecResult(rt *clikit.Runtime, rep engine.BatchExecReport, runErr error, jsonOut, streamed bool) int {
	return RenderBatchExecResultWithTrace(rt, rep, runErr, jsonOut, streamed, clikit.OperationTrace{})
}

func RenderBatchExecResultWithTrace(rt *clikit.Runtime, rep engine.BatchExecReport, runErr error, jsonOut, streamed bool, trace clikit.OperationTrace) int {
	loc := rt.Loc()
	if !rep.IsValid() {
		if !jsonOut && IsUserCanceledError(runErr) {
			rt.WriteErr(loc.T(domi18n.KeyCommonCanceled))
			return ExitInterrupted
		}
		exitCode := clikit.ExitGeneral
		if errors.Is(runErr, engine.ErrInvalidRequest) {
			exitCode = clikit.ExitUsage
		}
		return rt.FailWithTrace(exitCode, jsonOut, trace, runErr)
	}
	code := clikit.ExitOK
	if runErr != nil || rep.FailedCount() > 0 || rep.UnknownCount() > 0 || rep.NotStartedCount() > 0 {
		code = clikit.ExitGeneral
	}
	if jsonOut {
		return writeBatchExecJSON(rt, loc, rep, runErr, code, trace)
	}
	hasNodeVaultLocked := false
	st := rt.StdoutStyle(false)
	for _, nr := range rep.Results() {
		if clikit.IsVaultLockedError(nr.Err()) {
			hasNodeVaultLocked = true
		}
		writeBatchNodeResult(rt, loc, st, nr, streamed)
	}
	_, _ = fmt.Fprintln(rt.Stdout, renderBatchSummaryLine(
		loc, st, rep.SucceededCount(), rep.FailedCount(), rep.UnknownCount(), rep.NotStartedCount(),
		FormatDuration(rep.Duration().Std()), runErr,
	))
	if exitCode, override := writeBatchExecFooterErrAndHints(rt, loc, runErr, hasNodeVaultLocked); override {
		return exitCode
	}
	return code
}

func writeBatchExecFooterErrAndHints(rt *clikit.Runtime, loc *i18n.Localizer, runErr error, hasNodeVaultLocked bool) (int, bool) {
	if runErr != nil {
		if IsUserCanceledError(runErr) {
			rt.WriteErr(loc.T(domi18n.KeyCommonCanceled))
			return ExitInterrupted, true
		}
		rt.WriteErr(loc.RenderError(runErr))
		rt.WriteErrorHints(runErr)
		if clikit.IsVaultLockedError(runErr) {
			hasNodeVaultLocked = false
		}
	}
	if hasNodeVaultLocked {
		rt.WriteErrorHints(engine.ErrVaultLocked)
	}
	return 0, false
}

func writeBatchExecJSON(rt *clikit.Runtime, loc *i18n.Localizer, rep engine.BatchExecReport, runErr error, code int, trace clikit.OperationTrace) int {
	env := batchExecJSONEnvelope{OK: code == clikit.ExitOK, Report: rep}
	if trace.IsValid() {
		env.OperationID = trace.OperationID
		env.TraceID = trace.TraceID
	}
	if runErr != nil {
		env.Error = loc.RenderError(runErr)
		env.ErrorCode = clikit.ClassifyErrorCode(runErr)
	}
	if err := clikit.WriteJSON(rt.Stdout, env); err != nil {
		rt.WriteErr(loc.T(i18n.KeyCLIMarshalJSONFailed, i18n.BoundStr("err", loc.RenderError(err))))
		return clikit.ExitGeneral
	}
	return code
}

func renderBatchSummaryLine(loc *i18n.Localizer, st termstyle.Styler, succeeded, failed, unknown, notStarted int, dur string, runErr error) string {
	summary := loc.T(
		i18n.KeyCLIExecBatchSummary,
		i18n.Int("succeeded", succeeded), i18n.Int("failed", failed),
		i18n.Int("unknown", unknown), i18n.Int("not_started", notStarted),
		i18n.Str("duration", dur),
	)
	return st.Paint(batchSummaryRole(failed, unknown, notStarted, runErr), summary)
}

func batchSummaryRole(failed, unknown, notStarted int, runErr error) termstyle.Role {
	if failed > 0 || runErr != nil {
		return termstyle.RoleError
	}
	if unknown > 0 || notStarted > 0 {
		return termstyle.RoleWarn
	}
	return termstyle.RoleSuccess
}

type batchNodeView struct {
	label, duration, errMsg string
	succeeded               bool
	outcome                 execution.ExecutionOutcome
	stdout, stderr          []byte
}

func writeBatchNodeResult(rt *clikit.Runtime, loc *i18n.Localizer, st termstyle.Styler, nr engine.BatchNodeResult, streamed bool) {
	writeBatchNodeView(rt, loc, st, batchNodeView{
		label: nr.DisplayLabel(), succeeded: nr.Succeeded(), outcome: nr.Outcome(),
		duration: FormatDuration(nr.Duration().Std()), stdout: nr.Stdout(), stderr: nr.Stderr(), errMsg: nr.ErrorMessage(),
	}, streamed)
}

func writeBatchNodeView(rt *clikit.Runtime, loc *i18n.Localizer, st termstyle.Styler, v batchNodeView, streamed bool) {
	_, _ = fmt.Fprintln(rt.Stdout, loc.T(
		i18n.KeyCLIExecBatchNodeHeader,
		i18n.BoundStr("node", styleUntrustedParam(st, termstyle.RoleAccent, v.label)),
		i18n.BoundStr("status", localizeStyledOutcomeStatus(loc, st, v.succeeded, v.outcome)),
		i18n.Str("duration", st.Muted(v.duration)),
	))
	if !streamed {
		writeTrailingNewline(rt.Stdout, v.stdout)
		writeTrailingNewline(rt.Stderr, v.stderr)
	}
	if v.errMsg != "" {
		rt.WriteErr(fmt.Sprintf("%s: %s", v.label, v.errMsg))
	}
}

func outcomeStatusRole(succeeded bool, outcome execution.ExecutionOutcome) termstyle.Role {
	if succeeded {
		return termstyle.RoleSuccess
	}
	if outcome == nil {
		return termstyle.RoleError
	}
	switch outcome.Kind() {
	case execution.OutcomeKindNotStarted:
		return termstyle.RoleMuted
	case execution.OutcomeKindUnknown:
		return termstyle.RoleWarn
	case execution.OutcomeKindCompleted, execution.OutcomeKindInvalid:
		return termstyle.RoleError
	default:
		return termstyle.RoleError
	}
}

func localizeStyledOutcomeStatus(loc *i18n.Localizer, st termstyle.Styler, succeeded bool, outcome execution.ExecutionOutcome) string {
	text := localizeOutcomeStatus(loc, succeeded, outcome)
	return styleUntrustedParam(st, outcomeStatusRole(succeeded, outcome), text)
}

func writeTrailingNewline(w io.Writer, data []byte) {
	if len(data) == 0 {
		return
	}
	_, _ = w.Write(data)
	if data[len(data)-1] != '\n' {
		_, _ = io.WriteString(w, "\n")
	}
}

func LocalizeBatchNodeStatus(loc *i18n.Localizer, nr engine.BatchNodeResult) string {
	return localizeOutcomeStatus(loc, nr.Succeeded(), nr.Outcome())
}

func localizeOutcomeStatus(loc *i18n.Localizer, succeeded bool, outcome execution.ExecutionOutcome) string {
	if succeeded {
		return loc.T(i18n.KeyCLIExecStatusOK)
	}
	if outcome == nil {
		return loc.T(i18n.KeyCLIExecStatusFailed)
	}
	switch outcome.Kind() {
	case execution.OutcomeKindNotStarted:
		return loc.T(i18n.KeyCLIExecStatusNotStarted)
	case execution.OutcomeKindCompleted:
		return localizeCompletedOutcomeStatus(loc, outcome)
	case execution.OutcomeKindUnknown:
		return loc.T(i18n.KeyCLIExecStatusUnknownWarn)
	case execution.OutcomeKindInvalid:
		return loc.T(i18n.KeyCLIExecStatusFailed)
	default:
		return loc.T(i18n.KeyCLIExecStatusFailed)
	}
}

func localizeCompletedOutcomeStatus(loc *i18n.Localizer, outcome execution.ExecutionOutcome) string {
	oc, ok := outcome.(*execution.OutcomeCompleted)
	if !ok || !oc.IsValid() {
		return loc.T(i18n.KeyCLIExecStatusFailed)
	}
	switch st := oc.Status().(type) {
	case *execution.ExitCode:
		if code, has := st.Code(); has {
			return loc.T(i18n.KeyCLIExecStatusExitFail, i18n.Int("code", int(code)))
		}
		return loc.T(i18n.KeyCLIExecStatusFailed)
	case *execution.ExitSignal:
		if sig := st.Signal(); sig != "" {
			return loc.T(i18n.KeyCLIExecStatusKilled, i18n.BoundStr("signal", "SIG"+strings.TrimPrefix(sig, "SIG")))
		}
		return loc.T(i18n.KeyCLIExecStatusFailed)
	case *execution.ExitUnknown:
		return loc.T(i18n.KeyCLIExecStatusFailed)
	default:
		return loc.T(i18n.KeyCLIExecStatusFailed)
	}
}
