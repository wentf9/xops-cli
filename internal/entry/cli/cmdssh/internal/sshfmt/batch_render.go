package sshfmt

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

const defaultNodeStreamBuffer = 128

type batchExecJSONEnvelope struct {
	OK        bool                   `json:"ok"`
	Error     string                 `json:"error,omitzero"`
	ErrorCode string                 `json:"error_code,omitzero"`
	Report    engine.BatchExecReport `json:"report"`
}

// NewNodeStreamFactory 构造多节点批量执行实时输出流工厂：为每个节点创建隔离的 OperationStream，
// 并在给定 Nursery 监督下启动互斥加锁的输出消费协程，确保零竞态、零静默回退与零协程泄漏。
func NewNodeStreamFactory(
	n *conc.Nursery,
	outMu *sync.Mutex,
	stdout, stderr io.Writer,
	streamedChunks *atomic.Bool,
) engine.NodeStreamFactory {
	return func(nodeID inventory.NodeID, traceID security.TraceID, opID security.OperationID) (*events.OperationStream, error) {
		st, err := events.NewOperationStream(events.OperationStreamConfig{
			TraceID:         traceID,
			OperationID:     opID,
			OperationBuffer: defaultNodeStreamBuffer,
		})
		if err != nil {
			return nil, err
		}
		if gErr := n.Go(func(c context.Context) error {
			drainStreamOutput(c, st, nodeID, outMu, stdout, stderr, streamedChunks)
			return nil
		}); gErr != nil {
			st.Close()
			return nil, gErr
		}
		return st, nil
	}
}

func drainStreamOutput(
	ctx context.Context,
	stream *events.OperationStream,
	fallbackNode inventory.NodeID,
	outMu *sync.Mutex,
	stdout, stderr io.Writer,
	streamedChunks *atomic.Bool,
) {
	for {
		ev, ok, err := stream.Next(ctx)
		if err != nil || !ok {
			return
		}
		chunk, isChunk := ev.(*events.OutputChunkEvent)
		if !isChunk || !chunk.IsValid() {
			continue
		}
		streamedChunks.Store(true)
		w := stdout
		if chunk.Stream() == events.OutputStreamStderr {
			w = stderr
		}
		label := fallbackNode
		if nodeID, hasNode := chunk.Meta().NodeID().Get(); hasNode && nodeID.IsValid() {
			label = nodeID
		}
		outMu.Lock()
		if label.IsValid() {
			_, _ = fmt.Fprintf(w, "[%s] %s", label, string(chunk.Data()))
		} else {
			_, _ = w.Write(chunk.Data())
		}
		outMu.Unlock()
	}
}

// RenderBatchExecResult 按 JSON 或本地化文本模式渲染多节点批量执行报告，并返回对应退出码。
func RenderBatchExecResult(rt *clikit.Runtime, rep engine.BatchExecReport, runErr error, jsonOut, streamed bool) int {
	if !rep.IsValid() {
		exitCode := clikit.ExitGeneral
		if errors.Is(runErr, engine.ErrInvalidRequest) {
			exitCode = clikit.ExitUsage
		}
		return rt.Fail(exitCode, jsonOut, runErr)
	}
	code := clikit.ExitOK
	if runErr != nil || rep.FailedCount() > 0 || rep.UnknownCount() > 0 || rep.NotStartedCount() > 0 {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	if jsonOut {
		env := batchExecJSONEnvelope{OK: code == clikit.ExitOK, Report: rep}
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
	for _, nr := range rep.Results() {
		writeBatchNodeResult(rt, loc, nr, streamed)
	}
	_, _ = fmt.Fprintln(rt.Stdout, loc.T(
		i18n.KeyCLIExecBatchSummary,
		i18n.Int("succeeded", rep.SucceededCount()),
		i18n.Int("failed", rep.FailedCount()),
		i18n.Int("unknown", rep.UnknownCount()),
		i18n.Int("not_started", rep.NotStartedCount()),
		i18n.Str("duration", rep.Duration().String()),
	))
	if runErr != nil {
		rt.WriteErr(loc.RenderError(runErr))
	}
	return code
}

func writeBatchNodeResult(rt *clikit.Runtime, loc *i18n.Localizer, nr engine.BatchNodeResult, streamed bool) {
	_, _ = fmt.Fprintln(rt.Stdout, loc.T(
		i18n.KeyCLIExecBatchNodeHeader,
		i18n.BoundStr("node", nr.NodeID().String()),
		i18n.BoundStr("status", LocalizeBatchNodeStatus(loc, nr)),
		i18n.Str("duration", nr.Duration().String()),
	))
	if !streamed && len(nr.Stdout()) > 0 {
		_, _ = rt.Stdout.Write(nr.Stdout())
	}
	if !streamed && len(nr.Stderr()) > 0 {
		_, _ = rt.Stderr.Write(nr.Stderr())
	}
	if nr.ErrorMessage() != "" {
		rt.WriteErr(fmt.Sprintf("%s: %s", nr.NodeID(), nr.ErrorMessage()))
	}
}

// LocalizeBatchNodeStatus 将单节点批量执行结果状态映射为本地化状态文案（零值与未知状态失败关闭为失败）。
func LocalizeBatchNodeStatus(loc *i18n.Localizer, nr engine.BatchNodeResult) string {
	if nr.Succeeded() {
		return loc.T(i18n.KeyCLIExecStatusOK)
	}
	if nr.Outcome() == nil {
		return loc.T(i18n.KeyCLIExecStatusFailed)
	}
	switch nr.Outcome().Kind() {
	case execution.OutcomeKindNotStarted:
		return loc.T(i18n.KeyCLIExecStatusNotStarted)
	case execution.OutcomeKindCompleted:
		return loc.T(i18n.KeyCLIExecStatusCompleted)
	case execution.OutcomeKindUnknown:
		return loc.T(i18n.KeyCLIExecStatusUnknown)
	default:
		return loc.T(i18n.KeyCLIExecStatusFailed)
	}
}
