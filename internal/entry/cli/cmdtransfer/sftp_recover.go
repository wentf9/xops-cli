package cmdtransfer

import (
	"context"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type transferRecoveryClient interface {
	RecoverTransfer(ctx context.Context, req engine.RecoverTransferRequest) (engine.TransferRecoveryResult, error)
	RecoverAllTransfers(ctx context.Context, req engine.RecoverAllTransfersRequest) (engine.RecoverAllResult, error)
}

var _ transferRecoveryClient = (*engine.TransferFacade)(nil)

func runSFTPRecover(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client transferRecoveryClient, parsed sftpArgs, jsonOut bool) int {
	if len(parsed.pos) == 0 {
		return runSFTPRecoverAll(ctx, rt, streams, client, parsed, jsonOut)
	}
	if len(parsed.pos) != 2 {
		return rt.Fail(clikit.ExitUsage, jsonOut, i18n.EF(clikit.ErrUsage, i18n.KeyCLISFTPRecoverUsage))
	}
	tid, err := security.ParseOperationID(parsed.pos[1])
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldTransferID)),
				i18n.BoundStr("value", parsed.pos[1]),
			),
		)
	}
	req := newSFTPRecoverReq(rt, parsed, parsed.pos[0], tid)
	var res engine.TransferRecoveryResult
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var rErr error
		res, rErr = client.RecoverTransfer(runCtx, req)
		return rErr
	})
	if err != nil {
		return rt.FailWithTrace(clikit.ExitGeneral, jsonOut, trace, err)
	}
	type recOneView struct {
		OK              bool                 `json:"ok"`
		OperationID     security.OperationID `json:"operation_id,omitzero"`
		TraceID         security.TraceID     `json:"trace_id,omitzero"`
		TransferID      security.OperationID `json:"transfer_id"`
		SelectedGen     uint64               `json:"selected_generation"`
		UncertainCommit bool                 `json:"uncertain_commit,omitzero"`
		DoNotRetry      bool                 `json:"do_not_retry,omitzero"`
	}
	code := clikit.ExitOK
	if res.UncertainCommit {
		code = clikit.ExitGeneral
	}
	loc := rt.Loc()
	if rt.WriteResult(jsonOut, recOneView{
		OK: !res.UncertainCommit, OperationID: trace.OperationID, TraceID: trace.TraceID, TransferID: res.TransferID, SelectedGen: res.SelectedGen,
		UncertainCommit: res.UncertainCommit, DoNotRetry: res.UncertainCommit,
	}, func(w io.Writer) {
		st := rt.StdoutStyle(false)
		line := loc.T(
			i18n.KeyCLISFTPRecoveredOne,
			i18n.Str("id", res.TransferID.String()),
			i18n.Uint64("generation", res.SelectedGen),
			i18n.Bool("uncertain", res.UncertainCommit),
		)
		if res.UncertainCommit {
			_, _ = fmt.Fprintln(w, st.Warn(line))
			rt.WriteErr(loc.T(i18n.KeyCLISFTPRecoverUncertainInspect, i18n.Str("id", res.TransferID.String())))
			return
		}
		_, _ = fmt.Fprintln(w, st.Success(line))
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

func runSFTPRecoverAll(ctx context.Context, rt *clikit.Runtime, streams clikit.OperationStreamClient, client transferRecoveryClient, parsed sftpArgs, jsonOut bool) int {
	req := engine.RecoverAllTransfersRequest{PruneSuperseded: parsed.prune}
	var res engine.RecoverAllResult
	trace, err := clikit.RunWithOperationStream(ctx, streams, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
		req.OperationStream = stream
		var rErr error
		res, rErr = client.RecoverAllTransfers(runCtx, req)
		return rErr
	})
	if err != nil {
		return rt.FailWithTrace(clikit.ExitGeneral, jsonOut, trace, err)
	}
	type recAllView struct {
		OK             bool                 `json:"ok"`
		OperationID    security.OperationID `json:"operation_id,omitzero"`
		TraceID        security.TraceID     `json:"trace_id,omitzero"`
		FailedCount    int                  `json:"failed_count,omitzero"`
		UncertainCount int                  `json:"uncertain_count,omitzero"`
		Entries        []recEntryView       `json:"entries"`
	}
	loc := rt.Loc()
	v := recAllView{OK: true, OperationID: trace.OperationID, TraceID: trace.TraceID}
	for _, e := range res.Entries {
		item := recEntryView{TransferID: e.TransferID, SelectedGen: e.Result.SelectedGen, UncertainCommit: e.Result.UncertainCommit}
		if e.Err != nil {
			item.Error = loc.RenderError(e.Err)
			v.FailedCount++
		}
		if e.Result.UncertainCommit {
			v.UncertainCount++
		}
		v.Entries = append(v.Entries, item)
	}
	v.OK = v.FailedCount == 0 && v.UncertainCount == 0
	code := clikit.ExitOK
	if !v.OK {
		code = clikit.ExitGeneral
	}
	if rt.WriteResult(jsonOut, v, func(w io.Writer) {
		writeRecoverAllText(rt, loc, w, v.FailedCount, v.UncertainCount, v.Entries)
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	return code
}

type recEntryView struct {
	TransferID      security.OperationID `json:"transfer_id"`
	SelectedGen     uint64               `json:"selected_generation"`
	UncertainCommit bool                 `json:"uncertain_commit,omitzero"`
	Error           string               `json:"error,omitzero"`
}

func writeRecoverAllText(rt *clikit.Runtime, loc *i18n.Localizer, w io.Writer, failedCount, uncertainCount int, entries []recEntryView) {
	st := rt.StdoutStyle(false)
	summary := loc.T(
		i18n.KeyCLISFTPRecoveredAll,
		i18n.Int("count", len(entries)),
		i18n.Int("failed", failedCount),
		i18n.Int("uncertain", uncertainCount),
	)
	switch {
	case failedCount > 0:
		_, _ = fmt.Fprintln(w, st.Error(summary))
	case uncertainCount > 0:
		_, _ = fmt.Fprintln(w, st.Warn(summary))
	default:
		_, _ = fmt.Fprintln(w, st.Success(summary))
	}
	for _, item := range entries {
		tid := item.TransferID.String()
		line := loc.T(
			i18n.KeyCLISFTPRecoverEntry,
			i18n.Str("id", tid),
			i18n.Uint64("generation", item.SelectedGen),
			i18n.Bool("uncertain", item.UncertainCommit),
		)
		switch {
		case item.Error != "":
			_, _ = fmt.Fprintln(w, st.Error(line))
		case item.UncertainCommit:
			_, _ = fmt.Fprintln(w, st.Warn(line))
		default:
			_, _ = fmt.Fprintln(w, st.Success(line))
		}
		if item.Error != "" {
			rt.WriteErr(loc.T(i18n.KeyCLISFTPRecoverError, i18n.Str("id", tid), i18n.BoundStr("err", item.Error)))
		}
		if item.UncertainCommit {
			rt.WriteErr(loc.T(i18n.KeyCLISFTPRecoverUncertainNoRetry, i18n.Str("id", tid)))
		}
	}
}
