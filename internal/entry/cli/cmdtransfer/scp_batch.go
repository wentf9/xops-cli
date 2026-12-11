package cmdtransfer

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/cli/clikit"
	"github.com/wentf9/xops-cli/internal/entry/cli/cmdtransfer/internal/xferfmt"
	"github.com/wentf9/xops-cli/internal/entry/cli/progressui"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/internal/xferpolicy"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

type scpBatchNodeView struct {
	NodeID           inventory.NodeID   `json:"node_id"`
	DisplayTarget    string             `json:"display_target,omitzero"`
	OK               bool               `json:"ok"`
	RemotePath       pathalg.RemotePath `json:"remote_path,omitzero"`
	FilesUploaded    int                `json:"files_uploaded,omitzero"`
	DirsCreated      int                `json:"dirs_created,omitzero"`
	SymlinksSkipped  int                `json:"symlinks_skipped,omitzero"`
	FilesSkipped     int                `json:"files_skipped,omitzero"`
	BytesTransferred int64              `json:"bytes_transferred,omitzero"`
	Digest           string             `json:"digest,omitzero"`
	Duration         algebraic.Duration `json:"duration"`
	Error            string             `json:"error,omitzero"`
}

type scpBatchView struct {
	OK             bool                 `json:"ok"`
	OperationID    security.OperationID `json:"operation_id,omitzero"`
	TraceID        security.TraceID     `json:"trace_id,omitzero"`
	Direction      string               `json:"direction"`
	RemotePath     pathalg.RemotePath   `json:"remote_path"`
	SucceededCount int                  `json:"succeeded_count"`
	FailedCount    int                  `json:"failed_count"`
	Duration       algebraic.Duration   `json:"duration"`
	Results        []scpBatchNodeView   `json:"results"`
}

type batchSCPTargetResolver func(
	ctx context.Context,
	clients clikit.EngineClients,
	req engine.SelectionRequest,
) ([]engine.BatchSCPTarget, map[inventory.NodeID]string, int, error)

type batchSCPClient interface {
	BatchSCPUpload(ctx context.Context, req engine.BatchSCPUploadRequest) (engine.BatchSCPUploadReport, error)
}

var _ batchSCPClient = (*engine.TransferFacade)(nil)

func runBatchSCPUpload(
	ctx context.Context,
	rt *clikit.Runtime,
	clients clikit.EngineClients,
	parsed scpArgs,
	jsonOut bool,
	resolveFn batchSCPTargetResolver,
) int {
	batchClient, err := clikit.RequireCap[batchSCPClient](clients.Transfer, "SCPClient")
	if err != nil {
		return rt.Fail(clikit.ExitGeneral, jsonOut, err)
	}
	srcSpec, err := buildUploadSource(rt, parsed, parsed.srcRaw)
	if err != nil {
		return rt.Fail(clikit.ExitUsage, jsonOut, err)
	}
	remotePath, err := pathalg.ParseRemotePath(parsed.dstRaw)
	if err != nil {
		return rt.Fail(
			clikit.ExitUsage, jsonOut,
			i18n.WrapS(
				clikit.ErrUsage, err, i18n.KeyCLIInvalidField,
				i18n.Msg("field", i18n.NewMessage(i18n.KeyCLIFieldRemoteDestPath)),
				i18n.BoundStr("value", parsed.dstRaw),
			),
		)
	}
	var (
		targets       []engine.BatchSCPTarget
		displayLabels map[inventory.NodeID]string
		failCode      int
	)
	if resolveFn != nil {
		targets, displayLabels, failCode, err = resolveFn(ctx, clients, buildBatchSCPSelectionRequest(parsed))
	} else {
		targets, displayLabels, failCode, err = resolveBatchSCPTargets(ctx, clients, parsed)
	}
	if err != nil {
		return rt.Fail(failCode, jsonOut, err)
	}
	priv := clikit.ToTransferPrivilegeOptions(parsed.priv)
	if priv.PromptMode == engine.PrivilegePromptForce && priv.PasswordRef.IsNone() && parsed.concurrency > 1 && !jsonOut {
		rt.WriteErr(rt.Loc().T(i18n.KeyCLIExecBatchPromptSeqNote))
	}
	ov := xferpolicy.ResolveOverwrite(xferpolicy.OverwriteInput{
		Force:          parsed.force,
		NoClobber:      parsed.noClobber,
		Recursive:      parsed.recursive,
		NonInteractive: true,
	})
	req := engine.BatchSCPUploadRequest{
		Targets:         targets,
		Source:          srcSpec,
		RemoteDest:      remotePath,
		Recursive:       parsed.recursive,
		ExpandIntoDir:   parsed.expandIntoDir,
		NoClobber:       ov.NoClobber,
		OverwritePolicy: ov.Policy,
		Resume:          parsed.resume,
		PreserveMode:    parsed.preserve,
		PreserveTimes:   parsed.preserve,
		SymlinkPolicy:   parsed.symlinkPolicy,
		Perm:            parsed.perm,
		ChunkSize:       parsed.chunkSize,
		NodeConcurrency: parsed.concurrency,
		MaxFiles:        parsed.maxFiles,
		MaxTotalBytes:   parsed.maxTotalBytes,
		ExpectedDigest:  parsed.expectedDigest,
		FailFast:        parsed.failFast,
		Privilege:       priv,
	}
	rep, trace, runErr := executeBatchSCPWithProgress(ctx, rt, clients.Streams, batchClient, req, displayLabels, parsed, jsonOut)
	return renderBatchSCPResult(rt, remotePath, rep, displayLabels, trace, runErr, jsonOut)
}

func buildBatchSCPSelectionRequest(parsed scpArgs) engine.SelectionRequest {
	return engine.SelectionRequest{
		All:             parsed.allNodes,
		Nodes:           parsed.nodes,
		Tags:            parsed.tags,
		Targets:         parsed.targets,
		ExcludeNodes:    parsed.excludeNodes,
		ExcludeTags:     parsed.excludeTags,
		CLIOptions:      parsed.cliOpts,
		AllowDNSResolve: true,
		AllowAdHocRules: true,
	}
}

func resolveBatchSCPTargets(
	ctx context.Context,
	clients clikit.EngineClients,
	parsed scpArgs,
) ([]engine.BatchSCPTarget, map[inventory.NodeID]string, int, error) {
	urc, err := clikit.RequireCap[selectionResolverClient](clients.Inventory, "UnifiedResolverClient")
	if err != nil {
		return nil, nil, clikit.ExitGeneral, err
	}
	return resolveBatchSCPTargetsUnified(ctx, urc, buildBatchSCPSelectionRequest(parsed), parsed)
}

func resolveBatchSCPTargetsUnified(
	ctx context.Context,
	urc selectionResolverClient,
	selReq engine.SelectionRequest,
	parsed scpArgs,
) ([]engine.BatchSCPTarget, map[inventory.NodeID]string, int, error) {
	selRes, err := urc.ResolveSelection(ctx, selReq)
	if err != nil {
		if errors.Is(err, engine.ErrInvalidRequest) {
			return nil, nil, clikit.ExitUsage, err
		}
		return nil, nil, clikit.ExitSSHError, err
	}
	items := selRes.Items()
	if len(items) == 0 {
		return nil, nil, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	out := make([]engine.BatchSCPTarget, 0, len(items))
	labels := make(map[inventory.NodeID]string, len(items))
	for _, item := range items {
		rt, ok := item.Target()
		if !ok {
			continue
		}
		out = append(out, engine.BatchSCPTarget{Target: rt, SlotNodeID: item.NodeID})
		if item.NodeID.IsValid() {
			labels[item.NodeID] = xferfmt.PickSelectionDisplayLabel(item, parsed.nodes, parsed.targets)
		}
	}
	if len(out) == 0 {
		return nil, nil, clikit.ExitUsage, i18n.EF(clikit.ErrUsage, i18n.KeyCLIExecSelectorInvalid)
	}
	return out, labels, clikit.ExitOK, nil
}

func executeBatchSCPWithProgress(
	ctx context.Context,
	rt *clikit.Runtime,
	streamClient clikit.OperationStreamClient,
	client batchSCPClient,
	req engine.BatchSCPUploadRequest,
	displayLabels map[inventory.NodeID]string,
	parsed scpArgs,
	jsonOut bool,
) (engine.BatchSCPUploadReport, clikit.OperationTrace, error) {
	renderer := newTransferProgressRenderer(rt, parsed.isQuiet(), parsed.noProgress, jsonOut, xferfmt.BatchProgressLabel(parsed.srcRaw, parsed.dstRaw))
	if !renderer.Active() {
		var rep engine.BatchSCPUploadReport
		trace, err := clikit.RunWithOperationStream(ctx, streamClient, jsonOut, func(runCtx context.Context, stream *events.OperationStream) error {
			req.OperationStream = stream
			var bErr error
			rep, bErr = client.BatchSCPUpload(runCtx, req)
			return bErr
		})
		return rep, trace, err
	}
	defer renderer.Close()
	nodeStreams, streams := allocBatchNodeStreams(ctx, streamClient, req.Targets, displayLabels)
	if len(streams) == 0 {
		rep, err := client.BatchSCPUpload(ctx, req)
		return rep, clikit.OperationTrace{}, err
	}
	req.NodeStreams = nodeStreams
	var rep engine.BatchSCPUploadReport
	var batchErr error
	waitErr := renderer.RunWithNamedStreams(ctx, streams, func(runCtx context.Context) error {
		rep, batchErr = client.BatchSCPUpload(runCtx, req)
		return nil
	})
	if batchErr == nil {
		batchErr = waitErr
	}
	return rep, clikit.OperationTrace{}, batchErr
}

func allocBatchNodeStreams(
	ctx context.Context,
	client clikit.OperationStreamClient,
	targets []engine.BatchSCPTarget,
	displayLabels map[inventory.NodeID]string,
) (map[inventory.NodeID]*events.OperationStream, []progressui.NamedStream) {
	if client == nil {
		return nil, nil
	}
	nodeStreams := make(map[inventory.NodeID]*events.OperationStream, len(targets))
	streams := make([]progressui.NamedStream, 0, len(targets))
	for _, t := range targets {
		nid := t.SlotNodeID
		if !nid.IsValid() {
			var err error
			nid, err = engine.SynthesizeTargetNodeID(t.Target.NodeID(), t.Target.OriginKind(), t.Target.Plan())
			if err != nil {
				continue
			}
		}
		if _, exists := nodeStreams[nid]; exists {
			continue
		}
		s, err := client.NewOperationStream(ctx, transferProgressStreamBuffer)
		if err != nil || s == nil {
			continue
		}
		nodeStreams[nid] = s
		streams = append(streams, progressui.NamedStream{Label: xferfmt.DisplayNodeLabel(nid, displayLabels), Stream: s})
	}
	return nodeStreams, streams
}

func renderBatchSCPResult(
	rt *clikit.Runtime, remotePath pathalg.RemotePath, rep engine.BatchSCPUploadReport,
	displayLabels map[inventory.NodeID]string, trace clikit.OperationTrace, runErr error, jsonOut bool,
) int {
	if runErr != nil && len(rep.Results) == 0 {
		return failTransferErrWithTrace(rt, clikit.ExitSSHError, jsonOut, false, trace, runErr)
	}
	loc := rt.Loc()
	view := scpBatchView{
		OK: runErr == nil && rep.FailedCount == 0, OperationID: trace.OperationID, TraceID: trace.TraceID,
		Direction: "batch_upload", RemotePath: remotePath, SucceededCount: rep.SucceededCount,
		FailedCount: rep.FailedCount, Duration: rep.Duration, Results: make([]scpBatchNodeView, 0, len(rep.Results)),
	}
	hasSymlinkReject := errors.Is(runErr, engine.ErrSymlinkRejected)
	hasOverwriteReject := errors.Is(runErr, engine.ErrAlreadyExists)
	hasVaultLocked := clikit.IsVaultLockedError(runErr)
	for _, r := range rep.Results {
		nv, symRej, ovRej := buildBatchSCPNodeView(loc, r, displayLabels)
		hasSymlinkReject = hasSymlinkReject || symRej
		hasOverwriteReject = hasOverwriteReject || ovRej
		hasVaultLocked = hasVaultLocked || clikit.IsVaultLockedError(r.Err)
		view.Results = append(view.Results, nv)
	}
	if rt.WriteResult(jsonOut, view, func(w io.Writer) {
		writeBatchSCPText(loc, rt.StdoutStyle(false), w, view)
	}) != clikit.ExitOK {
		return clikit.ExitGeneral
	}
	if !jsonOut {
		writeBatchSCPHumanHints(rt, loc, hasSymlinkReject, hasOverwriteReject, hasVaultLocked)
	}
	if !view.OK {
		return clikit.ExitSSHError
	}
	return clikit.ExitOK
}

func writeBatchSCPHumanHints(rt *clikit.Runtime, loc *i18n.Localizer, hasSymlink, hasOverwrite, hasVaultLocked bool) {
	if hasSymlink {
		_, _ = fmt.Fprintln(rt.Stderr, rt.StderrStyle(false).Hint(loc.T(i18n.KeyCLISCPUploadSymlinkHint)))
	}
	if hasOverwrite {
		_, _ = fmt.Fprintln(rt.Stderr, rt.StderrStyle(false).Hint(loc.T(i18n.KeyCLIHintSCPOverwrite)))
	}
	if hasVaultLocked {
		rt.WriteErrorHints(engine.ErrVaultLocked)
	}
}

func buildBatchSCPNodeView(loc *i18n.Localizer, r engine.BatchSCPNodeResult, displayLabels map[inventory.NodeID]string) (scpBatchNodeView, bool, bool) {
	label := xferfmt.DisplayNodeLabel(r.NodeID, displayLabels)
	nv := scpBatchNodeView{
		NodeID:           r.NodeID,
		OK:               r.Err == nil && r.ErrMsg == "",
		RemotePath:       r.Result.RemotePath,
		FilesUploaded:    r.Result.FilesUploaded,
		DirsCreated:      r.Result.DirsCreated,
		SymlinksSkipped:  r.Result.SymlinksSkipped,
		FilesSkipped:     r.Result.FilesSkipped,
		BytesTransferred: r.Result.BytesTransferred,
		Duration:         r.Duration,
	}
	if label != "" && label != r.NodeID.String() {
		nv.DisplayTarget = label
	}
	if r.Result.Digest.IsValid() {
		nv.Digest = r.Result.Digest.String()
	}
	if r.Err != nil {
		nv.Error = loc.RenderError(r.Err)
		return nv, errors.Is(r.Err, engine.ErrSymlinkRejected), errors.Is(r.Err, engine.ErrAlreadyExists)
	}
	nv.Error = r.ErrMsg
	return nv, false, false
}

func writeBatchSCPText(loc *i18n.Localizer, st termstyle.Styler, w io.Writer, view scpBatchView) {
	for _, item := range view.Results {
		nodeName := item.DisplayTarget
		if nodeName == "" {
			nodeName = item.NodeID.String()
		}
		if item.OK {
			line := loc.T(
				i18n.KeyCLISCPBatchNodeOK,
				i18n.BoundStr("node", xferfmt.PaintParam(st, termstyle.RoleAccent, nodeName)),
				i18n.Int("files", item.FilesUploaded),
				i18n.Str("bytes", termkit.FormatIEC(item.BytesTransferred)),
				i18n.BoundStr("path", xferfmt.SanitizeParam(st, item.RemotePath.String())),
			)
			_, _ = fmt.Fprintln(w, xferfmt.StyleLeadingBracketBadge(line, st, termstyle.RoleSuccess))
			writeSCPSkipSummary(w, loc, st, item.SymlinksSkipped, item.FilesSkipped)
			continue
		}
		line := loc.T(
			i18n.KeyCLISCPBatchNodeFail,
			i18n.BoundStr("node", xferfmt.PaintParam(st, termstyle.RoleAccent, nodeName)),
			i18n.BoundStr("err", xferfmt.PaintParam(st, termstyle.RoleError, item.Error)),
		)
		_, _ = fmt.Fprintln(w, xferfmt.StyleLeadingBracketBadge(line, st, termstyle.RoleError))
	}
	_, _ = fmt.Fprintln(w, loc.T(
		i18n.KeyCLISCPBatchSummary,
		i18n.Str("succeeded", xferfmt.FormatPositiveCount(view.SucceededCount, st, termstyle.RoleSuccess)),
		i18n.Str("failed", xferfmt.FormatPositiveCount(view.FailedCount, st, termstyle.RoleError)),
		i18n.Str("duration", st.Muted(xferfmt.FormatHumanDuration(view.Duration.Std()))),
	))
}
