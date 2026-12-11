package tools

import (
	"context"
	"encoding/json/jsontext"
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type transferArgs = toolutil.TransferArgs

func (r *Registry) callTransfer(ctx context.Context, rawArgs jsontext.Value, approver ports.ApprovalPort, sessionID string) (protocol.CallToolResult, error) {
	args, err := toolutil.DecodeToolArgs[transferArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if r.transfer == nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: TransferService is required", ErrServiceUnavailable)
	}
	if args.Action == "recover" && args.All {
		return r.transferRecoverAll(ctx, args, approver)
	}
	if toolutil.IsHandleBoundTransferAction(args.Action) {
		return r.callHandleBoundTransfer(ctx, args, approver, sessionID)
	}
	base, err := r.buildTransferCallBase(ctx, args.Target, args.Risk, approver)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "start":
		return r.transferStart(ctx, base, args, sessionID)
	case "resume":
		return r.transferResume(ctx, base, args, sessionID)
	case "recover":
		return r.transferRecoverOne(ctx, base, args, sessionID)
	case "upload":
		return r.transferSandboxUpload(ctx, base, args)
	case "download":
		return r.transferSandboxDownload(ctx, base, args)
	default:
		return protocol.CallToolResult{}, fmt.Errorf("%w: unknown action %s for MCP tool %s", protocol.ErrInvalidParams, args.Action, protocol.ToolNameTransfer)
	}
}

func (r *Registry) callHandleBoundTransfer(ctx context.Context, args transferArgs, approver ports.ApprovalPort, sessionID string) (protocol.CallToolResult, error) {
	rc, err := r.prepareHandleBoundTransferCall(ctx, args, approver, sessionID)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if args.Action == "inspect" {
		return r.transferInspect(ctx, rc)
	}
	h, err := resolvedTransferHandle(rc)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "chunk":
		return r.transferChunk(ctx, rc.base, h, args)
	case "pull":
		return r.transferPull(ctx, rc.base, h, args)
	case "commit":
		return r.transferCommit(ctx, rc.base, h)
	case "abort":
		return r.transferAbort(ctx, rc.base, h, args)
	default:
		return protocol.CallToolResult{}, fmt.Errorf("%w: unknown action %s for MCP tool %s", protocol.ErrInvalidParams, args.Action, protocol.ToolNameTransfer)
	}
}

func (r *Registry) transferStart(ctx context.Context, base uctrans.CallBase, args transferArgs, sessionID string) (protocol.CallToolResult, error) {
	dir, err := fsm.ParseTransferDirection(args.Direction)
	if err != nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: direction is invalid: %w", protocol.ErrInvalidParams, err)
	}
	dest, sessOpts, err := toolutil.BuildTransferDestAndOpts(toolutil.TransferDestInput{
		Direction: dir, RemotePath: args.RemotePath, LocalDest: args.LocalDest, LocalPath: args.LocalPath,
		Perm: args.Perm, PermOctal: args.PermOctal, Overwrite: args.Overwrite, NoClobber: args.NoClobber,
		PreserveTimes: args.PreserveTimes, ExpectedAnchor: args.ExpectedAnchor, TransferRoot: r.transferRoot,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	tidOpt, err := toolutil.ParseOptionalOpID(args.TransferID)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	expDig, err := toolutil.ParseOptionalDigest(args.ExpectedDigest)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	info, err := r.transfer.StartTransfer(ctx, uctrans.StartTransferRequest{
		CallBase: base, TransferSessionOptions: sessOpts, TransferID: tidOpt, Dest: dest,
		TotalBytes: args.TotalBytes, ExpectedDigest: expDig, JournalVersion: fsm.JournalVersionV2,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return r.recordAndEncodeTransferHandle(base, info, sessOpts.LocalRoot, sessionID)
}

func (r *Registry) recordAndEncodeTransferHandle(
	base uctrans.CallBase,
	info uctrans.TransferHandleInfo,
	localRoot algebraic.Option[pathalg.LocalDir],
	sessionID string,
) (protocol.CallToolResult, error) {
	b := TransferBinding{
		transferID: info.TransferID, plan: base.Plan, nodeID: base.NodeID, handle: info.Handle,
		direction: info.Meta.Direction(), localRoot: localRoot, localDest: info.Meta.Dest().Local(),
		totalBytes: info.Meta.TotalBytes(), sessionID: sessionID, valid: true,
	}
	key := info.TransferID.String()
	r.mu.Lock()
	if _, exists := r.transfers[key]; !exists && len(r.transfers) >= r.maxHandles {
		for k := range r.transfers {
			delete(r.transfers, k)
			break
		}
	}
	r.transfers[key] = b
	r.mu.Unlock()
	return toolutil.EncodeTransferHandleResult(info, r.httpActive.Load())
}

type resolvedTransferCall struct {
	base       uctrans.CallBase
	ids        toolutil.ParsedTransferIDs
	binding    TransferBinding
	hasBinding bool
}

func (r *Registry) prepareHandleBoundTransferCall(ctx context.Context, args transferArgs, approver ports.ApprovalPort, sessionID string) (resolvedTransferCall, error) {
	ids, err := toolutil.ParseTransferIdentifiers(args)
	if err != nil {
		return resolvedTransferCall{}, err
	}
	b, found, err := r.lookupTransferBindingConjunctive(ids)
	if err != nil {
		return resolvedTransferCall{}, err
	}
	if found && b.SessionID() != "" && b.SessionID() != sessionID {
		return resolvedTransferCall{}, fmt.Errorf("%w: Mcp-Session-Id session does not exist or is closed", gate.ErrAuthorizationDenied)
	}
	if strings.TrimSpace(args.Target) != "" {
		return r.attachTargetToTransferCall(ctx, args, ids, b, found, approver)
	}
	return r.inferTargetForTransferCall(ctx, args, ids, b, found, approver)
}

func (r *Registry) attachTargetToTransferCall(
	ctx context.Context, args transferArgs, ids toolutil.ParsedTransferIDs, b TransferBinding, found bool, approver ports.ApprovalPort,
) (resolvedTransferCall, error) {
	base, err := r.buildTransferCallBase(ctx, args.Target, args.Risk, approver)
	if err != nil {
		return resolvedTransferCall{}, err
	}
	if found && !b.Plan().PlanDigest().Equal(base.Plan.PlanDigest()) {
		return resolvedTransferCall{}, toolutil.TransferHandleMismatchErr("target/handle")
	}
	if !found {
		if expH, hasH := ids.Handle.Get(); hasH && !expH.MatchesPlan(base.Plan.PlanDigest()) {
			return resolvedTransferCall{}, toolutil.TransferHandleMismatchErr("target/handle")
		}
	}
	return resolvedTransferCall{base: base, ids: ids, binding: b, hasBinding: found}, nil
}

func (r *Registry) inferTargetForTransferCall(
	ctx context.Context, args transferArgs, ids toolutil.ParsedTransferIDs, b TransferBinding, found bool, approver ports.ApprovalPort,
) (resolvedTransferCall, error) {
	if found {
		risk, err := toolutil.ValidateRisk(args.Risk)
		if err != nil {
			return resolvedTransferCall{}, err
		}
		base := uctrans.CallBase{
			Plan: b.Plan(), NodeID: b.NodeID(),
			Privilege: uctrans.PrivilegeOptions{PromptMode: ports.PrivilegePromptDeny},
			Risk:      risk, Approver: approver,
		}
		return resolvedTransferCall{base: base, ids: ids, binding: b, hasBinding: true}, nil
	}
	inspectByIDOnly := args.Action == "inspect" && ids.TransferID.IsSome() && ids.HandleToken == "" && !ids.Handle.IsSome()
	if ids.HasAny() && !inspectByIDOnly {
		return resolvedTransferCall{}, ErrHandleNotFound
	}
	_, err := r.buildTransferCallBase(ctx, args.Target, args.Risk, approver)
	return resolvedTransferCall{}, err
}

func (r *Registry) lookupTransferBindingConjunctive(ids toolutil.ParsedTransferIDs) (TransferBinding, bool, error) {
	if !ids.HasAny() {
		return TransferBinding{}, false, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if ids.HandleToken != "" {
		return r.lookupTransferByTokenLocked(ids)
	}
	if tid, hasTID := ids.TransferID.Get(); hasTID {
		return r.lookupTransferByIDLocked(tid, ids)
	}
	if expH, hasH := ids.Handle.Get(); hasH {
		if b, hit := r.findTransferLocked(func(b TransferBinding) bool { return b.handle.Equal(expH) }); hit {
			return b, true, nil
		}
	}
	return TransferBinding{}, false, nil
}

func (r *Registry) lookupTransferByTokenLocked(ids toolutil.ParsedTransferIDs) (TransferBinding, bool, error) {
	b, hit := r.findTransferLocked(func(b TransferBinding) bool { return b.handle.String() == ids.HandleToken })
	if !hit {
		return TransferBinding{}, false, ErrHandleNotFound
	}
	if expH, hasH := ids.Handle.Get(); hasH && !b.handle.Equal(expH) {
		return TransferBinding{}, false, toolutil.TransferHandleMismatchErr("handle")
	}
	if tid, hasTID := ids.TransferID.Get(); hasTID && !b.transferID.Equal(tid) {
		return TransferBinding{}, false, toolutil.TransferHandleMismatchErr("transfer_id/handle_token")
	}
	return b, true, nil
}

func (r *Registry) lookupTransferByIDLocked(tid security.OperationID, ids toolutil.ParsedTransferIDs) (TransferBinding, bool, error) {
	expH, hasH := ids.Handle.Get()
	if b, ok := r.transfers[tid.String()]; ok && b.IsValid() {
		if hasH && !b.handle.Equal(expH) {
			return TransferBinding{}, false, toolutil.TransferHandleMismatchErr("transfer_id/handle")
		}
		return b, true, nil
	}
	if hasH {
		if _, hit := r.findTransferLocked(func(b TransferBinding) bool { return b.handle.Equal(expH) }); hit {
			return TransferBinding{}, false, toolutil.TransferHandleMismatchErr("transfer_id/handle")
		}
	}
	return TransferBinding{}, false, nil
}

func (r *Registry) findTransferLocked(match func(TransferBinding) bool) (TransferBinding, bool) {
	for _, b := range r.transfers {
		if b.IsValid() && match(b) {
			return b, true
		}
	}
	return TransferBinding{}, false
}

func resolvedTransferHandle(rc resolvedTransferCall) (plan.ManagedHandle[plan.KindTransfer], error) {
	if rc.hasBinding {
		return rc.binding.handle, nil
	}
	if h, ok := rc.ids.Handle.Get(); ok {
		return h, nil
	}
	return algebraic.Zero[plan.ManagedHandle[plan.KindTransfer]](), ErrHandleNotFound
}

func (r *Registry) transferChunk(ctx context.Context, base uctrans.CallBase, h plan.ManagedHandle[plan.KindTransfer], args transferArgs) (protocol.CallToolResult, error) {
	data, err := toolutil.DecodeBase64Strict(args.DataB64)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.WriteTransferChunk(ctx, uctrans.WriteTransferChunkRequest{CallBase: base, Handle: h, Offset: args.Offset, Data: data})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeTransferChunkResult(res)
}

func (r *Registry) transferPull(ctx context.Context, base uctrans.CallBase, h plan.ManagedHandle[plan.KindTransfer], args transferArgs) (protocol.CallToolResult, error) {
	res, err := r.transfer.PullTransferChunk(ctx, uctrans.PullTransferChunkRequest{CallBase: base, Handle: h, MaxChunkBytes: args.MaxChunkBytes})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeTransferPullResult(res)
}

func (r *Registry) transferCommit(ctx context.Context, base uctrans.CallBase, h plan.ManagedHandle[plan.KindTransfer]) (protocol.CallToolResult, error) {
	res, err := r.transfer.CommitTransfer(ctx, uctrans.CommitTransferRequest{CallBase: base, Handle: h})
	if res.TransferID.IsValid() {
		r.DropTransfer(res.TransferID)
	}
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeTransferCommitResult(res)
}

func (r *Registry) transferAbort(ctx context.Context, base uctrans.CallBase, h plan.ManagedHandle[plan.KindTransfer], args transferArgs) (protocol.CallToolResult, error) {
	if err := r.transfer.AbortTransfer(ctx, uctrans.AbortTransferRequest{CallBase: base, Handle: h, Reason: args.Reason}); err != nil {
		return protocol.CallToolResult{}, err
	}
	r.dropTransferByHandle(h)
	return wirecodec.EncodeTransferAbortResult(h.String())
}

func (r *Registry) dropTransferByHandle(h plan.ManagedHandle[plan.KindTransfer]) {
	r.mu.Lock()
	for k, b := range r.transfers {
		if b.handle.Equal(h) {
			delete(r.transfers, k)
		}
	}
	r.mu.Unlock()
}

func (r *Registry) parseOwnedTransferID(rawID, sessionID string) (security.OperationID, error) {
	tid, err := security.ParseOperationID(rawID)
	if err != nil {
		return tid, fmt.Errorf("%w: transfer_id is invalid: %w", protocol.ErrInvalidParams, err)
	}
	if b, ok := r.LookupTransfer(tid); ok && b.SessionID() != "" && b.SessionID() != sessionID {
		return tid, fmt.Errorf("%w: Mcp-Session-Id session does not exist or is closed", gate.ErrAuthorizationDenied)
	}
	return tid, nil
}

func (r *Registry) transferResume(ctx context.Context, base uctrans.CallBase, args transferArgs, sessionID string) (protocol.CallToolResult, error) {
	tid, err := r.parseOwnedTransferID(args.TransferID, sessionID)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	opts, err := toolutil.BuildResumeSessionOptions(args, r.transferRoot)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	info, err := r.transfer.ResumeTransfer(ctx, uctrans.ResumeTransferRequest{
		CallBase: base, TransferSessionOptions: opts, TransferID: tid, StartNextGen: args.StartNextGen,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return r.recordAndEncodeTransferHandle(base, info, r.transferRoot, sessionID)
}

func (r *Registry) transferRecoverOne(ctx context.Context, base uctrans.CallBase, args transferArgs, sessionID string) (protocol.CallToolResult, error) {
	tid, err := r.parseOwnedTransferID(args.TransferID, sessionID)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.RecoverTransfer(ctx, uctrans.RecoverTransferRequest{
		CallBase: base, TransferID: tid, PruneSuperseded: args.PruneSuperseded, LocalRootForClean: r.transferRoot,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(toolutil.TransferRecoveryDTO(res))
}

func (r *Registry) transferRecoverAll(ctx context.Context, args transferArgs, approver ports.ApprovalPort) (protocol.CallToolResult, error) {
	riskOpt, err := toolutil.ValidateRisk(args.Risk)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	gReq, err := toolutil.BuildRecoverAllGateRequest(riskOpt, approver, args.PruneSuperseded)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	var res uctrans.RecoverAllResult
	if err := gate.WithAuthorized[security.CapTransfer](ctx, r.gate, gReq, func(authCtx context.Context, _ gate.Authorized[security.CapTransfer]) error {
		var rErr error
		res, rErr = r.transfer.RecoverAllTransfers(authCtx, uctrans.RecoverAllRequest{PruneSuperseded: args.PruneSuperseded})
		return rErr
	}); err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeRecoverAllResult(res, args.ActiveOnly)
}

func (r *Registry) transferInspect(ctx context.Context, rc resolvedTransferCall) (protocol.CallToolResult, error) {
	tid, handleOpt, err := resolvedTransferInspectID(rc)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	snap, err := r.transfer.InspectTransfer(ctx, uctrans.InspectTransferRequest{
		CallBase: rc.base, TransferID: tid, Handle: handleOpt,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeTransferInspectResult(snap)
}

func resolvedTransferInspectID(rc resolvedTransferCall) (security.OperationID, algebraic.Option[plan.ManagedHandle[plan.KindTransfer]], error) {
	var zeroID security.OperationID
	if rc.hasBinding {
		return rc.binding.transferID, algebraic.Some(rc.binding.handle), nil
	}
	if tid, ok := rc.ids.TransferID.Get(); ok {
		return tid, rc.ids.Handle, nil
	}
	if rc.ids.Handle.IsSome() {
		return zeroID, algebraic.None[plan.ManagedHandle[plan.KindTransfer]](), ErrHandleNotFound
	}
	return zeroID, algebraic.None[plan.ManagedHandle[plan.KindTransfer]](), fmt.Errorf("%w: exactly one of transfer_id, handle_token must be specified", protocol.ErrInvalidParams)
}

func (r *Registry) transferSandboxUpload(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	req, err := toolutil.BuildSandboxUploadRequest(r.transferRoot, base, args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.SCPUpload(ctx, req)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeSCPUploadResult(res)
}

func (r *Registry) transferSandboxDownload(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	req, err := toolutil.BuildSandboxDownloadRequest(r.transferRoot, base, args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.SCPDownload(ctx, req)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeSCPDownloadResult(res)
}
