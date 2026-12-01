package tools

import (
	"context"
	"encoding/json/jsontext"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
)

// transferArgs 是 MCP transfer 工具入参 DTO 的包内别名（定义下沉至 toolutil.TransferArgs）。
type transferArgs = toolutil.TransferArgs

func (r *Registry) callTransfer(ctx context.Context, rawArgs jsontext.Value) (protocol.CallToolResult, error) {
	if r.transfer == nil {
		return protocol.CallToolResult{}, domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "TransferService"))
	}
	args, err := toolutil.DecodeToolArgs[transferArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if args.Action == "recover" && args.All {
		return r.transferRecoverAll(ctx, args)
	}
	base, err := r.buildTransferCallBase(ctx, args.Target, args.Risk, args.Approval)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "start":
		return r.transferStart(ctx, base, args)
	case "chunk":
		return r.transferChunk(ctx, base, args)
	case "pull":
		return r.transferPull(ctx, base, args)
	case "commit":
		return r.transferCommit(ctx, base, args)
	case "abort":
		return r.transferAbort(ctx, base, args)
	case "resume":
		return r.transferResume(ctx, base, args)
	case "recover":
		return r.transferRecoverOne(ctx, base, args)
	case "inspect":
		return r.transferInspect(ctx, base, args)
	case "upload":
		return r.transferSandboxUpload(ctx, base, args)
	case "download":
		return r.transferSandboxDownload(ctx, base, args)
	default:
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction, domi18n.Str("tool", protocol.ToolNameTransfer), domi18n.BoundStr("action", args.Action))
	}
}

func (r *Registry) transferStart(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	dir, err := fsm.ParseTransferDirection(args.Direction)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "direction"))
	}
	dest, sessOpts, err := toolutil.BuildTransferDestAndOpts(toolutil.TransferDestInput{
		Direction: dir, RemotePath: args.RemotePath, LocalDest: args.LocalDest, Perm: args.Perm,
		NoClobber: args.NoClobber, PreserveTimes: args.PreserveTimes, ExpectedAnchor: args.ExpectedAnchor, TransferRoot: r.transferRoot,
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
	return r.recordAndEncodeTransferHandle(base, info, sessOpts.LocalRoot)
}

func (r *Registry) recordAndEncodeTransferHandle(base uctrans.CallBase, info uctrans.TransferHandleInfo, localRoot algebraic.Option[pathalg.LocalDir]) (protocol.CallToolResult, error) {
	b := TransferBinding{
		transferID: info.TransferID, plan: base.Plan, nodeID: base.NodeID, handle: info.Handle,
		direction: info.Meta.Direction(), localRoot: localRoot, localDest: info.Meta.Dest().Local(),
		totalBytes: info.Meta.TotalBytes(), valid: true,
	}
	r.mu.Lock()
	if len(r.transfers) >= r.maxHandles {
		for k := range r.transfers {
			delete(r.transfers, k)
			break
		}
	}
	r.transfers[info.TransferID.String()] = b
	r.mu.Unlock()
	return toolutil.EncodeTransferHandleResult(info)
}

func (r *Registry) resolveTransferHandle(args transferArgs) (plan.ManagedHandle[plan.KindTransfer], error) {
	if h, ok := args.Handle.Get(); ok {
		if !h.IsValid() {
			return toolutil.ZeroVal[plan.ManagedHandle[plan.KindTransfer]](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "handle"))
		}
		return h, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if tid := strings.TrimSpace(args.TransferID); tid != "" {
		if b, ok := r.transfers[tid]; ok && b.IsValid() {
			return b.handle, nil
		}
	}
	if tok := strings.TrimSpace(args.HandleToken); tok != "" {
		for _, b := range r.transfers {
			if b.IsValid() && b.handle.String() == tok {
				return b.handle, nil
			}
		}
	}
	return toolutil.ZeroVal[plan.ManagedHandle[plan.KindTransfer]](), ErrHandleNotFound
}

func (r *Registry) transferChunk(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	h, err := r.resolveTransferHandle(args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	data, err := toolutil.DecodeBase64Strict(args.DataB64)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.WriteTransferChunk(ctx, uctrans.WriteTransferChunkRequest{CallBase: base, Handle: h, Offset: args.Offset, Data: data})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeTransferChunkResult(res)
}

func (r *Registry) transferPull(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	h, err := r.resolveTransferHandle(args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.PullTransferChunk(ctx, uctrans.PullTransferChunkRequest{CallBase: base, Handle: h, MaxChunkBytes: args.MaxChunkBytes})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeTransferPullResult(res)
}

func (r *Registry) transferCommit(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	h, err := r.resolveTransferHandle(args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.transfer.CommitTransfer(ctx, uctrans.CommitTransferRequest{CallBase: base, Handle: h})
	if res.TransferID.IsValid() {
		r.DropTransfer(res.TransferID)
	}
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeTransferCommitResult(res)
}

func (r *Registry) transferAbort(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	h, err := r.resolveTransferHandle(args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if err := r.transfer.AbortTransfer(ctx, uctrans.AbortTransferRequest{CallBase: base, Handle: h, Reason: args.Reason}); err != nil {
		return protocol.CallToolResult{}, err
	}
	r.dropTransferByHandle(h)
	return protocol.NewToolSuccessResult(struct {
		Aborted     bool   `json:"aborted"`
		HandleToken string `json:"handle_token"`
	}{true, h.String()})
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

func (r *Registry) transferResume(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	tid, err := security.ParseOperationID(args.TransferID)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "transfer_id"))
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
	return r.recordAndEncodeTransferHandle(base, info, r.transferRoot)
}

func (r *Registry) transferRecoverOne(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	tid, err := security.ParseOperationID(args.TransferID)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "transfer_id"))
	}
	res, err := r.transfer.RecoverTransfer(ctx, uctrans.RecoverTransferRequest{
		CallBase: base, TransferID: tid, PruneSuperseded: args.PruneSuperseded, LocalRootForClean: r.transferRoot,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(toolutil.TransferRecoveryDTO(res))
}

// transferRecoverAll 将 MCP 暴露的全量日志恢复/裁剪收口进 gate.WithAuthorized[CapTransfer] 与审计闭环（ADR-008）：
// 只读扫描基准风险为 RiskSafe，开启 prune_superseded 裁剪旧世代日志时基准风险升至 RiskModerate（与调用方 risk 取格并）。
func (r *Registry) transferRecoverAll(ctx context.Context, args transferArgs) (protocol.CallToolResult, error) {
	riskOpt, approval, err := toolutil.ValidateApprovalAndRisk(args.Risk, args.Approval)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	gReq, err := toolutil.BuildRecoverAllGateRequest(riskOpt, approval, args.PruneSuperseded)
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
	return toolutil.EncodeRecoverAllResult(res)
}

func (r *Registry) transferInspect(ctx context.Context, base uctrans.CallBase, args transferArgs) (protocol.CallToolResult, error) {
	tid, handleOpt, err := r.resolveTransferInspectID(args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	snap, err := r.transfer.InspectTransfer(ctx, uctrans.InspectTransferRequest{
		CallBase: base, TransferID: tid, Handle: handleOpt,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeTransferInspectResult(snap)
}

func (r *Registry) resolveTransferInspectID(args transferArgs) (security.OperationID, algebraic.Option[plan.ManagedHandle[plan.KindTransfer]], error) {
	var zeroID security.OperationID
	if rawID := strings.TrimSpace(args.TransferID); rawID != "" {
		tid, err := security.ParseOperationID(rawID)
		if err != nil {
			return zeroID, algebraic.None[plan.ManagedHandle[plan.KindTransfer]](), domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "transfer_id"))
		}
		return tid, args.Handle, nil
	}
	tok := strings.TrimSpace(args.HandleToken)
	expH, hasExpH := args.Handle.Get()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, b := range r.transfers {
		if !b.IsValid() {
			continue
		}
		if (tok != "" && b.handle.String() == tok) || (hasExpH && b.handle.Equal(expH)) {
			hOpt := args.Handle
			if !hasExpH {
				hOpt = algebraic.Some(b.handle)
			}
			return b.transferID, hOpt, nil
		}
	}
	return zeroID, algebraic.None[plan.ManagedHandle[plan.KindTransfer]](), domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyCommonOneOfRequired, domi18n.Str("options", "transfer_id, handle_token"))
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
	return toolutil.EncodeSCPUploadResult(res)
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
	return toolutil.EncodeSCPDownloadResult(res)
}
