package tools

import (
	"context"
	"encoding/json/jsontext"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

func (r *Registry) callTunnel(ctx context.Context, rawArgs jsontext.Value) (protocol.CallToolResult, error) {
	if r.session == nil {
		return protocol.CallToolResult{}, domi18n.EF(ErrServiceUnavailable, domi18n.KeyCommonMissingDep, domi18n.Str("component", "SessionService"))
	}
	args, err := toolutil.DecodeToolArgs[toolutil.TunnelArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	risk, approval, err := toolutil.ValidateApprovalAndRisk(args.Risk, args.Approval)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "start_forward":
		return r.tunnelStartForward(ctx, args, risk, approval)
	case "inspect_forward", "stop_forward":
		return r.tunnelManageForward(ctx, args)
	case "start_mux":
		return r.tunnelStartMux(ctx, args, risk, approval)
	case "inspect_mux", "stop_mux":
		return r.tunnelManageMux(ctx, args)
	case "probe_mux", "control_mux":
		return r.tunnelProbeOrControlMux(ctx, args, risk, approval)
	case "list":
		return r.tunnelList()
	default:
		return protocol.CallToolResult{}, domi18n.EF(protocol.ErrInvalidParams, domi18n.KeyMCPUnknownToolAction, domi18n.Str("tool", protocol.ToolNameTunnel), domi18n.BoundStr("action", args.Action))
	}
}

func (r *Registry) tunnelStartForward(
	ctx context.Context,
	args toolutil.TunnelArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	reqID, ttlSec, err := r.validateTunnelStartControls(args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	resolved, policyRes, bindOpts, err := r.prepareForwardStart(ctx, args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	specDigest, err := toolutil.ComputeForwardSpecDigest(args.Target, resolved.Plan().PlanDigest(), policyRes.Spec, bindOpts, ttlSec)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	cached, hit, lease, err := r.acquireTunnelIdemSlot(ctx, reqID, specDigest)
	if err != nil || hit {
		return cached, err
	}
	defer lease.abortIfPending()
	info, sErr := r.session.StartForward(ctx, ucsess.StartForwardRequest{
		Plan: resolved.Plan(), Spec: policyRes.Spec, BindOptions: algebraic.Some(bindOpts),
		NodeID: resolved.NodeID(), Risk: risk, Approval: approval,
	})
	if sErr != nil {
		return protocol.CallToolResult{}, sErr
	}
	return r.recordForwardStartResult(ctx, args.Target, resolved.PolicyBinding(), reqID, ttlSec, info, lease)
}

func (r *Registry) validateTunnelStartControls(args toolutil.TunnelArgs) (string, uint64, error) {
	reqID, err := toolutil.ValidateTunnelRequestID(args.RequestID)
	if err != nil {
		return "", 0, err
	}
	ttlSec, err := toolutil.ValidateTunnelTTL(args.TTLSeconds, r.clock != nil)
	if err != nil {
		return "", 0, err
	}
	return reqID, ttlSec, nil
}

func (r *Registry) prepareForwardStart(
	ctx context.Context,
	args toolutil.TunnelArgs,
) (res ucinv.ResolvedTarget, policyRes toolutil.MCPForwardPolicyResult, bindOpts ports.ForwardBindOptions, err error) {
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return res, policyRes, bindOpts, err
	}
	spec, err := toolutil.ParseForwardSpec(args.ForwardInput())
	if err != nil {
		return res, policyRes, bindOpts, err
	}
	policyRes, err = toolutil.EnforceMCPForwardPolicy(spec, false, r.transferRoot, r.artifactRoot)
	if err != nil {
		return res, toolutil.MCPForwardPolicyResult{}, bindOpts, err
	}
	if root, hasRoot := policyRes.ConfineUnixRoot.Get(); hasRoot {
		if rel, hasRel := policyRes.RelDest.Get(); hasRel {
			if err := toolutil.VerifyMCPUnixPathNoSymlink(r.scopedFS, root, rel); err != nil {
				return res, toolutil.MCPForwardPolicyResult{}, bindOpts, err
			}
		}
	}
	bindOpts, err = toolutil.MCPForwardBindOptions(policyRes.ConfineUnixRoot)
	if err != nil {
		return res, toolutil.MCPForwardPolicyResult{}, toolutil.ZeroVal[ports.ForwardBindOptions](), err
	}
	return resolved, policyRes, bindOpts, nil
}

func (r *Registry) recordForwardStartResult(
	ctx context.Context, target string, targetBinding plan.TargetPolicyBinding, reqID string, ttlSec uint64, info ucsess.ForwardInfo, lease *tunnelIdemLease,
) (protocol.CallToolResult, error) {
	createdAt, expiresAt, expiresStr := toolutil.ComputeTunnelTimestamps(r.clock, ttlSec)
	specCopy := info.Spec()
	res, err := toolutil.EncodeForwardStartResult(info, reqID, expiresStr)
	if err != nil {
		_ = r.session.StopForward(context.WithoutCancel(ctx), info.Handle())
		return protocol.CallToolResult{}, err
	}
	meta := &tunnelMetaRecord{
		kind: toolutil.TunnelKindForward, target: target, targetBinding: targetBinding, spec: &specCopy,
		boundAddr: info.BoundAddr(), createdAt: createdAt, expiresAt: expiresAt, requestID: reqID,
	}
	if regErr := r.registerForwardAndTTL(ctx, info.Handle(), meta, ttlSec, res, lease); regErr != nil {
		_ = r.session.StopForward(context.WithoutCancel(ctx), info.Handle())
		return protocol.CallToolResult{}, regErr
	}
	return res, nil
}

func (r *Registry) tunnelManageForward(ctx context.Context, args toolutil.TunnelArgs) (protocol.CallToolResult, error) {
	explicit, err := toolutil.DecodeOptionalHandle[plan.KindTunnel](args.Handle)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	h, err := toolutil.ResolveHandleArg(&r.mu, r.tunnelHandles, explicit, args.HandleToken, ErrHandleNotFound)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if args.Action == "stop_forward" {
		if err := r.session.StopForward(ctx, h); err != nil {
			return protocol.CallToolResult{}, err
		}
		r.mu.Lock()
		delete(r.tunnelHandles, h.String())
		r.markTunnelHandleClosedLocked(h.String())
		r.mu.Unlock()
		return toolutil.EncodeTunnelStopResult(h.String())
	}
	st, err := r.session.InspectForward(ctx, h)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeForwardInspectResult(h.String(), st)
}

func (r *Registry) tunnelStartMux(
	ctx context.Context,
	args toolutil.TunnelArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	reqID, ttlSec, err := r.validateTunnelStartControls(args)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	cliOpts, err := toolutil.ParseControlMasterOptions(args.SocketPath, args.ControlMaster, args.ControlPersist)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	resolved, err := r.resolveTarget(ctx, args.Target, cliOpts)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	specDigest := toolutil.ComputeMuxSpecDigest(
		args.Target, resolved.Plan().PlanDigest(),
		args.SocketPath, args.ControlMaster, args.ControlPersist,
		resolved.Policy(), ttlSec,
	)
	cached, hit, lease, err := r.acquireTunnelIdemSlot(ctx, reqID, specDigest)
	if err != nil || hit {
		return cached, err
	}
	defer lease.abortIfPending()
	info, sErr := r.session.StartControlMaster(ctx, ucsess.ControlMasterRequest{
		Plan: resolved.Plan(), NodeID: resolved.NodeID(),
		Policy: algebraic.Some(resolved.Policy()), Risk: risk, Approval: approval,
	})
	if sErr != nil {
		return protocol.CallToolResult{}, sErr
	}
	return r.recordMuxStartResult(ctx, args.Target, resolved.PolicyBinding(), reqID, ttlSec, info, lease)
}

func (r *Registry) recordMuxStartResult(
	ctx context.Context, target string, targetBinding plan.TargetPolicyBinding, reqID string, ttlSec uint64, info ucsess.ControlMasterInfo, lease *tunnelIdemLease,
) (protocol.CallToolResult, error) {
	createdAt, expiresAt, expiresStr := toolutil.ComputeTunnelTimestamps(r.clock, ttlSec)
	h, hasHandle := info.Handle().Get()
	var tok string
	if hasHandle {
		tok = h.String()
	} else {
		expiresStr = ""
	}
	res, err := toolutil.EncodeMuxStartResult(info, tok, reqID, expiresStr)
	if err != nil {
		r.rollbackMuxHandle(ctx, hasHandle, h)
		return protocol.CallToolResult{}, err
	}
	meta := &tunnelMetaRecord{
		kind: toolutil.TunnelKindMux, target: target, targetBinding: targetBinding, socketPath: info.SocketPath().String(),
		reusedExisting: info.ReusedExisting(), createdAt: createdAt, expiresAt: expiresAt, requestID: reqID,
	}
	if regErr := r.registerMuxAndTTL(ctx, hasHandle, h, meta, ttlSec, info.SocketPath().String(), res, lease); regErr != nil {
		r.rollbackMuxHandle(ctx, hasHandle, h)
		return protocol.CallToolResult{}, regErr
	}
	return res, nil
}

func (r *Registry) rollbackMuxHandle(ctx context.Context, hasHandle bool, h plan.ManagedHandle[plan.KindMux]) {
	if hasHandle {
		_ = r.session.StopControlMaster(context.WithoutCancel(ctx), h)
	}
}

func (r *Registry) tunnelManageMux(ctx context.Context, args toolutil.TunnelArgs) (protocol.CallToolResult, error) {
	explicit, err := toolutil.DecodeOptionalHandle[plan.KindMux](args.Handle)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	h, err := toolutil.ResolveHandleArg(&r.mu, r.muxHandles, explicit, args.HandleToken, ErrHandleNotFound)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if args.Action == "stop_mux" {
		if err := r.session.StopControlMaster(ctx, h); err != nil {
			return protocol.CallToolResult{}, err
		}
		r.mu.Lock()
		delete(r.muxHandles, h.String())
		r.markTunnelHandleClosedLocked(h.String())
		r.mu.Unlock()
		return toolutil.EncodeTunnelStopResult(h.String())
	}
	st, err := r.session.InspectControlMaster(ctx, h)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return toolutil.EncodeMuxInspectResult(h.String(), st)
}

func (r *Registry) tunnelProbeOrControlMux(
	ctx context.Context,
	args toolutil.TunnelArgs,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
) (protocol.CallToolResult, error) {
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	sockOpt, err := toolutil.ParseOptionalSocketPath(args.SocketPath)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	muxReq := ucsess.MuxRequest{
		Plan: resolved.Plan(), NodeID: resolved.NodeID(), SocketPath: sockOpt, Risk: risk, Approval: approval,
	}
	if args.Action == "probe_mux" {
		resp, err := r.session.ProbeMux(ctx, muxReq)
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return protocol.NewToolSuccessResult(resp)
	}
	muxAct, err := ports.ParseMuxControlAction(args.MuxAction)
	if err != nil {
		return protocol.CallToolResult{}, domi18n.WrapS(protocol.ErrInvalidParams, err, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "mux_action"))
	}
	var fwdOpt algebraic.Option[ports.ForwardSpec]
	if muxAct == ports.MuxActionForward || muxAct == ports.MuxActionCancel {
		fwd, fErr := toolutil.ParseForwardSpec(args.ForwardInput())
		if fErr != nil {
			return protocol.CallToolResult{}, fErr
		}
		policyRes, fErr := toolutil.EnforceMCPForwardPolicy(fwd, muxAct == ports.MuxActionForward, r.transferRoot, r.artifactRoot)
		if fErr != nil {
			return protocol.CallToolResult{}, fErr
		}
		fwdOpt = algebraic.Some(policyRes.Spec)
	}
	resp, err := r.session.ControlMux(ctx, ucsess.MuxControlRequest{Target: muxReq, Action: muxAct, Forward: fwdOpt})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return protocol.NewToolSuccessResult(resp)
}
