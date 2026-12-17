package tools

import (
	"context"
	"encoding/json/jsontext"
	"fmt"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	"github.com/wentf9/xops-cli/core/ports"
)

type guiArgs struct {
	Action               string                                                `json:"action"`
	Target               string                                                `json:"target,omitzero"`
	RequestID            string                                                `json:"request_id,omitzero"`
	TTLSeconds           algebraic.Option[uint64]                              `json:"ttl_seconds,omitzero"`
	Handle               algebraic.Option[plan.ManagedHandle[plan.KindTunnel]] `json:"handle,omitzero"`
	HandleToken          string                                                `json:"handle_token,omitzero"`
	GUIAction            string                                                `json:"gui_action,omitzero"`
	Display              string                                                `json:"display,omitzero"`
	WaylandDisplay       string                                                `json:"wayland_display,omitzero"`
	X                    int                                                   `json:"x,omitzero"`
	Y                    int                                                   `json:"y,omitzero"`
	StartX               int                                                   `json:"start_x,omitzero"`
	StartY               int                                                   `json:"start_y,omitzero"`
	EndX                 int                                                   `json:"end_x,omitzero"`
	EndY                 int                                                   `json:"end_y,omitzero"`
	Clicks               int                                                   `json:"clicks,omitzero"`
	Direction            string                                                `json:"direction,omitzero"`
	Text                 string                                                `json:"text,omitzero"`
	Key                  string                                                `json:"key,omitzero"`
	IncludeShot          bool                                                  `json:"include_shot,omitzero"`
	ArtifactFile         string                                                `json:"artifact_file,omitzero"`
	Timeout              algebraic.Option[algebraic.Duration]                  `json:"timeout,omitzero"`
	SessionKind          string                                                `json:"session_kind,omitzero"`
	DisplayNum           int                                                   `json:"display_num,omitzero"`
	UseUnixSocket        bool                                                  `json:"use_unix_socket,omitzero"`
	AllowNonLoopbackBind bool                                                  `json:"allow_non_loopback_bind,omitzero"`
	LocalBindHost        string                                                `json:"local_bind_host,omitzero"`
	LocalBindPort        uint16                                                `json:"local_bind_port,omitzero"`
	Risk                 algebraic.Option[security.RiskLevel]                  `json:"risk,omitzero"`
}

func (r *Registry) callGUI(ctx context.Context, rawArgs jsontext.Value, approver ports.ApprovalPort) (protocol.CallToolResult, error) {
	args, err := toolutil.DecodeToolArgs[guiArgs](rawArgs)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if r.observability == nil && r.guiOps == nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: ObservabilityService is required", ErrServiceUnavailable)
	}
	risk, err := toolutil.ValidateRisk(args.Risk)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	switch args.Action {
	case "exec":
		if r.observability == nil {
			return protocol.CallToolResult{}, fmt.Errorf("%w: ObservabilityService is required", ErrServiceUnavailable)
		}
		return r.guiExec(ctx, args, risk, approver)
	case "open_session":
		return r.guiOpenSession(ctx, args, risk, approver)
	case "inspect_session", "close_session":
		return r.guiManageSession(ctx, args)
	case "list_sessions":
		return r.guiListSessions(ctx)
	default:
		return protocol.CallToolResult{}, fmt.Errorf("%w: unknown action %s for MCP tool %s", protocol.ErrInvalidParams, args.Action, protocol.ToolNameGUI)
	}
}

func (r *Registry) guiExec(
	ctx context.Context,
	args guiArgs,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	actionKind, err := ucobs.ParseGUIActionKind(args.GUIAction)
	if err != nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: gui_action is invalid: %w", protocol.ErrInvalidParams, err)
	}
	scrollDir, err := toolutil.ParseOptionalScrollDir(args.Direction)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	artOpt, err := toolutil.ResolveGUIArtifact(args.ArtifactFile, r.artifactRoot, r.transferRoot)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	res, err := r.observability.ExecuteGUI(ctx, ucobs.GUIExecRequest{
		Plan:   resolved.Plan(),
		NodeID: resolved.NodeID(),
		Spec: ucobs.GUIActionSpec{
			Action: actionKind, Display: args.Display, WaylandDisplay: args.WaylandDisplay,
			X: args.X, Y: args.Y, StartX: args.StartX, StartY: args.StartY, EndX: args.EndX, EndY: args.EndY,
			Clicks: args.Clicks, Direction: scrollDir, Text: args.Text, Key: args.Key, IncludeShot: args.IncludeShot,
		},
		Artifact: artOpt, Timeout: args.Timeout, Risk: risk, Approver: approver,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeGUIExecResult(res.Action(), res.Outcome(), res.Stdout(), res.Stderr(), res.Duration(), res.Artifact(), res.Screenshot())
}

func (r *Registry) guiOpenSession(
	ctx context.Context,
	args guiArgs,
	risk algebraic.Option[security.RiskLevel],
	approver ports.ApprovalPort,
) (protocol.CallToolResult, error) {
	reqID, ttlSec, err := r.validateStartControls(args.RequestID, args.TTLSeconds)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	resolved, err := r.resolveTarget(ctx, args.Target, option.UnsetOptionLayer())
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	kind, err := ucobs.ParseGUISessionKind(args.SessionKind)
	if err != nil {
		return protocol.CallToolResult{}, fmt.Errorf("%w: session_kind is invalid: %w", protocol.ErrInvalidParams, err)
	}
	spec := ucobs.GUISessionSpec{
		Kind: kind, DisplayNum: args.DisplayNum, UseUnixSocket: args.UseUnixSocket,
		AllowNonLoopbackBind: args.AllowNonLoopbackBind, LocalBindHost: args.LocalBindHost, LocalBindPort: args.LocalBindPort,
	}
	specDigest := toolutil.ComputeGUISessionSpecDigest(args.Target, resolved.Plan().PlanDigest(), spec, ttlSec)
	cached, hit, lease, err := r.acquireIdemSlotChecked(ctx, r.guiIdem, reqID, specDigest)
	if err != nil || hit {
		return cached, err
	}
	defer lease.AbortIfPending()
	info, err := r.guiOps.OpenGUISession(ctx, ucobs.OpenGUISessionRequest{
		Plan: resolved.Plan(), NodeID: resolved.NodeID(), Spec: spec, Risk: risk, Approver: approver,
	})
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return r.recordGUISessionStartResult(ctx, args.Target, resolved.PolicyBinding(), reqID, ttlSec, info, lease)
}

func (r *Registry) recordGUISessionStartResult(
	ctx context.Context, target string, targetBinding plan.TargetPolicyBinding, reqID string, ttlSec uint64,
	info wirecodec.GUISessionOpenSnap, lease *toolutil.HandleIdemLease,
) (protocol.CallToolResult, error) {
	createdAt, _, expiresStr := toolutil.ComputeTunnelTimestamps(r.clock, ttlSec)
	tok := info.Handle.String()
	res, err := wirecodec.EncodeGUISessionOpenResult(tok, info, reqID, expiresStr)
	if err != nil {
		_ = r.guiOps.CloseGUISession(context.WithoutCancel(ctx), info.Handle)
		return protocol.CallToolResult{}, err
	}
	meta := &guiMetaRecord{
		item: wirecodec.GUISessionItem{
			HandleToken: tok, Target: target, SessionKind: info.Kind.String(),
			DisplayNum: info.DisplayNum, BoundAddr: info.BoundAddr, RemoteTarget: info.RemoteTarget,
			CreatedAt: toolutil.FormatOptionalUTC(createdAt), ExpiresAt: expiresStr, RequestID: reqID,
		},
		targetBinding: targetBinding,
		traceID:       toolutil.DeriveTunnelTTLTraceID(ctx, tok),
	}
	if regErr := r.registerGUISessionAndTTL(ctx, info.Handle, meta, ttlSec, res, lease); regErr != nil {
		_ = r.guiOps.CloseGUISession(context.WithoutCancel(ctx), info.Handle)
		return protocol.CallToolResult{}, r.handleClosedOrHalted(regErr)
	}
	return res, nil
}

func (r *Registry) registerGUISessionAndTTL(
	ctx context.Context,
	h plan.ManagedHandle[plan.KindTunnel],
	meta *guiMetaRecord,
	ttlSec uint64,
	res protocol.CallToolResult,
	lease *toolutil.HandleIdemLease,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.closedOrHaltedErrLocked(ctx); err != nil {
		return err
	}
	tok, evictedKey, evicted := toolutil.StoreHandleMapWithEvict(r.guiHandles, r.maxHandles, h)
	if evicted {
		r.markGUIHandleClosedLocked(evictedKey)
	}
	meta.item.HandleToken = tok
	r.guiMeta[tok] = meta
	if err := r.scheduleGUITTLLocked(ctx, meta, ttlSec); err != nil {
		delete(r.guiHandles, tok)
		delete(r.guiMeta, tok)
		return err
	}
	lease.CommitLocked(tok, res)
	return nil
}

func (r *Registry) guiManageSession(ctx context.Context, args guiArgs) (protocol.CallToolResult, error) {
	h, err := toolutil.ResolveHandleArg(&r.mu, r.guiHandles, args.Handle, args.HandleToken, ErrHandleNotFound)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	if args.Action == "close_session" {
		err := r.guiOps.CloseGUISession(ctx, h)
		if err == nil || wirecodec.IsStaleHandleErr(err) {
			r.mu.Lock()
			delete(r.guiHandles, h.String())
			r.markGUIHandleClosedLocked(h.String())
			r.mu.Unlock()
		}
		if err != nil {
			return protocol.CallToolResult{}, err
		}
		return wirecodec.EncodeGUISessionCloseResult(h.String())
	}
	st, err := r.guiOps.InspectGUISession(ctx, h)
	if err != nil {
		return protocol.CallToolResult{}, err
	}
	return wirecodec.EncodeGUISessionInspectResult(h.String(), st)
}

func (r *Registry) guiListSessions(ctx context.Context) (protocol.CallToolResult, error) {
	r.mu.Lock()
	if err := r.closedOrHaltedErrLocked(ctx); err != nil {
		r.mu.Unlock()
		return protocol.CallToolResult{}, r.handleClosedOrHalted(err)
	}
	items := make([]wirecodec.GUISessionItem, 0, len(r.guiMeta))
	for tok, m := range r.guiMeta {
		if _, active := r.guiHandles[tok]; active && m != nil {
			items = append(items, m.item)
		}
	}
	r.mu.Unlock()
	return wirecodec.EncodeGUISessionListResult(items)
}
