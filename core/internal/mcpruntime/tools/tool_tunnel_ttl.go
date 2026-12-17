package tools

import (
	"context"
	"errors"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/wirecodec"
	"github.com/wentf9/xops-cli/core/ports"
)

type tunnelMetaRecord struct {
	kind           string
	handleToken    string
	target         string
	targetBinding  plan.TargetPolicyBinding
	spec           *ports.ForwardSpec
	boundAddr      string
	socketPath     string
	reusedExisting bool
	createdAt      time.Time
	expiresAt      time.Time
	requestID      string
	traceID        security.TraceID
	ttlStopper     *toolutil.TTLStopper
}

type guiMetaRecord struct {
	item          wirecodec.GUISessionItem
	targetBinding plan.TargetPolicyBinding
	traceID       security.TraceID
	ttlStopper    *toolutil.TTLStopper
}

func (r *Registry) validateStartControls(rawReqID string, ttlOpt algebraic.Option[uint64]) (string, uint64, error) {
	reqID, err := toolutil.ValidateRequestID(rawReqID)
	if err != nil {
		return "", 0, err
	}
	ttlSec, err := toolutil.ValidateTTLSeconds(ttlOpt, r.clock != nil)
	if err != nil {
		return "", 0, err
	}
	return reqID, ttlSec, nil
}

func (r *Registry) handleClosedOrHalted(err error) error {
	if errors.Is(err, gate.ErrGateHalted) || r.gate.IsHalted() {
		r.ClearTrackedHandles()
	}
	return err
}

func (r *Registry) acquireIdemSlotChecked(ctx context.Context, tbl *toolutil.HandleIdemTable, reqID, specDigest string) (protocol.CallToolResult, bool, *toolutil.HandleIdemLease, error) {
	cached, hit, lease, err := tbl.Acquire(ctx, &r.mu, reqID, specDigest, ErrHandleNotFound)
	if err != nil || !hit {
		return protocol.CallToolResult{}, false, lease, err
	}
	r.mu.Lock()
	stErr := r.closedOrHaltedErrLocked(ctx)
	r.mu.Unlock()
	if stErr != nil {
		return protocol.CallToolResult{}, false, nil, r.handleClosedOrHalted(stErr)
	}
	return cached, true, nil, nil
}

func (r *Registry) acquireTunnelIdemSlot(ctx context.Context, reqID, specDigest string) (protocol.CallToolResult, bool, *toolutil.HandleIdemLease, error) {
	return r.acquireIdemSlotChecked(ctx, r.tunnelIdem, reqID, specDigest)
}

func (r *Registry) tunnelList(ctx context.Context) (protocol.CallToolResult, error) {
	r.mu.Lock()
	if err := r.closedOrHaltedErrLocked(ctx); err != nil {
		r.mu.Unlock()
		return protocol.CallToolResult{}, r.handleClosedOrHalted(err)
	}
	items := make([]toolutil.TunnelListItem, 0, len(r.tunnelMeta))
	for tok, m := range r.tunnelMeta {
		_, okFwd := r.tunnelHandles[tok]
		_, okMux := r.muxHandles[tok]
		if (m.kind == toolutil.TunnelKindForward && !okFwd) || (m.kind != toolutil.TunnelKindForward && !okMux) {
			continue
		}
		items = append(items, toolutil.TunnelListItem{
			Kind: m.kind, HandleToken: m.handleToken, Target: m.target,
			Spec: m.spec, BoundAddr: m.boundAddr, SocketPath: m.socketPath,
			ReusedExisting: m.reusedExisting, RequestID: m.requestID,
			CreatedAt: toolutil.FormatOptionalUTC(m.createdAt),
			ExpiresAt: toolutil.FormatOptionalUTC(m.expiresAt),
		})
	}
	r.mu.Unlock()
	return wirecodec.EncodeTunnelListResult(items)
}

func (r *Registry) markTunnelHandleClosedLocked(tok string) {
	if meta, ok := r.tunnelMeta[tok]; ok {
		meta.ttlStopper.Cancel()
		r.tunnelIdem.MarkClosedLocked(meta.requestID, tok)
		delete(r.tunnelMeta, tok)
	}
}

func (r *Registry) markGUIHandleClosedLocked(tok string) {
	if meta, ok := r.guiMeta[tok]; ok {
		meta.ttlStopper.Cancel()
		r.guiIdem.MarkClosedLocked(meta.item.RequestID, tok)
		delete(r.guiMeta, tok)
	}
}

func (r *Registry) closedOrHaltedErrLocked(ctx context.Context) error {
	if r.gate.IsHalted() {
		return gateHaltedOrClientCancelErr(ctx)
	}
	if r.closed {
		return ports.ErrClosed
	}
	return nil
}

func (r *Registry) registerForwardAndTTL(
	ctx context.Context,
	h plan.ManagedHandle[plan.KindTunnel],
	meta *tunnelMetaRecord,
	ttlSec uint64,
	res protocol.CallToolResult,
	lease *toolutil.HandleIdemLease,
) error {
	return registerTunnelHandleAndTTL(ctx, r, r.tunnelHandles, true, h, meta, ttlSec, res, lease)
}

func (r *Registry) registerMuxAndTTL(
	ctx context.Context,
	hasHandle bool,
	h plan.ManagedHandle[plan.KindMux],
	meta *tunnelMetaRecord,
	ttlSec uint64,
	res protocol.CallToolResult,
	lease *toolutil.HandleIdemLease,
) error {
	return registerTunnelHandleAndTTL(ctx, r, r.muxHandles, hasHandle, h, meta, ttlSec, res, lease)
}

func registerTunnelHandleAndTTL[K plan.HandleKind](
	ctx context.Context, r *Registry, handles map[string]plan.ManagedHandle[K], hasHandle bool,
	h plan.ManagedHandle[K], meta *tunnelMetaRecord, ttlSec uint64, res protocol.CallToolResult, lease *toolutil.HandleIdemLease,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.closedOrHaltedErrLocked(ctx); err != nil {
		return err
	}
	var tok string
	if hasHandle {
		var evKey string
		var evicted bool
		tok, evKey, evicted = toolutil.StoreHandleMapWithEvict(handles, r.maxHandles, h)
		if evicted {
			r.markTunnelHandleClosedLocked(evKey)
		}
		meta.handleToken, meta.traceID = tok, toolutil.DeriveTunnelTTLTraceID(ctx, tok)
		r.tunnelMeta[tok] = meta
		if err := r.scheduleTunnelTTLLocked(ctx, meta, ttlSec); err != nil {
			delete(handles, tok)
			delete(r.tunnelMeta, tok)
			return err
		}
	}
	lease.CommitLocked(tok, res)
	return nil
}

func (r *Registry) scheduleTrackedTTLLocked(ctx context.Context, ttlSec uint64, onExpire func(context.Context)) (*toolutil.TTLStopper, error) {
	if ttlSec == 0 || r.clock == nil {
		return nil, nil
	}
	if err := r.closedOrHaltedErrLocked(ctx); err != nil {
		return nil, err
	}
	return toolutil.ScheduleTTLTimer(&r.ttlNursery, r.clock, ttlSec, onExpire)
}

func (r *Registry) scheduleTunnelTTLLocked(ctx context.Context, meta *tunnelMetaRecord, ttlSec uint64) error {
	if meta == nil {
		return nil
	}
	kind, tok, reqID, targetBinding, tid := meta.kind, meta.handleToken, meta.requestID, meta.targetBinding, meta.traceID
	stopper, err := r.scheduleTrackedTTLLocked(ctx, ttlSec, func(nCtx context.Context) {
		r.expireTunnelHandle(nCtx, kind, tok, reqID, targetBinding, ttlSec, tid)
	})
	if err == nil {
		meta.ttlStopper = stopper
	}
	return err
}

func (r *Registry) scheduleGUITTLLocked(ctx context.Context, meta *guiMetaRecord, ttlSec uint64) error {
	if meta == nil {
		return nil
	}
	tok, kind, reqID, targetBinding, tid := meta.item.HandleToken, meta.item.SessionKind, meta.item.RequestID, meta.targetBinding, meta.traceID
	stopper, err := r.scheduleTrackedTTLLocked(ctx, ttlSec, func(nCtx context.Context) {
		r.expireGUIHandle(nCtx, tok, kind, reqID, targetBinding, ttlSec, tid)
	})
	if err == nil {
		meta.ttlStopper = stopper
	}
	return err
}

func (r *Registry) expireTunnelHandle(ctx context.Context, kind, tok, reqID string, targetBinding plan.TargetPolicyBinding, ttlSec uint64, origTraceID security.TraceID) {
	var fwdH plan.ManagedHandle[plan.KindTunnel]
	var muxH plan.ManagedHandle[plan.KindMux]
	var hasFwd, hasMux bool
	r.mu.Lock()
	if tok != "" {
		meta, ok := r.tunnelMeta[tok]
		if !ok {
			r.mu.Unlock()
			return
		}
		meta.ttlStopper.Cancel()
		delete(r.tunnelMeta, tok)
		if kind == toolutil.TunnelKindForward {
			fwdH, hasFwd = r.tunnelHandles[tok]
			delete(r.tunnelHandles, tok)
		} else {
			muxH, hasMux = r.muxHandles[tok]
			delete(r.muxHandles, tok)
		}
	}
	r.tunnelIdem.MarkClosedLocked(reqID, tok)
	r.mu.Unlock()
	if (!hasFwd && !hasMux) || ctx.Err() != nil || r.gate.IsHalted() {
		return
	}
	toolutil.StopExpiredTunnelSession(ctx, r.session, hasFwd, fwdH, hasMux, muxH)
	toolutil.RecordTunnelTTLExpiry(ctx, r.gate, r.bus, r.clock, func() uint64 { return r.diagSeq.Add(1) }, kind, tok, targetBinding, ttlSec, origTraceID)
}

func (r *Registry) expireGUIHandle(ctx context.Context, tok, kind, reqID string, targetBinding plan.TargetPolicyBinding, ttlSec uint64, origTraceID security.TraceID) {
	r.mu.Lock()
	meta, ok := r.guiMeta[tok]
	if !ok {
		r.mu.Unlock()
		return
	}
	meta.ttlStopper.Cancel()
	delete(r.guiMeta, tok)
	guiH, hasGUI := r.guiHandles[tok]
	delete(r.guiHandles, tok)
	r.guiIdem.MarkClosedLocked(reqID, tok)
	r.mu.Unlock()
	if !hasGUI || ctx.Err() != nil || r.gate.IsHalted() {
		return
	}
	if r.guiOps != nil && guiH.IsValid() {
		_ = r.guiOps.CloseGUISession(ctx, guiH)
	}
	toolutil.RecordGUITTLExpiry(ctx, r.gate, r.bus, r.clock, func() uint64 { return r.diagSeq.Add(1) }, kind, tok, targetBinding, ttlSec, origTraceID)
}

func (r *Registry) detachTTLTimersLocked() *conc.Nursery {
	for _, m := range r.tunnelMeta {
		m.ttlStopper.Cancel()
	}
	clear(r.tunnelMeta)
	for _, m := range r.guiMeta {
		m.ttlStopper.Cancel()
	}
	clear(r.guiMeta)
	r.tunnelIdem.MarkAllActiveClosedLocked()
	r.guiIdem.MarkAllActiveClosedLocked()
	n := r.ttlNursery
	r.ttlNursery = nil
	return n
}
