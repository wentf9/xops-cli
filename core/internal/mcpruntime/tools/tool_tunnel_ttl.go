package tools

import (
	"context"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/conc"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools/internal/toolutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type tunnelIdemState uint8

const (
	tunnelIdemInFlight tunnelIdemState = iota
	tunnelIdemActive
	tunnelIdemClosed
)

type tunnelIdemRecord struct {
	state       tunnelIdemState
	specDigest  string
	handleToken string
	socketPath  string
	result      protocol.CallToolResult
	doneCh      chan struct{}
	seq         uint64
}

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
	ttlStopCh      chan struct{}
	ttlStopOnce    sync.Once
}

func (m *tunnelMetaRecord) cancelTTL() {
	if m == nil || m.ttlStopCh == nil {
		return
	}
	m.ttlStopOnce.Do(func() { close(m.ttlStopCh) })
}

type tunnelIdemLease struct {
	reg       *Registry
	requestID string
	rec       *tunnelIdemRecord
	settled   bool
}

func (l *tunnelIdemLease) abortIfPending() {
	if l == nil || l.settled {
		return
	}
	l.settled = true
	l.reg.mu.Lock()
	if cur, ok := l.reg.tunnelIdem[l.requestID]; ok && cur == l.rec {
		delete(l.reg.tunnelIdem, l.requestID)
	}
	close(l.rec.doneCh)
	l.reg.mu.Unlock()
}

func (l *tunnelIdemLease) commitLocked(handleToken, socketPath string, res protocol.CallToolResult) {
	if l == nil || l.settled {
		return
	}
	l.settled = true
	l.rec.state = tunnelIdemActive
	l.rec.handleToken = handleToken
	l.rec.socketPath = socketPath
	l.rec.result = res
	close(l.rec.doneCh)
}

func (r *Registry) acquireTunnelIdemSlot(
	ctx context.Context,
	reqID, specDigest string,
) (protocol.CallToolResult, bool, *tunnelIdemLease, error) {
	if reqID == "" {
		return protocol.CallToolResult{}, false, nil, nil
	}
	for {
		r.mu.Lock()
		rec, exists := r.tunnelIdem[reqID]
		if !exists {
			r.evictTunnelIdemIfFullLocked()
			r.idemSeq++
			rec = &tunnelIdemRecord{
				state:      tunnelIdemInFlight,
				specDigest: specDigest,
				doneCh:     make(chan struct{}),
				seq:        r.idemSeq,
			}
			r.tunnelIdem[reqID] = rec
			r.mu.Unlock()
			return protocol.CallToolResult{}, false, &tunnelIdemLease{reg: r, requestID: reqID, rec: rec}, nil
		}
		if rec.specDigest != specDigest {
			r.mu.Unlock()
			return protocol.CallToolResult{}, false, nil, domi18n.EF(
				protocol.ErrInvalidParams, domi18n.KeyMCPTunnelRequestIDDrift,
				domi18n.BoundStr("request_id", reqID),
			)
		}
		if rec.state == tunnelIdemActive {
			res := rec.result
			r.mu.Unlock()
			return res, true, nil, nil
		}
		if rec.state == tunnelIdemClosed {
			r.mu.Unlock()
			return protocol.CallToolResult{}, false, nil, domi18n.EF(
				ErrHandleNotFound, domi18n.KeyMCPTunnelRequestIDClosed,
				domi18n.BoundStr("request_id", reqID),
			)
		}
		waitCh := rec.doneCh
		r.mu.Unlock()
		select {
		case <-waitCh:
		case <-ctx.Done():
			return protocol.CallToolResult{}, false, nil, ctx.Err()
		}
	}
}

func (r *Registry) evictTunnelIdemIfFullLocked() {
	if len(r.tunnelIdem) < toolutil.MaxTunnelIdemEntries {
		return
	}
	var victimKey string
	var victimSeq uint64
	victimClosed := false
	for k, v := range r.tunnelIdem {
		if v.state == tunnelIdemInFlight {
			continue
		}
		isClosed := v.state == tunnelIdemClosed
		if victimKey == "" || (isClosed && !victimClosed) || (isClosed == victimClosed && v.seq < victimSeq) {
			victimKey = k
			victimSeq = v.seq
			victimClosed = isClosed
		}
	}
	if victimKey != "" {
		delete(r.tunnelIdem, victimKey)
	}
}

func (r *Registry) tunnelList() (protocol.CallToolResult, error) {
	r.mu.Lock()
	items := make([]toolutil.TunnelListItem, 0, len(r.tunnelMeta))
	for tok, m := range r.tunnelMeta {
		if !r.isTrackedTunnelActiveLocked(m.kind, tok) {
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
	return toolutil.EncodeTunnelListResult(items)
}

func (r *Registry) isTrackedTunnelActiveLocked(kind, tok string) bool {
	if kind == toolutil.TunnelKindForward {
		_, ok := r.tunnelHandles[tok]
		return ok
	}
	_, ok := r.muxHandles[tok]
	return ok
}

func (r *Registry) markTunnelHandleClosedLocked(tok string) {
	if meta, ok := r.tunnelMeta[tok]; ok {
		meta.cancelTTL()
		if meta.requestID != "" {
			if rec, okR := r.tunnelIdem[meta.requestID]; okR && rec.state == tunnelIdemActive && rec.handleToken == tok {
				rec.state = tunnelIdemClosed
			}
		}
		delete(r.tunnelMeta, tok)
	}
}

func (r *Registry) closedOrHaltedErrLocked() error {
	if r.gate.IsHalted() {
		return gate.ErrGateHalted
	}
	if r.closed {
		return ports.ErrClosed
	}
	return nil
}

func (r *Registry) registerForwardAndTTL(ctx context.Context, h plan.ManagedHandle[plan.KindTunnel], meta *tunnelMetaRecord, ttlSec uint64, res protocol.CallToolResult, lease *tunnelIdemLease) error {
	return registerTunnelHandleAndTTL(ctx, r, r.tunnelHandles, true, h, meta, ttlSec, "", res, lease)
}

func (r *Registry) registerMuxAndTTL(ctx context.Context, hasHandle bool, h plan.ManagedHandle[plan.KindMux], meta *tunnelMetaRecord, ttlSec uint64, sock string, res protocol.CallToolResult, lease *tunnelIdemLease) error {
	return registerTunnelHandleAndTTL(ctx, r, r.muxHandles, hasHandle, h, meta, ttlSec, sock, res, lease)
}

func registerTunnelHandleAndTTL[K plan.HandleKind](
	ctx context.Context, r *Registry, handles map[string]plan.ManagedHandle[K], hasHandle bool,
	h plan.ManagedHandle[K], meta *tunnelMetaRecord, ttlSec uint64, sock string, res protocol.CallToolResult, lease *tunnelIdemLease,
) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.closedOrHaltedErrLocked(); err != nil {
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
		if err := r.scheduleTunnelTTLLocked(meta, ttlSec); err != nil {
			delete(handles, tok)
			delete(r.tunnelMeta, tok)
			return err
		}
	}
	lease.commitLocked(tok, sock, res)
	return nil
}

func (r *Registry) scheduleTunnelTTLLocked(meta *tunnelMetaRecord, ttlSec uint64) error {
	if ttlSec == 0 || r.clock == nil || meta == nil {
		return nil
	}
	if err := r.closedOrHaltedErrLocked(); err != nil {
		return err
	}
	if r.ttlNursery == nil {
		n, err := conc.NewNursery(context.Background())
		if err != nil {
			return err
		}
		r.ttlNursery = n
	}
	stopCh := make(chan struct{})
	meta.ttlStopCh = stopCh
	kind, tok, reqID, targetBinding, tid := meta.kind, meta.handleToken, meta.requestID, meta.targetBinding, meta.traceID
	// 同步注册定时器，确保返回前已在真实时钟或 SimClock 上完成挂表，消除调度竞态。
	timer := r.clock.NewTimer(time.Duration(ttlSec) * time.Second)
	if err := r.ttlNursery.Go(func(nCtx context.Context) error {
		defer timer.Stop()
		select {
		case <-nCtx.Done():
			return nil
		case <-stopCh:
			return nil
		case <-timer.C():
			r.expireTunnelHandle(nCtx, kind, tok, reqID, targetBinding, ttlSec, tid)
			return nil
		}
	}); err != nil {
		timer.Stop()
		return err
	}
	return nil
}

func (r *Registry) expireTunnelHandle(
	ctx context.Context,
	kind, tok, reqID string,
	targetBinding plan.TargetPolicyBinding,
	ttlSec uint64,
	origTraceID security.TraceID,
) {
	var (
		fwdH   plan.ManagedHandle[plan.KindTunnel]
		muxH   plan.ManagedHandle[plan.KindMux]
		hasFwd bool
		hasMux bool
	)
	r.mu.Lock()
	if tok != "" {
		meta, ok := r.tunnelMeta[tok]
		if !ok {
			r.mu.Unlock()
			return
		}
		meta.cancelTTL()
		delete(r.tunnelMeta, tok)
		if kind == toolutil.TunnelKindForward {
			fwdH, hasFwd = r.tunnelHandles[tok]
			delete(r.tunnelHandles, tok)
		} else {
			muxH, hasMux = r.muxHandles[tok]
			delete(r.muxHandles, tok)
		}
	}
	if reqID != "" {
		if rec, ok := r.tunnelIdem[reqID]; ok && rec.state == tunnelIdemActive && rec.handleToken == tok {
			rec.state = tunnelIdemClosed
		}
	}
	r.mu.Unlock()
	if (!hasFwd && !hasMux) || ctx.Err() != nil || r.gate.IsHalted() {
		return
	}
	toolutil.StopExpiredTunnelSession(ctx, r.session, hasFwd, fwdH, hasMux, muxH)
	toolutil.RecordTunnelTTLExpiry(ctx, r.gate, r.bus, r.clock, func() uint64 { return r.diagSeq.Add(1) }, kind, tok, targetBinding, ttlSec, origTraceID)
}

// detachTunnelTimersLocked 取消全部活跃隧道 TTL 定时器并将活跃幂等记录标记为终态关闭，
// 返回待在解锁后确定性等待回收的 Nursery（防死锁与零 goroutine 泄漏）。
func (r *Registry) detachTunnelTimersLocked() *conc.Nursery {
	for _, m := range r.tunnelMeta {
		m.cancelTTL()
	}
	clear(r.tunnelMeta)
	for _, rec := range r.tunnelIdem {
		if rec.state == tunnelIdemActive {
			rec.state = tunnelIdemClosed
		}
	}
	n := r.ttlNursery
	r.ttlNursery = nil
	return n
}
