package mux

import (
	"cmp"
	"context"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/ports"
)

type activeConnCounter interface {
	ActiveConns() uint32
}

type forwardEntry struct {
	origKey string
	handle  ports.ForwardHandle
}

func (st *muxServerState) handleAliveCheck(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	if !st.upstream.IsAlive() {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, "upstream transport closed")
		return
	}
	resp := muxstream.AppendU32(muxstream.AppendU32(nil, reqID), st.owner.selfPID)
	_ = st.writeBoundedPacket(ctx, conn, muxstream.SAlive, resp)
}

func (st *muxServerState) handleTerminateControl(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	st.stoppedByControl.Store(true)
	st.closeAllForwards()
	_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SOK, reqID, "")
	// 先优雅半关闭并排空对端 EOF，再触发 cancelServe，避免 Windows afunix.sys 抢先 RST SOK 帧。
	muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
	st.cancelServe()
}

func (st *muxServerState) handleStopListeningControl(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	st.stoppedByControl.Store(true)
	_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SOK, reqID, "")
	muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
	// 仅关闭监听套接字停止接收新连接，保留现有在途会话平滑排空完成后退出。
	st.triggerStopListening()
}

func (st *muxServerState) handleOpenFwd(ctx context.Context, conn net.Conn, body []byte, isTUN bool) {
	reqID, spec, err := decodeFwdPayload(body, isTUN)
	if err != nil {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, err.Error())
		return
	}
	if st.forwarder == nil {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, "forwarder unavailable")
		return
	}
	origKey := forwardSpecKey(spec)
	if !isEphemeralTCPBind(spec) && st.hasLiveForward(origKey) {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, "forward already exists")
		return
	}
	handle, fErr := st.forwarder.StartForward(ctx, st.upstream, spec, ports.DefaultForwardBindOptions())
	if fErr != nil {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, fErr.Error())
		return
	}
	effKey := effectiveForwardKey(spec, handle.BoundAddr())
	if !st.storeForward(effKey, origKey, handle) {
		_ = handle.Close()
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, "forward already exists")
		return
	}
	st.writeOpenFwdSuccess(ctx, conn, reqID, spec, handle.BoundAddr())
}

func decodeFwdPayload(body []byte, isTUN bool) (uint32, ports.ForwardSpec, error) {
	if isTUN {
		return muxstream.DecodeTUNForwardWire(body)
	}
	return muxstream.DecodeForwardWire(body)
}

func (st *muxServerState) writeOpenFwdSuccess(ctx context.Context, conn net.Conn, reqID uint32, spec ports.ForwardSpec, boundAddr string) {
	if spec.Direction() == ports.ForwardRemote && spec.BindKind() == ports.ForwardEndpointTCP {
		if _, portStr, err := net.SplitHostPort(boundAddr); err == nil {
			if p, pErr := strconv.ParseUint(portStr, 10, 32); pErr == nil && p > 0 {
				body := muxstream.AppendU32(muxstream.AppendU32(nil, reqID), uint32(p))
				_ = st.writeBoundedPacket(ctx, conn, muxstream.SRemotePort, body)
				return
			}
		}
	}
	_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SOK, reqID, "")
}

func (st *muxServerState) handleCloseFwd(ctx context.Context, conn net.Conn, body []byte, isTUN bool) {
	reqID, spec, err := decodeFwdPayload(body, isTUN)
	if err != nil {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, err.Error())
		return
	}
	h := st.takeForward(forwardSpecKey(spec), isEphemeralTCPBind(spec))
	if h == nil {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, "forward not found")
		return
	}
	_ = h.Close()
	_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SOK, reqID, "")
}

func (st *muxServerState) handleProxyMode(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	if err := st.writeBoundedPacket(ctx, conn, muxstream.SProxy, muxstream.AppendU32(nil, reqID)); err != nil {
		return
	}
	if st.owner.proxyHandler != nil {
		_ = st.owner.proxyHandler(ctx, conn, st.upstream)
		if ctx.Err() == nil {
			muxstream.GracefulHalfClose(conn, muxstream.DefaultHalfCloseDrainTimeout)
		}
		return
	}
	// 默认代理模式保持双向连接存活直至客户端半关闭/断开或 ControlMaster 停机。
	_, _ = io.Copy(io.Discard, conn)
}

func (st *muxServerState) handleQueryConnInfo(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	if !st.upstream.IsAlive() {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, "upstream transport closed")
		return
	}
	info, err := st.buildConnInfoSnapshot()
	if err != nil {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, err.Error())
		return
	}
	replyBody, err := muxstream.EncodeConnInfoReply(reqID, info)
	if err != nil {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, err.Error())
		return
	}
	_ = st.writeBoundedPacket(ctx, conn, muxstream.XOpsSConnInfo, replyBody)
	st.owner.emitDiag(ctx, 2, "mux", st.upstream.Endpoint().String(), "served conninfo inspect query")
}

func (st *muxServerState) buildConnInfoSnapshot() (ports.MuxConnInfo, error) {
	now := st.owner.now()
	uptimeStd := max(now.Sub(st.startedAt), 0)
	var idleStd time.Duration
	if st.activeSessions.Load() <= 0 {
		idleStd = min(max(now.Sub(st.lastActivity()), 0), uptimeStd)
	}
	uptimeDur := algebraic.FromStdDuration(uptimeStd)
	idleDur := algebraic.FromStdDuration(idleStd)
	meta := st.owner.masterMeta
	hopCount := max(meta.HopCount, 1)
	persistRem := computePersistRemaining(meta, idleStd)
	return ports.NewMuxConnInfo(ports.MuxConnInfoSpec{
		MasterPID:        st.owner.selfPID,
		Endpoint:         st.upstream.Endpoint(),
		User:             meta.User,
		HopCount:         hopCount,
		HopDigest:        st.upstream.HopDigest(),
		Uptime:           uptimeDur,
		Idle:             idleDur,
		Persist:          meta.Persist,
		PersistRemaining: persistRem,
	})
}

func computePersistRemaining(meta MasterMeta, idleStd time.Duration) algebraic.Option[algebraic.Duration] {
	if meta.PersistRemainingFn != nil {
		return meta.PersistRemainingFn()
	}
	if limit, isTimeout := meta.Persist.Timeout(); isTimeout && limit.Std() > 0 {
		rem := min(max(limit.Std()-idleStd, 0), limit.Std())
		return algebraic.Some(algebraic.FromStdDuration(rem))
	}
	return algebraic.None[algebraic.Duration]()
}

func (st *muxServerState) handleQueryChannels(ctx context.Context, conn net.Conn, body []byte) {
	rd := muxstream.NewReader(body)
	reqID, err := rd.ReadUint32()
	if err != nil {
		return
	}
	if !st.upstream.IsAlive() {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, "upstream transport closed")
		return
	}
	snap, err := st.buildActiveChannelSnapshot(ctx)
	if err != nil {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, err.Error())
		return
	}
	replyBody, err := muxstream.EncodeChannelsReply(reqID, snap)
	if err != nil {
		_ = st.writeBoundedStatusReply(ctx, conn, muxstream.SFailure, reqID, err.Error())
		return
	}
	_ = st.writeBoundedPacket(ctx, conn, muxstream.XOpsSChannels, replyBody)
	st.owner.emitDiag(ctx, 2, "mux", st.upstream.Endpoint().String(), "served channels inspect query")
}

func (st *muxServerState) snapshotLiveForwards() []ports.ForwardHandle {
	st.fwdMu.Lock()
	defer st.fwdMu.Unlock()
	st.pruneDeadForwardsLocked()
	handles := make([]ports.ForwardHandle, 0, len(st.forwards))
	for _, e := range st.forwards {
		if e.handle != nil && e.handle.IsValid() {
			handles = append(handles, e.handle)
		}
	}
	return handles
}

func (st *muxServerState) buildActiveChannelSnapshot(ctx context.Context) (ports.ActiveChannelSnapshot, error) {
	handles := st.snapshotLiveForwards()
	sessions := uint32(max(st.activeSessions.Load(), 0))
	fwds := make([]ports.ActiveForwardSnapshot, 0, len(handles))
	idx := newMasterFwdDedupIndex(len(handles))
	for _, h := range handles {
		bound := h.BoundAddr()
		if bound == "" {
			bound = h.Spec().BindAddr()
		}
		var conns uint32
		if cnt, ok := h.(activeConnCounter); ok {
			conns = cnt.ActiveConns()
		}
		item, err := ports.NewActiveForwardSnapshotFromSpec(h.Spec(), bound, conns)
		if err != nil {
			return muxstream.ZeroVal[ports.ActiveChannelSnapshot](), err
		}
		idx.addMaster(item)
		fwds = append(fwds, item)
	}
	if upSnap, err := ports.QueryConnActiveChannels(ctx, st.upstream); err == nil && upSnap.IsValid() {
		sessions = max(sessions, upSnap.ActiveSessions())
		for _, uf := range upSnap.Forwards() {
			if !idx.consumeDuplicate(uf) {
				fwds = append(fwds, uf)
			}
		}
	}
	slices.SortFunc(fwds, func(a, b ports.ActiveForwardSnapshot) int {
		return cmp.Or(cmp.Compare(a.Direction(), b.Direction()), cmp.Compare(a.BindAddr(), b.BindAddr()), cmp.Compare(a.BoundAddr(), b.BoundAddr()))
	})
	return ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{
		ActiveSessions: sessions,
		Forwards:       fwds,
	})
}

// masterFwdDedupIndex 用于在 -O channels 聚合时消除 Master 自管 -R / -w 转发与上游 TransportConn 追踪条目的重复：
// 上游 ListenTCP/ListenStreamLocal 不知晓真实本地目标地址，OpenTUN 上游 BoundAddr 为逻辑名而非本机网卡名，
// 故按精确键、远端监听绑定键及 TUN 规格计数表一一消重，同时保留乘客经 XOpsCListen*/XOpsCOpenTUN 直开的独立转发。
type masterFwdDedupIndex struct {
	exact       map[string]struct{}
	remoteBound map[string]int
	remoteBind  map[string]int
	tunSpecs    map[string]int
}

func newMasterFwdDedupIndex(capHint int) *masterFwdDedupIndex {
	return &masterFwdDedupIndex{
		exact:       make(map[string]struct{}, capHint),
		remoteBound: make(map[string]int),
		remoteBind:  make(map[string]int),
		tunSpecs:    make(map[string]int),
	}
}

func (idx *masterFwdDedupIndex) addMaster(item ports.ActiveForwardSnapshot) {
	idx.exact[activeFwdDedupKey(item)] = struct{}{}
	switch item.Direction() {
	case ports.ForwardRemote.String():
		if item.BoundAddr() != "" {
			idx.remoteBound[remoteFwdAddrKey(item.BindKind(), item.BoundAddr())]++
		}
		if item.BindAddr() != "" && !strings.HasSuffix(item.BindAddr(), ":0") {
			idx.remoteBind[remoteFwdAddrKey(item.BindKind(), item.BindAddr())]++
		}
	case ports.ForwardTUN.String():
		idx.tunSpecs[tunFwdSpecKey(item)]++
	}
}

func (idx *masterFwdDedupIndex) consumeDuplicate(uf ports.ActiveForwardSnapshot) bool {
	k := activeFwdDedupKey(uf)
	if _, dup := idx.exact[k]; dup {
		return true
	}
	if uf.Direction() == ports.ForwardRemote.String() && idx.consumeMasterRemote(uf) {
		return true
	}
	if uf.Direction() == ports.ForwardTUN.String() {
		tk := tunFwdSpecKey(uf)
		if idx.tunSpecs[tk] > 0 {
			idx.tunSpecs[tk]--
			return true
		}
	}
	idx.exact[k] = struct{}{}
	return false
}

func (idx *masterFwdDedupIndex) consumeMasterRemote(uf ports.ActiveForwardSnapshot) bool {
	if idx.consumeCount(idx.remoteBound, uf.BoundAddr(), uf.BindKind()) {
		idx.decrementNonEphemeralBind(uf)
		return true
	}
	isSyntheticTarget := uf.TargetAddr() == "" || (uf.BindKind() == ports.ForwardEndpointUnix.String() && uf.TargetAddr() == uf.BindAddr())
	if !isSyntheticTarget || strings.HasSuffix(uf.BindAddr(), ":0") {
		return false
	}
	return idx.consumeCount(idx.remoteBind, uf.BindAddr(), uf.BindKind())
}

func (idx *masterFwdDedupIndex) decrementNonEphemeralBind(uf ports.ActiveForwardSnapshot) {
	if !strings.HasSuffix(uf.BindAddr(), ":0") {
		idx.consumeCount(idx.remoteBind, uf.BindAddr(), uf.BindKind())
	}
}

func (idx *masterFwdDedupIndex) consumeCount(m map[string]int, addr, bindKind string) bool {
	if addr == "" {
		return false
	}
	k := remoteFwdAddrKey(bindKind, addr)
	if m[k] <= 0 {
		return false
	}
	m[k]--
	return true
}

func activeFwdDedupKey(f ports.ActiveForwardSnapshot) string {
	return f.Direction() + "|" + f.BindKind() + "|" + f.BindAddr() + "|" + f.TargetKind() + "|" + f.TargetAddr() + "|" + f.BoundAddr()
}

func remoteFwdAddrKey(bindKind, addr string) string {
	return bindKind + "|" + addr
}

func tunFwdSpecKey(f ports.ActiveForwardSnapshot) string {
	return f.Direction() + "|" + f.BindAddr() + "|" + f.TargetAddr()
}

func (st *muxServerState) pruneDeadForwardsLocked() {
	for k, entry := range st.forwards {
		if entry.handle == nil || !entry.handle.IsValid() {
			delete(st.forwards, k)
		}
	}
}

func (st *muxServerState) hasLiveForward(key string) bool {
	st.fwdMu.Lock()
	defer st.fwdMu.Unlock()
	st.pruneDeadForwardsLocked()
	_, ok := st.forwards[key]
	return ok
}

func (st *muxServerState) storeForward(effKey, origKey string, h ports.ForwardHandle) bool {
	st.fwdMu.Lock()
	defer st.fwdMu.Unlock()
	if st.forwards == nil {
		return false
	}
	st.pruneDeadForwardsLocked()
	if _, exists := st.forwards[effKey]; exists {
		return false
	}
	st.forwards[effKey] = forwardEntry{origKey: origKey, handle: h}
	return true
}

func (st *muxServerState) takeForward(reqKey string, allowOrigMatch bool) ports.ForwardHandle {
	st.fwdMu.Lock()
	defer st.fwdMu.Unlock()
	st.pruneDeadForwardsLocked()
	if e, ok := st.forwards[reqKey]; ok {
		delete(st.forwards, reqKey)
		return e.handle
	}
	if allowOrigMatch {
		for k, e := range st.forwards {
			if e.origKey == reqKey {
				delete(st.forwards, k)
				return e.handle
			}
		}
	}
	return nil
}

func (st *muxServerState) closeAllForwards() {
	st.fwdMu.Lock()
	list := make([]ports.ForwardHandle, 0, len(st.forwards))
	for k, e := range st.forwards {
		list = append(list, e.handle)
		delete(st.forwards, k)
	}
	st.fwdMu.Unlock()
	for _, h := range list {
		if h != nil {
			_ = h.Close()
		}
	}
}

func forwardSpecKey(s ports.ForwardSpec) string {
	return s.Direction().String() + ":" + s.BindKind().String() + ":" + s.BindAddr() + "->" + s.TargetKind().String() + ":" + s.TargetAddr()
}

func isEphemeralTCPBind(s ports.ForwardSpec) bool {
	return s.Direction() != ports.ForwardTUN &&
		s.BindKind() == ports.ForwardEndpointTCP &&
		strings.HasSuffix(s.BindAddr(), ":0")
}

func effectiveForwardKey(s ports.ForwardSpec, boundAddr string) string {
	bindAddr := s.BindAddr()
	if isEphemeralTCPBind(s) && boundAddr != "" {
		bindAddr = boundAddr
	}
	return s.Direction().String() + ":" + s.BindKind().String() + ":" + bindAddr + "->" + s.TargetKind().String() + ":" + s.TargetAddr()
}
