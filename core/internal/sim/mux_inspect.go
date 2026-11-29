package sim

import (
	"cmp"
	"context"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/ports"
)

type simMuxMeta struct {
	connInfo algebraic.Option[ports.MuxConnInfo]
	channels algebraic.Option[ports.ActiveChannelSnapshot]
}

// SetActiveForwards 配置连接级活跃转发快照列表（供 ~# 与 ActiveChannelSnapshotProvider 仿真测试使用）。
func (c *SimTransportConn) SetActiveForwards(fwds ...ports.ActiveForwardSnapshot) {
	if c == nil || !c.initialized {
		return
	}
	valid := slices.DeleteFunc(slices.Clone(fwds), ports.ActiveForwardSnapshot.IsZero)
	c.forwardsMu.Lock()
	c.activeForwards = valid
	c.forwardsMu.Unlock()
}

// ActiveChannels 实现 ports.ActiveChannelSnapshotProvider，返回当前连接活跃会话数与活跃转发快照。
func (c *SimTransportConn) ActiveChannels(ctx context.Context) (out ports.ActiveChannelSnapshot, err error) {
	if err = c.checkAliveOp(ctx, "conn.channels"); err != nil {
		return out, err
	}
	c.forwardsMu.Lock()
	fwds := slices.Clone(c.activeForwards)
	c.forwardsMu.Unlock()
	active := max(c.activeSessions.Load(), 0)
	return ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{
		ActiveSessions: uint32(active),
		Forwards:       fwds,
	})
}

// SetMasterConnInfo 为指定 ControlMaster 套接字路径预置 QueryConnInfo 返回快照。
func (m *SimMuxSocket) SetMasterConnInfo(sockPath pathalg.LocalSourcePath, info ports.MuxConnInfo) {
	if !sockPath.IsValid() || !info.IsValid() {
		return
	}
	m.withLock(func() {
		meta := m.ensureMetaLocked(sockPath.String())
		meta.connInfo = algebraic.Some(info)
	})
}

// SetMasterChannels 为指定 ControlMaster 套接字路径预置 QueryChannels 返回快照。
func (m *SimMuxSocket) SetMasterChannels(sockPath pathalg.LocalSourcePath, snap ports.ActiveChannelSnapshot) {
	if !sockPath.IsValid() || !snap.IsValid() {
		return
	}
	m.withLock(func() {
		meta := m.ensureMetaLocked(sockPath.String())
		meta.channels = algebraic.Some(snap)
	})
}

func (m *SimMuxSocket) ensureMetaLocked(key string) *simMuxMeta {
	if m.meta == nil {
		m.meta = make(map[string]*simMuxMeta)
	}
	if m.meta[key] == nil {
		m.meta[key] = &simMuxMeta{}
	}
	return m.meta[key]
}

// QueryConnInfo 实现 ports.MuxInspectPort，优先返回预置快照，否则由已附着上游连接派生只读元信息。
func (m *SimMuxSocket) QueryConnInfo(ctx context.Context, sockPath pathalg.LocalSourcePath) (out ports.MuxConnInfo, err error) {
	if err = m.check(ctx, "mux.conninfo", sockPath.IsValid()); err != nil {
		return out, err
	}
	var pid uint32
	var up ports.TransportConn
	var serveOpts ports.MuxServeOptions
	var custom algebraic.Option[ports.MuxConnInfo]
	var exists bool
	m.withLock(func() {
		key := sockPath.String()
		if e := m.reg.Masters[key]; e != nil && e.PID > 0 {
			exists, pid, up, serveOpts = true, e.PID, e.Upstream, e.ServeOpts
			if meta := m.meta[key]; meta != nil {
				custom = meta.connInfo
			}
		}
	})
	if !exists {
		return out, ports.ErrMuxUnavailable
	}
	if info, ok := custom.Get(); ok {
		return info, nil
	}
	if up == nil {
		return out, ports.ErrUnsupported
	}
	ep := up.Endpoint()
	hopCount := uint32(1)
	var user algebraic.Option[option.Username]
	persist := option.UnsetControlPersist()
	if serveOpts.IsValid() {
		if serveOpts.Endpoint().IsValid() {
			ep = serveOpts.Endpoint()
		}
		hopCount = max(serveOpts.HopCount(), 1)
		user = serveOpts.User()
		persist = serveOpts.Persist()
	}
	return ports.NewMuxConnInfo(ports.MuxConnInfoSpec{
		MasterPID: pid,
		Endpoint:  ep,
		User:      user,
		HopCount:  hopCount,
		HopDigest: up.HopDigest(),
		Uptime:    algebraic.ZeroDuration(),
		Idle:      algebraic.ZeroDuration(),
		Persist:   persist,
	})
}

// QueryChannels 实现 ports.MuxInspectPort，优先返回预置快照，否则聚合活跃主进程上的实时转发与上游会话数。
func (m *SimMuxSocket) QueryChannels(ctx context.Context, sockPath pathalg.LocalSourcePath) (out ports.ActiveChannelSnapshot, err error) {
	if err = m.check(ctx, "mux.channels", sockPath.IsValid()); err != nil {
		return out, err
	}
	var up ports.TransportConn
	var custom algebraic.Option[ports.ActiveChannelSnapshot]
	var handles []ports.ForwardHandle
	var exists bool
	m.withLock(func() {
		exists, up, custom, handles = m.snapshotMasterChannelsLocked(sockPath.String())
	})
	if !exists {
		return out, ports.ErrMuxUnavailable
	}
	if snap, ok := custom.Get(); ok {
		return snap, nil
	}
	return buildLiveMuxChannels(ctx, up, handles)
}

func (m *SimMuxSocket) snapshotMasterChannelsLocked(key string) (
	exists bool,
	up ports.TransportConn,
	custom algebraic.Option[ports.ActiveChannelSnapshot],
	handles []ports.ForwardHandle,
) {
	e := m.reg.Masters[key]
	if e == nil || e.PID == 0 {
		return false, nil, custom, nil
	}
	if meta := m.meta[key]; meta != nil {
		custom = meta.channels
	}
	for _, h := range e.Forwards {
		if h != nil && h.IsValid() {
			handles = append(handles, h)
		}
	}
	return true, e.Upstream, custom, handles
}

func buildLiveMuxChannels(ctx context.Context, up ports.TransportConn, handles []ports.ForwardHandle) (out ports.ActiveChannelSnapshot, err error) {
	var sessions uint32
	if up != nil {
		if upSnap, uErr := ports.QueryConnActiveChannels(ctx, up); uErr == nil && upSnap.IsValid() {
			sessions = upSnap.ActiveSessions()
		}
	}
	fwds := make([]ports.ActiveForwardSnapshot, 0, len(handles))
	for _, h := range handles {
		item, fErr := ports.NewActiveForwardSnapshotFromSpec(h.Spec(), h.BoundAddr(), 0)
		if fErr != nil {
			return out, fErr
		}
		fwds = append(fwds, item)
	}
	slices.SortFunc(fwds, func(a, b ports.ActiveForwardSnapshot) int {
		return cmp.Or(cmp.Compare(a.Direction(), b.Direction()), cmp.Compare(a.BindAddr(), b.BindAddr()), cmp.Compare(a.BoundAddr(), b.BoundAddr()))
	})
	return ports.NewActiveChannelSnapshot(ports.ActiveChannelSnapshotSpec{
		ActiveSessions: sessions,
		Forwards:       fwds,
	})
}
