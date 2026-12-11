package ports

import (
	"context"
	"net"
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
)

//xops:opaque
//xops:failclosed
type MuxControlAction uint8

const (
	MuxActionInvalid MuxControlAction = iota
	MuxActionCheck
	MuxActionForward
	MuxActionCancel
	MuxActionExit
	MuxActionStop
	MuxActionProxy
	MuxActionConnInfo
	MuxActionChannels
)

//xops:opaque
//xops:failclosed
type MuxControlRequest struct {
	action     MuxControlAction
	socketPath pathalg.LocalSourcePath
	forward    algebraic.Option[ForwardSpec]
	valid      bool
}

func NewMuxControlRequest(action MuxControlAction, socketPath pathalg.LocalSourcePath, forward algebraic.Option[ForwardSpec]) (MuxControlRequest, error) {
	fwd, hasFwd := forward.Get()
	err := validateMuxControlReq(action.IsValid(), action == MuxActionForward || action == MuxActionCancel, socketPath.IsValid(), hasFwd, fwd.IsValid())
	if err != nil {
		return MuxControlRequest{}, err
	}
	return MuxControlRequest{action: action, socketPath: socketPath, forward: forward, valid: true}, nil
}
func (r MuxControlRequest) IsValid() bool {
	return r.valid && r.action.IsValid() && r.socketPath.IsValid()
}
func (r MuxControlRequest) IsZero() bool                           { return !r.IsValid() }
func (r MuxControlRequest) Action() MuxControlAction               { return algebraic.OrZero(r.IsValid(), r.action) }
func (r MuxControlRequest) SocketPath() pathalg.LocalSourcePath    { return r.socketPath }
func (r MuxControlRequest) Forward() algebraic.Option[ForwardSpec] { return r.forward }

//xops:opaque
//xops:failclosed
type MuxControlResponse struct {
	alive, valid bool
	masterPID    uint32
	detail       string
}

func NewMuxControlResponse(alive bool, masterPID uint32, detail string) (MuxControlResponse, error) {
	if !alive && masterPID != 0 {
		return MuxControlResponse{}, fieldErr(ErrInvalidArgument, "master_pid")
	}
	clean, err := sanitizeBoundedText(detail, maxPortDetailBytes, true, ErrInvalidArgument)
	if err != nil {
		return MuxControlResponse{}, err
	}
	return MuxControlResponse{alive: alive, masterPID: masterPID, detail: clean, valid: true}, nil
}
func (r MuxControlResponse) IsValid() bool     { return r.valid }
func (r MuxControlResponse) IsZero() bool      { return !r.IsValid() }
func (r MuxControlResponse) Alive() bool       { return r.IsValid() && r.alive }
func (r MuxControlResponse) MasterPID() uint32 { return algebraic.OrZero(r.IsValid(), r.masterPID) }
func (r MuxControlResponse) Detail() string    { return r.detail }
func (r MuxControlResponse) Equal(o MuxControlResponse) bool {
	return r.IsValid() && o.IsValid() && r.alive == o.alive && r.masterPID == o.masterPID && r.detail == o.detail
}

type MuxConnInfoSpec struct {
	MasterPID        uint32                               `json:"master_pid"`
	Endpoint         netaddr.Endpoint                     `json:"endpoint"`
	User             algebraic.Option[option.Username]    `json:"user,omitzero"`
	HopCount         uint32                               `json:"hop_count"`
	HopDigest        plan.HopDigest                       `json:"hop_digest"`
	Uptime           algebraic.Duration                   `json:"uptime"`
	Idle             algebraic.Duration                   `json:"idle"`
	Persist          option.ControlPersistSpec            `json:"persist,omitzero"`
	PersistRemaining algebraic.Option[algebraic.Duration] `json:"persist_remaining,omitzero"`
}

//xops:opaque
//xops:failclosed
type MuxConnInfo struct {
	s     MuxConnInfoSpec
	valid bool
}

func NewMuxConnInfo(spec MuxConnInfoSpec) (MuxConnInfo, error) {
	if err := validateMuxConnInfoFields(
		spec.MasterPID, spec.Endpoint, spec.User, spec.HopCount, spec.HopDigest,
		spec.Uptime, spec.Idle, spec.Persist, spec.PersistRemaining,
	); err != nil {
		return MuxConnInfo{}, err
	}
	return MuxConnInfo{s: spec, valid: true}, nil
}

func (m MuxConnInfo) IsValid() bool {
	u, hasU := m.s.User.Get()
	return m.valid && m.s.MasterPID > 0 && m.s.Endpoint.IsValid() &&
		m.s.HopCount > 0 && m.s.HopCount <= maxMuxHopCount &&
		m.s.HopDigest.IsValid() && (!hasU || u.IsValid()) &&
		!m.s.Uptime.IsNegative() && !m.s.Idle.IsNegative() &&
		m.s.Idle.Std() <= m.s.Uptime.Std() &&
		isValidMuxPersist(m.s.Persist, m.s.PersistRemaining)
}
func (m MuxConnInfo) IsZero() bool      { return !m.IsValid() }
func (m MuxConnInfo) MasterPID() uint32 { return algebraic.OrZero(m.IsValid(), m.s.MasterPID) }
func (m MuxConnInfo) Endpoint() netaddr.Endpoint {
	return algebraic.OrZero(m.IsValid(), m.s.Endpoint)
}
func (m MuxConnInfo) User() algebraic.Option[option.Username] {
	return algebraic.OrZero(m.IsValid(), m.s.User)
}
func (m MuxConnInfo) HopCount() uint32          { return algebraic.OrZero(m.IsValid(), m.s.HopCount) }
func (m MuxConnInfo) HopDigest() plan.HopDigest { return algebraic.OrZero(m.IsValid(), m.s.HopDigest) }
func (m MuxConnInfo) Uptime() algebraic.Duration {
	return algebraic.OrZero(m.IsValid(), m.s.Uptime)
}
func (m MuxConnInfo) Idle() algebraic.Duration {
	return algebraic.OrZero(m.IsValid(), m.s.Idle)
}
func (m MuxConnInfo) Persist() option.ControlPersistSpec {
	return algebraic.OrZero(m.IsValid(), m.s.Persist)
}
func (m MuxConnInfo) PersistRemaining() algebraic.Option[algebraic.Duration] {
	return algebraic.OrZero(m.IsValid(), m.s.PersistRemaining)
}
func (m MuxConnInfo) Equal(o MuxConnInfo) bool {
	return m.IsValid() && o.IsValid() &&
		m.s.MasterPID == o.s.MasterPID &&
		m.s.Endpoint.Equal(o.s.Endpoint) &&
		optEqualFunc(m.s.User, o.s.User, option.Username.Equal) &&
		m.s.HopCount == o.s.HopCount &&
		m.s.HopDigest.Equal(o.s.HopDigest) &&
		m.s.Uptime.Equal(o.s.Uptime) &&
		m.s.Idle.Equal(o.s.Idle) &&
		m.s.Persist.Equal(o.s.Persist) &&
		optEqualFunc(m.s.PersistRemaining, o.s.PersistRemaining, algebraic.Duration.Equal)
}
func (m MuxConnInfo) MarshalJSONTo(e jEnc) error {
	persistOpt := algebraic.None[option.ControlPersistSpec]()
	if !m.s.Persist.IsUnset() {
		persistOpt = algebraic.Some(m.s.Persist)
	}
	return enc(e, m.IsValid(), muxConnInfoWire{
		MasterPID: m.s.MasterPID, Endpoint: m.s.Endpoint, User: m.s.User,
		HopCount: m.s.HopCount, HopDigest: m.s.HopDigest,
		Uptime: someOpt(m.s.Uptime), Idle: someOpt(m.s.Idle),
		Persist: persistOpt, PersistRemaining: m.s.PersistRemaining,
	})
}
func (m *MuxConnInfo) UnmarshalJSONFrom(c jDec) error {
	return decReq(m, c, ErrInvalidArgument, "uptime/idle",
		func(w muxConnInfoWire) bool { return w.Uptime.IsSome() && w.Idle.IsSome() },
		func(w muxConnInfoWire) (MuxConnInfo, error) {
			return NewMuxConnInfo(MuxConnInfoSpec{
				MasterPID: w.MasterPID, Endpoint: w.Endpoint, User: w.User,
				HopCount: w.HopCount, HopDigest: w.HopDigest,
				Uptime: unwrapOpt(w.Uptime), Idle: unwrapOpt(w.Idle),
				Persist: w.Persist.OrElse(option.UnsetControlPersist()), PersistRemaining: w.PersistRemaining,
			})
		},
	)
}

type ActiveForwardSnapshotSpec struct {
	Direction   string `json:"direction"`
	BindKind    string `json:"bind_kind,omitzero"`
	BindAddr    string `json:"bind_addr"`
	TargetKind  string `json:"target_kind,omitzero"`
	TargetAddr  string `json:"target_addr,omitzero"`
	BoundAddr   string `json:"bound_addr"`
	ActiveConns uint32 `json:"active_conns,omitzero"`
}

//xops:opaque
//xops:failclosed
type ActiveForwardSnapshot struct {
	s     ActiveForwardSnapshotSpec
	valid bool
}

func NewActiveForwardSnapshot(spec ActiveForwardSnapshotSpec) (ActiveForwardSnapshot, error) {
	bindAddr, targetAddr, boundAddr, err := validateActiveForwardFields(
		spec.Direction, spec.BindKind, spec.BindAddr, spec.TargetKind, spec.TargetAddr, spec.BoundAddr,
	)
	if err != nil {
		return ActiveForwardSnapshot{}, err
	}
	spec.BindAddr, spec.TargetAddr, spec.BoundAddr = bindAddr, targetAddr, boundAddr
	return ActiveForwardSnapshot{s: spec, valid: true}, nil
}

func (f ActiveForwardSnapshot) IsValid() bool {
	return isValidActiveForwardFields(f.valid, f.s.Direction, f.s.BindKind, f.s.BindAddr, f.s.TargetKind, f.s.TargetAddr, f.s.BoundAddr)
}
func (f ActiveForwardSnapshot) IsZero() bool { return !f.IsValid() }
func (f ActiveForwardSnapshot) Direction() string {
	return algebraic.OrZero(f.IsValid(), f.s.Direction)
}
func (f ActiveForwardSnapshot) BindKind() string { return algebraic.OrZero(f.IsValid(), f.s.BindKind) }
func (f ActiveForwardSnapshot) BindAddr() string { return algebraic.OrZero(f.IsValid(), f.s.BindAddr) }
func (f ActiveForwardSnapshot) TargetKind() string {
	return algebraic.OrZero(f.IsValid(), f.s.TargetKind)
}
func (f ActiveForwardSnapshot) TargetAddr() string {
	return algebraic.OrZero(f.IsValid(), f.s.TargetAddr)
}
func (f ActiveForwardSnapshot) BoundAddr() string {
	return algebraic.OrZero(f.IsValid(), f.s.BoundAddr)
}
func (f ActiveForwardSnapshot) ActiveConns() uint32 {
	return algebraic.OrZero(f.IsValid(), f.s.ActiveConns)
}

func (f ActiveForwardSnapshot) IsReverseDynamic() bool {
	return f.IsValid() && f.s.Direction == forwardDirectionName(ForwardRemote) &&
		f.s.TargetKind == "" && f.s.TargetAddr == ""
}
func (f ActiveForwardSnapshot) Equal(o ActiveForwardSnapshot) bool {
	return f.IsValid() && o.IsValid() && f.s == o.s
}
func (f ActiveForwardSnapshot) MarshalJSONTo(e jEnc) error { return enc(e, f.IsValid(), f.s) }
func (f *ActiveForwardSnapshot) UnmarshalJSONFrom(c jDec) error {
	return dec(f, c, NewActiveForwardSnapshot)
}

type ActiveChannelSnapshotSpec struct {
	ActiveSessions uint32                  `json:"active_sessions"`
	Forwards       []ActiveForwardSnapshot `json:"forwards,omitzero"`
}

//xops:opaque
//xops:failclosed
type ActiveChannelSnapshot struct {
	activeSessions uint32
	forwards       []ActiveForwardSnapshot
	valid          bool
}

func NewActiveChannelSnapshot(spec ActiveChannelSnapshotSpec) (ActiveChannelSnapshot, error) {
	if len(spec.Forwards) > maxActiveForwards {
		return ActiveChannelSnapshot{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonCountLimit,
			domi18n.Str("kind", "forwards"), domi18n.Int("count", len(spec.Forwards)), domi18n.Int("limit", maxActiveForwards))
	}
	for i, fwd := range spec.Forwards {
		if !fwd.IsValid() {
			return ActiveChannelSnapshot{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonIndexInvalid,
				domi18n.Str("field", "forwards"), domi18n.Int("index", i))
		}
	}
	return ActiveChannelSnapshot{
		activeSessions: spec.ActiveSessions,
		forwards:       cloneSliceNilIfEmpty(spec.Forwards),
		valid:          true,
	}, nil
}

func (s ActiveChannelSnapshot) IsValid() bool {
	return s.valid && len(s.forwards) <= maxActiveForwards &&
		!slices.ContainsFunc(s.forwards, ActiveForwardSnapshot.IsZero)
}
func (s ActiveChannelSnapshot) IsZero() bool { return !s.IsValid() }
func (s ActiveChannelSnapshot) ActiveSessions() uint32 {
	return algebraic.OrZero(s.IsValid(), s.activeSessions)
}
func (s ActiveChannelSnapshot) Forwards() []ActiveForwardSnapshot {
	if s.IsValid() {
		return slices.Clone(s.forwards)
	}
	return nil
}

func (s ActiveChannelSnapshot) ActiveForwardConns() uint64 {
	if !s.IsValid() {
		return 0
	}
	var total uint64
	for _, f := range s.forwards {
		total += uint64(f.ActiveConns())
	}
	return total
}
func (s ActiveChannelSnapshot) Equal(o ActiveChannelSnapshot) bool {
	return s.IsValid() && o.IsValid() && s.activeSessions == o.activeSessions &&
		slices.EqualFunc(s.forwards, o.forwards, ActiveForwardSnapshot.Equal)
}
func (s ActiveChannelSnapshot) MarshalJSONTo(e jEnc) error {
	return enc(e, s.IsValid(), activeChannelWire{
		ActiveSessions: someOpt(s.activeSessions),
		Forwards:       s.forwards,
	})
}
func (s *ActiveChannelSnapshot) UnmarshalJSONFrom(c jDec) error {
	return decReq(s, c, ErrInvalidArgument, "active_sessions",
		func(w activeChannelWire) bool { return w.ActiveSessions.IsSome() },
		func(w activeChannelWire) (ActiveChannelSnapshot, error) {
			return NewActiveChannelSnapshot(ActiveChannelSnapshotSpec{
				ActiveSessions: unwrapOpt(w.ActiveSessions),
				Forwards:       w.Forwards,
			})
		},
	)
}

type MuxSocketPort interface {
	Probe(ctx context.Context, socketPath pathalg.LocalSourcePath) (MuxControlResponse, error)
	Control(ctx context.Context, req MuxControlRequest) (MuxControlResponse, error)
	DialMux(ctx context.Context, socketPath pathalg.LocalSourcePath, hopDigest plan.HopDigest, endpoint netaddr.Endpoint) (TransportConn, error)
	OpenProxy(ctx context.Context, socketPath pathalg.LocalSourcePath) (net.Conn, error)
	Serve(ctx context.Context, ln net.Listener, upstream TransportConn, forwarder ForwarderPort) error
	//xops:syncclosure
	//xops:borrowed
	WithListener(ctx context.Context, socketPath pathalg.LocalSourcePath, fn func(ln net.Listener) error) error
}

type MuxServeOptionsPort interface {
	ServeWithOptions(ctx context.Context, ln net.Listener, upstream TransportConn, forwarder ForwarderPort, opts MuxServeOptions) error
}

func ServeMuxWithOptions(
	ctx context.Context,
	mux MuxSocketPort,
	//xops:borrowed
	ln net.Listener,
	upstream TransportConn,
	forwarder ForwarderPort,
	opts MuxServeOptions,
) error {
	if ctx == nil {
		return ErrNilContext
	}
	if mux == nil {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "mux_socket"))
	}
	if !opts.IsValid() {
		return fieldErr(ErrInvalidArgument, "mux_serve_options")
	}
	if optPort, ok := mux.(MuxServeOptionsPort); ok {
		return optPort.ServeWithOptions(ctx, ln, upstream, forwarder, opts)
	}
	if opts.DisallowNativeMux() || opts.ForwardBindOptions().IsSome() {
		return ErrUnsupported
	}
	return mux.Serve(ctx, ln, upstream, forwarder)
}

// ControlMaster 只读查询扩展；不支持扩展协议的旧版或原生 OpenSSH 主控须返回 ErrUnsupported。
type MuxInspectPort interface {
	QueryConnInfo(ctx context.Context, socketPath pathalg.LocalSourcePath) (MuxConnInfo, error)
	QueryChannels(ctx context.Context, socketPath pathalg.LocalSourcePath) (ActiveChannelSnapshot, error)
}

type ActiveChannelSnapshotProvider interface {
	ActiveChannels(ctx context.Context) (ActiveChannelSnapshot, error)
}

func NewActiveForwardSnapshotFromSpec(spec ForwardSpec, boundAddr string, activeConns uint32) (ActiveForwardSnapshot, error) {
	if !spec.IsValid() {
		return algebraic.Zero[ActiveForwardSnapshot](), fieldErr(ErrInvalidArgument, "forward_spec")
	}
	bindKind := ""
	if spec.BindKind().IsValid() {
		bindKind = spec.BindKind().String()
	}
	targetKind := ""
	if spec.TargetKind().IsValid() {
		targetKind = spec.TargetKind().String()
	}
	return NewActiveForwardSnapshot(ActiveForwardSnapshotSpec{
		Direction:   spec.Direction().String(),
		BindKind:    bindKind,
		BindAddr:    spec.BindAddr(),
		TargetKind:  targetKind,
		TargetAddr:  spec.TargetAddr(),
		BoundAddr:   boundAddr,
		ActiveConns: activeConns,
	})
}

func QueryMuxConnInfo(ctx context.Context, mux MuxSocketPort, socketPath pathalg.LocalSourcePath) (MuxConnInfo, error) {
	if ctx == nil {
		return algebraic.Zero[MuxConnInfo](), ErrNilContext
	}
	if mux == nil {
		return algebraic.Zero[MuxConnInfo](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "mux_socket"))
	}
	if insp, ok := mux.(MuxInspectPort); ok {
		return insp.QueryConnInfo(ctx, socketPath)
	}
	return algebraic.Zero[MuxConnInfo](), ErrUnsupported
}

func QueryMuxChannels(ctx context.Context, mux MuxSocketPort, socketPath pathalg.LocalSourcePath) (ActiveChannelSnapshot, error) {
	if ctx == nil {
		return algebraic.Zero[ActiveChannelSnapshot](), ErrNilContext
	}
	if mux == nil {
		return algebraic.Zero[ActiveChannelSnapshot](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "mux_socket"))
	}
	if insp, ok := mux.(MuxInspectPort); ok {
		return insp.QueryChannels(ctx, socketPath)
	}
	return algebraic.Zero[ActiveChannelSnapshot](), ErrUnsupported
}

func QueryConnActiveChannels(ctx context.Context, conn TransportConn) (ActiveChannelSnapshot, error) {
	if ctx == nil {
		return algebraic.Zero[ActiveChannelSnapshot](), ErrNilContext
	}
	if conn == nil {
		return algebraic.Zero[ActiveChannelSnapshot](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "transport_conn"))
	}
	if prov, ok := conn.(ActiveChannelSnapshotProvider); ok {
		return prov.ActiveChannels(ctx)
	}
	return algebraic.Zero[ActiveChannelSnapshot](), ErrUnsupported
}
