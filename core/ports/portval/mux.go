package portval

import (
	"slices"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// MuxConnInfoSpec 是构造不可变 MuxConnInfo 的显式入参规格（ADR-019 D2；全时长字段均使用 algebraic.Duration）。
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

// MuxConnInfo 表示 ControlMaster 主连接的不可变只读元信息快照（支撑 -O conninfo 与 xops mux info）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type MuxConnInfo struct {
	s     MuxConnInfoSpec
	valid bool
}

// NewMuxConnInfo 校验主进程 PID、目标端点、可选用户、跳数、Merkle 摘要、运行时长与 ControlPersist 策略并构造快照。
func NewMuxConnInfo(spec MuxConnInfoSpec) (MuxConnInfo, error) {
	if err := pc.ValidateMuxConnInfoFields(
		spec.MasterPID, spec.Endpoint, spec.User, spec.HopCount, spec.HopDigest,
		spec.Uptime, spec.Idle, spec.Persist, spec.PersistRemaining, ErrInvalidArgument,
	); err != nil {
		return MuxConnInfo{}, err
	}
	return MuxConnInfo{s: spec, valid: true}, nil
}

func (m MuxConnInfo) IsValid() bool {
	u, hasU := m.s.User.Get()
	return m.valid && m.s.MasterPID > 0 && m.s.Endpoint.IsValid() &&
		m.s.HopCount > 0 && m.s.HopCount <= pc.MaxMuxHopCount &&
		m.s.HopDigest.IsValid() && (!hasU || u.IsValid()) &&
		!m.s.Uptime.IsNegative() && !m.s.Idle.IsNegative() &&
		m.s.Idle.Std() <= m.s.Uptime.Std() &&
		pc.IsValidMuxPersist(m.s.Persist, m.s.PersistRemaining)
}
func (m MuxConnInfo) IsZero() bool      { return !m.IsValid() }
func (m MuxConnInfo) MasterPID() uint32 { return pc.OrZero(m.IsValid(), m.s.MasterPID) }
func (m MuxConnInfo) Endpoint() netaddr.Endpoint {
	return pc.OrZero(m.IsValid(), m.s.Endpoint)
}
func (m MuxConnInfo) User() algebraic.Option[option.Username] {
	return pc.OrZero(m.IsValid(), m.s.User)
}
func (m MuxConnInfo) HopCount() uint32          { return pc.OrZero(m.IsValid(), m.s.HopCount) }
func (m MuxConnInfo) HopDigest() plan.HopDigest { return pc.OrZero(m.IsValid(), m.s.HopDigest) }
func (m MuxConnInfo) Uptime() algebraic.Duration {
	return pc.OrZero(m.IsValid(), m.s.Uptime)
}
func (m MuxConnInfo) Idle() algebraic.Duration {
	return pc.OrZero(m.IsValid(), m.s.Idle)
}
func (m MuxConnInfo) Persist() option.ControlPersistSpec {
	return pc.OrZero(m.IsValid(), m.s.Persist)
}
func (m MuxConnInfo) PersistRemaining() algebraic.Option[algebraic.Duration] {
	return pc.OrZero(m.IsValid(), m.s.PersistRemaining)
}
func (m MuxConnInfo) Equal(o MuxConnInfo) bool {
	return m.IsValid() && o.IsValid() &&
		m.s.MasterPID == o.s.MasterPID &&
		m.s.Endpoint.Equal(o.s.Endpoint) &&
		pc.OptEqualFunc(m.s.User, o.s.User, option.Username.Equal) &&
		m.s.HopCount == o.s.HopCount &&
		m.s.HopDigest.Equal(o.s.HopDigest) &&
		m.s.Uptime.Equal(o.s.Uptime) &&
		m.s.Idle.Equal(o.s.Idle) &&
		m.s.Persist.Equal(o.s.Persist) &&
		pc.OptEqualFunc(m.s.PersistRemaining, o.s.PersistRemaining, algebraic.Duration.Equal)
}
func (m MuxConnInfo) MarshalJSONTo(e jEnc) error {
	persistOpt := algebraic.None[option.ControlPersistSpec]()
	if !m.s.Persist.IsUnset() {
		persistOpt = algebraic.Some(m.s.Persist)
	}
	return enc(e, m.IsValid(), pc.MuxConnInfoWire{
		MasterPID: m.s.MasterPID, Endpoint: m.s.Endpoint, User: m.s.User,
		HopCount: m.s.HopCount, HopDigest: m.s.HopDigest,
		Uptime: pc.SomeOpt(m.s.Uptime), Idle: pc.SomeOpt(m.s.Idle),
		Persist: persistOpt, PersistRemaining: m.s.PersistRemaining,
	})
}
func (m *MuxConnInfo) UnmarshalJSONFrom(c jDec) error {
	return decReq(m, c, ErrInvalidArgument, "uptime/idle",
		func(w pc.MuxConnInfoWire) bool { return w.Uptime.IsSome() && w.Idle.IsSome() },
		func(w pc.MuxConnInfoWire) (MuxConnInfo, error) {
			return NewMuxConnInfo(MuxConnInfoSpec{
				MasterPID: w.MasterPID, Endpoint: w.Endpoint, User: w.User,
				HopCount: w.HopCount, HopDigest: w.HopDigest,
				Uptime: pc.UnwrapOpt(w.Uptime), Idle: pc.UnwrapOpt(w.Idle),
				Persist: w.Persist.OrElse(option.UnsetControlPersist()), PersistRemaining: w.PersistRemaining,
			})
		},
	)
}

// ActiveForwardSnapshotSpec 是构造不可变 ActiveForwardSnapshot 的显式入参规格（ADR-019 C1 / D2）。
type ActiveForwardSnapshotSpec struct {
	Direction   string `json:"direction"`
	BindKind    string `json:"bind_kind,omitzero"`
	BindAddr    string `json:"bind_addr"`
	TargetKind  string `json:"target_kind,omitzero"`
	TargetAddr  string `json:"target_addr,omitzero"`
	BoundAddr   string `json:"bound_addr"`
	ActiveConns uint32 `json:"active_conns,omitzero"`
}

// ActiveForwardSnapshot 表示单条活跃端口转发/StreamLocal/TUN 规则及其当前连接数的不可变快照；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ActiveForwardSnapshot struct {
	s     ActiveForwardSnapshotSpec
	valid bool
}

// NewActiveForwardSnapshot 校验转发方向、端点类型、绑定/目标地址与实际监听端点并构造不可变转发快照。
func NewActiveForwardSnapshot(spec ActiveForwardSnapshotSpec) (ActiveForwardSnapshot, error) {
	bindAddr, targetAddr, boundAddr, err := pc.ValidateActiveForwardFields(
		spec.Direction, spec.BindKind, spec.BindAddr, spec.TargetKind, spec.TargetAddr, spec.BoundAddr, ErrInvalidArgument,
	)
	if err != nil {
		return ActiveForwardSnapshot{}, err
	}
	spec.BindAddr, spec.TargetAddr, spec.BoundAddr = bindAddr, targetAddr, boundAddr
	return ActiveForwardSnapshot{s: spec, valid: true}, nil
}

func (f ActiveForwardSnapshot) IsValid() bool {
	return pc.IsValidActiveForwardFields(f.valid, f.s.Direction, f.s.BindKind, f.s.BindAddr, f.s.TargetKind, f.s.TargetAddr, f.s.BoundAddr)
}
func (f ActiveForwardSnapshot) IsZero() bool        { return !f.IsValid() }
func (f ActiveForwardSnapshot) Direction() string   { return pc.OrZero(f.IsValid(), f.s.Direction) }
func (f ActiveForwardSnapshot) BindKind() string    { return pc.OrZero(f.IsValid(), f.s.BindKind) }
func (f ActiveForwardSnapshot) BindAddr() string    { return pc.OrZero(f.IsValid(), f.s.BindAddr) }
func (f ActiveForwardSnapshot) TargetKind() string  { return pc.OrZero(f.IsValid(), f.s.TargetKind) }
func (f ActiveForwardSnapshot) TargetAddr() string  { return pc.OrZero(f.IsValid(), f.s.TargetAddr) }
func (f ActiveForwardSnapshot) BoundAddr() string   { return pc.OrZero(f.IsValid(), f.s.BoundAddr) }
func (f ActiveForwardSnapshot) ActiveConns() uint32 { return pc.OrZero(f.IsValid(), f.s.ActiveConns) }

// IsReverseDynamic 报告该转发快照是否代表 -R 反向动态 SOCKS5 转发。
func (f ActiveForwardSnapshot) IsReverseDynamic() bool {
	return f.IsValid() && f.s.Direction == pc.ForwardDirectionName(pc.ForwardDirRemoteCode) &&
		f.s.TargetKind == "" && f.s.TargetAddr == ""
}
func (f ActiveForwardSnapshot) Equal(o ActiveForwardSnapshot) bool {
	return f.IsValid() && o.IsValid() && f.s == o.s
}
func (f ActiveForwardSnapshot) MarshalJSONTo(e jEnc) error { return enc(e, f.IsValid(), f.s) }
func (f *ActiveForwardSnapshot) UnmarshalJSONFrom(c jDec) error {
	return dec(f, c, NewActiveForwardSnapshot)
}

// ActiveChannelSnapshotSpec 是构造不可变 ActiveChannelSnapshot 的显式入参规格（ADR-019 C1 / D2）。
type ActiveChannelSnapshotSpec struct {
	ActiveSessions uint32                  `json:"active_sessions"`
	Forwards       []ActiveForwardSnapshot `json:"forwards,omitzero"`
}

// ActiveChannelSnapshot 表示当前活跃会话数与活跃转发快照清单的不可变只读视图（由 -O channels 与 ~# 共享）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ActiveChannelSnapshot struct {
	activeSessions uint32
	forwards       []ActiveForwardSnapshot
	valid          bool
}

// NewActiveChannelSnapshot 校验活跃转发快照切片边界与元素有效性（防御性拷贝）并构造不可变通道快照。
func NewActiveChannelSnapshot(spec ActiveChannelSnapshotSpec) (ActiveChannelSnapshot, error) {
	if len(spec.Forwards) > pc.MaxActiveForwards {
		return ActiveChannelSnapshot{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonCountLimit,
			domi18n.Str("kind", "forwards"), domi18n.Int("count", len(spec.Forwards)), domi18n.Int("limit", pc.MaxActiveForwards))
	}
	for i, fwd := range spec.Forwards {
		if !fwd.IsValid() {
			return ActiveChannelSnapshot{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonIndexInvalid,
				domi18n.Str("field", "forwards"), domi18n.Int("index", i))
		}
	}
	return ActiveChannelSnapshot{
		activeSessions: spec.ActiveSessions,
		forwards:       pc.CloneSliceNilIfEmpty(spec.Forwards),
		valid:          true,
	}, nil
}

func (s ActiveChannelSnapshot) IsValid() bool {
	return s.valid && len(s.forwards) <= pc.MaxActiveForwards &&
		!slices.ContainsFunc(s.forwards, ActiveForwardSnapshot.IsZero)
}
func (s ActiveChannelSnapshot) IsZero() bool { return !s.IsValid() }
func (s ActiveChannelSnapshot) ActiveSessions() uint32 {
	return pc.OrZero(s.IsValid(), s.activeSessions)
}
func (s ActiveChannelSnapshot) Forwards() []ActiveForwardSnapshot {
	return pc.PickIf(s.IsValid(), slices.Clone(s.forwards), nil)
}

// ActiveForwardConns 返回所有活跃转发规则当前的累计连接总数；零值返回 0。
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
	return enc(e, s.IsValid(), pc.ActiveChannelWire[ActiveForwardSnapshot]{
		ActiveSessions: pc.SomeOpt(s.activeSessions),
		Forwards:       s.forwards,
	})
}
func (s *ActiveChannelSnapshot) UnmarshalJSONFrom(c jDec) error {
	return decReq(s, c, ErrInvalidArgument, "active_sessions",
		func(w pc.ActiveChannelWire[ActiveForwardSnapshot]) bool { return w.ActiveSessions.IsSome() },
		func(w pc.ActiveChannelWire[ActiveForwardSnapshot]) (ActiveChannelSnapshot, error) {
			return NewActiveChannelSnapshot(ActiveChannelSnapshotSpec{
				ActiveSessions: pc.UnwrapOpt(w.ActiveSessions),
				Forwards:       w.Forwards,
			})
		},
	)
}
