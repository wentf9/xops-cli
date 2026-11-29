package ports

import (
	"context"
	"net"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// MuxControlAction 标识 OpenSSH PROTOCOL.mux v4 控制面动作；零值 MuxActionInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type MuxControlAction uint8

const (
	MuxActionInvalid  MuxControlAction = MuxControlAction(pc.MuxActionInvalidCode)  // 无效控制动作（零值失败关闭）
	MuxActionCheck    MuxControlAction = MuxControlAction(pc.MuxActionCheckCode)    // 探测存活并查询 PID
	MuxActionForward  MuxControlAction = MuxControlAction(pc.MuxActionForwardCode)  // 开启端口转发
	MuxActionCancel   MuxControlAction = MuxControlAction(pc.MuxActionCancelCode)   // 取消端口转发
	MuxActionExit     MuxControlAction = MuxControlAction(pc.MuxActionExitCode)     // 优雅退出
	MuxActionStop     MuxControlAction = MuxControlAction(pc.MuxActionStopCode)     // 立即停止
	MuxActionProxy    MuxControlAction = MuxControlAction(pc.MuxActionProxyCode)    // 代理透传模式
	MuxActionConnInfo MuxControlAction = MuxControlAction(pc.MuxActionConnInfoCode) // 查询主连接只读元信息（-O conninfo）
	MuxActionChannels MuxControlAction = MuxControlAction(pc.MuxActionChannelsCode) // 查询活跃会话与转发快照（-O channels）
)

// MuxControlRequest 描述面向 MuxSocketPort.Control 的多路复用控制面请求；零值恒无效。
//
//xops:opaque
//xops:failclosed
type MuxControlRequest struct {
	action     MuxControlAction
	socketPath pathalg.LocalSourcePath
	forward    algebraic.Option[ForwardSpec]
	valid      bool
}

// NewMuxControlRequest 校验控制动作、套接字路径与可选转发规格（forward/cancel 必填）并构造请求。
func NewMuxControlRequest(action MuxControlAction, socketPath pathalg.LocalSourcePath, forward algebraic.Option[ForwardSpec]) (MuxControlRequest, error) {
	fwd, hasFwd := forward.Get()
	err := pc.ValidateMuxControlReq(action.IsValid(), action == MuxActionForward || action == MuxActionCancel, socketPath.IsValid(), hasFwd, fwd.IsValid(), ErrInvalidArgument)
	return pc.PickIf(err == nil, MuxControlRequest{action: action, socketPath: socketPath, forward: forward, valid: true}, MuxControlRequest{}), err
}
func (r MuxControlRequest) IsValid() bool {
	return r.valid && r.action.IsValid() && r.socketPath.IsValid()
}
func (r MuxControlRequest) IsZero() bool                           { return !r.IsValid() }
func (r MuxControlRequest) Action() MuxControlAction               { return pc.OrZero(r.IsValid(), r.action) }
func (r MuxControlRequest) SocketPath() pathalg.LocalSourcePath    { return r.socketPath }
func (r MuxControlRequest) Forward() algebraic.Option[ForwardSpec] { return r.forward }

// MuxControlResponse 描述多路复用探测或控制动作的不可变结果；零值恒无效。
//
//xops:opaque
//xops:failclosed
type MuxControlResponse struct {
	alive, valid bool
	masterPID    uint32
	detail       string
}

// NewMuxControlResponse 校验主进程状态与诊断说明并构造不可变 MuxControlResponse。
func NewMuxControlResponse(alive bool, masterPID uint32, detail string) (MuxControlResponse, error) {
	if !alive && masterPID != 0 {
		return MuxControlResponse{}, pc.FieldErr(ErrInvalidArgument, "master_pid")
	}
	clean, err := pc.SanitizeBoundedText(detail, maxPortDetailBytes, true, ErrInvalidArgument)
	return pc.PickIf(err == nil, MuxControlResponse{alive: alive, masterPID: masterPID, detail: clean, valid: true}, MuxControlResponse{}), err
}
func (r MuxControlResponse) IsValid() bool     { return r.valid }
func (r MuxControlResponse) IsZero() bool      { return !r.IsValid() }
func (r MuxControlResponse) Alive() bool       { return r.IsValid() && r.alive }
func (r MuxControlResponse) MasterPID() uint32 { return pc.PickIf(r.IsValid(), r.masterPID, 0) }
func (r MuxControlResponse) Detail() string    { return r.detail }
func (r MuxControlResponse) Equal(o MuxControlResponse) bool {
	return r.IsValid() && o.IsValid() && r.alive == o.alive && r.masterPID == o.masterPID && r.detail == o.detail
}

// MuxSocketPort 定义本地 ControlMaster/ControlPersist AF_UNIX 套接字探测、控制、服务端与代理出站端口（INV-A3 / INV-C4）。
type MuxSocketPort interface {
	Probe(ctx context.Context, socketPath pathalg.LocalSourcePath) (MuxControlResponse, error)
	Control(ctx context.Context, req MuxControlRequest) (MuxControlResponse, error)
	// DialMux 连接至活跃 ControlMaster 并返回绑定精确 (hopDigest, endpoint) 身份的 TransportConn。
	DialMux(ctx context.Context, socketPath pathalg.LocalSourcePath, hopDigest plan.HopDigest, endpoint netaddr.Endpoint) (TransportConn, error)
	// OpenProxy 以 PROTOCOL.mux v4 `-O proxy`（MuxActionProxy）模式打开与 ControlMaster 的双向 stdio 透传流。
	OpenProxy(ctx context.Context, socketPath pathalg.LocalSourcePath) (net.Conn, error)
	// Serve 在 ln 上以 PROTOCOL.mux v4 服务端模式响应会话、转发、探活、退出与代理请求（upstream 为非借用池钉选连接，forwarder 可选；具体实现如 P4-T2 sshnet/mux 须在 ln 参数上标注参数级 //xops:borrowed 确保零逃逸）。
	Serve(ctx context.Context, ln net.Listener, upstream TransportConn, forwarder ForwarderPort) error
	// WithListener 在独占目录锁下绑定 AF_UNIX 套接字（Accept 校验对端凭证），退出时按锁->SameFile->unlink->close->解锁释放。
	//xops:syncclosure
	//xops:borrowed
	WithListener(ctx context.Context, socketPath pathalg.LocalSourcePath, fn func(ln net.Listener) error) error
}

// MuxServeOptionsPort 是 MuxSocketPort 的具名可选单实例服务策略扩展接口（ADR-019 v2.2 S3-Q1），
// 允许调用方为每次 ControlMaster 监听绑定独立的目标身份（NodeID/Endpoint/PlanDigest）、-O conninfo 元数据、
// ForwardAgent 策略、原生入站开关与 ForwardBindOptions 上限；具体实现须在 ln 上标注参数级 //xops:borrowed 确保零逃逸。
type MuxServeOptionsPort interface {
	ServeWithOptions(ctx context.Context, ln net.Listener, upstream TransportConn, forwarder ForwarderPort, opts MuxServeOptions) error
}

// ServeMuxWithOptions 委托 MuxServeOptionsPort.ServeWithOptions，并在未实现该可选接口的适配器上渐进回退至 Serve；
// 当 opts 携带 DisallowNativeMux 或显式 ForwardBindOptions 安全约束而适配器不支持单实例策略时，
// 严格失败关闭返回 ErrUnsupported，绝不静默丢弃安全上限。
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
		return pc.FieldErr(ErrInvalidArgument, "mux_serve_options")
	}
	if optPort, ok := mux.(MuxServeOptionsPort); ok {
		return optPort.ServeWithOptions(ctx, ln, upstream, forwarder, opts)
	}
	if opts.DisallowNativeMux() || opts.ForwardBindOptions().IsSome() {
		return ErrUnsupported
	}
	return mux.Serve(ctx, ln, upstream, forwarder)
}

// MuxInspectPort 是 MuxSocketPort 的具名可选只读查询扩展接口（ADR-019 D2），
// 为 -O conninfo / -O channels（及 xops mux info / channels）返回强类型不可变快照；
// 不支持扩展协议的旧版或原生 OpenSSH ControlMaster 须显式返回 ErrUnsupported。
type MuxInspectPort interface {
	QueryConnInfo(ctx context.Context, socketPath pathalg.LocalSourcePath) (MuxConnInfo, error)
	QueryChannels(ctx context.Context, socketPath pathalg.LocalSourcePath) (ActiveChannelSnapshot, error)
}

// ActiveChannelSnapshotProvider 是 TransportConn / 会话上下文的具名可选只读通道快照查询接口（ADR-019 C1 / D2），
// 供交互会话 ~# 转义与多路复用状态观测统一读取活跃会话数及转发快照，严禁匿名接口断言（noimplicit）。
type ActiveChannelSnapshotProvider interface {
	ActiveChannels(ctx context.Context) (ActiveChannelSnapshot, error)
}

// NewActiveForwardSnapshotFromSpec 由已校验 ForwardSpec、实际监听地址与活跃连接数构造不可变 ActiveForwardSnapshot。
func NewActiveForwardSnapshotFromSpec(spec ForwardSpec, boundAddr string, activeConns uint32) (ActiveForwardSnapshot, error) {
	if !spec.IsValid() {
		return pc.Zero[ActiveForwardSnapshot](), pc.FieldErr(ErrInvalidArgument, "forward_spec")
	}
	bindKind := pc.PickIf(spec.BindKind().IsValid(), spec.BindKind().String(), "")
	targetKind := pc.PickIf(spec.TargetKind().IsValid(), spec.TargetKind().String(), "")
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

// QueryMuxConnInfo 委托 MuxInspectPort.QueryConnInfo；nil ctx 返回 ErrNilContext，nil mux 返回 ErrInvalidArgument，
// 未实现 MuxInspectPort 的适配器显式返回 ErrUnsupported。
func QueryMuxConnInfo(ctx context.Context, mux MuxSocketPort, socketPath pathalg.LocalSourcePath) (MuxConnInfo, error) {
	if ctx == nil {
		return pc.Zero[MuxConnInfo](), ErrNilContext
	}
	if mux == nil {
		return pc.Zero[MuxConnInfo](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "mux_socket"))
	}
	if insp, ok := mux.(MuxInspectPort); ok {
		return insp.QueryConnInfo(ctx, socketPath)
	}
	return pc.Zero[MuxConnInfo](), ErrUnsupported
}

// QueryMuxChannels 委托 MuxInspectPort.QueryChannels；nil ctx 返回 ErrNilContext，nil mux 返回 ErrInvalidArgument，
// 未实现 MuxInspectPort 的适配器显式返回 ErrUnsupported。
func QueryMuxChannels(ctx context.Context, mux MuxSocketPort, socketPath pathalg.LocalSourcePath) (ActiveChannelSnapshot, error) {
	if ctx == nil {
		return pc.Zero[ActiveChannelSnapshot](), ErrNilContext
	}
	if mux == nil {
		return pc.Zero[ActiveChannelSnapshot](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "mux_socket"))
	}
	if insp, ok := mux.(MuxInspectPort); ok {
		return insp.QueryChannels(ctx, socketPath)
	}
	return pc.Zero[ActiveChannelSnapshot](), ErrUnsupported
}

// QueryConnActiveChannels 委托 ActiveChannelSnapshotProvider.ActiveChannels；nil ctx 返回 ErrNilContext，
// nil conn 返回 ErrInvalidArgument，未实现 ActiveChannelSnapshotProvider 的连接显式返回 ErrUnsupported。
func QueryConnActiveChannels(ctx context.Context, conn TransportConn) (ActiveChannelSnapshot, error) {
	if ctx == nil {
		return pc.Zero[ActiveChannelSnapshot](), ErrNilContext
	}
	if conn == nil {
		return pc.Zero[ActiveChannelSnapshot](), domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldNil, domi18n.Str("field", "transport_conn"))
	}
	if prov, ok := conn.(ActiveChannelSnapshotProvider); ok {
		return prov.ActiveChannels(ctx)
	}
	return pc.Zero[ActiveChannelSnapshot](), ErrUnsupported
}
