// Package mux 实现 XOps v2 OpenSSH PROTOCOL.mux v4 控制面与跨平台多路复用数据面适配器
// （ports.MuxSocketPort / ports.TransportConn，INV-A3 / INV-C4 / ADR-009）。
//
// 核心安全、并发与跨平台不变量：
//   - 全部本地 AF_UNIX 监听、陈旧套接字探活/清理与客户端连接严格经 core/osfs（WithSocketSlot /
//     DialUnixVerified / ProbeStaleUnixSocket）完成，强制核验对端用户凭证（Unix UID / Windows SID）
//     与 INV-A3 目录锁安全释放顺序，严禁在包内直接调用 net.Listen("unix", ...) 或裸 os 文件 API；
//   - 完整实现 OpenSSH PROTOCOL.mux v4 控制面线缆格式（MUX_MSG_HELLO v4、MUX_C_ALIVE_CHECK、
//     MUX_C_OPEN_FWD/MUX_C_CLOSE_FWD 含 Unix 0xfffffffe 哨兵、MUX_C_TERMINATE、MUX_C_STOP_LISTENING、
//     MUX_C_PROXY），可与外部 OpenSSH ssh -M 互操作，同时在 HELLO 中协商 xops-stream-mux@xops.dev
//     扩展并委托子包 core/internal/sshnet/mux/muxstream 以纯字节帧跨四平台统一承载会话、SFTP 与隧道；
//   - 全包 0 裸 go 语句，所有监听、客户端控制连接与握手均受 core/conc.Nursery 与 chanconn 看门狗监督，
//     Serve 对 ln 参数显式标注 //xops:borrowed 确保借用监听器零逃逸；
//   - 全包 0 行内 lint 豁免，零值 MuxSocket / MuxTransportConn 恒失败关闭。
package mux

import (
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/internal/foundation/trace"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial/chanconn"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux/muxstream"
	"github.com/wentf9/xops-cli/core/osfs"
	"github.com/wentf9/xops-cli/core/ports"
)

const defaultHandshakeTimeout = 5 * time.Second

// ProxyHandler 定义 ControlMaster 收到 MUX_C_PROXY 请求并回复 MUX_S_PROXY 后的可选自定义代理流处理函数。
type ProxyHandler func(ctx context.Context, conn net.Conn, upstream ports.TransportConn) error

// SocketActivityKind 描述 ControlMaster 本地控制套接字上的客户端活跃状态与监听退出事件。
type SocketActivityKind uint8

const (
	SocketActivityTouch       SocketActivityKind = iota + 1 // 客户端控制报文活动
	SocketActivityClientEnter                               // 客户端完成 HELLO 握手进入活跃态
	SocketActivityClientLeave                               // 活跃客户端连接关闭离开
	SocketActivityClosed                                    // ControlMaster 监听退出关闭（解除上层索引）
)

// MasterMeta 描述 ControlMaster 暴露给 -O conninfo 的可选只读元数据（零值安全，HopCount==0 时默认 1）。
type MasterMeta struct {
	User               algebraic.Option[option.Username]
	HopCount           uint32
	Persist            option.ControlPersistSpec
	PersistRemainingFn func() algebraic.Option[algebraic.Duration]
}

// ForwardAgentPolicy 描述 ControlMaster 的 Agent 转发兼容策略（零值恒失败关闭为禁止转发，ADR-019 A2）。
type ForwardAgentPolicy struct {
	Enabled              bool
	DisallowForwardAgent bool
	BoundAgent           algebraic.Option[inventory.AgentSpec]
}

// NativeSessionRequest 描述入站原生 OpenSSH MUX_C_NEW_SESSION 的授权校验上下文（ADR-019 D3）。
type NativeSessionRequest struct {
	Command   string
	Subsystem bool
	WantTTY   bool
	WantAgent bool
	Term      string
	Env       map[string]string
}

// NativeStdioFwdRequest 描述入站原生 OpenSSH MUX_C_NEW_STDIO_FWD 的授权校验上下文（ADR-019 D3）。
type NativeStdioFwdRequest struct {
	Host string
	Port uint16
}

// Config 描述 MuxSocket 适配器的显式配置项（零值即安全失败关闭默认配置）。
type Config struct {
	// KeepStaleSocket 为 true 时禁止 WithListener 自动清理目录锁内确证为过期的套接字（默认 false：安全接管陈旧槽位）。
	KeepStaleSocket bool
	// HandshakeTimeout 限制单次控制面握手与探活超时（默认 5s）。
	HandshakeTimeout time.Duration
	// Clock 用于 conninfo 运行/空闲时长统计；真实 OS 套接字 SetDeadline 严格使用系统墙钟避免虚拟时钟触发虚假超时。
	Clock ports.Clock
	// SelfPID 可选覆写 Serve 响应 MUX_S_ALIVE/conninfo 时通告的主进程 PID（为 0 时使用 os.Getpid()）。
	SelfPID uint32
	// OnActivity 可选在 ControlMaster 收到活跃客户端请求时回调（供上层刷新 ControlPersist 空闲计时器）。
	OnActivity func()
	// OnSocketActivity 可选在 ControlMaster 收到客户端进入/活跃/离开或监听关闭时回调，
	// 携带与当前 Serve 生命周期绑定的 ctx、规范监听套接字路径与事件类型，供上层保活与索引清理。
	OnSocketActivity func(ctx context.Context, socketAddr string, kind SocketActivityKind)
	// ProxyHandler 可选定制 Serve 收到 MUX_C_PROXY 后的双向代理流处理逻辑。
	ProxyHandler ProxyHandler
	// DiagnosticSink 可选接收 1..3 级脱敏诊断记录（严禁在持锁期间调用，nil 表示零开销关闭）。
	DiagnosticSink ports.DiagnosticSink
	// Terminal 可选注入本机终端端口，供 Unix 原生 PROTOCOL.mux v4 出站 PTY 经 NativeTTYFDProvider 借用真实控制 TTY。
	Terminal ports.TerminalPort
	// MasterMeta 可选提供 ControlMaster 用户名、多跳数与 ControlPersist 策略供 -O conninfo 输出。
	MasterMeta MasterMeta
	// ForwardAgentPolicy 描述 ControlMaster 的 Agent 转发策略（零值严格失败关闭为禁止转发）。
	ForwardAgentPolicy ForwardAgentPolicy
	// AllowNativeUncheckedSessions 控制未配置授权回调时是否允许入站原生 OpenSSH 会话/stdio 转发
	// （零值 false 严格失败关闭回复 MUX_S_PERMISSION_DENIED；配置回调时始终以回调结果为准）。
	AllowNativeUncheckedSessions bool
	// OnAuthorizeNativeSession 可选在入站原生 OpenSSH MUX_C_NEW_SESSION 时执行门控审计与策略裁决（非 nil 错误一律回复 MUX_S_PERMISSION_DENIED）。
	OnAuthorizeNativeSession func(ctx context.Context, req NativeSessionRequest) error
	// OnAuthorizeNativeStdioFwd 可选在入站原生 OpenSSH MUX_C_NEW_STDIO_FWD 时执行门控审计与策略裁决（非 nil 错误一律回复 MUX_S_PERMISSION_DENIED）。
	OnAuthorizeNativeStdioFwd func(ctx context.Context, req NativeStdioFwdRequest) error
}

// MuxSocket 实现 ports.MuxSocketPort 与 ports.MuxInspectPort，提供基于 core/osfs 与 OpenSSH PROTOCOL.mux v4 的本地多路复用端口；零值恒失败关闭。
//
//xops:opaque
//xops:failclosed
type MuxSocket struct {
	keepStale              bool
	handshakeTimeout       time.Duration
	clock                  ports.Clock
	selfPID                uint32
	onActivity             func()
	onSocketActivity       func(ctx context.Context, socketAddr string, kind SocketActivityKind)
	proxyHandler           ProxyHandler
	diagSink               ports.DiagnosticSink
	terminal               ports.TerminalPort
	masterMeta             MasterMeta
	forwardAgentPolicy     ForwardAgentPolicy
	allowNativeUnchecked   bool
	onAuthorizeNativeSess  func(ctx context.Context, req NativeSessionRequest) error
	onAuthorizeNativeStdio func(ctx context.Context, req NativeStdioFwdRequest) error
	boundMu                sync.Mutex
	boundPaths             map[string]string
	valid                  bool
}

// NewMuxSocket 构造不可变 MuxSocket 适配器。
func NewMuxSocket(cfg Config) *MuxSocket {
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = defaultHandshakeTimeout
	}
	pid := cfg.SelfPID
	if pid == 0 {
		pid = uint32(os.Getpid())
	}
	return &MuxSocket{
		keepStale:              cfg.KeepStaleSocket,
		handshakeTimeout:       timeout,
		clock:                  cfg.Clock,
		selfPID:                pid,
		onActivity:             cfg.OnActivity,
		onSocketActivity:       cfg.OnSocketActivity,
		proxyHandler:           cfg.ProxyHandler,
		diagSink:               cfg.DiagnosticSink,
		terminal:               cfg.Terminal,
		masterMeta:             cfg.MasterMeta,
		forwardAgentPolicy:     cfg.ForwardAgentPolicy,
		allowNativeUnchecked:   cfg.AllowNativeUncheckedSessions,
		onAuthorizeNativeSess:  cfg.OnAuthorizeNativeSession,
		onAuthorizeNativeStdio: cfg.OnAuthorizeNativeStdioFwd,
		boundPaths:             make(map[string]string),
		valid:                  true,
	}
}

func (m *MuxSocket) now() time.Time {
	if m != nil && m.clock != nil {
		return m.clock.Now()
	}
	return time.Now()
}

func (m *MuxSocket) emitDiag(ctx context.Context, level uint8, scope, hostLabel, msg string) {
	if m == nil || m.diagSink == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var tid algebraic.Option[security.TraceID]
	if id, ok := trace.TraceIDFromContext(ctx); ok && id.IsValid() {
		tid = algebraic.Some(id)
	}
	if rec, err := ports.NewDiagnosticRecord(ports.DiagnosticRecordSpec{
		Level: level, Scope: scope, TraceID: tid, HostLabel: hostLabel, Message: msg,
	}); err == nil {
		m.diagSink.Emit(ctx, rec)
	}
}

func (m *MuxSocket) registerBoundPath(rawAddr, canonical string) {
	if rawAddr == "" || canonical == "" {
		return
	}
	m.boundMu.Lock()
	m.boundPaths[rawAddr] = canonical
	m.boundMu.Unlock()
}

func (m *MuxSocket) unregisterBoundPath(rawAddr string) {
	if rawAddr == "" {
		return
	}
	m.boundMu.Lock()
	delete(m.boundPaths, rawAddr)
	m.boundMu.Unlock()
}

func (m *MuxSocket) resolveBoundPath(rawAddr string) string {
	if rawAddr == "" {
		return ""
	}
	m.boundMu.Lock()
	canonical, ok := m.boundPaths[rawAddr]
	m.boundMu.Unlock()
	if ok && canonical != "" {
		return canonical
	}
	return rawAddr
}

func (m *MuxSocket) notifySocketClosed(socketAddr string) {
	if m != nil && m.onSocketActivity != nil && socketAddr != "" {
		m.onSocketActivity(context.Background(), socketAddr, SocketActivityClosed)
	}
}

func (m *MuxSocket) checkReady(ctx context.Context) error {
	if ctx == nil {
		return ports.ErrNilContext
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if m == nil || !m.valid {
		return ports.ErrClosed
	}
	return nil
}

func (m *MuxSocket) handshakeDeadline(ctx context.Context) time.Time {
	// net.Conn.SetDeadline 由 OS 内核按真实墙钟解释，绝不使用虚拟时钟偏移。
	dl := time.Now().Add(m.handshakeTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		return ctxDL
	}
	return dl
}

// WithListener 在独占目录锁下安全绑定本地 AF_UNIX 控制套接字（Accept 强制核验对端用户凭证），
// 并在同步作用域闭包内借出 net.Listener；退出时按 INV-A3 顺序无条件清理释放。
//
//xops:syncclosure
//xops:borrowed
func (m *MuxSocket) WithListener(ctx context.Context, socketPath pathalg.LocalSourcePath, fn func(ln net.Listener) error) error {
	if fn == nil {
		return ports.ErrNilCallback
	}
	if err := m.checkReady(ctx); err != nil {
		return err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return err
	}
	err = osfs.WithSocketSlot(ctx, ctrlPath, osfs.SocketSlotOptions{ReplaceStale: !m.keepStale}, func(slot *osfs.SocketSlot) error {
		canonical := slot.Path().NativePath()
		// 在目录锁释放前无条件通知监听槽位关闭，覆盖 Serve 正常/异常退出及进入 Serve 前取消的全路径零泄漏注销。
		defer m.notifySocketClosed(canonical)
		rawAddr := ""
		if lnAddr := slot.Listener().Addr(); lnAddr != nil {
			rawAddr = lnAddr.String()
		}
		if rawAddr != "" {
			m.registerBoundPath(rawAddr, canonical)
			defer m.unregisterBoundPath(rawAddr)
		}
		return fn(slot.Listener())
	})
	return mapSlotBindError(err)
}

// Probe 探测指定 ControlMaster 套接字是否存活并返回主进程 PID（缺失或陈旧返回 alive=false）。
func (m *MuxSocket) Probe(ctx context.Context, socketPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
	if err := m.checkReady(ctx); err != nil {
		return muxstream.ZeroVal[ports.MuxControlResponse](), err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return muxstream.ZeroVal[ports.MuxControlResponse](), err
	}
	st, err := osfs.ProbeStaleUnixSocket(ctx, ctrlPath)
	if err != nil {
		if isMuxUnavailableErr(err) {
			return ports.NewMuxControlResponse(false, 0, "not running")
		}
		return muxstream.ZeroVal[ports.MuxControlResponse](), err
	}
	switch st {
	case osfs.SocketProbeMissing, osfs.SocketProbeStale:
		return ports.NewMuxControlResponse(false, 0, "not running")
	case osfs.SocketProbeNotSocket:
		return muxstream.ZeroVal[ports.MuxControlResponse](), domi18n.WrapSentinel(ports.ErrMuxUnavailable, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "control_socket_path")))
	}
	return m.probeLiveSocket(ctx, ctrlPath)
}

func (m *MuxSocket) withClientHello(ctx context.Context, ctrlPath osfs.ControlSocketPath, fn func(conn *net.UnixConn, exts map[string]string) error) (osfs.PeerCred, bool, error) {
	conn, cred, err := m.dialVerified(ctx, ctrlPath)
	if err != nil {
		return muxstream.ZeroVal[osfs.PeerCred](), false, err
	}
	defer func() { _ = conn.Close() }()
	err = chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		exts, hErr := muxstream.ExchangeClientHello(conn)
		if hErr != nil {
			return domi18n.WrapS(ports.ErrMuxUnavailable, hErr, domi18n.KeyMuxHandshakeFailed)
		}
		return fn(conn, exts)
	})
	return cred, true, err
}

func (m *MuxSocket) probeLiveSocket(ctx context.Context, ctrlPath osfs.ControlSocketPath) (ports.MuxControlResponse, error) {
	var pid uint32
	_, dialed, err := m.withClientHello(ctx, ctrlPath, func(conn *net.UnixConn, _ map[string]string) error {
		p, aErr := muxstream.SendAliveCheck(conn, 1)
		if aErr != nil {
			return domi18n.WrapS(ports.ErrMuxUnavailable, aErr, domi18n.KeyMuxAliveCheckFailed)
		}
		pid = p
		return nil
	})
	if err != nil {
		if !dialed && errors.Is(err, ports.ErrMuxUnavailable) {
			return ports.NewMuxControlResponse(false, 0, "not running")
		}
		return muxstream.ZeroVal[ports.MuxControlResponse](), err
	}
	return ports.NewMuxControlResponse(true, pid, "alive")
}

// Control 向活跃 ControlMaster 发送 PROTOCOL.mux v4 控制动作（check/forward/cancel/exit/stop/conninfo/channels）。
func (m *MuxSocket) Control(ctx context.Context, req ports.MuxControlRequest) (ports.MuxControlResponse, error) {
	if err := m.checkReady(ctx); err != nil {
		return muxstream.ZeroVal[ports.MuxControlResponse](), err
	}
	if !req.IsValid() || req.Action() == ports.MuxActionProxy {
		return muxstream.ZeroVal[ports.MuxControlResponse](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "MuxControlRequest"))
	}
	ctrlPath, err := toControlSocketPath(req.SocketPath())
	if err != nil {
		return muxstream.ZeroVal[ports.MuxControlResponse](), err
	}
	var resp ports.MuxControlResponse
	_, _, err = m.withClientHello(ctx, ctrlPath, func(conn *net.UnixConn, exts map[string]string) error {
		r, cErr := m.execControlAction(ctx, conn, req, exts)
		if cErr != nil {
			return cErr
		}
		resp = r
		return nil
	})
	if err != nil {
		return muxstream.ZeroVal[ports.MuxControlResponse](), err
	}
	return resp, nil
}

// OpenProxy 以 PROTOCOL.mux v4 MUX_C_PROXY 模式打开与 ControlMaster 的双向透传流。
func (m *MuxSocket) OpenProxy(ctx context.Context, socketPath pathalg.LocalSourcePath) (net.Conn, error) {
	if err := m.checkReady(ctx); err != nil {
		return nil, err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return nil, err
	}
	conn, _, err := m.dialVerified(ctx, ctrlPath)
	if err != nil {
		return nil, err
	}
	if err := chanconn.RunWithAbortWatchdog(ctx, func() { _ = conn.Close() }, func() error {
		return negotiateProxyMode(conn)
	}); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// DialMux 连接活跃 ControlMaster，校验对端凭证与存活状态后返回绑定精确 (hopDigest, endpoint) 的 ports.TransportConn。
func (m *MuxSocket) DialMux(ctx context.Context, socketPath pathalg.LocalSourcePath, hopDigest plan.HopDigest, endpoint netaddr.Endpoint) (ports.TransportConn, error) {
	if err := m.checkReady(ctx); err != nil {
		return nil, err
	}
	if !hopDigest.IsValid() || !endpoint.IsValid() {
		return nil, domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "hop_endpoint"))
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return nil, err
	}
	var (
		exts      map[string]string
		masterPID uint32
	)
	cred, dialed, err := m.withClientHello(ctx, ctrlPath, func(conn *net.UnixConn, e map[string]string) error {
		pid, aErr := muxstream.SendAliveCheck(conn, 1)
		if aErr != nil {
			return aErr
		}
		exts, masterPID = e, pid
		return nil
	})
	if err != nil {
		if !dialed {
			return nil, err
		}
		return nil, domi18n.WrapS(ports.ErrMuxUnavailable, err, domi18n.KeyMuxSessionCheckFailed)
	}
	caps := muxstream.ParseXOpsCaps(exts)
	agentPol, agentPolErr := parseMasterForwardAgent(exts)
	hasAgentPol := agentPolErr == nil
	if caps.Has(muxstream.CapXOpsStreamMux) {
		m.emitDiag(ctx, 1, "mux", endpoint.String(), "attached to xops-stream-mux ControlMaster")
	} else {
		m.emitDiag(ctx, 1, "mux", endpoint.String(), "attached to native OpenSSH PROTOCOL.mux v4 ControlMaster")
	}
	return newMuxTransportConn(m, ctrlPath, hopDigest, endpoint, caps, masterPID, agentPol, hasAgentPol, formatPeerDetail(cred))
}

func (m *MuxSocket) dialVerified(ctx context.Context, ctrlPath osfs.ControlSocketPath) (*net.UnixConn, osfs.PeerCred, error) {
	conn, cred, err := osfs.DialUnixVerified(ctx, ctrlPath)
	if err != nil {
		if isMuxUnavailableErr(err) {
			return nil, muxstream.ZeroVal[osfs.PeerCred](), domi18n.WrapSentinel(ports.ErrMuxUnavailable, err)
		}
		if errors.Is(err, osfs.ErrUnauthorizedPeer) {
			return nil, muxstream.ZeroVal[osfs.PeerCred](), domi18n.WrapSentinel(ports.ErrPermissionDenied, err)
		}
		return nil, muxstream.ZeroVal[osfs.PeerCred](), err
	}
	_ = conn.SetDeadline(m.handshakeDeadline(ctx))
	return conn, cred, nil
}

func toControlSocketPath(src pathalg.LocalSourcePath) (osfs.ControlSocketPath, error) {
	if !src.IsValid() {
		return muxstream.ZeroVal[osfs.ControlSocketPath](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "control_socket_path"))
	}
	cp, err := osfs.ControlSocketPathFromSource(src)
	if err != nil {
		return muxstream.ZeroVal[osfs.ControlSocketPath](), domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return cp, nil
}

func mapSlotBindError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, osfs.ErrSlotOccupied) {
		return domi18n.WrapSentinel(ports.ErrAlreadyExists, err)
	}
	if errors.Is(err, osfs.ErrNotSocket) || errors.Is(err, osfs.ErrInvalidControlPath) || errors.Is(err, osfs.ErrControlPathTooLong) {
		return domi18n.WrapSentinel(ports.ErrInvalidArgument, err)
	}
	return err
}
