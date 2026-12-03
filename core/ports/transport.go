package ports

import (
	"context"
	"io"
	"net"
	"strings"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	pc "github.com/wentf9/xops-cli/core/ports/internal/portscheck"
)

// PTYRequest 描述远端伪终端分配请求（终端类型与窗口尺寸）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type PTYRequest struct {
	term  string
	size  TerminalSize
	valid bool
}

// NewPTYRequest 校验终端类型名称与窗口尺寸并构造不可变 PTYRequest。
func NewPTYRequest(term string, size TerminalSize) (PTYRequest, error) {
	err := pc.ValidatePTYFields(term, size.IsValid(), ErrInvalidArgument, ErrInvalidTTYSize)
	return pc.PickIf(err == nil, PTYRequest{term: term, size: size, valid: true}, PTYRequest{}), err
}
func (p PTYRequest) IsValid() bool      { return p.valid && p.term != "" && p.size.IsValid() }
func (p PTYRequest) IsZero() bool       { return !p.IsValid() }
func (p PTYRequest) Term() string       { return p.term }
func (p PTYRequest) Size() TerminalSize { return p.size }
func (p PTYRequest) Equal(o PTYRequest) bool {
	return p.IsValid() && o.IsValid() && p.term == o.term && p.size.Equal(o.size)
}

// ForwardDirection 标识 SSH 隧道转发方向类别（-L/-R/-D/TUN）；零值 ForwardDirectionInvalid 失败关闭。
//
//xops:opaque
//xops:failclosed
type ForwardDirection uint8

const (
	ForwardDirectionInvalid ForwardDirection = ForwardDirection(pc.ForwardDirInvalidCode) // 无效转发方向（零值失败关闭）
	ForwardLocal            ForwardDirection = ForwardDirection(pc.ForwardDirLocalCode)   // 本地监听 -> 远端目标转发（-L，支持 TCP 与 StreamLocal 双向/混合）
	ForwardRemote           ForwardDirection = ForwardDirection(pc.ForwardDirRemoteCode)  // 远端监听 -> 本地目标转发或反向动态 SOCKS5（-R，支持 TCP/StreamLocal 及无目标反向动态）
	ForwardDynamic          ForwardDirection = ForwardDirection(pc.ForwardDirDynamicCode) // 本地动态 SOCKS5 转发（-D，支持 TCP 与 Unix 套接字）
	ForwardTUN              ForwardDirection = ForwardDirection(pc.ForwardDirTUNCode)     // L2/L3 隧道设备转发（-w）
)

// ForwardEndpointKind 标识隧道转发监听端或目标端的端点协议类别（TCP / Unix Domain Socket）；零值失败关闭。
//
//xops:opaque
//xops:failclosed
type ForwardEndpointKind uint8

const (
	ForwardEndpointInvalid ForwardEndpointKind = ForwardEndpointKind(pc.ForwardEndInvalidCode) // 无效端点类别（零值失败关闭）
	ForwardEndpointTCP     ForwardEndpointKind = ForwardEndpointKind(pc.ForwardEndTCPCode)     // TCP host:port 端点
	ForwardEndpointUnix    ForwardEndpointKind = ForwardEndpointKind(pc.ForwardEndUnixCode)    // Unix Domain Socket (StreamLocal) 端点
)

// ForwardSpec 描述单条 SSH 隧道转发规则（显式区分方向、监听/目标端点类型与强类型 TUNSpec）；零值恒无效。
//
//xops:opaque
//xops:failclosed
type ForwardSpec struct {
	direction            ForwardDirection
	bindKind, targetKind ForwardEndpointKind
	bindAddr, targetAddr string
	tun                  algebraic.Option[TUNSpec]
	valid                bool
}

// NewForwardSpec 构造默认 TCP 端点的非 TUN 转发规则（ForwardLocal 为 TCP->TCP，
// ForwardRemote 在 targetAddr 非空时为 TCP->TCP、为空时为 -R 反向动态 SOCKS5，ForwardDynamic 为 TCP 无目标）；
// 涉及 StreamLocal（含 -D Unix 套接字）请使用 NewTypedForwardSpec，ForwardTUN 须经 NewForwardTUNSpec。
func NewForwardSpec(direction ForwardDirection, bindAddr, targetAddr string) (ForwardSpec, error) {
	noTarget := direction == ForwardDynamic || (direction == ForwardRemote && strings.TrimSpace(targetAddr) == "")
	return NewTypedForwardSpec(direction, ForwardEndpointTCP, bindAddr, pc.PickIf(noTarget, ForwardEndpointInvalid, ForwardEndpointTCP), targetAddr)
}

// NewTypedForwardSpec 校验非 TUN 转发方向、显式监听/目标端点类型与地址组合并构造不可变 ForwardSpec，
// 完整支持 -L/-R 的 TCP↔TCP、Unix↔Unix、TCP↔Unix 组合、-R 反向动态 SOCKS5（TCP 绑定 + 无目标）以及 -D TCP/Unix 套接字。
func NewTypedForwardSpec(direction ForwardDirection, bindKind ForwardEndpointKind, bindAddr string, targetKind ForwardEndpointKind, targetAddr string) (ForwardSpec, error) {
	bind, target, err := pc.ValidateTypedForwardFields(uint8(direction), uint8(bindKind), uint8(targetKind), direction.IsValid(), bindKind.IsValid(), targetKind.IsValid(), bindAddr, targetAddr, ErrInvalidArgument)
	if err != nil {
		return ForwardSpec{}, err
	}
	return ForwardSpec{direction: direction, bindKind: bindKind, targetKind: targetKind, bindAddr: bind, targetAddr: target, valid: true}, nil
}

// NewForwardTUNSpec 校验强类型 TUNSpec 并构造 ForwardTUN 方向的不可变 ForwardSpec。
func NewForwardTUNSpec(tun TUNSpec) (ForwardSpec, error) {
	if !tun.IsValid() {
		return ForwardSpec{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "tun"))
	}
	isEth := tun.Mode() == TUNModeEthernet
	return ForwardSpec{direction: ForwardTUN, bindAddr: pc.FormatTUNUnitAddr(isEth, tun.LocalUnit()), targetAddr: pc.FormatTUNUnitAddr(isEth, tun.RemoteUnit()), tun: algebraic.Some(tun), valid: true}, nil
}
func (f ForwardSpec) IsValid() bool {
	t, hasT := f.tun.Get()
	return pc.IsValidForwardFields(f.valid, uint8(f.direction), uint8(f.bindKind), uint8(f.targetKind), f.direction.IsValid(), f.bindKind.IsValid(), f.targetKind.IsValid(), f.bindAddr, f.targetAddr, hasT, t.IsValid())
}
func (f ForwardSpec) IsZero() bool                    { return !f.IsValid() }
func (f ForwardSpec) Direction() ForwardDirection     { return pc.OrZero(f.IsValid(), f.direction) }
func (f ForwardSpec) BindKind() ForwardEndpointKind   { return pc.OrZero(f.IsValid(), f.bindKind) }
func (f ForwardSpec) TargetKind() ForwardEndpointKind { return pc.OrZero(f.IsValid(), f.targetKind) }
func (f ForwardSpec) BindAddr() string                { return f.bindAddr }
func (f ForwardSpec) TargetAddr() string              { return f.targetAddr }
func (f ForwardSpec) TUN() algebraic.Option[TUNSpec]  { return f.tun }

// IsReverseDynamic 报告该转发规则是否为有效的 -R 反向动态 SOCKS5 转发（ForwardRemote 且无固定目标）。
func (f ForwardSpec) IsReverseDynamic() bool {
	return f.IsValid() && f.direction == ForwardRemote && f.targetKind == ForwardEndpointInvalid && f.targetAddr == ""
}
func (f ForwardSpec) Equal(o ForwardSpec) bool {
	return f.IsValid() && o.IsValid() && f.direction == o.direction && f.bindKind == o.bindKind && f.targetKind == o.targetKind && f.bindAddr == o.bindAddr && f.targetAddr == o.targetAddr && pc.OptEqualFunc(f.tun, o.tun, TUNSpec.Equal)
}

// ExecStreams 聚合单次远端会话执行的运行期数据面流、可选 PTY、经 SendEnv 过滤后的环境变量、
// 可选 Agent 转发规格与可选原生转义字符规格（非持久化 DTO）。
type ExecStreams struct {
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	PTY            algebraic.Option[PTYRequest]
	Env            map[string]string
	ForwardAgent   algebraic.Option[inventory.AgentSpec]
	EscapeChar     algebraic.Option[option.EscapeCharSpec]
}

// RemoteSession 表示单条 SSH 通道上建立的远端命令或交互式 Shell 会话（隔离 x/crypto/ssh.Session）。
// StdinPipe / StdoutPipe / StderrPipe 须在 Start / StartShell 前获取且分别与非空 ExecStreams.{Stdin,Stdout,Stderr} 互斥，
// 支撑 TerminalHandle.Relay 双向流中继与 sshnet/priv 随机 -p 提权握手（含 PROTOCOL.mux v4）。
// PlanKindScript 独占远端标准输入契约（ADR-022 R-B1/R-B8）：当 cmd.StdinPayload() 为真时，
// Start 唯一消费 cmd.StdinPayload() 作为远端脚本源码输入，调用方严禁传入非空 streams.Stdin 或提前借出 StdinPipe()，
// 否则 Start 须在启动前失败关闭返回 ErrInvalidArgument（严禁拼接未审计 userStdin）。
type RemoteSession interface {
	StdinPipe() (io.WriteCloser, error)
	StdoutPipe() (io.Reader, error)
	StderrPipe() (io.Reader, error)
	// Start 启动不可变 CommandPlan 执行；对 PlanKindScript 独占消费 cmd.StdinPayload()，
	// 遇非空 streams.Stdin 或已借出 StdinPipe() 必须失败关闭返回 ErrInvalidArgument。
	Start(ctx context.Context, cmd execution.CommandPlan, streams ExecStreams) error
	// StartShell 启动远端交互式 Shell 会话（可选 PTY 与环境变量统一由 streams.PTY / streams.Env 承载）。
	StartShell(ctx context.Context, streams ExecStreams) error
	ResizePTY(ctx context.Context, size TerminalSize) error
	Signal(ctx context.Context, signal string) error
	Wait(ctx context.Context) (execution.ExecutionOutcome, error)
	Close() error
}

// SubsystemRemoteSession 是 RemoteSession 的具名可选扩展接口（ADR-019 C1），
// 用于在同一 SSH 通道上按 RFC 4254 subsystem 请求启动指定远端 SSH 子系统（如 netconf / sftp）；
// 流管道互斥与单次启动约束与 Start / StartShell 保持一致，严禁匿名接口断言（noimplicit）。
type SubsystemRemoteSession interface {
	StartSubsystem(ctx context.Context, subsystem string, streams ExecStreams) error
}

// DirectTTYRemoteSession 是 RemoteSession 的具名可选扩展接口（ADR-019 C1 / D3），
// 用于标识在 PTY 模式下经 OS SCM_RIGHTS 直接移交本机控制终端 FD 给原生 OpenSSH ControlMaster 的会话实现；
// 严禁匿名接口断言（noimplicit），调用方须经 UsesDirectNativeTTY 辅助函数判定。
type DirectTTYRemoteSession interface {
	UsesDirectNativeTTY() bool
}

// UsesDirectNativeTTY 报告给定远端会话在 PTY 模式下是否采用原生控制终端 FD 直通（ADR-019 C1 / D3）：
// nil 或未实现 DirectTTYRemoteSession 时严格失败关闭返回 false。
func UsesDirectNativeTTY(sess RemoteSession) bool {
	if sess == nil {
		return false
	}
	if direct, ok := sess.(DirectTTYRemoteSession); ok {
		return direct.UsesDirectNativeTTY()
	}
	return false
}

// SessionOpener 是打开隔离远端会话通道的最小能力窄接口；*pool.Lease 与 TransportConn 均天然满足。
type SessionOpener interface {
	OpenSession(ctx context.Context) (RemoteSession, error)
}

// TunnelTransport 是面向端口转发、StreamLocal 与 TUN 隧道的最小数据面窄接口；*pool.Lease 与 TransportConn 均满足。
type TunnelTransport interface {
	DialTCP(ctx context.Context, target netaddr.HostPort) (net.Conn, error)
	ListenTCP(ctx context.Context, bindAddr string) (net.Listener, error)
	DialStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Conn, error)
	ListenStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Listener, error)
	OpenTUN(ctx context.Context, spec TUNSpec) (io.ReadWriteCloser, error)
}

// TransportConn 表示一条已认证的实时 SSH 传输连接，由 core/internal/pool 独占托管（ADR-009）。
type TransportConn interface {
	SessionOpener
	TunnelTransport
	HopDigest() plan.HopDigest
	Endpoint() netaddr.Endpoint
	OpenRemoteFS(ctx context.Context) (RemoteFSPort, error)
	SendKeepalive(ctx context.Context) error
	IsAlive() bool
	Close() error
}

// DialerPort 定义协议无关的 SSH 单跳/多跳拨号出站端口（ADR-009 / ADR-015）。
type DialerPort interface {
	DialHop(ctx context.Context, hop plan.HopSpec, hopDigest plan.HopDigest, parent TransportConn) (TransportConn, error)
}
