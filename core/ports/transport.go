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
)

//xops:opaque
//xops:failclosed
type PTYRequest struct {
	term  string
	size  TerminalSize
	valid bool
}

func NewPTYRequest(term string, size TerminalSize) (PTYRequest, error) {
	err := validatePTYFields(term, size.IsValid())
	if err != nil {
		return PTYRequest{}, err
	}
	return PTYRequest{term: term, size: size, valid: true}, nil
}
func (p PTYRequest) IsValid() bool      { return p.valid && p.term != "" && p.size.IsValid() }
func (p PTYRequest) IsZero() bool       { return !p.IsValid() }
func (p PTYRequest) Term() string       { return p.term }
func (p PTYRequest) Size() TerminalSize { return p.size }
func (p PTYRequest) Equal(o PTYRequest) bool {
	return p.IsValid() && o.IsValid() && p.term == o.term && p.size.Equal(o.size)
}

//xops:opaque
//xops:failclosed
type ForwardDirection uint8

const (
	ForwardDirectionInvalid ForwardDirection = iota
	ForwardLocal
	ForwardRemote
	ForwardDynamic
	ForwardTUN
)

//xops:opaque
//xops:failclosed
type ForwardEndpointKind uint8

const (
	ForwardEndpointInvalid ForwardEndpointKind = iota
	ForwardEndpointTCP
	ForwardEndpointUnix
)

//xops:opaque
//xops:failclosed
type ForwardSpec struct {
	direction            ForwardDirection
	bindKind, targetKind ForwardEndpointKind
	bindAddr, targetAddr string
	tun                  algebraic.Option[TUNSpec]
	valid                bool
}

// 构造默认 TCP 非 TUN 规则（ForwardRemote 空 targetAddr 为 -R 反向动态 SOCKS5）；StreamLocal 须用 NewTypedForwardSpec，TUN 须用 NewForwardTUNSpec。
func NewForwardSpec(direction ForwardDirection, bindAddr, targetAddr string) (ForwardSpec, error) {
	noTarget := direction == ForwardDynamic || (direction == ForwardRemote && strings.TrimSpace(targetAddr) == "")
	targetKind := ForwardEndpointTCP
	if noTarget {
		targetKind = ForwardEndpointInvalid
	}
	return NewTypedForwardSpec(direction, ForwardEndpointTCP, bindAddr, targetKind, targetAddr)
}

func NewTypedForwardSpec(direction ForwardDirection, bindKind ForwardEndpointKind, bindAddr string, targetKind ForwardEndpointKind, targetAddr string) (ForwardSpec, error) {
	bind, target, err := validateTypedForwardFields(direction, bindKind, targetKind, bindAddr, targetAddr)
	if err != nil {
		return ForwardSpec{}, err
	}
	return ForwardSpec{direction: direction, bindKind: bindKind, targetKind: targetKind, bindAddr: bind, targetAddr: target, valid: true}, nil
}

func NewForwardTUNSpec(tun TUNSpec) (ForwardSpec, error) {
	if !tun.IsValid() {
		return ForwardSpec{}, domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "tun"))
	}
	isEth := tun.Mode() == TUNModeEthernet
	return ForwardSpec{direction: ForwardTUN, bindAddr: formatTUNUnitAddr(isEth, tun.LocalUnit()), targetAddr: formatTUNUnitAddr(isEth, tun.RemoteUnit()), tun: algebraic.Some(tun), valid: true}, nil
}
func (f ForwardSpec) IsValid() bool {
	t, hasT := f.tun.Get()
	return isValidForwardFields(f.valid, f.direction, f.bindKind, f.targetKind, f.bindAddr, f.targetAddr, hasT, t.IsValid())
}
func (f ForwardSpec) IsZero() bool                  { return !f.IsValid() }
func (f ForwardSpec) Direction() ForwardDirection   { return algebraic.OrZero(f.IsValid(), f.direction) }
func (f ForwardSpec) BindKind() ForwardEndpointKind { return algebraic.OrZero(f.IsValid(), f.bindKind) }
func (f ForwardSpec) TargetKind() ForwardEndpointKind {
	return algebraic.OrZero(f.IsValid(), f.targetKind)
}
func (f ForwardSpec) BindAddr() string               { return f.bindAddr }
func (f ForwardSpec) TargetAddr() string             { return f.targetAddr }
func (f ForwardSpec) TUN() algebraic.Option[TUNSpec] { return f.tun }

func (f ForwardSpec) IsReverseDynamic() bool {
	return f.IsValid() && f.direction == ForwardRemote && f.targetKind == ForwardEndpointInvalid && f.targetAddr == ""
}
func (f ForwardSpec) Equal(o ForwardSpec) bool {
	return f.IsValid() && o.IsValid() && f.direction == o.direction && f.bindKind == o.bindKind &&
		f.targetKind == o.targetKind && f.bindAddr == o.bindAddr && f.targetAddr == o.targetAddr && optEqualFunc(f.tun, o.tun, TUNSpec.Equal)
}

type ExecStreams struct {
	Stdin            io.Reader
	Stdout, Stderr   io.Writer
	PTY              algebraic.Option[PTYRequest]
	Env              map[string]string
	ForwardAgent     algebraic.Option[inventory.AgentSpec]
	ForwardX11       algebraic.Option[X11ForwardSpec]
	EscapeChar       algebraic.Option[option.EscapeCharSpec]
	OnPrivilegeReady func(secretSubmitted bool)
}

func ValidateExecStreamsForPlan(cmd execution.CommandPlan, streams ExecStreams, stdinPipeTaken bool) error {
	if _, hasScript := cmd.StdinPayload(); hasScript && (streams.Stdin != nil || stdinPipeTaken) {
		return domi18n.EF(ErrInvalidArgument, domi18n.KeyCommonMutuallyExclusive, domi18n.Str("first", "PlanKindScript"), domi18n.Str("second", "Stdin"))
	}
	return nil
}

type RemoteSession interface {
	StdinPipe() (io.WriteCloser, error)
	StdoutPipe() (io.Reader, error)
	StderrPipe() (io.Reader, error)
	Start(ctx context.Context, cmd execution.CommandPlan, streams ExecStreams) error
	StartShell(ctx context.Context, streams ExecStreams) error
	ResizePTY(ctx context.Context, size TerminalSize) error
	Signal(ctx context.Context, signal string) error
	Wait(ctx context.Context) (execution.ExecutionOutcome, error)
	Close() error
}

type SubsystemRemoteSession interface {
	StartSubsystem(ctx context.Context, subsystem string, streams ExecStreams) error
}

// 标识 PTY 模式经 SCM_RIGHTS 直传本机控制 TTY FD 给原生 OpenSSH ControlMaster 的会话；调用方须经 UsesDirectNativeTTY 判定。
type DirectTTYRemoteSession interface {
	UsesDirectNativeTTY() bool
}

func UsesDirectNativeTTY(sess RemoteSession) bool {
	if sess == nil {
		return false
	}
	if direct, ok := sess.(DirectTTYRemoteSession); ok {
		return direct.UsesDirectNativeTTY()
	}
	return false
}

type SessionOpener interface {
	OpenSession(ctx context.Context) (RemoteSession, error)
}

type TunnelTransport interface {
	DialTCP(ctx context.Context, target netaddr.HostPort) (net.Conn, error)
	ListenTCP(ctx context.Context, bindAddr string) (net.Listener, error)
	DialStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Conn, error)
	ListenStreamLocal(ctx context.Context, remoteSocket pathalg.RemotePath) (net.Listener, error)
	OpenTUN(ctx context.Context, spec TUNSpec) (io.ReadWriteCloser, error)
}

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

type DialerPort interface {
	DialHop(ctx context.Context, hop plan.HopSpec, hopDigest plan.HopDigest, parent TransportConn) (TransportConn, error)
}
