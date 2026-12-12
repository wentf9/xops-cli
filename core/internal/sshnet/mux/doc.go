// Package mux 实现 OpenSSH PROTOCOL.mux v4 控制面与跨平台流式多路复用适配器。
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

type ProxyHandler func(ctx context.Context, conn net.Conn, upstream ports.TransportConn) error

type SocketActivityKind uint8

const (
	SocketActivityTouch SocketActivityKind = iota + 1
	SocketActivityClientEnter
	SocketActivityClientLeave
	SocketActivityClosed
)

type MasterMeta struct {
	User               algebraic.Option[option.Username]
	HopCount           uint32
	Persist            option.ControlPersistSpec
	PersistRemainingFn func() algebraic.Option[algebraic.Duration]
}

type ForwardAgentPolicy struct {
	Enabled              bool
	DisallowForwardAgent bool
	BoundAgent           algebraic.Option[inventory.AgentSpec]
}

type ForwardX11Policy struct {
	Enabled            bool
	AllowTrusted       bool
	DisallowForwardX11 bool
}

type Config struct {
	KeepStaleSocket  bool
	HandshakeTimeout time.Duration
	// Clock 仅用于 conninfo 时长统计；套接字 SetDeadline 恒用系统墙钟防虚拟时钟误超时。
	Clock                        ports.Clock
	SelfPID                      uint32
	OnActivity                   func()
	OnSocketActivity             func(ctx context.Context, socketAddr string, kind SocketActivityKind)
	ProxyHandler                 ProxyHandler
	DiagnosticSink               ports.DiagnosticSink
	Terminal                     ports.TerminalPort
	MasterMeta                   MasterMeta
	ForwardAgentPolicy           ForwardAgentPolicy
	ForwardX11Policy             ForwardX11Policy
	AllowNativeUncheckedSessions bool
	WithAuthorizedNativeSession  NativeSessionScopeFunc
	WithAuthorizedNativeStdioFwd NativeStdioFwdScopeFunc
}

//xops:opaque
//xops:failclosed
type MuxSocket struct {
	keepStale                 bool
	handshakeTimeout          time.Duration
	clock                     ports.Clock
	selfPID                   uint32
	onActivity                func()
	onSocketActivity          func(ctx context.Context, socketAddr string, kind SocketActivityKind)
	proxyHandler              ProxyHandler
	diagSink                  ports.DiagnosticSink
	terminal                  ports.TerminalPort
	masterMeta                MasterMeta
	forwardAgentPolicy        ForwardAgentPolicy
	forwardX11Policy          ForwardX11Policy
	allowNativeUnchecked      bool
	withAuthorizedNativeSess  NativeSessionScopeFunc
	withAuthorizedNativeStdio NativeStdioFwdScopeFunc
	boundMu                   sync.Mutex
	boundPaths                map[string]string
	valid                     bool
}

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
		keepStale:                 cfg.KeepStaleSocket,
		handshakeTimeout:          timeout,
		clock:                     cfg.Clock,
		selfPID:                   pid,
		onActivity:                cfg.OnActivity,
		onSocketActivity:          cfg.OnSocketActivity,
		proxyHandler:              cfg.ProxyHandler,
		diagSink:                  cfg.DiagnosticSink,
		terminal:                  cfg.Terminal,
		masterMeta:                cfg.MasterMeta,
		forwardAgentPolicy:        cfg.ForwardAgentPolicy,
		forwardX11Policy:          cfg.ForwardX11Policy,
		allowNativeUnchecked:      cfg.AllowNativeUncheckedSessions,
		withAuthorizedNativeSess:  cfg.WithAuthorizedNativeSession,
		withAuthorizedNativeStdio: cfg.WithAuthorizedNativeStdioFwd,
		boundPaths:                make(map[string]string),
		valid:                     true,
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
	// OS 内核按真实墙钟解释 SetDeadline，绝不用虚拟时钟。
	dl := time.Now().Add(m.handshakeTimeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		return ctxDL
	}
	return dl
}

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

func (m *MuxSocket) Probe(ctx context.Context, socketPath pathalg.LocalSourcePath) (ports.MuxControlResponse, error) {
	if err := m.checkReady(ctx); err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	ctrlPath, err := toControlSocketPath(socketPath)
	if err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	st, err := osfs.ProbeStaleUnixSocket(ctx, ctrlPath)
	if err != nil {
		if isMuxUnavailableErr(err) {
			return ports.NewMuxControlResponse(false, 0, "not running")
		}
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	switch st {
	case osfs.SocketProbeMissing, osfs.SocketProbeStale:
		return ports.NewMuxControlResponse(false, 0, "not running")
	case osfs.SocketProbeNotSocket:
		return algebraic.Zero[ports.MuxControlResponse](), domi18n.WrapSentinel(ports.ErrMuxUnavailable, domi18n.E(domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "control_socket_path")))
	}
	return m.probeLiveSocket(ctx, ctrlPath)
}

func (m *MuxSocket) withClientHello(ctx context.Context, ctrlPath osfs.ControlSocketPath, fn func(conn *net.UnixConn, exts map[string]string) error) (osfs.PeerCred, bool, error) {
	conn, cred, err := m.dialVerified(ctx, ctrlPath)
	if err != nil {
		return algebraic.Zero[osfs.PeerCred](), false, err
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
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	return ports.NewMuxControlResponse(true, pid, "alive")
}

func (m *MuxSocket) Control(ctx context.Context, req ports.MuxControlRequest) (ports.MuxControlResponse, error) {
	if err := m.checkReady(ctx); err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	if !req.IsValid() || req.Action() == ports.MuxActionProxy {
		return algebraic.Zero[ports.MuxControlResponse](), domi18n.EF(ports.ErrInvalidArgument, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "MuxControlRequest"))
	}
	ctrlPath, err := toControlSocketPath(req.SocketPath())
	if err != nil {
		return algebraic.Zero[ports.MuxControlResponse](), err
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
		return algebraic.Zero[ports.MuxControlResponse](), err
	}
	return resp, nil
}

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
	x11Pol, x11PolErr := parseMasterForwardX11(exts)
	hasX11Pol := x11PolErr == nil
	if caps.Has(muxstream.CapXOpsStreamMux) {
		m.emitDiag(ctx, 1, "mux", endpoint.String(), "attached to xops-stream-mux ControlMaster")
	} else {
		m.emitDiag(ctx, 1, "mux", endpoint.String(), "attached to native OpenSSH PROTOCOL.mux v4 ControlMaster")
	}
	return newMuxTransportConn(m, ctrlPath, hopDigest, endpoint, caps, masterPID, agentPol, hasAgentPol, x11Pol, hasX11Pol, x11PolErr, formatPeerDetail(cred))
}

func (m *MuxSocket) dialVerified(ctx context.Context, ctrlPath osfs.ControlSocketPath) (*net.UnixConn, osfs.PeerCred, error) {
	conn, cred, err := osfs.DialUnixVerified(ctx, ctrlPath)
	if err != nil {
		if isMuxUnavailableErr(err) {
			return nil, algebraic.Zero[osfs.PeerCred](), domi18n.WrapSentinel(ports.ErrMuxUnavailable, err)
		}
		if errors.Is(err, osfs.ErrUnauthorizedPeer) {
			return nil, algebraic.Zero[osfs.PeerCred](), domi18n.WrapSentinel(ports.ErrPermissionDenied, err)
		}
		return nil, algebraic.Zero[osfs.PeerCred](), err
	}
	_ = conn.SetDeadline(m.handshakeDeadline(ctx))
	return conn, cred, nil
}
