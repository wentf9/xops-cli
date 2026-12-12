package assembly

import (
	"context"
	"io"
	"net"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/internal/sshnet/hostkey"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/internal/sshnet/probe"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type (
	DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)
	RemoteFSFunc    func(ctx context.Context, conn ports.TransportConn) (ports.RemoteFSPort, error)
)

type ResolvedPorts struct {
	KeySigner          ports.KeySignerPort
	Escalator          ports.PrivilegeEscalationPort
	PrivilegedRemoteFS ports.PrivilegedRemoteFSPort
	ShellProbe         ports.ShellProbePort
	Forwarder          ports.ForwarderPort
	MCPForwarder       ports.ForwarderPort
	MuxSocket          ports.MuxSocketPort
}

type PortsWireInput struct {
	Runtime                      RuntimeConfig
	Vault                        VaultConfig
	Network                      NetworkConfig
	DisallowForwardAgent         bool
	DisallowForwardX11           bool
	AllowNativeUncheckedSessions bool
	NativeMuxAuth                *NativeMuxAuthHub
	OnMuxSocketActivity          func(context.Context, string, mux.SocketActivityKind)
	VerifiedHook                 ports.VerifiedConnectionHook
}

func ResolveDefaultPorts(in PortsWireInput) (rp ResolvedPorts, err error) {
	if rp.KeySigner, err = resolveDefaultKeySigner(in); err != nil {
		return ResolvedPorts{}, err
	}
	if rp.Escalator, rp.PrivilegedRemoteFS, rp.ShellProbe, err = resolvePrivAndProbePorts(in); err != nil {
		return ResolvedPorts{}, err
	}
	rp.Forwarder, rp.MCPForwarder = resolveForwarderPorts(in)
	rp.MuxSocket = resolveMuxSocketPort(in)
	return rp, nil
}

func resolveDefaultKeySigner(in PortsWireInput) (ports.KeySignerPort, error) {
	hasScopedKeys := in.Runtime.ScopedFS != nil && in.Vault.AllowedKeyFiles.IsValid()
	if in.Vault.KeySigner != nil || (in.Runtime.OperatorReadFS == nil && in.Vault.Agent == nil && !hasScopedKeys) {
		return in.Vault.KeySigner, nil
	}
	ks, err := dial.NewKeySigner(dial.KeySignerConfig{
		ReadFS: in.Runtime.OperatorReadFS, ScopedFS: in.Runtime.ScopedFS, AllowedKeyFiles: in.Vault.AllowedKeyFiles,
		Vault: in.Vault.Vault, Agent: in.Vault.Agent, Env: in.Runtime.Env, Entropy: in.Runtime.Entropy,
	})
	if err != nil {
		return nil, engineutil.WrapInitErr("sshnet/dial/keysigner", err)
	}
	return ks, nil
}

func resolvePrivAndProbePorts(in PortsWireInput) (ports.PrivilegeEscalationPort, ports.PrivilegedRemoteFSPort, ports.ShellProbePort, error) {
	esc := in.Network.PrivilegeEscalation
	if esc == nil {
		var err error
		if esc, err = priv.NewEscalator(priv.Config{Entropy: in.Runtime.Entropy, Clock: in.Runtime.Clock}); err != nil {
			return nil, nil, nil, engineutil.WrapInitErr("sshnet/priv", err)
		}
	}
	privRFS := in.Network.PrivilegedRemoteFS
	if privRFS == nil {
		if privStream, ok := esc.(ports.PrivilegedStreamPort); ok {
			var err error
			if privRFS, err = sftp.NewPrivilegedRemoteFSOpener(privStream, sftp.Config{}); err != nil {
				return nil, nil, nil, engineutil.WrapInitErr("sshnet/sftp/privileged", err)
			}
		}
	}
	shProbe := in.Network.ShellProbe
	if shProbe == nil {
		var err error
		if shProbe, err = probe.NewProber(probe.Config{}); err != nil {
			return nil, nil, nil, engineutil.WrapInitErr("sshnet/probe", err)
		}
	}
	return esc, privRFS, shProbe, nil
}

func resolveForwarderPorts(in PortsWireInput) (ports.ForwarderPort, ports.ForwarderPort) {
	if in.Network.Forwarder != nil {
		return in.Network.Forwarder, in.Network.Forwarder
	}
	fwd := forward.NewForwarder(forward.Config{
		TUNDevice: in.Network.TUNDevice, DNSResolver: in.Network.DNSResolver, AllowGatewayPorts: in.Network.ForwardAllowGatewayPorts,
		ReplaceStaleUnix: in.Network.ForwardReplaceStaleUnix, DiagnosticSink: in.Runtime.DiagnosticSink, Clock: in.Runtime.Clock,
	})
	mcpFwd := forward.NewForwarder(forward.Config{
		TUNDevice: in.Network.TUNDevice, DNSResolver: in.Network.DNSResolver, GatewayPorts: option.GatewayPortsNo,
		AllowGatewayPorts: false, ReplaceStaleUnix: false,
		DiagnosticSink: in.Runtime.DiagnosticSink, Clock: in.Runtime.Clock,
	})
	return fwd, mcpFwd
}

func resolveMuxSocketPort(in PortsWireInput) ports.MuxSocketPort {
	if in.Network.MuxSocket != nil {
		return in.Network.MuxSocket
	}
	muxCfg := mux.Config{
		Clock:              in.Runtime.Clock,
		OnSocketActivity:   in.OnMuxSocketActivity,
		DiagnosticSink:     in.Runtime.DiagnosticSink,
		Terminal:           in.Runtime.Terminal,
		ForwardAgentPolicy: mux.ForwardAgentPolicy{DisallowForwardAgent: in.DisallowForwardAgent},
		ForwardX11Policy:   mux.ForwardX11Policy{DisallowForwardX11: in.DisallowForwardX11},
	}
	if in.NativeMuxAuth != nil {
		muxCfg.WithAuthorizedNativeSession = in.NativeMuxAuth.WithAuthorizedSession
		muxCfg.WithAuthorizedNativeStdioFwd = in.NativeMuxAuth.WithAuthorizedStdioFwd
	}
	return mux.NewMuxSocket(muxCfg)
}

func BuildDialerPort(in PortsWireInput, rp ResolvedPorts) (ports.DialerPort, *HostTrustObserver, error) {
	base := in.Network.Dialer
	var obs *HostTrustObserver
	if base == nil {
		var err error
		if obs, err = buildHostTrustPort(in); err == nil {
			base, err = buildRealDialer(in, obs, rp.KeySigner)
		}
		if err != nil {
			return nil, nil, err
		}
	}
	if rp.MuxSocket != nil {
		base = &muxClientDialer{
			inner: base, mux: rp.MuxSocket, env: in.Runtime.Env, interaction: in.Runtime.Interaction,
			disallowForwardAgent: in.DisallowForwardAgent,
			disallowForwardX11:   in.DisallowForwardX11,
		}
	}
	if in.Network.RemoteFS != nil {
		base = &remoteFSDialer{inner: base, openFS: in.Network.RemoteFS}
	}
	return base, obs, nil
}

func buildHostTrustPort(in PortsWireInput) (*HostTrustObserver, error) {
	if in.Network.HostTrust != nil {
		return NewHostTrustObserver(in.Network.HostTrust), nil
	}
	if in.Runtime.ScopedFS == nil {
		return nil, domi18n.EF(engineutil.ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ScopedFS"))
	}
	homeOpt, khDir, err := engineutil.ResolveHostTrustDirs(in.Network.HomeDir, in.Network.KnownHostsDir, in.Runtime.Env)
	if err != nil {
		return nil, err
	}
	db, err := hostkey.NewKnownHostsDB(hostkey.Config{
		RootFS: in.Runtime.ScopedFS, DefaultDir: khDir, DefaultFileName: in.Network.KnownHostsFileName, HomeDir: homeOpt,
		MaxFileBytes: in.Network.KnownHostsMaxBytes, DNSResolver: in.Network.DNSResolver, HashHostnames: in.Network.HashKnownHosts,
		Entropy: in.Runtime.Entropy, Clock: in.Runtime.Clock, DiagnosticSink: in.Runtime.DiagnosticSink,
	})
	if err != nil {
		return nil, engineutil.WrapInitErr("KnownHostsDB", err)
	}
	return NewHostTrustObserver(db), nil
}

func buildRealDialer(in PortsWireInput, hostTrust ports.HostTrustPort, keySigner ports.KeySignerPort) (*dial.Dialer, error) {
	var x11Port ports.X11ForwardPort
	if !in.DisallowForwardX11 {
		x11Port = in.Network.X11Forward
	}
	d, err := dial.NewDialer(dial.Config{
		HostTrust: hostTrust, DNSResolver: in.Network.DNSResolver, Vault: in.Vault.Vault, KeySigner: keySigner, Agent: in.Vault.Agent,
		X11: x11Port, ReadFS: in.Runtime.OperatorReadFS, Process: in.Runtime.Process, Interaction: in.Runtime.Interaction,
		Clock: in.Runtime.Clock, Entropy: in.Runtime.Entropy, Env: in.Runtime.Env, DialContext: dial.DialContextFunc(in.Network.DialContext),
		OpenRemoteFS: sftp.Open, ClientVersion: in.Network.ClientVersion,
		DisallowForwardAgent: in.DisallowForwardAgent, DisallowForwardX11: in.DisallowForwardX11, DiagnosticSink: in.Runtime.DiagnosticSink,
		VerifiedHook: in.VerifiedHook,
	})
	return d, engineutil.WrapInitErr("sshnet/dial", err)
}

type (
	muxClientDialer struct {
		inner                ports.DialerPort
		mux                  ports.MuxSocketPort
		env                  ports.EnvPort
		interaction          ports.InteractionPort
		disallowForwardAgent bool
		disallowForwardX11   bool
	}
	remoteFSDialer struct {
		inner  ports.DialerPort
		openFS RemoteFSFunc
	}
	remoteFSConn struct {
		ports.TransportConn
		openFS RemoteFSFunc
	}
	waitDoneProvider          interface{ WaitDone() <-chan struct{} }
	forwardAgentCompatChecker interface {
		CheckForwardAgentCompat(requested algebraic.Option[inventory.AgentSpec]) error
	}
	forwardX11CompatChecker interface {
		CheckForwardX11Compat(requested algebraic.Option[ports.X11ForwardSpec]) error
	}
	subsystemStreamOpener interface {
		OpenSubsystemStream(ctx context.Context, subsystem string) (io.ReadWriteCloser, error)
	}
)

func (d *muxClientDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	if conn, used, err := ucsess.TryDialMuxClientForPolicy(ctx, d.mux, d.env, d.interaction, hop, dig, d.disallowForwardAgent, d.disallowForwardX11); err != nil || used {
		return conn, err
	}
	return d.inner.DialHop(ctx, hop, dig, parent)
}

func (d *remoteFSDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	if wrapped, ok := parent.(*remoteFSConn); ok {
		parent = wrapped.TransportConn
	}
	conn, err := d.inner.DialHop(ctx, hop, dig, parent)
	if err != nil {
		return nil, err
	}
	return &remoteFSConn{TransportConn: conn, openFS: d.openFS}, nil
}

func (c *remoteFSConn) OpenRemoteFS(ctx context.Context) (ports.RemoteFSPort, error) {
	return c.openFS(ctx, c.TransportConn)
}

func (c *remoteFSConn) WaitDone() <-chan struct{} {
	if wp, ok := c.TransportConn.(waitDoneProvider); ok {
		return wp.WaitDone()
	}
	return nil
}

func (c *remoteFSConn) ActiveChannels(ctx context.Context) (ports.ActiveChannelSnapshot, error) {
	return ports.QueryConnActiveChannels(ctx, c.TransportConn)
}

func (c *remoteFSConn) CheckForwardAgentCompat(requested algebraic.Option[inventory.AgentSpec]) error {
	if checker, ok := c.TransportConn.(forwardAgentCompatChecker); ok {
		return checker.CheckForwardAgentCompat(requested)
	}
	return nil
}

func (c *remoteFSConn) CheckForwardX11Compat(requested algebraic.Option[ports.X11ForwardSpec]) error {
	if checker, ok := c.TransportConn.(forwardX11CompatChecker); ok {
		return checker.CheckForwardX11Compat(requested)
	}
	return nil
}

func (c *remoteFSConn) OpenSubsystemStream(ctx context.Context, subsystem string) (io.ReadWriteCloser, error) {
	if sso, ok := c.TransportConn.(subsystemStreamOpener); ok {
		return sso.OpenSubsystemStream(ctx, subsystem)
	}
	return nil, ports.ErrUnsupported
}
