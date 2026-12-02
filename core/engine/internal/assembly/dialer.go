package assembly

import (
	"context"
	"io"
	"net"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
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

// DialContextFunc 与 RemoteFSFunc 定义底层网络拨号与外置自定义/仿真传输的远端文件系统工厂签名，用于构造底层拨号适配链；
// 由父包 core/engine 以类型别名重导出。注意：RemoteFSFunc 仅接收协议无关的 ports.TransportConn（不可访问未导出 *ssh.Client），
// 专用于自定义或仿真 Dialer 覆写；真实 sshnet/sftp 已在 BuildDialerPort 中直接经 dial.Config.OpenRemoteFS 注入 sftp.Open。
type (
	DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)
	RemoteFSFunc    func(ctx context.Context, conn ports.TransportConn) (ports.RemoteFSPort, error)
)

// ResolvedPorts 保存经默认补齐后的全部协议出站端口实例（含物理隔离的 MCPForwarder）。
type ResolvedPorts struct {
	KeySigner          ports.KeySignerPort
	Escalator          ports.PrivilegeEscalationPort
	PrivilegedRemoteFS ports.PrivilegedRemoteFSPort
	ShellProbe         ports.ShellProbePort
	Forwarder          ports.ForwarderPort
	MCPForwarder       ports.ForwarderPort
	MuxSocket          ports.MuxSocketPort
}

// PortsWireInput 封装装配默认协议端口与真实拨号链所需的全量配置参数。
type PortsWireInput struct {
	Clock                        ports.Clock
	Entropy                      ports.Entropy
	ScopedFS                     ports.ScopedRootFS
	OperatorReadFS               ports.OperatorReadFS
	HostTrust                    ports.HostTrustPort
	KnownHostsDir                algebraic.Option[pathalg.LocalDir]
	HomeDir                      algebraic.Option[pathalg.LocalDir]
	KnownHostsFileName           string
	KnownHostsMaxBytes           int64
	HashKnownHosts               bool
	DNSResolver                  ports.DNSResolverPort
	Env                          ports.EnvPort
	Terminal                     ports.TerminalPort
	Process                      ports.ProcessPort
	Interaction                  ports.InteractionPort
	Vault                        ports.SecretVault
	KeySigner                    ports.KeySignerPort
	Agent                        ports.SSHAgentPort
	DiagnosticSink               ports.DiagnosticSink
	DisallowForwardAgent         bool
	GlobalOptions                option.OptionLayer
	AllowNativeUncheckedSessions bool
	NativeMuxAuth                *NativeMuxAuthHub
	PrivilegeEscalation          ports.PrivilegeEscalationPort
	PrivilegedRemoteFS           ports.PrivilegedRemoteFSPort
	ShellProbe                   ports.ShellProbePort
	Forwarder                    ports.ForwarderPort
	TUNDevice                    ports.TUNDevicePort
	MuxSocket                    ports.MuxSocketPort
	Dialer                       ports.DialerPort
	RemoteFS                     RemoteFSFunc
	DialContext                  DialContextFunc
	ClientVersion                string
	ForwardAllowGatewayPorts     bool
	ForwardReplaceStaleUnix      bool
	OnMuxSocketActivity          func(context.Context, string, mux.SocketActivityKind)
}

// ResolveDefaultPorts 为未显式注入的可选协议端口装配真实 sshnet/* 生产默认实现。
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
	if in.KeySigner != nil || (in.OperatorReadFS == nil && in.Agent == nil) {
		return in.KeySigner, nil
	}
	ks, err := dial.NewKeySigner(dial.KeySignerConfig{
		ReadFS: in.OperatorReadFS, Vault: in.Vault, Agent: in.Agent, Env: in.Env, Entropy: in.Entropy,
	})
	if err != nil {
		return nil, engineutil.WrapInitErr("sshnet/dial/keysigner", err)
	}
	return ks, nil
}

func resolvePrivAndProbePorts(in PortsWireInput) (ports.PrivilegeEscalationPort, ports.PrivilegedRemoteFSPort, ports.ShellProbePort, error) {
	esc := in.PrivilegeEscalation
	if esc == nil {
		var err error
		if esc, err = priv.NewEscalator(priv.Config{Entropy: in.Entropy, Clock: in.Clock}); err != nil {
			return nil, nil, nil, engineutil.WrapInitErr("sshnet/priv", err)
		}
	}
	privRFS := in.PrivilegedRemoteFS
	if privRFS == nil {
		if privStream, ok := esc.(ports.PrivilegedStreamPort); ok {
			var err error
			if privRFS, err = sftp.NewPrivilegedRemoteFSOpener(privStream, sftp.Config{}); err != nil {
				return nil, nil, nil, engineutil.WrapInitErr("sshnet/sftp/privileged", err)
			}
		}
	}
	shProbe := in.ShellProbe
	if shProbe == nil {
		var err error
		if shProbe, err = probe.NewProber(probe.Config{}); err != nil {
			return nil, nil, nil, engineutil.WrapInitErr("sshnet/probe", err)
		}
	}
	return esc, privRFS, shProbe, nil
}

func resolveForwarderPorts(in PortsWireInput) (ports.ForwarderPort, ports.ForwarderPort) {
	if in.Forwarder != nil {
		return in.Forwarder, in.Forwarder
	}
	fwd := forward.NewForwarder(forward.Config{
		TUNDevice: in.TUNDevice, DNSResolver: in.DNSResolver, AllowGatewayPorts: in.ForwardAllowGatewayPorts,
		ReplaceStaleUnix: in.ForwardReplaceStaleUnix, DiagnosticSink: in.DiagnosticSink, Clock: in.Clock,
	})
	// MCP 独立受限转发器：无论 Engine 是否放开 ForwardAllowGatewayPorts / ForwardReplaceStaleUnix，均锁定回环与禁删既有路径（ADR-019 v2.2 S3-Q1）。
	mcpFwd := forward.NewForwarder(forward.Config{
		TUNDevice: in.TUNDevice, DNSResolver: in.DNSResolver, GatewayPorts: option.GatewayPortsNo,
		AllowGatewayPorts: false, ReplaceStaleUnix: false,
		DiagnosticSink: in.DiagnosticSink, Clock: in.Clock,
	})
	return fwd, mcpFwd
}

func resolveMuxSocketPort(in PortsWireInput) ports.MuxSocketPort {
	if in.MuxSocket != nil {
		return in.MuxSocket
	}
	muxCfg := mux.Config{
		Clock:              in.Clock,
		OnSocketActivity:   in.OnMuxSocketActivity,
		DiagnosticSink:     in.DiagnosticSink,
		Terminal:           in.Terminal,
		ForwardAgentPolicy: mux.ForwardAgentPolicy{DisallowForwardAgent: in.DisallowForwardAgent},
	}
	if in.NativeMuxAuth != nil {
		muxCfg.WithAuthorizedNativeSession = in.NativeMuxAuth.WithAuthorizedSession
		muxCfg.WithAuthorizedNativeStdioFwd = in.NativeMuxAuth.WithAuthorizedStdioFwd
	}
	return mux.NewMuxSocket(muxCfg)
}

// BuildDialerPort 构造完整拨号器链（含主机信任观测器、透明 ControlMaster 客户端复用与可选 RemoteFS 覆写）。
func BuildDialerPort(in PortsWireInput, rp ResolvedPorts) (ports.DialerPort, *HostTrustObserver, error) {
	base := in.Dialer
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
	// 透明客户端 ControlMaster 复用适配器：位于真实/仿真拨号器外层、RemoteFS 覆写内层，确保 Exec 与 SFTP 统一复用活跃主进程。
	if rp.MuxSocket != nil {
		base = &muxClientDialer{
			inner: base, mux: rp.MuxSocket, env: in.Env, interaction: in.Interaction,
			disallowForwardAgent: in.DisallowForwardAgent,
		}
	}
	if in.RemoteFS != nil {
		base = &remoteFSDialer{inner: base, openFS: in.RemoteFS}
	}
	return base, obs, nil
}

func buildHostTrustPort(in PortsWireInput) (*HostTrustObserver, error) {
	if in.HostTrust != nil {
		return NewHostTrustObserver(in.HostTrust), nil
	}
	if in.ScopedFS == nil {
		return nil, domi18n.EF(engineutil.ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ScopedFS"))
	}
	homeOpt, khDir, err := engineutil.ResolveHostTrustDirs(in.HomeDir, in.KnownHostsDir, in.Env)
	if err != nil {
		return nil, err
	}
	db, err := hostkey.NewKnownHostsDB(hostkey.Config{
		RootFS: in.ScopedFS, DefaultDir: khDir, DefaultFileName: in.KnownHostsFileName, HomeDir: homeOpt,
		MaxFileBytes: in.KnownHostsMaxBytes, DNSResolver: in.DNSResolver, HashHostnames: in.HashKnownHosts,
		Entropy: in.Entropy, Clock: in.Clock, DiagnosticSink: in.DiagnosticSink,
	})
	if err != nil {
		return nil, engineutil.WrapInitErr("KnownHostsDB", err)
	}
	return NewHostTrustObserver(db), nil
}

func buildRealDialer(in PortsWireInput, hostTrust ports.HostTrustPort, keySigner ports.KeySignerPort) (*dial.Dialer, error) {
	d, err := dial.NewDialer(dial.Config{
		HostTrust: hostTrust, DNSResolver: in.DNSResolver, Vault: in.Vault, KeySigner: keySigner, Agent: in.Agent,
		ReadFS: in.OperatorReadFS, Process: in.Process, Interaction: in.Interaction,
		Clock: in.Clock, Env: in.Env, DialContext: dial.DialContextFunc(in.DialContext),
		OpenRemoteFS: sftp.Open, ClientVersion: in.ClientVersion,
		DisallowForwardAgent: in.DisallowForwardAgent, DiagnosticSink: in.DiagnosticSink,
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
	subsystemStreamOpener interface {
		OpenSubsystemStream(ctx context.Context, subsystem string) (io.ReadWriteCloser, error)
	}
)

func (d *muxClientDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	if d.disallowForwardAgent {
		if conn, used, err := ucsess.TryDialMuxClientWithForwardAgent(ctx, d.mux, d.env, d.interaction, hop, dig, algebraic.None[inventory.AgentSpec]()); err != nil || used {
			return conn, err
		}
	} else if conn, used, err := ucsess.TryDialMuxClient(ctx, d.mux, d.env, d.interaction, hop, dig); err != nil || used {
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

func (c *remoteFSConn) OpenSubsystemStream(ctx context.Context, subsystem string) (io.ReadWriteCloser, error) {
	if sso, ok := c.TransportConn.(subsystemStreamOpener); ok {
		return sso.OpenSubsystemStream(ctx, subsystem)
	}
	return nil, ports.ErrUnsupported
}
