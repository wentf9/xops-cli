package engineutil

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	"github.com/wentf9/xops-cli/core/internal/sshnet/forward"
	"github.com/wentf9/xops-cli/core/internal/sshnet/hostkey"
	"github.com/wentf9/xops-cli/core/internal/sshnet/mux"
	"github.com/wentf9/xops-cli/core/internal/sshnet/priv"
	"github.com/wentf9/xops-cli/core/internal/sshnet/probe"
	"github.com/wentf9/xops-cli/core/internal/sshnet/sftp"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

// DialContextFunc 与 RemoteFSFunc 与 core/engine 保持同构签名，用于构造底层拨号适配链。
type (
	DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)
	RemoteFSFunc    func(ctx context.Context, conn ports.TransportConn) (ports.RemoteFSPort, error)
)

// HostTrustObserver 在 ports.HostTrustPort 外层只读记录最近经校验通过或合法登记的 (Endpoint -> KeyFingerprint)，
// 遇冲突或吊销立即驱逐旧记录，支撑 INV-F2 首连暂存探测返回真实服务端指纹（零伪造）。
type HostTrustObserver struct {
	inner ports.HostTrustPort
	mu    sync.Mutex
	byEP  map[string]inventory.KeyFingerprint
}

// NewHostTrustObserver 包装底层 HostTrustPort 并建立主机指纹只读观测表。
func NewHostTrustObserver(inner ports.HostTrustPort) *HostTrustObserver {
	return &HostTrustObserver{inner: inner, byEP: map[string]inventory.KeyFingerprint{}}
}

// PreferredAlgorithms 透传至底层主机信任库。
func (o *HostTrustObserver) PreferredAlgorithms(ctx context.Context, ep netaddr.Endpoint, kh option.KnownHostsList) ([]string, error) {
	return o.inner.PreferredAlgorithms(ctx, ep, kh)
}

// VerifyHostKey 透传校验并按结果更新或驱逐观测缓存。
func (o *HostTrustObserver) VerifyHostKey(ctx context.Context, req ports.HostTrustRequest) (ports.HostTrustCheck, error) {
	chk, err := o.inner.VerifyHostKey(ctx, req)
	if err == nil && chk.Endpoint().IsValid() {
		switch chk.Status() {
		case ports.HostTrustTrusted:
			o.set(chk.Endpoint(), chk.Presented().Fingerprint(), chk.Presented().IsValid())
		case ports.HostTrustMismatch, ports.HostTrustRevoked:
			o.set(chk.Endpoint(), ZeroVal[inventory.KeyFingerprint](), false)
		}
	}
	return chk, err
}

// RecordHostKey 透传记录已知主机密钥并在成功时缓存其指纹。
func (o *HostTrustObserver) RecordHostKey(ctx context.Context, ep netaddr.Endpoint, key ports.PublicKeyInfo, kh option.KnownHostsList) error {
	err := o.inner.RecordHostKey(ctx, ep, key, kh)
	if err == nil && ep.IsValid() && key.IsValid() {
		o.set(ep, key.Fingerprint(), true)
	}
	return err
}

func (o *HostTrustObserver) set(ep netaddr.Endpoint, fp inventory.KeyFingerprint, keep bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if keep {
		o.byEP[ep.String()] = fp
		return
	}
	delete(o.byEP, ep.String())
}

// Lookup 查询指定端点最近观测到的可信服务端主机密钥指纹。
func (o *HostTrustObserver) Lookup(ep netaddr.Endpoint) (inventory.KeyFingerprint, bool) {
	if o == nil || !ep.IsValid() {
		return ZeroVal[inventory.KeyFingerprint](), false
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	fp, ok := o.byEP[ep.String()]
	return fp, ok && fp.IsValid()
}

// ResolvedPorts 保存经默认补齐后的全部协议出站端口实例。
type ResolvedPorts struct {
	KeySigner  ports.KeySignerPort
	Escalator  ports.PrivilegeEscalationPort
	ShellProbe ports.ShellProbePort
	Forwarder  ports.ForwarderPort
	MuxSocket  ports.MuxSocketPort
}

// PortsWireInput 封装装配默认协议端口与真实拨号链所需的全量配置参数。
type PortsWireInput struct {
	Clock                    ports.Clock
	Entropy                  ports.Entropy
	ScopedFS                 ports.ScopedRootFS
	OperatorReadFS           ports.OperatorReadFS
	HostTrust                ports.HostTrustPort
	KnownHostsDir            algebraic.Option[pathalg.LocalDir]
	HomeDir                  algebraic.Option[pathalg.LocalDir]
	KnownHostsFileName       string
	KnownHostsMaxBytes       int64
	HashKnownHosts           bool
	SSHFPLookup              ports.SSHFPLookupPort
	Env                      ports.EnvPort
	Process                  ports.ProcessPort
	Interaction              ports.InteractionPort
	Vault                    ports.SecretVault
	KeySigner                ports.KeySignerPort
	Agent                    ports.SSHAgentPort
	PrivilegeEscalation      ports.PrivilegeEscalationPort
	ShellProbe               ports.ShellProbePort
	Forwarder                ports.ForwarderPort
	TUNDevice                ports.TUNDevicePort
	MuxSocket                ports.MuxSocketPort
	Dialer                   ports.DialerPort
	RemoteFS                 RemoteFSFunc
	DialContext              DialContextFunc
	ClientVersion            string
	ForwardAllowGatewayPorts bool
	ForwardReplaceStaleUnix  bool
	OnMuxSocketActivity      func(context.Context, string, mux.SocketActivityKind)
}

// ResolveDefaultPorts 为未显式注入的可选协议端口装配真实 sshnet/* 生产默认实现。
func ResolveDefaultPorts(in PortsWireInput) (rp ResolvedPorts, err error) {
	rp.KeySigner = in.KeySigner
	if rp.KeySigner == nil && (in.OperatorReadFS != nil || in.Agent != nil) {
		if rp.KeySigner, err = dial.NewKeySigner(dial.KeySignerConfig{
			ReadFS: in.OperatorReadFS, Vault: in.Vault, Agent: in.Agent, Env: in.Env, Entropy: in.Entropy,
		}); err != nil {
			return ResolvedPorts{}, WrapInitErr("sshnet/dial/keysigner", err)
		}
	}
	rp.Escalator = in.PrivilegeEscalation
	if rp.Escalator == nil {
		if rp.Escalator, err = priv.NewEscalator(priv.Config{Entropy: in.Entropy, Clock: in.Clock}); err != nil {
			return ResolvedPorts{}, WrapInitErr("sshnet/priv", err)
		}
	}
	rp.ShellProbe = in.ShellProbe
	if rp.ShellProbe == nil {
		if rp.ShellProbe, err = probe.NewProber(probe.Config{}); err != nil {
			return ResolvedPorts{}, WrapInitErr("sshnet/probe", err)
		}
	}
	rp.Forwarder = in.Forwarder
	if rp.Forwarder == nil {
		rp.Forwarder = forward.NewForwarder(forward.Config{
			TUNDevice: in.TUNDevice, AllowGatewayPorts: in.ForwardAllowGatewayPorts,
			ReplaceStaleUnix: in.ForwardReplaceStaleUnix, Clock: in.Clock,
		})
	}
	rp.MuxSocket = in.MuxSocket
	if rp.MuxSocket == nil {
		rp.MuxSocket = mux.NewMuxSocket(mux.Config{Clock: in.Clock, OnSocketActivity: in.OnMuxSocketActivity})
	}
	return rp, nil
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
		base = &muxClientDialer{inner: base, mux: rp.MuxSocket, env: in.Env, interaction: in.Interaction}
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
		return nil, domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ScopedFS"))
	}
	homeOpt, khDir, err := ResolveHostTrustDirs(in.HomeDir, in.KnownHostsDir, in.Env)
	if err != nil {
		return nil, err
	}
	db, err := hostkey.NewKnownHostsDB(hostkey.Config{
		RootFS: in.ScopedFS, DefaultDir: khDir, DefaultFileName: in.KnownHostsFileName, HomeDir: homeOpt,
		MaxFileBytes: in.KnownHostsMaxBytes, SSHFPLookup: in.SSHFPLookup, HashHostnames: in.HashKnownHosts,
		Entropy: in.Entropy, Clock: in.Clock,
	})
	if err != nil {
		return nil, WrapInitErr("KnownHostsDB", err)
	}
	return NewHostTrustObserver(db), nil
}

func buildRealDialer(in PortsWireInput, hostTrust ports.HostTrustPort, keySigner ports.KeySignerPort) (*dial.Dialer, error) {
	d, err := dial.NewDialer(dial.Config{
		HostTrust: hostTrust, Vault: in.Vault, KeySigner: keySigner, Agent: in.Agent,
		ReadFS: in.OperatorReadFS, Process: in.Process, Interaction: in.Interaction,
		Clock: in.Clock, Env: in.Env, DialContext: dial.DialContextFunc(in.DialContext),
		OpenRemoteFS: sftp.Open, ClientVersion: in.ClientVersion,
	})
	return d, WrapInitErr("sshnet/dial", err)
}

type (
	muxClientDialer struct {
		inner       ports.DialerPort
		mux         ports.MuxSocketPort
		env         ports.EnvPort
		interaction ports.InteractionPort
	}
	remoteFSDialer struct {
		inner  ports.DialerPort
		openFS RemoteFSFunc
	}
	remoteFSConn struct {
		ports.TransportConn
		openFS RemoteFSFunc
	}
	waitDoneProvider      interface{ WaitDone() <-chan struct{} }
	subsystemStreamOpener interface {
		OpenSubsystemStream(ctx context.Context, subsystem string) (io.ReadWriteCloser, error)
	}
)

func (d *muxClientDialer) DialHop(ctx context.Context, hop plan.HopSpec, dig plan.HopDigest, parent ports.TransportConn) (ports.TransportConn, error) {
	if conn, used, err := ucsess.TryDialMuxClient(ctx, d.mux, d.env, d.interaction, hop, dig); err != nil || used {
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

func (c *remoteFSConn) OpenSubsystemStream(ctx context.Context, subsystem string) (io.ReadWriteCloser, error) {
	if sso, ok := c.TransportConn.(subsystemStreamOpener); ok {
		return sso.OpenSubsystemStream(ctx, subsystem)
	}
	return nil, ports.ErrUnsupported
}

type pendingRefBridge struct{ inv atomic.Pointer[ucinv.Service] }

func (b *pendingRefBridge) ActivePendingSecretRefs() []inventory.PendingSecretRef {
	if inv := b.inv.Load(); inv != nil {
		return inv.ActivePendingSecretRefs()
	}
	return nil
}

// ServicesWireInput 封装装配 Engine 全部 6 大用例服务所需的运行期依赖与参数。
type ServicesWireInput struct {
	Gate                         *gate.Gate
	Pool                         *pool.Pool
	Bus                          *events.SystemBus
	Clock                        ports.Clock
	Entropy                      ports.Entropy
	ScopedFS                     ports.ScopedRootFS
	OperatorReadFS               ports.OperatorReadFS
	Env                          ports.EnvPort
	Terminal                     ports.TerminalPort
	OpenSSH                      ports.OpenSSHConfigSource
	Interaction                  ports.InteractionPort
	Vault                        ports.SecretVault
	VaultControl                 ports.VaultControlPort
	InventoryStore               ports.InventoryStore
	JournalStore                 ports.JournalStore
	Importers                    []ports.FormatImporter
	KnownStores                  []string
	DefaultEnrollTTL             algebraic.Option[algebraic.Duration]
	TUNDevice                    ports.TUNDevicePort
	GlobalOptions                option.OptionLayer
	MaxJumpDepth                 int
	TransferDefaultConcurrency   int
	TransferDefaultChunkSize     int64
	TransferDefaultMaxReadBytes  int64
	AutomationDefaultConcurrency int
	AutomationMaxScriptBytes     int64
	AutomationMaxTemplateBytes   int64
	AutomationMaxCopyBytes       int64
	Ports                        ResolvedPorts
}

// AssembledServices 保存已完整接线的 6 大用例服务及物理零 OperatorReadFS 的 MCP 沙箱视图。
type AssembledServices struct {
	Inventory     *ucinv.Service
	Credential    *uccred.Service
	Session       *ucsess.Service
	Transfer      *uctrans.Service
	MCPTransfer   *uctrans.Service
	Automation    *ucauto.Service
	MCPAutomation *ucauto.Service
	Observability *ucobs.Service
}

// AssembleServices 按依赖顺序装配 credential、inventory、session、transfer、automation 与 observability 全部用例服务。
func AssembleServices(in ServicesWireInput) (AssembledServices, error) {
	var out AssembledServices
	var err error
	bridge := &pendingRefBridge{}
	if in.Vault != nil {
		if out.Credential, err = uccred.NewService(uccred.ServiceConfig{
			Gate: in.Gate, Vault: in.Vault, VaultControl: in.VaultControl, Store: in.InventoryStore,
			Interaction: in.Interaction, Clock: in.Clock, Entropy: in.Entropy, PendingRefs: bridge,
		}); err != nil {
			return AssembledServices{}, WrapInitErr("credential service", err)
		}
	}
	if out.Inventory, err = ucinv.NewService(ucinv.ServiceConfig{
		OpenSSH: in.OpenSSH, Env: in.Env, GlobalOptions: in.GlobalOptions, MaxJumpDepth: in.MaxJumpDepth,
		Store: in.InventoryStore, Gate: in.Gate, Vault: in.Vault, VaultControl: in.VaultControl,
		KeySigner: in.Ports.KeySigner, Interaction: in.Interaction, Credential: out.Credential,
		Clock: in.Clock, Entropy: in.Entropy, Importers: in.Importers, KnownStores: in.KnownStores,
		DefaultEnrollTTL: in.DefaultEnrollTTL.OrElse(ZeroVal[algebraic.Duration]()),
	}); err != nil {
		return AssembledServices{}, WrapInitErr("inventory service", err)
	}
	bridge.inv.Store(out.Inventory)
	if out.Session, err = ucsess.NewService(ucsess.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Clock, Env: in.Env, Terminal: in.Terminal,
		Escalator: in.Ports.Escalator, Vault: in.Vault, Interaction: in.Interaction,
		ShellProbe: in.Ports.ShellProbe, Forwarder: in.Ports.Forwarder, TUNDevice: in.TUNDevice, MuxSocket: in.Ports.MuxSocket,
	}); err != nil {
		return AssembledServices{}, WrapInitErr("session service", err)
	}
	if err = assembleTransferAutoObs(in, &out); err != nil {
		return AssembledServices{}, err
	}
	return out, nil
}

func assembleTransferAutoObs(in ServicesWireInput, out *AssembledServices) (err error) {
	if out.Transfer, err = uctrans.NewService(uctrans.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Clock, Entropy: in.Entropy, ScopedFS: in.ScopedFS,
		OperatorReadFS: in.OperatorReadFS, Journals: in.JournalStore, SystemBus: in.Bus,
		DefaultChunkSize: in.TransferDefaultChunkSize, DefaultMaxReadBytes: in.TransferDefaultMaxReadBytes, DefaultConcurrency: in.TransferDefaultConcurrency,
	}); err != nil {
		return WrapInitErr("transfer service", err)
	}
	// 派生共享活跃句柄表但物理 0 OperatorReadFS 的 MCP 沙箱传输视图，消除同进程 InspectTransfer 视角分裂。
	out.MCPTransfer = out.Transfer.WithoutOperatorReadFS()
	aCfg := ucauto.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Clock, Entropy: in.Entropy, Env: in.Env, ScopedFS: in.ScopedFS,
		OperatorReadFS: in.OperatorReadFS, Inventory: out.Inventory, SystemBus: in.Bus, DefaultConcurrency: in.AutomationDefaultConcurrency,
		MaxScriptBytes: in.AutomationMaxScriptBytes, MaxTemplateBytes: in.AutomationMaxTemplateBytes, MaxCopyBytes: in.AutomationMaxCopyBytes,
	}
	if out.Automation, err = ucauto.NewService(aCfg); err != nil {
		return WrapInitErr("automation service", err)
	}
	out.MCPAutomation = out.Automation
	if in.OperatorReadFS != nil {
		aCfg.OperatorReadFS = nil
		if out.MCPAutomation, err = ucauto.NewService(aCfg); err != nil {
			return WrapInitErr("MCP sandbox automation service", err)
		}
	}
	out.Observability, err = ucobs.NewService(ucobs.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Clock, Entropy: in.Entropy, Env: in.Env,
		ScopedFS: in.ScopedFS, Forwarder: in.Ports.Forwarder, ShellProbe: in.Ports.ShellProbe, SystemBus: in.Bus,
	})
	return WrapInitErr("observability service", err)
}

// ProbePendingEnrollment 经 gate.WithAuthorized[CapInspect] 包裹 pool.WithLease 执行首连暂存握手，
// 并返回经 HostTrustObserver 核验的真实服务端主机密钥指纹（INV-F2 零伪造闭环）。
func ProbePendingEnrollment(
	ctx context.Context,
	g *gate.Gate,
	p *pool.Pool,
	inv *ucinv.Service,
	obs *HostTrustObserver,
	//xops:borrowed
	lease *ucinv.PendingEnrollmentLease,
	cliOpts option.OptionLayer,
	risk algebraic.Option[security.RiskLevel],
	approval algebraic.Option[gate.ApprovalSubmission],
	stream *events.OperationStream,
) (zeroFP inventory.KeyFingerprint, err error) {
	if r, ok := risk.Get(); ok && !r.IsValid() {
		return zeroFP, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "Risk"))
	}
	if obs == nil {
		return zeroFP, domi18n.EF(ErrUnsupported, domi18n.KeyEngineHostKeyObserverUnsup)
	}
	res, err := inv.ResolvePendingEnrollmentTarget(ctx, lease, cliOpts)
	if err != nil {
		return zeroFP, err
	}
	targetHop, ok := res.Plan().Target()
	if !ok {
		return zeroFP, domi18n.EF(ErrInvalidRequest, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "pending_connection_plan"))
	}
	ep := targetHop.Endpoint()
	gateReq, err := uccred.BuildGateRequest[security.CapInspect](
		security.CapabilityInspect, "inventory", "probe_pending_enrollment", res.NodeID(),
		map[string]string{"endpoint": ep.String(), "plan_digest": res.Plan().PlanDigest().String()},
		risk.OrElse(security.RiskSafe), "probe pending enrollment "+res.NodeID(), approval, stream,
	)
	if err != nil {
		return zeroFP, domi18n.WrapSentinel(ErrInvalidRequest, err)
	}
	var verified inventory.KeyFingerprint
	err = gate.WithAuthorized[security.CapInspect](ctx, g, gateReq, func(authCtx context.Context, _ gate.Authorized[security.CapInspect]) error {
		return p.WithLease(authCtx, res.Plan(), func(context.Context, *pool.Lease) error {
			fp, found := obs.Lookup(ep)
			if !found {
				return domi18n.EF(ErrHostKeyUnknown, domi18n.KeyEngineHostKeyUnobs, domi18n.BoundStr("endpoint", ep.String()))
			}
			verified = fp
			return nil
		})
	})
	return verified, err
}
