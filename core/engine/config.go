package engine

import (
	"context"
	"net"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/assembly"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/ports"
)

// GuardrailConfig 描述 Engine 内部能力门控（gate.GuardrailPolicy）的公开构造规格；
// 所有时长字段统一使用 algebraic.Duration，零值默认触发失败关闭校验。
type GuardrailConfig struct {
	ApprovalThreshold                      security.RiskLevel                               // 必填：全局基础审批风险阈值（如 RiskModerate）
	NoElicitFallback                       NoElicitFallback                                 // 不可交互审批回退策略（零值为 Deny）
	NodeOverrides                          algebraic.Option[security.NodeOverrides]         // 可选：节点通配符覆写格
	BlockedCommands                        algebraic.Option[security.BlockedCommandMatcher] // 可选：已编译 UTF-8 Glob 命令黑名单匹配器（Some(零值) 失败关闭）
	BlockedPatterns                        []string                                         // 可选：原始 UTF-8 Glob 命令黑名单模式串（与 BlockedCommands 并半格收紧合并）
	ProtectedRules                         []pathalg.ProtectedRule                          // 可选：已编译受保护路径规则
	ProtectedPatterns                      []string                                         // 可选：原始受保护路径模式串
	ProtectedPathRisk                      algebraic.Option[security.RiskLevel]             // 可选：命中受保护路径最低风险（默认 RiskDangerous）
	ApprovalTTL                            algebraic.Option[algebraic.Duration]             // 可选：审批信封有效期（默认 5m）
	MaxPendingChallenges, MaxReplayHistory int                                              // 可选：挂起审批挑战与防重放容量
}

// DefaultGuardrailConfig 返回遵循 RFC §4.2 的推荐默认护栏配置。
func DefaultGuardrailConfig() GuardrailConfig {
	return GuardrailConfig{ApprovalThreshold: security.RiskModerate, NoElicitFallback: NoElicitFallbackDeny, ProtectedPatterns: gate.StrictDefaultProtectedPatterns()}
}

// DialContextFunc 与 RemoteFSFunc 定义底层网络拨号与外置自定义/仿真传输的远端文件系统工厂签名。
// 注意：RemoteFSFunc 仅接收协议无关的 ports.TransportConn（不可访问未导出 *ssh.Client），专用于自定义或仿真 Dialer 覆写；
// 真实 sshnet/sftp 已在 assembly.BuildDialerPort 中直接经 dial.Config.OpenRemoteFS 注入 sftp.Open。
type (
	DialContextFunc func(ctx context.Context, network, addr string) (net.Conn, error)
	RemoteFSFunc    func(ctx context.Context, conn ports.TransportConn) (ports.RemoteFSPort, error)
)

// Config 定义 Engine 的全显式依赖注入配置（零全局单例、零隐式 OS/环境变量读取）。
type Config struct {
	Profile   PolicyProfile
	Guardrail GuardrailConfig

	// 核心基础设施端口：Clock / Entropy / AuditSink 为必填（ADR-008 零 nil 逃生口）；Reconciler 供启动期 O(1) 崩溃对账。
	Clock      ports.Clock
	Entropy    ports.Entropy
	AuditSink  ports.AuditSink
	Reconciler ports.AuditReconciler

	// 双模态本地文件系统与主机信任库（未注入 HostTrust 时必须提供 ScopedFS 以装配真实 KnownHostsDB）。
	ScopedFS               ports.ScopedRootFS
	OperatorReadFS         ports.OperatorReadFS
	HostTrust              ports.HostTrustPort
	KnownHostsDir, HomeDir algebraic.Option[pathalg.LocalDir]
	KnownHostsFileName     string
	KnownHostsMaxBytes     int64
	HashKnownHosts         bool
	SSHFPLookup            ports.SSHFPLookupPort

	// 可选本机/交互/凭据/资产/传输/隧道/复用与底层拨号端口（Phase 3/4 解耦注入槽位）。
	Env                       ports.EnvPort
	Terminal                  ports.TerminalPort
	Process                   ports.ProcessPort
	OpenSSH                   ports.OpenSSHConfigSource
	CanonicalResolver         ports.CanonicalResolverPort // 可选：只读主机名/CNAME 解析端口，供非离线 CLI 目标两轮规范化（ADR-019 E1）
	DiagnosticSink            ports.DiagnosticSink        // 可选：面向 -v/-vv/-vvv 的轻量脱敏诊断通道（严禁持锁调用，ADR-019 C3）
	DisallowForwardAgent      bool                        // 可选：物理禁止 SSH Agent 转发（默认 false；strict_agent/MCP 自动强制 true，ADR-019 A2）
	Interaction               ports.InteractionPort
	Vault                     ports.SecretVault
	KeySigner                 ports.KeySignerPort // 为 nil 且已注入 OperatorReadFS/Agent 时默认装配真实 sshnet/dial.NewKeySigner
	Agent                     ports.SSHAgentPort
	VaultControl              ports.VaultControlPort
	VaultControlRouter        ports.VaultControlRouter // 可选：按存储名路由的多离线凭据库控制面路由器（与 VaultControl 向后兼容共存）
	RequireExplicitVaultStore bool                     // 可选：为 true 且 VaultControl==nil 时，缺省空 Store 强制返回 ErrInvalidRequest 要求显式 --store
	InventoryStore            ports.InventoryStore
	JournalStore              ports.JournalStore
	Importers                 []ports.FormatImporter
	KnownStores               []string
	DefaultEnrollTTL          algebraic.Option[algebraic.Duration]
	DefaultExecution          algebraic.Option[execution.LaunchProfile] // 可选：全局默认远端启动配置（6 级 execution 继承链 Global 层）
	LegacyConfigDetectedPath  string                                    // 可选：由组合根经无条件文件名级只读 Lstat 双通道探测注入的旧版配置路径提示（无论 config.yaml 是否存在均注入供 Doctor 共存诊断；纯数据，引擎不触旧文件）
	PrivilegeEscalation       ports.PrivilegeEscalationPort             // 为 nil 时默认装配真实 sshnet/priv.NewEscalator
	ShellProbe                ports.ShellProbePort                      // 为 nil 时默认装配真实 sshnet/probe.NewProber
	Forwarder                 ports.ForwarderPort                       // 为 nil 时默认装配真实 sshnet/forward.NewForwarder
	TUNDevice                 ports.TUNDevicePort
	MuxSocket                 ports.MuxSocketPort // 为 nil 时默认装配真实 sshnet/mux.NewMuxSocket
	Dialer                    ports.DialerPort    // 为 nil 时默认装配真实 sshnet/dial（含 sftp.Open）+ sshnet/hostkey
	RemoteFS                  RemoteFSFunc        // 仅用于外部自定义/仿真 Dialer 覆写 OpenRemoteFS；真实路径由 BuildDialerPort 注入 sftp.Open

	// 拨号、全局选项、跳板深度、转发安全开关、限流分片、事件总线与连接池调优参数（全可选，0/false/None 取安全失败关闭默认值）。
	DialContext                                                                  DialContextFunc
	ClientVersion                                                                string
	GlobalOptions                                                                option.OptionLayer
	ForwardAllowGatewayPorts, ForwardReplaceStaleUnix                            bool // 默认 false：遵循 GatewayPorts=no 且不自动接管过期本地 Unix 转发套接字
	MaxJumpDepth, TransferDefaultConcurrency, AutomationDefaultConcurrency       int
	TransferDefaultChunkSize, TransferDefaultMaxReadBytes                        int64
	AutomationMaxScriptBytes, AutomationMaxTemplateBytes, AutomationMaxCopyBytes int64
	SystemBus                                                                    *events.SystemBus
	SystemBusBuffer, PoolAcquireBuffer, PoolMaxConns, PoolMaxHandles             int
	PoolTeardownGrace, PoolIdleTTL, PoolKeepaliveInterval                        algebraic.Option[algebraic.Duration]
	OnHalt                                                                       OnHaltFunc // 熔断后触发至多一次（位于 pool.GateHalted 之后）
}

func validateBaseConfig(cfg Config) (gate.PolicyProfileKind, gate.GuardrailPolicy, error) {
	zeroPol := zeroVal[gate.GuardrailPolicy]()
	prof, err := cfg.Profile.toGateProfile()
	if err != nil {
		return gate.PolicyProfileInvalid, zeroPol, engineutil.WrapCfgFieldErr("PolicyProfile", err)
	}
	fb, err := cfg.Guardrail.NoElicitFallback.toGateFallback()
	if err != nil {
		return gate.PolicyProfileInvalid, zeroPol, engineutil.WrapCfgFieldErr("NoElicitFallback", err)
	}
	pol, err := engineutil.CompileGuardrailPolicy(engineutil.GuardrailInput{
		ApprovalThreshold: cfg.Guardrail.ApprovalThreshold, NoElicitFallback: fb,
		NodeOverrides: cfg.Guardrail.NodeOverrides, BlockedCommands: cfg.Guardrail.BlockedCommands,
		BlockedPatterns: cfg.Guardrail.BlockedPatterns, ProtectedRules: cfg.Guardrail.ProtectedRules,
		ProtectedPatterns: cfg.Guardrail.ProtectedPatterns, ProtectedPathRisk: cfg.Guardrail.ProtectedPathRisk,
		ApprovalTTL: cfg.Guardrail.ApprovalTTL, MaxPendingChallenges: cfg.Guardrail.MaxPendingChallenges,
		MaxReplayHistory: cfg.Guardrail.MaxReplayHistory,
	})
	if err != nil {
		return gate.PolicyProfileInvalid, zeroPol, err
	}
	if err = engineutil.ValidateBaseDeps(cfg.Clock, cfg.Entropy, cfg.AuditSink, cfg.SystemBus, cfg.SystemBusBuffer); err != nil {
		return gate.PolicyProfileInvalid, zeroPol, err
	}
	return prof, pol, nil
}

func toPortsWireInput(cfg Config, activity *assembly.MuxActivityHub, disallowFA, allowNative bool, nativeAuth *assembly.NativeMuxAuthHub) assembly.PortsWireInput {
	return assembly.PortsWireInput{
		Clock: cfg.Clock, Entropy: cfg.Entropy, ScopedFS: cfg.ScopedFS, OperatorReadFS: cfg.OperatorReadFS,
		HostTrust: cfg.HostTrust, KnownHostsDir: cfg.KnownHostsDir, HomeDir: cfg.HomeDir,
		KnownHostsFileName: cfg.KnownHostsFileName, KnownHostsMaxBytes: cfg.KnownHostsMaxBytes,
		HashKnownHosts: cfg.HashKnownHosts, SSHFPLookup: cfg.SSHFPLookup, Env: cfg.Env,
		Terminal: cfg.Terminal, Process: cfg.Process,
		Interaction: cfg.Interaction, Vault: cfg.Vault, KeySigner: cfg.KeySigner, Agent: cfg.Agent,
		DiagnosticSink: cfg.DiagnosticSink, DisallowForwardAgent: disallowFA, GlobalOptions: cfg.GlobalOptions,
		AllowNativeUncheckedSessions: allowNative, NativeMuxAuth: nativeAuth,
		PrivilegeEscalation: cfg.PrivilegeEscalation, ShellProbe: cfg.ShellProbe, Forwarder: cfg.Forwarder,
		TUNDevice: cfg.TUNDevice, MuxSocket: cfg.MuxSocket, Dialer: cfg.Dialer,
		RemoteFS: assembly.RemoteFSFunc(cfg.RemoteFS), DialContext: assembly.DialContextFunc(cfg.DialContext),
		ClientVersion: cfg.ClientVersion, ForwardAllowGatewayPorts: cfg.ForwardAllowGatewayPorts,
		ForwardReplaceStaleUnix: cfg.ForwardReplaceStaleUnix, OnMuxSocketActivity: activity.Notify,
	}
}

func toPoolConfigInput(cfg Config, d ports.DialerPort, bus *events.SystemBus) engineutil.PoolConfigInput {
	return engineutil.PoolConfigInput{
		Dialer: d, Clock: cfg.Clock, Entropy: cfg.Entropy, Bus: bus,
		AcquireBuffer: cfg.PoolAcquireBuffer, MaxConns: cfg.PoolMaxConns, MaxHandles: cfg.PoolMaxHandles,
		TeardownGrace: cfg.PoolTeardownGrace, IdleTTL: cfg.PoolIdleTTL, KeepaliveInterval: cfg.PoolKeepaliveInterval,
	}
}

func toServicesWireInput(cfg Config, e *Engine, rp assembly.ResolvedPorts, disallowFA bool) assembly.ServicesWireInput {
	return assembly.ServicesWireInput{
		Gate: e.gate, Pool: e.pool, Bus: e.bus, Clock: cfg.Clock, Entropy: cfg.Entropy,
		ScopedFS: cfg.ScopedFS, OperatorReadFS: cfg.OperatorReadFS, Env: cfg.Env, Terminal: cfg.Terminal,
		Process: cfg.Process, OpenSSH: cfg.OpenSSH, CanonicalResolver: cfg.CanonicalResolver,
		DiagnosticSink: cfg.DiagnosticSink, DisallowForwardAgent: disallowFA,
		Interaction: cfg.Interaction, Vault: cfg.Vault, VaultControl: cfg.VaultControl,
		VaultControlRouter: cfg.VaultControlRouter, RequireExplicitVaultStore: cfg.RequireExplicitVaultStore, InventoryStore: cfg.InventoryStore, JournalStore: cfg.JournalStore,
		Importers: cfg.Importers, KnownStores: cfg.KnownStores, DefaultEnrollTTL: cfg.DefaultEnrollTTL,
		DefaultExecution: cfg.DefaultExecution, LegacyConfigDetectedPath: cfg.LegacyConfigDetectedPath,
		TUNDevice: cfg.TUNDevice, GlobalOptions: cfg.GlobalOptions, MaxJumpDepth: cfg.MaxJumpDepth,
		TransferDefaultConcurrency: cfg.TransferDefaultConcurrency, TransferDefaultChunkSize: cfg.TransferDefaultChunkSize,
		TransferDefaultMaxReadBytes: cfg.TransferDefaultMaxReadBytes, AutomationDefaultConcurrency: cfg.AutomationDefaultConcurrency,
		AutomationMaxScriptBytes: cfg.AutomationMaxScriptBytes, AutomationMaxTemplateBytes: cfg.AutomationMaxTemplateBytes,
		AutomationMaxCopyBytes: cfg.AutomationMaxCopyBytes, Ports: rp,
	}
}
