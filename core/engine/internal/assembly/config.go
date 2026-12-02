package assembly

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

// GuardrailConfig 描述 Engine 内部能力门控（gate.GuardrailPolicy）的公开构造规格；
// 所有时长字段统一使用 algebraic.Duration，零值默认触发失败关闭校验。由父包 core/engine 以类型别名重导出。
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

// Config 定义 Engine 的全显式依赖注入配置（零全局单例、零隐式 OS/环境变量读取）；由父包 core/engine 以类型别名重导出。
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
	PermissionTightener    ports.PermissionTightener // 可选：句柄级最小权限收敛端口（为 nil 且 ScopedFS 实现该端口时自动接线，ADR-020）
	OperatorReadFS         ports.OperatorReadFS
	HostTrust              ports.HostTrustPort
	KnownHostsDir, HomeDir algebraic.Option[pathalg.LocalDir]
	KnownHostsFileName     string
	KnownHostsMaxBytes     int64
	HashKnownHosts         bool
	DNSResolver            ports.DNSResolverPort // 可选：全仓统一网络 DNS 解析端口（自定义 DNS → 系统 DNS，同时驱动拨号/转发/只读探测/SSHFP）
	HasDNSOverride         bool                  // 可选：是否启用运行期 --dns-server / XOPS_DNS_SERVERS 覆写（联动 INV-E2 凭据防线）

	// 可选本机/交互/凭据/资产/传输/隧道/复用与底层拨号端口（Phase 3/4 解耦注入槽位）。
	Env                       ports.EnvPort
	Terminal                  ports.TerminalPort
	Process                   ports.ProcessPort
	AllowAdHocRules           bool                   // 可选：正向失败关闭开关（零值 false），仅显式 CLI/TUI/SFTP/Mux 入口允许末跳 OriginAdHoc 命中顶层只读 adhoc_rules（ADR-021 R-B4）
	AdHocRules                inventory.AdHocRuleSet // 可选：顶层只读 adhoc_rules（仅 CLI 末跳 OriginAdHoc 生效，MCP 经 ForMCPSandbox() 物理禁用）
	DiagnosticSink            ports.DiagnosticSink   // 可选：面向 -v/-vv/-vvv 的轻量脱敏诊断通道（严禁持锁调用，ADR-019 C3）
	DisallowForwardAgent      bool                   // 可选：物理禁止 SSH Agent 转发（默认 false；strict_agent/MCP 自动强制 true，ADR-019 A2）
	Interaction               ports.InteractionPort
	Vault                     ports.SecretVault
	KeySigner                 ports.KeySignerPort // 为 nil 且已注入 OperatorReadFS/Agent 时默认装配真实 sshnet/dial.NewKeySigner
	Agent                     ports.SSHAgentPort
	VaultControl              ports.VaultControlPort
	VaultControlRouter        ports.VaultControlRouter       // 可选：按存储名路由的多离线凭据库控制面路由器（与 VaultControl 向后兼容共存）
	RequireExplicitVaultStore bool                           // 可选：为 true 且 VaultControl==nil 时，缺省空 Store 强制返回 ErrInvalidRequest 要求显式 --store
	VaultUnlockConfigSyncer   uccred.VaultUnlockConfigSyncer // 可选：Rewrap 切换解锁模式后 CAS 同步持久化配置（ADR-020）
	DefaultVaultStore         string                         // 可选：默认凭据库逻辑名称（供 Rewrap 配置同步与 DoctorFix 使用）
	DoctorConfigDir           algebraic.Option[pathalg.LocalDir]
	DoctorConfigFile          algebraic.Option[pathalg.LocalRootedDest]
	DoctorVaultDirs           []uccred.VaultDirSpec
	DoctorRunDir              algebraic.Option[pathalg.LocalDir]
	InventoryStore            ports.InventoryStore
	JournalStore              ports.JournalStore
	Importers                 []ports.FormatImporter
	KnownStores               []string
	DefaultEnrollTTL          algebraic.Option[algebraic.Duration]
	DefaultExecution          algebraic.Option[execution.LaunchProfile] // 可选：全局默认远端启动配置（7 级 execution 继承链 Global 层）
	LegacyConfigDetectedPath  string                                    // 可选：由组合根经无条件文件名级只读 Lstat 双通道探测注入的旧版配置路径提示（无论 config.yaml 是否存在均注入供 Doctor 共存诊断；纯数据，引擎不触旧文件）
	PrivilegeEscalation       ports.PrivilegeEscalationPort             // 为 nil 时默认装配真实 sshnet/priv.NewEscalator
	PrivilegedRemoteFS        ports.PrivilegedRemoteFSPort              // 为 nil 且 Escalator 满足 PrivilegedStreamPort 时默认装配 sshnet/sftp.NewPrivilegedRemoteFSOpener（ADR-020）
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

// ValidateBaseConfig 校验策略配置档、护栏回退与核心基础设施端口，编译不可变 gate.GuardrailPolicy（任一失败即失败关闭）。
func ValidateBaseConfig(cfg Config) (gate.PolicyProfileKind, gate.GuardrailPolicy, error) {
	zeroPol := engineutil.ZeroVal[gate.GuardrailPolicy]()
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

// ToPortsWireInput 将公开 Config 投影为默认协议端口与真实拨号链装配输入。
func ToPortsWireInput(cfg Config, activity *MuxActivityHub, disallowFA, allowNative bool, nativeAuth *NativeMuxAuthHub) PortsWireInput {
	return PortsWireInput{
		Clock: cfg.Clock, Entropy: cfg.Entropy, ScopedFS: cfg.ScopedFS, OperatorReadFS: cfg.OperatorReadFS,
		HostTrust: cfg.HostTrust, KnownHostsDir: cfg.KnownHostsDir, HomeDir: cfg.HomeDir,
		KnownHostsFileName: cfg.KnownHostsFileName, KnownHostsMaxBytes: cfg.KnownHostsMaxBytes,
		HashKnownHosts: cfg.HashKnownHosts, DNSResolver: cfg.DNSResolver, Env: cfg.Env,
		Terminal: cfg.Terminal, Process: cfg.Process,
		Interaction: cfg.Interaction, Vault: cfg.Vault, KeySigner: cfg.KeySigner, Agent: cfg.Agent,
		DiagnosticSink: cfg.DiagnosticSink, DisallowForwardAgent: disallowFA, GlobalOptions: cfg.GlobalOptions,
		AllowNativeUncheckedSessions: allowNative, NativeMuxAuth: nativeAuth,
		PrivilegeEscalation: cfg.PrivilegeEscalation, PrivilegedRemoteFS: cfg.PrivilegedRemoteFS, ShellProbe: cfg.ShellProbe, Forwarder: cfg.Forwarder,
		TUNDevice: cfg.TUNDevice, MuxSocket: cfg.MuxSocket, Dialer: cfg.Dialer,
		RemoteFS: cfg.RemoteFS, DialContext: cfg.DialContext,
		ClientVersion: cfg.ClientVersion, ForwardAllowGatewayPorts: cfg.ForwardAllowGatewayPorts,
		ForwardReplaceStaleUnix: cfg.ForwardReplaceStaleUnix, OnMuxSocketActivity: activity.Notify,
	}
}

// ToPoolConfigInput 将公开 Config 投影为连接池构造输入。
func ToPoolConfigInput(cfg Config, d ports.DialerPort, bus *events.SystemBus) engineutil.PoolConfigInput {
	return engineutil.PoolConfigInput{
		Dialer: d, Clock: cfg.Clock, Entropy: cfg.Entropy, Bus: bus,
		AcquireBuffer: cfg.PoolAcquireBuffer, MaxConns: cfg.PoolMaxConns, MaxHandles: cfg.PoolMaxHandles,
		TeardownGrace: cfg.PoolTeardownGrace, IdleTTL: cfg.PoolIdleTTL, KeepaliveInterval: cfg.PoolKeepaliveInterval,
	}
}

// ToServicesWireInput 将公开 Config 与已建门控、连接池、事件总线投影为 6 大用例服务装配输入。
func ToServicesWireInput(cfg Config, g *gate.Gate, p *pool.Pool, bus *events.SystemBus, rp ResolvedPorts, disallowFA bool) ServicesWireInput {
	return ServicesWireInput{
		Gate: g, Pool: p, Bus: bus, Clock: cfg.Clock, Entropy: cfg.Entropy,
		ScopedFS: cfg.ScopedFS, PermissionTightener: cfg.PermissionTightener, OperatorReadFS: cfg.OperatorReadFS, Env: cfg.Env, Terminal: cfg.Terminal,
		Process: cfg.Process, AllowAdHocRules: cfg.AllowAdHocRules, AdHocRules: cfg.AdHocRules,
		DNSResolver: cfg.DNSResolver, HasDNSOverride: cfg.HasDNSOverride,
		DiagnosticSink: cfg.DiagnosticSink, DisallowForwardAgent: disallowFA,
		Interaction: cfg.Interaction, Vault: cfg.Vault, VaultControl: cfg.VaultControl,
		VaultControlRouter: cfg.VaultControlRouter, RequireExplicitVaultStore: cfg.RequireExplicitVaultStore,
		VaultUnlockConfigSyncer: cfg.VaultUnlockConfigSyncer, DefaultVaultStore: cfg.DefaultVaultStore,
		DoctorConfigDir: cfg.DoctorConfigDir, DoctorConfigFile: cfg.DoctorConfigFile,
		DoctorVaultDirs: cfg.DoctorVaultDirs, DoctorRunDir: cfg.DoctorRunDir,
		InventoryStore: cfg.InventoryStore, JournalStore: cfg.JournalStore,
		Importers: cfg.Importers, KnownStores: cfg.KnownStores, DefaultEnrollTTL: cfg.DefaultEnrollTTL,
		DefaultExecution: cfg.DefaultExecution, LegacyConfigDetectedPath: cfg.LegacyConfigDetectedPath,
		TUNDevice: cfg.TUNDevice, GlobalOptions: cfg.GlobalOptions, MaxJumpDepth: cfg.MaxJumpDepth,
		TransferDefaultConcurrency: cfg.TransferDefaultConcurrency, TransferDefaultChunkSize: cfg.TransferDefaultChunkSize,
		TransferDefaultMaxReadBytes: cfg.TransferDefaultMaxReadBytes, AutomationDefaultConcurrency: cfg.AutomationDefaultConcurrency,
		AutomationMaxScriptBytes: cfg.AutomationMaxScriptBytes, AutomationMaxTemplateBytes: cfg.AutomationMaxTemplateBytes,
		AutomationMaxCopyBytes: cfg.AutomationMaxCopyBytes, Ports: rp,
	}
}

// MCPConfig 定义从 Engine 派生 MCPServer 时的安全传输与沙箱参数（物理零 OperatorReadFS）；由父包 core/engine 以类型别名重导出。
type MCPConfig struct {
	ServerName, ServerVersion, Instructions                                                      string
	TransferRoot, ArtifactRoot                                                                   algebraic.Option[pathalg.LocalDir]
	MaxMessageBytes, HTTPChunkSize                                                               int64
	MaxTrackedHandles, MaxHTTPSessions, MaxAuthConcurrency                                       int
	AllowNonLoopbackHTTP, PruneSupersededJournals, FailOnCorruptJournal, AllowOptionalReconciler bool
	PublicURL                                                                                    string
	TokenVerifier                                                                                func(ctx context.Context, token []byte) (bool, error)
	HTTPAllowedOrigins, HTTPAllowedHosts                                                         []string
	HTTPReadHeaderTimeout, HTTPShutdownTimeout                                                   algebraic.Option[algebraic.Duration]
}
