package assembly

import (
	"context"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/sshnet/dial"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	"github.com/wentf9/xops-cli/core/ports"
)

type GuardrailConfig = engineutil.GuardrailInput

type PoolConfig = engineutil.PoolLimits

type SecurityConfig struct {
	Profile              PolicyProfile
	Guardrail            GuardrailConfig
	AuditSink            ports.AuditSink
	Reconciler           ports.AuditReconciler
	Approver             ports.ApprovalPort
	DisallowForwardAgent bool
	DisallowForwardX11   bool
	OnHalt               OnHaltFunc
}

type RuntimeConfig struct {
	Clock               ports.Clock
	Entropy             ports.Entropy
	ScopedFS            ports.ScopedRootFS
	PermissionTightener ports.PermissionTightener
	OperatorReadFS      ports.OperatorReadFS
	Env                 ports.EnvPort
	Terminal            ports.TerminalPort
	Process             ports.ProcessPort
	Interaction         ports.InteractionPort
	DiagnosticSink      ports.DiagnosticSink
	SystemBus           *events.SystemBus
	SystemBusBuffer     int
}

type VaultConfig struct {
	Vault                ports.SecretVault
	Control              ports.VaultControlPort
	ControlRouter        ports.VaultControlRouter
	RequireExplicitStore bool
	UnlockConfigSyncer   uccred.VaultUnlockConfigSyncer
	DefaultStoreSyncer   uccred.VaultDefaultStoreSyncer
	DefaultStore         string
	KnownStores          []string
	KeySigner            ports.KeySignerPort
	AllowedKeyFiles      dial.ScopedKeyAllowlist
	Agent                ports.SSHAgentPort
	DoctorConfigDir      algebraic.Option[pathalg.LocalDir]
	DoctorConfigFile     algebraic.Option[pathalg.LocalRootedDest]
	DoctorVaultDirs      []uccred.VaultDirSpec
	DoctorRunDir         algebraic.Option[pathalg.LocalDir]
}

type StorageConfig struct {
	InventoryStore           ports.InventoryStore
	JournalStore             ports.JournalStore
	Importers                []ports.FormatImporter
	AllowAdHocRules          bool
	AdHocRules               inventory.AdHocRuleSet
	DefaultEnrollTTL         algebraic.Option[algebraic.Duration]
	DefaultExecution         algebraic.Option[execution.LaunchProfile]
	LegacyConfigDetectedPath string
	RememberPrompted         inventory.RememberPromptedMode
	OnRememberNotice         func(domi18n.Message)
}

type NetworkConfig struct {
	HostTrust                ports.HostTrustPort
	KnownHostsDir            algebraic.Option[pathalg.LocalDir]
	HomeDir                  algebraic.Option[pathalg.LocalDir]
	KnownHostsFileName       string
	KnownHostsMaxBytes       int64
	HashKnownHosts           bool
	DNSResolver              ports.DNSResolverPort
	HasDNSOverride           bool
	GlobalOptions            option.OptionLayer
	PrivilegeEscalation      ports.PrivilegeEscalationPort
	PrivilegedRemoteFS       ports.PrivilegedRemoteFSPort
	ShellProbe               ports.ShellProbePort
	Forwarder                ports.ForwarderPort
	TUNDevice                ports.TUNDevicePort
	X11Forward               ports.X11ForwardPort
	MuxSocket                ports.MuxSocketPort
	Dialer                   ports.DialerPort
	RemoteFS                 RemoteFSFunc
	DialContext              DialContextFunc
	ClientVersion            string
	ForwardAllowGatewayPorts bool
	ForwardReplaceStaleUnix  bool
}

type LimitsConfig struct {
	MaxJumpDepth                 int
	TransferDefaultConcurrency   int
	TransferDefaultChunkSize     int64
	TransferDefaultMaxReadBytes  int64
	AutomationDefaultConcurrency int
	AutomationMaxScriptBytes     int64
	AutomationMaxTemplateBytes   int64
	AutomationMaxCopyBytes       int64
}

type Config struct {
	Security SecurityConfig
	Runtime  RuntimeConfig
	Vault    VaultConfig
	Storage  StorageConfig
	Network  NetworkConfig
	Pool     PoolConfig
	Limits   LimitsConfig
}

func ValidateBaseConfig(cfg Config) (gate.PolicyProfileKind, gate.GuardrailPolicy, error) {
	zeroPol := algebraic.Zero[gate.GuardrailPolicy]()
	if !cfg.Security.Profile.IsValid() {
		return gate.PolicyProfileInvalid, zeroPol, engineutil.WrapCfgFieldErr("PolicyProfile", engineutil.ErrInvalidProfile)
	}
	prof := cfg.Security.Profile
	pol, err := engineutil.CompileGuardrailPolicy(cfg.Security.Guardrail)
	if err != nil {
		return gate.PolicyProfileInvalid, zeroPol, err
	}
	if err = engineutil.ValidateBaseDeps(cfg.Runtime.Clock, cfg.Runtime.Entropy, cfg.Security.AuditSink, cfg.Runtime.SystemBus, cfg.Runtime.SystemBusBuffer); err != nil {
		return gate.PolicyProfileInvalid, zeroPol, err
	}
	if !cfg.Storage.RememberPrompted.IsZero() && !cfg.Storage.RememberPrompted.IsValid() {
		return gate.PolicyProfileInvalid, zeroPol, domi18n.EF(engineutil.ErrInvalidConfig, domi18n.KeyCommonFieldValueInvalid, domi18n.Str("field", "RememberPrompted"))
	}
	if cfg.Vault.AllowedKeyFiles.IsValid() && cfg.Runtime.ScopedFS == nil {
		return gate.PolicyProfileInvalid, zeroPol, domi18n.EF(engineutil.ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "ScopedFS"))
	}
	return prof, pol, nil
}

func ToPortsWireInput(
	cfg Config,
	activity *MuxActivityHub,
	disallowFA, disallowX11, allowNative bool,
	nativeAuth *NativeMuxAuthHub,
	verifiedHook ports.VerifiedConnectionHook,
) PortsWireInput {
	return PortsWireInput{
		Runtime:                      cfg.Runtime,
		Vault:                        cfg.Vault,
		Network:                      cfg.Network,
		DisallowForwardAgent:         disallowFA,
		DisallowForwardX11:           disallowX11,
		AllowNativeUncheckedSessions: allowNative,
		NativeMuxAuth:                nativeAuth,
		OnMuxSocketActivity:          activity.Notify,
		VerifiedHook:                 verifiedHook,
	}
}

func ToPoolConfigInput(cfg Config, d ports.DialerPort, bus *events.SystemBus) engineutil.PoolConfigInput {
	return engineutil.PoolConfigInput{
		Dialer:  d,
		Clock:   cfg.Runtime.Clock,
		Entropy: cfg.Runtime.Entropy,
		Bus:     bus,
		Limits:  cfg.Pool,
	}
}

func ToServicesWireInput(
	cfg Config,
	g *gate.Gate,
	p *pool.Pool,
	bus *events.SystemBus,
	rp ResolvedPorts,
	disallowFA, disallowX11 bool,
	verifiedPrivHook ucsess.VerifiedPrivilegeHook,
) ServicesWireInput {
	return ServicesWireInput{
		Gate:                  g,
		Pool:                  p,
		Bus:                   bus,
		Runtime:               cfg.Runtime,
		Vault:                 cfg.Vault,
		Storage:               cfg.Storage,
		Network:               cfg.Network,
		Limits:                cfg.Limits,
		DisallowForwardAgent:  disallowFA,
		DisallowForwardX11:    disallowX11,
		Ports:                 rp,
		VerifiedPrivilegeHook: verifiedPrivHook,
	}
}

type MCPConfig struct {
	ServerName, ServerVersion, Instructions                                                      string
	TransferRoot, ArtifactRoot                                                                   algebraic.Option[pathalg.LocalDir]
	MaxMessageBytes, HTTPChunkSize                                                               int64
	MaxTrackedHandles, MaxHTTPSessions, MaxAuthConcurrency                                       int
	MaxConcurrentStdioRequests, MaxQueuedApprovalsPerSession                                     int
	AllowNonLoopbackHTTP, PruneSupersededJournals, FailOnCorruptJournal, AllowOptionalReconciler bool
	PublicURL                                                                                    string
	TokenVerifier                                                                                func(ctx context.Context, token []byte) (bool, error)
	HTTPAllowedOrigins, HTTPAllowedHosts                                                         []string
	EnabledTools                                                                                 []string
	HTTPReadHeaderTimeout, HTTPShutdownTimeout, SSEKeepaliveInterval                             algebraic.Option[algebraic.Duration]
}
