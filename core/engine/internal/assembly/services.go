package assembly

import (
	"context"
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine/internal/engineutil"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	uccred "github.com/wentf9/xops-cli/core/internal/usecase/credential"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

type pendingRefBridge struct{ inv atomic.Pointer[ucinv.Service] }

func (b *pendingRefBridge) ActivePendingSecretRefs() []inventory.PendingSecretRef {
	if inv := b.inv.Load(); inv != nil {
		return inv.ActivePendingSecretRefs()
	}
	return nil
}

type ServicesWireInput struct {
	Gate                  *gate.Gate
	Pool                  *pool.Pool
	Bus                   *events.SystemBus
	Runtime               RuntimeConfig
	Vault                 VaultConfig
	Storage               StorageConfig
	Network               NetworkConfig
	Limits                LimitsConfig
	DisallowForwardAgent  bool
	DisallowForwardX11    bool
	Ports                 ResolvedPorts
	VerifiedPrivilegeHook ucsess.VerifiedPrivilegeHook
	EnsureStoresUnlocked  func(ctx context.Context, stores []string, approver ports.ApprovalPort) error
}

type AssembledServices struct {
	Inventory     *ucinv.Service
	MCPInventory  *ucinv.Service
	Credential    *uccred.Service
	Session       *ucsess.Service
	MCPSession    *ucsess.Service
	Transfer      *uctrans.Service
	MCPTransfer   *uctrans.Service
	Automation    *ucauto.Service
	MCPAutomation *ucauto.Service
	Observability *ucobs.Service
}

func AssembleServices(in ServicesWireInput) (AssembledServices, error) {
	var out AssembledServices
	var err error
	bridge := &pendingRefBridge{}
	if in.Vault.Vault != nil {
		tightener := in.Runtime.PermissionTightener
		if tightener == nil && in.Runtime.ScopedFS != nil {
			if t, ok := in.Runtime.ScopedFS.(ports.PermissionTightener); ok {
				tightener = t
			}
		}
		if out.Credential, err = uccred.NewService(uccred.ServiceConfig{
			Gate: in.Gate, Vault: in.Vault.Vault, VaultControl: in.Vault.Control, VaultControlRouter: in.Vault.ControlRouter,
			RequireExplicitVaultStore: in.Vault.RequireExplicitStore, VaultUnlockConfigSyncer: in.Vault.UnlockConfigSyncer, VaultDefaultStoreSyncer: in.Vault.DefaultStoreSyncer,
			DefaultVaultStore: in.Vault.DefaultStore, KnownStores: in.Vault.KnownStores,
			Store: in.Storage.InventoryStore, AdHocRules: in.Storage.AdHocRules, Interaction: in.Runtime.Interaction, Clock: in.Runtime.Clock, Entropy: in.Runtime.Entropy, PendingRefs: bridge,
			ScopedFS: in.Runtime.ScopedFS, PermissionTightener: tightener, KeySigner: in.Ports.KeySigner,
			AuditReconcile: in.Gate.ReconcileCrashedAudits,
			HomeDir:        in.Vault.DoctorConfigDir, ConfigFile: in.Vault.DoctorConfigFile,
			VaultDirs: in.Vault.DoctorVaultDirs, RunDir: in.Vault.DoctorRunDir,
		}); err != nil {
			return AssembledServices{}, engineutil.WrapInitErr("credential service", err)
		}
	}
	if out.Inventory, err = ucinv.NewService(ucinv.ServiceConfig{
		Env: in.Runtime.Env, GlobalOptions: in.Network.GlobalOptions, DefaultExecution: in.Storage.DefaultExecution,
		AllowAdHocRules: in.Storage.AllowAdHocRules, AdHocRules: in.Storage.AdHocRules,
		LegacyConfigDetectedPath: in.Storage.LegacyConfigDetectedPath, MaxJumpDepth: in.Limits.MaxJumpDepth,
		Store: in.Storage.InventoryStore, Gate: in.Gate, Vault: in.Vault.Vault, VaultControl: in.Vault.Control,
		VaultControlRouter: in.Vault.ControlRouter,
		KeySigner:          in.Ports.KeySigner, Interaction: in.Runtime.Interaction, Credential: out.Credential,
		Clock: in.Runtime.Clock, Entropy: in.Runtime.Entropy, Importers: in.Storage.Importers, KnownStores: in.Vault.KnownStores,
		DefaultEnrollTTL: in.Storage.DefaultEnrollTTL.OrElse(algebraic.Zero[algebraic.Duration]()),
		DNSResolver:      in.Network.DNSResolver, HasDNSOverride: in.Network.HasDNSOverride,
		DiagnosticSink: in.Runtime.DiagnosticSink,
	}); err != nil {
		return AssembledServices{}, engineutil.WrapInitErr("inventory service", err)
	}
	bridge.inv.Store(out.Inventory)
	out.MCPInventory = out.Inventory.ForMCPSandbox()
	sCfg := ucsess.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Runtime.Clock, DefaultExecution: in.Storage.DefaultExecution,
		Env: in.Runtime.Env, Process: in.Runtime.Process, Terminal: in.Runtime.Terminal, Escalator: in.Ports.Escalator, Vault: in.Vault.Vault,
		Interaction: in.Runtime.Interaction, ShellProbe: in.Ports.ShellProbe, Forwarder: in.Ports.Forwarder,
		TUNDevice: in.Network.TUNDevice, MuxSocket: in.Ports.MuxSocket, DiagnosticSink: in.Runtime.DiagnosticSink,
		VerifiedPrivilegeHook: in.VerifiedPrivilegeHook,
		DisallowForwardAgent:  in.DisallowForwardAgent,
		DisallowForwardX11:    in.DisallowForwardX11,
	}
	if out.Session, err = ucsess.NewService(sCfg); err != nil {
		return AssembledServices{}, engineutil.WrapInitErr("session service", err)
	}
	mcpBindOpts, err := ports.NewForwardBindOptions(ports.ForwardBindOptionsSpec{
		GatewayPorts:          option.GatewayPortsNo,
		StreamLocalBindUnlink: algebraic.Some(false),
	})
	if err != nil {
		return AssembledServices{}, engineutil.WrapInitErr("MCP sandbox bind options", err)
	}
	mcpSessCfg := sCfg
	mcpSessCfg.DisallowForwardAgent = true
	mcpSessCfg.DisallowForwardX11 = true
	mcpSessCfg.DisallowNativeMux = true
	mcpSessCfg.ForcedMuxForwardBindOptions = algebraic.Some(mcpBindOpts)
	mcpSessCfg.Terminal = nil
	mcpSessCfg.Interaction = nil
	mcpSessCfg.Process = nil
	mcpSessCfg.VerifiedPrivilegeHook = nil
	if in.Ports.MCPForwarder != nil {
		mcpSessCfg.Forwarder = in.Ports.MCPForwarder
	}
	if out.MCPSession, err = ucsess.NewService(mcpSessCfg); err != nil {
		return AssembledServices{}, engineutil.WrapInitErr("MCP sandbox session service", err)
	}
	if err = assembleTransferAutoObs(in, &out); err != nil {
		return AssembledServices{}, err
	}
	return out, nil
}

func assembleTransferAutoObs(in ServicesWireInput, out *AssembledServices) (err error) {
	if out.Transfer, err = uctrans.NewService(uctrans.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Runtime.Clock, Entropy: in.Runtime.Entropy, ScopedFS: in.Runtime.ScopedFS,
		OperatorReadFS: in.Runtime.OperatorReadFS, Journals: in.Storage.JournalStore,
		PrivilegedRemoteFS: in.Ports.PrivilegedRemoteFS, ShellProbe: in.Ports.ShellProbe, Vault: in.Vault.Vault, Interaction: in.Runtime.Interaction,
		VerifiedPrivilegeHook: in.VerifiedPrivilegeHook, SystemBus: in.Bus,
		DefaultChunkSize: in.Limits.TransferDefaultChunkSize, DefaultMaxReadBytes: in.Limits.TransferDefaultMaxReadBytes, DefaultConcurrency: in.Limits.TransferDefaultConcurrency,
	}); err != nil {
		return engineutil.WrapInitErr("transfer service", err)
	}
	out.MCPTransfer = out.Transfer.WithoutOperatorReadFS()
	aCfg := ucauto.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Runtime.Clock, Entropy: in.Runtime.Entropy, Env: in.Runtime.Env, ScopedFS: in.Runtime.ScopedFS,
		OperatorReadFS: in.Runtime.OperatorReadFS, Inventory: out.Inventory, ShellProbe: in.Ports.ShellProbe, Escalator: in.Ports.Escalator,
		Vault: in.Vault.Vault, Interaction: in.Runtime.Interaction, EnsureStoresUnlocked: in.EnsureStoresUnlocked, SystemBus: in.Bus, DiagnosticSink: in.Runtime.DiagnosticSink,
		DisallowForwardAgent: in.DisallowForwardAgent, DisallowForwardX11: in.DisallowForwardX11, DefaultExecution: in.Storage.DefaultExecution,
		DefaultConcurrency: in.Limits.AutomationDefaultConcurrency, MaxScriptBytes: in.Limits.AutomationMaxScriptBytes,
		MaxTemplateBytes: in.Limits.AutomationMaxTemplateBytes, MaxCopyBytes: in.Limits.AutomationMaxCopyBytes,
	}
	if out.Automation, err = ucauto.NewService(aCfg); err != nil {
		return engineutil.WrapInitErr("automation service", err)
	}
	mcpACfg := aCfg
	mcpACfg.Inventory = out.MCPInventory
	mcpACfg.DisallowForwardAgent = true
	mcpACfg.DisallowForwardX11 = true
	mcpACfg.OperatorReadFS = nil
	mcpACfg.Interaction = nil
	mcpACfg.EnsureStoresUnlocked = nil
	if out.MCPAutomation, err = ucauto.NewService(mcpACfg); err != nil {
		return engineutil.WrapInitErr("MCP sandbox automation service", err)
	}
	out.Observability, err = ucobs.NewService(ucobs.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Runtime.Clock, Entropy: in.Runtime.Entropy, Env: in.Runtime.Env,
		ScopedFS: in.Runtime.ScopedFS, Forwarder: in.Ports.Forwarder, ShellProbe: in.Ports.ShellProbe, SystemBus: in.Bus,
	})
	return engineutil.WrapInitErr("observability service", err)
}
