package assembly

import (
	"sync/atomic"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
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
	VaultControlRouter           ports.VaultControlRouter
	RequireExplicitVaultStore    bool
	InventoryStore               ports.InventoryStore
	JournalStore                 ports.JournalStore
	Importers                    []ports.FormatImporter
	KnownStores                  []string
	DefaultEnrollTTL             algebraic.Option[algebraic.Duration]
	DefaultExecution             algebraic.Option[execution.LaunchProfile]
	LegacyConfigDetectedPath     string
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
			Gate: in.Gate, Vault: in.Vault, VaultControl: in.VaultControl, VaultControlRouter: in.VaultControlRouter,
			RequireExplicitVaultStore: in.RequireExplicitVaultStore, KnownStores: in.KnownStores,
			Store: in.InventoryStore, Interaction: in.Interaction, Clock: in.Clock, Entropy: in.Entropy, PendingRefs: bridge,
		}); err != nil {
			return AssembledServices{}, engineutil.WrapInitErr("credential service", err)
		}
	}
	if out.Inventory, err = ucinv.NewService(ucinv.ServiceConfig{
		OpenSSH: in.OpenSSH, Env: in.Env, GlobalOptions: in.GlobalOptions, DefaultExecution: in.DefaultExecution,
		LegacyConfigDetectedPath: in.LegacyConfigDetectedPath, MaxJumpDepth: in.MaxJumpDepth,
		Store: in.InventoryStore, Gate: in.Gate, Vault: in.Vault, VaultControl: in.VaultControl,
		VaultControlRouter: in.VaultControlRouter,
		KeySigner:          in.Ports.KeySigner, Interaction: in.Interaction, Credential: out.Credential,
		Clock: in.Clock, Entropy: in.Entropy, Importers: in.Importers, KnownStores: in.KnownStores,
		DefaultEnrollTTL: in.DefaultEnrollTTL.OrElse(engineutil.ZeroVal[algebraic.Duration]()),
	}); err != nil {
		return AssembledServices{}, engineutil.WrapInitErr("inventory service", err)
	}
	bridge.inv.Store(out.Inventory)
	if out.Session, err = ucsess.NewService(ucsess.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Clock, DefaultExecution: in.DefaultExecution,
		Env: in.Env, Terminal: in.Terminal, Escalator: in.Ports.Escalator, Vault: in.Vault,
		Interaction: in.Interaction, ShellProbe: in.Ports.ShellProbe, Forwarder: in.Ports.Forwarder,
		TUNDevice: in.TUNDevice, MuxSocket: in.Ports.MuxSocket,
	}); err != nil {
		return AssembledServices{}, engineutil.WrapInitErr("session service", err)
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
		return engineutil.WrapInitErr("transfer service", err)
	}
	// 派生共享活跃句柄表但物理 0 OperatorReadFS 的 MCP 沙箱传输视图，消除同进程 InspectTransfer 视角分裂。
	out.MCPTransfer = out.Transfer.WithoutOperatorReadFS()
	aCfg := ucauto.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Clock, Entropy: in.Entropy, Env: in.Env, ScopedFS: in.ScopedFS,
		OperatorReadFS: in.OperatorReadFS, Inventory: out.Inventory, ShellProbe: in.Ports.ShellProbe, Escalator: in.Ports.Escalator,
		Vault: in.Vault, Interaction: in.Interaction, SystemBus: in.Bus, DefaultExecution: in.DefaultExecution,
		DefaultConcurrency: in.AutomationDefaultConcurrency, MaxScriptBytes: in.AutomationMaxScriptBytes,
		MaxTemplateBytes: in.AutomationMaxTemplateBytes, MaxCopyBytes: in.AutomationMaxCopyBytes,
	}
	if out.Automation, err = ucauto.NewService(aCfg); err != nil {
		return engineutil.WrapInitErr("automation service", err)
	}
	out.MCPAutomation = out.Automation
	if in.OperatorReadFS != nil || in.Interaction != nil {
		aCfg.OperatorReadFS = nil
		aCfg.Interaction = nil
		if out.MCPAutomation, err = ucauto.NewService(aCfg); err != nil {
			return engineutil.WrapInitErr("MCP sandbox automation service", err)
		}
	}
	out.Observability, err = ucobs.NewService(ucobs.ServiceConfig{
		Gate: in.Gate, Pool: in.Pool, Clock: in.Clock, Entropy: in.Entropy, Env: in.Env,
		ScopedFS: in.ScopedFS, Forwarder: in.Ports.Forwarder, ShellProbe: in.Ports.ShellProbe, SystemBus: in.Bus,
	})
	return engineutil.WrapInitErr("observability service", err)
}
