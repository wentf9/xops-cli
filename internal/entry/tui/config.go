package tui

import (
	"context"
	"io"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

const (
	defaultMaxLogLines     = 512
	defaultMaxMetrics      = 256
	defaultMaxOperations   = 256
	defaultMaxSystemItems  = 256
	defaultStreamBuffer    = 64
	defaultTopProcesses    = 10
	defaultLogTailLines    = 100
	defaultActionQueueCap  = 32
	defaultWindowWidth     = 100
	defaultWindowHeight    = 30
	defaultRemoteLogPath   = "/var/log/syslog"
	metricsBatchMaxSamples = 10000
	maxLineBufferBytes     = 64 << 10
)

var (
	ErrNilContext       = i18n.Sentinel(i18n.KeyTUINilContext)
	ErrInvalidConfig    = i18n.Sentinel(i18n.KeyTUIInvalidConfig)
	ErrInvalidEvent     = i18n.Sentinel(i18n.KeyTUIInvalidEvent)
	ErrTerminalRestore  = i18n.Sentinel(i18n.KeyTUITerminalRestore)
	ErrTakeoverDisabled = i18n.Sentinel(i18n.KeyTUITakeoverDisabled)
)

type EngineClient interface {
	NewProjection(ctx context.Context, cfg engine.ProjectionConfig) (*engine.Projection, error)
	NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error)
	SystemBus() *events.SystemBus
	IsHalted() bool
	HaltInfo() (engine.HaltInfo, bool)
}

type ProjectionSource interface {
	AttachOperationStream(s *events.OperationStream) error
	Snapshot() engine.ProjectionSnapshot
	WaitUpdate(ctx context.Context, sinceVersion uint64) (engine.ProjectionSnapshot, error)
	Close() error
}

type InventoryClient interface {
	ListHosts(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Host, engine.Revision, error)
	ListIdentities(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Identity, engine.Revision, error)
	ListNodes(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Node, engine.Revision, error)
}

type InventorySnapshotClient interface {
	GetInventorySnapshot(ctx context.Context, req engine.InventoryQueryRequest) (engine.InventorySnapshot, error)
}

type InventoryMutatorClient interface {
	UpsertManagedNodeBundle(ctx context.Context, req engine.UpsertManagedNodeBundleRequest) (engine.MutationResult, error)
	UpdateNode(ctx context.Context, req engine.NodeMutationRequest) (engine.MutationResult, error)
	DeleteNode(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error)
}

type HostDeleterClient interface {
	DeleteHost(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error)
}

type NodeBatchDeleterClient interface {
	BatchDeleteNodes(ctx context.Context, req engine.BatchDeleteNodesRequest) (engine.MutationResult, error)
}

type ProfileBatchClient interface {
	BatchAttachProfile(ctx context.Context, req engine.BatchProfileRequest) (engine.BatchProfileResult, error)
	BatchDetachProfile(ctx context.Context, req engine.BatchProfileRequest) (engine.BatchProfileResult, error)
}

type ShellProbeClient interface {
	ProbeShell(ctx context.Context, req engine.ProbeShellRequest) (engine.ShellProbeResult, error)
}

type VaultControlClient interface {
	VaultLock(ctx context.Context, req engine.VaultOpRequest) error
	VaultUnlockFromBytes(ctx context.Context, req engine.VaultOpRequest, rawPassphrase []byte) error
	VaultUnlockWithKeyFile(ctx context.Context, req engine.VaultOpRequest) error
}

type VaultSagaClient interface {
	DefaultVaultStore() string
	ExecuteVaultSagaFromBytes(ctx context.Context, req engine.VaultSagaRequest, rawSecret []byte) (engine.SagaResult, error)
}

type ObservabilityClient interface {
	StreamMetrics(ctx context.Context, req engine.MetricsStreamRequest) (engine.MetricsStreamResult, error)
	StreamLogs(ctx context.Context, req engine.LogStreamRequest) (engine.LogStreamResult, error)
}

type DockerContainerClient interface {
	ListDockerContainers(ctx context.Context, req engine.ListDockerContainersRequest) (engine.ListDockerContainersResult, error)
}

var (
	_ EngineClient            = (*engine.Engine)(nil)
	_ InventoryClient         = (*engine.InventoryFacade)(nil)
	_ InventorySnapshotClient = (*engine.InventoryFacade)(nil)
	_ InventoryMutatorClient  = (*engine.InventoryFacade)(nil)
	_ HostDeleterClient       = (*engine.InventoryFacade)(nil)
	_ NodeBatchDeleterClient  = (*engine.InventoryFacade)(nil)
	_ ProfileBatchClient      = (*engine.InventoryFacade)(nil)
	_ ShellProbeClient        = (*engine.SessionFacade)(nil)
	_ VaultControlClient      = (*engine.VaultFacade)(nil)
	_ VaultSagaClient         = (*engine.VaultFacade)(nil)
	_ ObservabilityClient     = (*engine.ObservabilityFacade)(nil)
	_ DockerContainerClient   = (*engine.ObservabilityFacade)(nil)
	_ ProjectionSource        = (*engine.Projection)(nil)
)

type TerminalHooks = tuiview.TerminalHooks

type TakeoverRequest struct {
	NodeID     string
	TargetSpec string
}

type TakeoverFunc func(ctx context.Context, req TakeoverRequest) error

type Config struct {
	Engine           EngineClient
	Inventory        InventoryClient
	InventorySnap    InventorySnapshotClient
	InventoryMutator InventoryMutatorClient
	HostDeleter      HostDeleterClient
	NodeBatchDeleter NodeBatchDeleterClient
	ProfileBatch     ProfileBatchClient
	Vault            VaultControlClient
	VaultSaga        VaultSagaClient
	Probe            ShellProbeClient
	Observability    ObservabilityClient
	Docker           DockerContainerClient
	Projection       ProjectionSource
	ProjectionConfig engine.ProjectionConfig
	SystemBus        *events.SystemBus
	OperationStreams []*events.OperationStream

	Input        io.Reader
	Output       io.Writer
	Environment  []string
	ColorProfile algebraic.Option[termstyle.Profile]

	// DisableInput 透传 tea.WithInput(nil)，防止 Bubble Tea v2 在非 TTY 无头环境中尝试打开控制终端。
	DisableInput     bool
	DisableRenderer  bool
	DisableAltScreen bool
	// DisableSignalHandler 禁用 Bubble Tea 内置信号捕获，避免与上层 signal.NotifyContext 托管冲突。
	DisableSignalHandler bool

	InitialView   ViewKind
	InitialWidth  int
	InitialHeight int

	InitialTarget string
	CLIOptions    option.OptionLayer

	MetricsInterval     algebraic.Option[algebraic.Duration]
	MetricsMaxSamples   int
	MetricsTopProcesses int
	DefaultLogTarget    algebraic.Option[engine.LogTarget]
	LogTailLines        int

	MaxLogLines     int
	MaxStreamBuffer int

	TerminalHooks TerminalHooks
	OnTakeover    TakeoverFunc
	ExternalMsgs  <-chan tea.Msg

	Catalog        *i18n.Catalog
	Locale         domi18n.Locale
	OnLocaleChange func(domi18n.Locale)
	// OnViewRender 在每次 Model.View() 产出完整视图文本时回调，供测试或无头观测器读取未受终端增量 diff 拆分的完整帧。
	OnViewRender func(string)
}

func BindEngine(cfg *Config, eng *engine.Engine) {
	if cfg == nil || eng == nil {
		return
	}
	if cfg.Engine == nil {
		cfg.Engine = eng
	}
	if cfg.Inventory == nil {
		cfg.Inventory = eng.Inventory()
	}
	if cfg.InventorySnap == nil {
		cfg.InventorySnap = eng.Inventory()
	}
	if cfg.InventoryMutator == nil {
		cfg.InventoryMutator = eng.Inventory()
	}
	if cfg.HostDeleter == nil {
		cfg.HostDeleter = eng.Inventory()
	}
	if cfg.NodeBatchDeleter == nil {
		cfg.NodeBatchDeleter = eng.Inventory()
	}
	if cfg.ProfileBatch == nil {
		cfg.ProfileBatch = eng.Inventory()
	}
	if cfg.Vault == nil {
		cfg.Vault = eng.Vault()
	}
	if cfg.VaultSaga == nil {
		cfg.VaultSaga = eng.Vault()
	}
	if cfg.Probe == nil {
		cfg.Probe = eng.Session()
	}
	if cfg.Observability == nil {
		cfg.Observability = eng.Observability()
	}
	if cfg.Docker == nil {
		cfg.Docker = eng.Observability()
	}
}

func (c *Config) bindConcreteEngine() {
	if eng, ok := c.Engine.(*engine.Engine); ok && eng != nil {
		BindEngine(c, eng)
	}
}

func (c Config) hasAnyBackend() bool {
	return c.Engine != nil || c.Inventory != nil || c.InventorySnap != nil ||
		c.InventoryMutator != nil || c.HostDeleter != nil || c.NodeBatchDeleter != nil || c.ProfileBatch != nil ||
		c.Vault != nil || c.VaultSaga != nil || c.Probe != nil || c.Observability != nil || c.Docker != nil
}

func validateConfig(cfg Config) error {
	return tuiview.ValidateConfig(tuiview.ConfigValidationInput{
		HasSource:           cfg.hasAnyBackend() || cfg.Projection != nil || cfg.SystemBus != nil || len(cfg.OperationStreams) > 0,
		ViewRaw:             int(cfg.InitialView),
		ViewInvalid:         cfg.InitialView != ViewInvalid && !cfg.InitialView.IsValid(),
		InitialWidth:        cfg.InitialWidth,
		InitialHeight:       cfg.InitialHeight,
		MaxLogLines:         cfg.MaxLogLines,
		MaxStreamBuffer:     cfg.MaxStreamBuffer,
		MetricsMaxSamples:   cfg.MetricsMaxSamples,
		MetricsBatchCap:     metricsBatchMaxSamples,
		MetricsTopProcesses: cfg.MetricsTopProcesses,
		LogTailLines:        cfg.LogTailLines,
		CLIOptions:          cfg.CLIOptions,
		MetricsInterval:     cfg.MetricsInterval,
		DefaultLogTarget:    cfg.DefaultLogTarget,
		ColorProfile:        cfg.ColorProfile,
		OperationStreams:    cfg.OperationStreams,
		ErrInvalidConfig:    ErrInvalidConfig,
	})
}

func resolveDefaultLogTarget(cfg Config) (engine.LogTarget, error) {
	return tuiview.ResolveDefaultLogTarget(cfg.DefaultLogTarget, defaultRemoteLogPath)
}
