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

// 本包导出的不可变结构化哨兵错误，供组合根 cmd/xops、entry/cli 与测试通过 errors.Is 精确区分故障类别。
var (
	ErrNilContext       = i18n.Sentinel(i18n.KeyTUINilContext)
	ErrInvalidConfig    = i18n.Sentinel(i18n.KeyTUIInvalidConfig)
	ErrInvalidEvent     = i18n.Sentinel(i18n.KeyTUIInvalidEvent)
	ErrTerminalRestore  = i18n.Sentinel(i18n.KeyTUITerminalRestore)
	ErrTakeoverDisabled = i18n.Sentinel(i18n.KeyTUITakeoverDisabled)
)

// EngineClient 定义 TUI 工作台消费 core/engine 门面所需的最小强类型契约（由 *engine.Engine 原生实现）。
type EngineClient interface {
	ListHosts(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Host, engine.Revision, error)
	ListIdentities(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Identity, engine.Revision, error)
	ListNodes(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Node, engine.Revision, error)
	NewProjection(ctx context.Context, cfg engine.ProjectionConfig) (*engine.Projection, error)
	NewOperationStream(ctx context.Context, buffer int) (*events.OperationStream, error)
	StreamMetrics(ctx context.Context, req engine.MetricsStreamRequest) (engine.MetricsStreamResult, error)
	StreamLogs(ctx context.Context, req engine.LogStreamRequest) (engine.LogStreamResult, error)
	SystemBus() *events.SystemBus
	IsHalted() bool
	HaltInfo() (engine.HaltInfo, bool)
}

// ProjectionSource 定义实时事件投影聚合器的只读监听契约（由 *engine.Projection 原生实现）。
type ProjectionSource interface {
	AttachOperationStream(s *events.OperationStream) error
	Snapshot() engine.ProjectionSnapshot
	WaitUpdate(ctx context.Context, sinceVersion uint64) (engine.ProjectionSnapshot, error)
	Close() error
}

// InventorySnapshotClient 为支持单次原子资产图快照查询的可选扩展接口（由 *engine.Engine 原生实现），
// 优先使用可避免多次拆分列表调用引发的撕裂读与冗余审计条目。
type InventorySnapshotClient interface {
	GetInventorySnapshot(ctx context.Context, req engine.InventoryQueryRequest) (engine.InventorySnapshot, error)
}

// InventoryMutatorClient 为支持 3 实体原子写入、节点更新、节点删除与远端 Shell 探测的具名可选扩展接口
// （由 *engine.Engine 原生实现，保持既有 EngineClient 测试桩向后兼容，0 匿名接口断言）。
type InventoryMutatorClient interface {
	UpsertManagedNodeBundle(ctx context.Context, req engine.UpsertManagedNodeBundleRequest) (engine.MutationResult, error)
	UpdateNode(ctx context.Context, req engine.NodeMutationRequest) (engine.MutationResult, error)
	DeleteNode(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error)
	ProbeShell(ctx context.Context, req engine.ProbeShellRequest) (engine.ShellProbeResult, error)
}

// VaultControlClient 为支持凭据库锁定与解锁（纯 []byte 口令 / 密钥文件）的具名可选扩展接口
// （由 *engine.Engine 原生实现，TUI 全程零 SecretBox 接触与零明文白名单扩张）。
type VaultControlClient interface {
	VaultLock(ctx context.Context, req engine.VaultOpRequest) error
	VaultUnlockFromBytes(ctx context.Context, req engine.VaultOpRequest, rawPassphrase []byte) error
	VaultUnlockWithKeyFile(ctx context.Context, req engine.VaultOpRequest) error
}

// DockerContainerClient 为支持受控只读远端 Docker 容器列表查询的具名可选扩展接口
// （由 *engine.Engine 原生实现，配合手动路径输入替代永久禁止的 /var/log 自动扫描）。
type DockerContainerClient interface {
	ListDockerContainers(ctx context.Context, req engine.ListDockerContainersRequest) (engine.ListDockerContainersResult, error)
}

// OpenSSHVirtualHostClient 为支持列举只读 OpenSSH 虚拟主机别名的具名可选扩展接口（由 *engine.Engine 原生实现）。
type OpenSSHVirtualHostClient interface {
	ListOpenSSHVirtualHosts(ctx context.Context) ([]engine.OpenSSHVirtualHost, error)
}

// 编译期契约断言：确保 *engine.Engine 与 *engine.Projection 完整满足本包入站依赖接口。
var (
	_ EngineClient             = (*engine.Engine)(nil)
	_ InventorySnapshotClient  = (*engine.Engine)(nil)
	_ InventoryMutatorClient   = (*engine.Engine)(nil)
	_ VaultControlClient       = (*engine.Engine)(nil)
	_ DockerContainerClient    = (*engine.Engine)(nil)
	_ OpenSSHVirtualHostClient = (*engine.Engine)(nil)
	_ ProjectionSource         = (*engine.Projection)(nil)
)

// TerminalHooks 提供可选的宿主终端接管/释放/恢复生命周期钩子，供组合根与无头测试观测终端状态确定性收尾。
type TerminalHooks = tuiview.TerminalHooks

// TakeoverRequest 描述从 TUI 工作台触发交互式终端接管（如切入 SSH 或 SFTP 会话）的目标上下文。
type TakeoverRequest struct {
	NodeID     string
	TargetSpec string
}

// TakeoverFunc 在 TUI 完整排空并归还终端控制权后执行受 Nursery 监督的交互接管动作；返回后自动恢复工作台。
type TakeoverFunc func(ctx context.Context, req TakeoverRequest) error

// Config 定义 Bubble Tea v2 实时工作台入口 Run 的全显式依赖注入配置（零全局单例、零隐式环境读取）。
type Config struct {
	// Engine 为核心业务门面（通常直接传入 *engine.Engine）；与 Projection/SystemBus/OperationStreams 至少提供其一。
	Engine EngineClient
	// Projection 为可选预建实时投影源；为 nil 且 Engine 非空时由 Run 自动经 Engine.NewProjection 创建并逆序关闭。
	Projection ProjectionSource
	// ProjectionConfig 在 Run 自动创建 Projection 时透传的缓冲容量配置。
	ProjectionConfig engine.ProjectionConfig
	// SystemBus 为可选系统诊断事件总线（当未提供 Projection 且未传 SystemBus 时自动从 Engine.SystemBus() 获取）。
	SystemBus *events.SystemBus
	// OperationStreams 为启动时即挂载投影至 tea.Msg 的初始单次操作事件流列表（均受 Nursery 监督直至确定性 EOF）。
	OperationStreams []*events.OperationStream

	// Input 与 Output 分别为终端输入输出流；无头测试可配合 DisableInput/DisableRenderer 注入内存缓冲区。
	Input  io.Reader
	Output io.Writer
	// Environment 可选透传给 Bubble Tea 的环境变量键值表（避免在 entry 层直接调用 os.Environ）。
	Environment []string

	// DisableInput 禁用输入读取器（传递 tea.WithInput(nil)，避免非 TTY 无头环境打开控制终端）。
	DisableInput bool
	// DisableRenderer 禁用 ANSI 渲染器（传递 tea.WithoutRenderer()，用于纯事件投影无头测试）。
	DisableRenderer bool
	// DisableAltScreen 禁用交替屏幕缓冲区（默认 false 即启用 AltScreen）。
	DisableAltScreen bool
	// DisableSignalHandler 禁用 Bubble Tea 内置信号处理（当上层 cmd/xops 已通过 signal.NotifyContext 托管信号时建议设为 true）。
	DisableSignalHandler bool

	// InitialView / InitialWidth / InitialHeight 指定初始视图与初始窗口尺寸（0 取安全默认值）。
	InitialView   ViewKind
	InitialWidth  int
	InitialHeight int

	// InitialTarget / CLIOptions 指定默认目标与 CLI 层 OpenSSH 选项覆盖，用于指标/日志流快速启动。
	InitialTarget string
	CLIOptions    option.OptionLayer

	// MetricsInterval / MetricsMaxSamples / MetricsTopProcesses / DefaultLogTarget / LogTailLines 控制实时指标与日志流默认参数。
	// MetricsMaxSamples 为 0 时采用核心允许的单批最大连续采样数（10000），并在到达批次上限后自动续接，避免单样本退出与 0% 增量 CPU。
	MetricsInterval     algebraic.Option[algebraic.Duration]
	MetricsMaxSamples   int
	MetricsTopProcesses int
	DefaultLogTarget    algebraic.Option[engine.LogTarget]
	LogTailLines        int

	// MaxLogLines / MaxStreamBuffer 控制视图环形保留上限与新建 OperationStream 缓冲区大小（0 取安全默认值）。
	MaxLogLines     int
	MaxStreamBuffer int

	// TerminalHooks 提供可选的终端接管/释放/恢复生命周期钩子。
	TerminalHooks TerminalHooks
	// OnTakeover 提供可选的交互会话接管回调（用户在主机列表按 Enter 时触发完整排空 -> 接管 -> 恢复闭环）。
	OnTakeover TakeoverFunc
	// ExternalMsgs 为可选外部注入消息流（受 Nursery 监督转发至 Bubble Tea，便于无头确定性驱动与集成测试）。
	ExternalMsgs <-chan tea.Msg

	// Catalog 为可选预加载只读双语词库；为 nil 或无效时自动从内置内存 embed.FS 加载（零触盘、零包级 var）。
	Catalog *i18n.Catalog
	// Locale 指定初始界面语言；未设置或无效时回退 domi18n.LocaleEn。
	Locale domi18n.Locale
	// OnLocaleChange 在用户按大写 L 热切换语言时同步/非阻塞通知外部组件（如同步交互接管提示语种）。
	OnLocaleChange func(domi18n.Locale)
}

func validateConfig(cfg Config) error {
	return tuiview.ValidateConfig(tuiview.ConfigValidationInput{
		HasSource:           cfg.Engine != nil || cfg.Projection != nil || cfg.SystemBus != nil || len(cfg.OperationStreams) > 0,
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
		OperationStreams:    cfg.OperationStreams,
		ErrInvalidConfig:    ErrInvalidConfig,
	})
}

func resolveCatalog(cat *i18n.Catalog) *i18n.Catalog { return tuiview.ResolveCatalog(cat) }
func resolveCatalogOrLoad(cat *i18n.Catalog) (*i18n.Catalog, error) {
	return tuiview.ResolveCatalogOrLoad(cat)
}
func resolveLocale(loc domi18n.Locale) domi18n.Locale { return tuiview.ResolveLocale(loc) }
func resolveDefaultLogTarget(cfg Config) (engine.LogTarget, error) {
	return tuiview.ResolveDefaultLogTarget(cfg.DefaultLogTarget, defaultRemoteLogPath)
}
