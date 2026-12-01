package mcpruntime

import (
	"context"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/protocol"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/tools"
	ucauto "github.com/wentf9/xops-cli/core/internal/usecase/automation"
	ucinv "github.com/wentf9/xops-cli/core/internal/usecase/inventory"
	ucobs "github.com/wentf9/xops-cli/core/internal/usecase/observability"
	ucsess "github.com/wentf9/xops-cli/core/internal/usecase/session"
	uctrans "github.com/wentf9/xops-cli/core/internal/usecase/transfer"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	defaultServerName         = "xops-mcp"
	defaultServerVersion      = "2.0.0"
	defaultMaxMessageBytes    = 4 << 20  // 4 MiB 单条 JSON-RPC 报文上限
	maxAllowedMessageBytes    = 32 << 20 // 32 MiB 硬上限
	defaultHTTPChunkSize      = 1 << 20  // 1 MiB 10 GiB HTTP 流式分片大小
	minHTTPChunkSize          = 4 << 10  // 4 KiB 最小 HTTP 分片
	defaultMaxHTTPSessions    = 64
	defaultMaxAuthConcurrency = 64   // 默认独立 HTTP Bearer 鉴权并发槽上限
	maxAllowedAuthConcurrency = 4096 // HTTP Bearer 鉴权并发槽硬上限
	defaultHTTPReadHeaderTime = 10 * time.Second
	defaultHTTPShutdownTime   = 5 * time.Second
)

// AuditReconcileFunc 定义启动期 O(1) 跨进程崩溃审计对账函数签名（由 core/engine 接线至 Gate.ReconcileCrashedAudits）。
type AuditReconcileFunc func(ctx context.Context) (ports.CrashReconcileReport, error)

// ServerConfig 定义 MCP 运行时 Server 的全显式依赖注入配置；
// 物理上严禁接收 ports.OperatorReadFS，且所有时长配置均使用 algebraic.Duration（零裸 time.Duration）。
type ServerConfig struct {
	// Gate 是必填的安全能力门控授权器（用于实时探测 Halted 熔断与策略配置档）。
	Gate gate.Authorizer
	// ReconcileAudits 为启动期 O(1) 崩溃审计对账回调（StrictAgentProfile 下默认必填）。
	ReconcileAudits AuditReconcileFunc
	// AllowOptionalReconciler 仅在测试或非严格场景显式允许缺少 AuditReconciler 时跳过审计对账（默认 false 失败关闭）。
	AllowOptionalReconciler bool

	// 用例服务依赖（均由 core/engine 注入；其中 Transfer 与 Automation 物理不携带 OperatorReadFS）。
	Inventory     *ucinv.Service
	Session       *ucsess.Service
	Transfer      *uctrans.Service
	Automation    *ucauto.Service
	Observability *ucobs.Service

	// ScopedFS 为基于 os.Root 的沙箱本地文件系统端口（物理禁止 OperatorReadFS）。
	ScopedFS ports.ScopedRootFS
	// DiagnosticSink 为可选轻量脱敏诊断通道（严禁持锁调用）。
	DiagnosticSink ports.DiagnosticSink
	// TransferRoot 可选指定 MCP 流式传输本地下载/沙箱源根目录（位于 ScopedFS 管控下）。
	TransferRoot algebraic.Option[pathalg.LocalDir]
	// ArtifactRoot 可选指定 GUI 截图产物沙箱根目录（未设置时回退 TransferRoot）。
	ArtifactRoot algebraic.Option[pathalg.LocalDir]

	// Clock 与 Entropy 为必填的确定性时钟与显式熵源端口（零 time.Now / crypto/rand）。
	Clock     ports.Clock
	Entropy   ports.Entropy
	SystemBus *events.SystemBus

	// MCP 协议元信息与传输安全限制。
	ServerName              string
	ServerVersion           string
	Instructions            string
	MaxMessageBytes         int64
	MaxTrackedHandles       int
	HTTPChunkSize           int64
	MaxHTTPSessions         int
	AllowNonLoopbackHTTP    bool
	HTTPAllowedOrigins      []string
	HTTPAllowedHosts        []string
	HTTPReadHeaderTimeout   algebraic.Option[algebraic.Duration]
	HTTPShutdownTimeout     algebraic.Option[algebraic.Duration]
	PruneSupersededJournals bool
	FailOnCorruptJournal    bool

	// TokenVerifier 为可选并发安全只读 HTTP Bearer 令牌核验回调（零常驻 SecretBox、零明文白名单扩张）；
	// 启用后对 /mcp 与 /transfers/* 强制鉴权（/healthz 保持无敏免鉴权）；
	// 当 AllowNonLoopbackHTTP == true 或监听地址非回环时必填，否则启动期 fail-closed 拒绝。
	TokenVerifier func(ctx context.Context, token []byte) (bool, error)
	// PublicURL 为可选对外公开访问基址（显式 http/https origin，用于反代与非回环部署）；
	// 配置后自动将其规范 Host 与 Origin 并入 HTTP 校验白名单。
	PublicURL string
	// MaxAuthConcurrency 指定独立于 SSE 长连接的 HTTP Bearer 鉴权并发槽上限（默认 64，上限 4096）。
	MaxAuthConcurrency int
}

// TransferRecoverySummary 记录单条传输任务在启动期恢复扫描中的脱敏摘要（零副作用）。
type TransferRecoverySummary struct {
	TransferID        security.OperationID  `json:"transfer_id"`
	StateKind         fsm.TransferStateKind `json:"state_kind,omitzero"`
	SelectedGen       uint64                `json:"selected_gen"`
	PrunedGenerations []uint64              `json:"pruned_generations,omitzero"`
	UncertainCommit   bool                  `json:"uncertain_commit,omitzero"`
	Error             string                `json:"error,omitzero"`
}

// StartupReport 封装 MCP Server 启动期自动执行的 O(1) 崩溃审计对账与双代 Journal 恢复结果；
// 零值恒未就绪（valid == false）。
//
//xops:opaque
//xops:failclosed
type StartupReport struct {
	auditReport        algebraic.Option[ports.CrashReconcileReport]
	recoveredTransfers []TransferRecoverySummary
	uncertainTransfers []TransferRecoverySummary
	corruptTransfers   []TransferRecoverySummary
	valid              bool
}

// IsValid 报告启动期对账与恢复是否已成功完成。
func (r StartupReport) IsValid() bool { return r.valid }

// IsZero 报告启动报告是否处于未就绪零值态。
func (r StartupReport) IsZero() bool { return !r.valid }

// AuditReport 返回启动期崩溃审计对账报告（若已执行）。
func (r StartupReport) AuditReport() algebraic.Option[ports.CrashReconcileReport] {
	return r.auditReport
}

// RecoveredTransfers 返回启动期健康恢复的传输摘要副本。
func (r StartupReport) RecoveredTransfers() []TransferRecoverySummary {
	return append([]TransferRecoverySummary(nil), r.recoveredTransfers...)
}

// UncertainTransfers 返回启动期发现的 TransferUncertainCommit 隔离摘要副本（零副作用）。
func (r StartupReport) UncertainTransfers() []TransferRecoverySummary {
	return append([]TransferRecoverySummary(nil), r.uncertainTransfers...)
}

// CorruptTransfers 返回启动期发现的损坏日志摘要副本（零副作用）。
func (r StartupReport) CorruptTransfers() []TransferRecoverySummary {
	return append([]TransferRecoverySummary(nil), r.corruptTransfers...)
}

// Server 是 XOps v2 MCP 协议运行时核心（支持 stdio 与 Streamable HTTP 双传输 + 10 GiB 流式端点）；
// 零值恒未初始化并严格失败关闭。
//
//xops:opaque
//xops:failclosed
type Server struct {
	gate                    gate.Authorizer
	reconcileAudits         AuditReconcileFunc
	allowOptionalReconciler bool
	transferSvc             *uctrans.Service
	registry                *tools.Registry
	descriptors             []protocol.ToolDescriptor
	clock                   ports.Clock
	entropy                 ports.Entropy
	bus                     *events.SystemBus

	serverName            string
	serverVersion         string
	instructions          string
	maxMessageBytes       int64
	httpChunkSize         int64
	maxHTTPSessions       int
	allowNonLoopbackHTTP  bool
	allowedOrigins        []string
	allowedHosts          []string
	publicURL             string
	tokenVerifier         func(ctx context.Context, token []byte) (bool, error)
	authSlots             chan struct{}
	httpReadHeaderTimeout time.Duration
	httpShutdownTimeout   time.Duration
	pruneSuperseded       bool
	failOnCorruptJournal  bool

	prepMu   sync.Mutex
	prepared bool
	report   StartupReport

	sessMu   sync.Mutex
	sessSeq  uint64
	sessions map[string]mcpHTTPSession

	lifeCtx    context.Context
	lifeCancel context.CancelCauseFunc
	stateMu    sync.Mutex
	closing    bool
	inflight   int
	drainCh    chan struct{}
	closeOnce  sync.Once
	closeErr   error
	diagSeq    atomic.Uint64
	valid      bool
}

type mcpHTTPSession struct {
	id              string
	protocolVersion string
	seq             uint64
	createdAt       time.Time
}

// NewServer 校验全部显式依赖、编译 7 个判别式工具 Schema 并构造 MCP Server 实例。
func NewServer(cfg ServerConfig) (*Server, error) {
	if err := validateServerConfig(cfg); err != nil {
		return nil, err
	}
	descriptors, err := protocol.ToolDescriptors()
	if err != nil {
		return nil, domi18n.WrapSentinel(ErrInvalidConfig, err)
	}
	reg, err := tools.NewRegistry(tools.RegistryConfig{
		Gate:           cfg.Gate,
		Inventory:      cfg.Inventory,
		Session:        cfg.Session,
		Transfer:       cfg.Transfer,
		Automation:     cfg.Automation,
		Observability:  cfg.Observability,
		ScopedFS:       cfg.ScopedFS,
		DiagnosticSink: cfg.DiagnosticSink,
		TransferRoot:   cfg.TransferRoot,
		ArtifactRoot:   cfg.ArtifactRoot,
		Clock:          cfg.Clock,
		SystemBus:      cfg.SystemBus,
		MaxHandles:     cfg.MaxTrackedHandles,
	})
	if err != nil {
		return nil, domi18n.WrapSentinel(ErrInvalidConfig, err)
	}
	publicOrigin, publicHost, err := parseCanonicalPublicURL(cfg.PublicURL)
	if err != nil {
		return nil, err
	}
	maxMsg, chunkSize, maxSess, maxAuth, readHdr, shutDur := resolveServerDefaults(cfg)
	lifeCtx, lifeCancel := context.WithCancelCause(context.Background())
	return &Server{
		gate:                    cfg.Gate,
		reconcileAudits:         cfg.ReconcileAudits,
		allowOptionalReconciler: cfg.AllowOptionalReconciler,
		transferSvc:             cfg.Transfer,
		registry:                reg,
		descriptors:             descriptors,
		clock:                   cfg.Clock,
		entropy:                 cfg.Entropy,
		bus:                     cfg.SystemBus,
		serverName:              orString(cfg.ServerName, defaultServerName),
		serverVersion:           orString(cfg.ServerVersion, defaultServerVersion),
		instructions:            cfg.Instructions,
		maxMessageBytes:         maxMsg,
		httpChunkSize:           chunkSize,
		maxHTTPSessions:         maxSess,
		allowNonLoopbackHTTP:    cfg.AllowNonLoopbackHTTP,
		allowedOrigins:          appendUniqueCaseFold(cfg.HTTPAllowedOrigins, publicOrigin),
		allowedHosts:            appendUniqueCaseFold(cfg.HTTPAllowedHosts, publicHost),
		publicURL:               publicOrigin,
		tokenVerifier:           cfg.TokenVerifier,
		authSlots:               make(chan struct{}, maxAuth),
		httpReadHeaderTimeout:   readHdr,
		httpShutdownTimeout:     shutDur,
		pruneSuperseded:         cfg.PruneSupersededJournals,
		failOnCorruptJournal:    cfg.FailOnCorruptJournal,
		sessions:                make(map[string]mcpHTTPSession),
		lifeCtx:                 lifeCtx,
		lifeCancel:              lifeCancel,
		valid:                   true,
	}, nil
}

func validateServerConfig(cfg ServerConfig) error {
	switch {
	case cfg.Gate == nil || cfg.Clock == nil || cfg.Entropy == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonMissingDep, domi18n.Str("component", "Gate/Clock/Entropy"))
	case cfg.SystemBus != nil && cfg.SystemBus.IsClosed():
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonComponentClosed, domi18n.Str("component", "SystemBus"))
	case cfg.MaxMessageBytes < 0 || cfg.MaxMessageBytes > maxAllowedMessageBytes:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldRange, domi18n.Str("field", "MaxMessageBytes"), domi18n.Int64("value", cfg.MaxMessageBytes), domi18n.Int64("min", 0), domi18n.Int64("max", maxAllowedMessageBytes))
	case cfg.HTTPChunkSize < 0 || (cfg.HTTPChunkSize > 0 && (cfg.HTTPChunkSize < minHTTPChunkSize || uint64(cfg.HTTPChunkSize) > fsm.MaxTransferChunkBytes)):
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldRange, domi18n.Str("field", "HTTPChunkSize"), domi18n.Int64("value", cfg.HTTPChunkSize), domi18n.Int64("min", minHTTPChunkSize), domi18n.Uint64("max", fsm.MaxTransferChunkBytes))
	case cfg.MaxHTTPSessions < 0:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldNegative, domi18n.Str("field", "MaxHTTPSessions"))
	case cfg.MaxAuthConcurrency < 0 || cfg.MaxAuthConcurrency > maxAllowedAuthConcurrency:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldRange, domi18n.Str("field", "MaxAuthConcurrency"), domi18n.Int("value", cfg.MaxAuthConcurrency), domi18n.Int("min", 0), domi18n.Int("max", maxAllowedAuthConcurrency))
	case cfg.AllowNonLoopbackHTTP && cfg.TokenVerifier == nil:
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldRequired, domi18n.Str("field", "TokenVerifier"))
	}
	return validateServerTimeoutsAndURL(cfg)
}

func validateServerTimeoutsAndURL(cfg ServerConfig) error {
	if d, ok := cfg.HTTPReadHeaderTimeout.Get(); ok && !d.IsPositive() {
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "HTTPReadHeaderTimeout"))
	}
	if d, ok := cfg.HTTPShutdownTimeout.Get(); ok && !d.IsPositive() {
		return domi18n.EF(ErrInvalidConfig, domi18n.KeyCommonFieldPositive, domi18n.Str("field", "HTTPShutdownTimeout"))
	}
	if _, _, err := parseCanonicalPublicURL(cfg.PublicURL); err != nil {
		return err
	}
	return nil
}

func resolveServerDefaults(cfg ServerConfig) (maxMsg, chunkSize int64, maxSess, maxAuth int, readHdr, shutDur time.Duration) {
	maxMsg = cfg.MaxMessageBytes
	if maxMsg == 0 {
		maxMsg = defaultMaxMessageBytes
	}
	chunkSize = cfg.HTTPChunkSize
	if chunkSize == 0 {
		chunkSize = defaultHTTPChunkSize
	}
	maxSess = cfg.MaxHTTPSessions
	if maxSess == 0 {
		maxSess = defaultMaxHTTPSessions
	}
	maxAuth = cfg.MaxAuthConcurrency
	if maxAuth == 0 {
		maxAuth = defaultMaxAuthConcurrency
	}
	readHdr = defaultHTTPReadHeaderTime
	if d, ok := cfg.HTTPReadHeaderTimeout.Get(); ok {
		readHdr = d.Std()
	}
	shutDur = defaultHTTPShutdownTime
	if d, ok := cfg.HTTPShutdownTimeout.Get(); ok {
		shutDur = d.Std()
	}
	return maxMsg, chunkSize, maxSess, maxAuth, readHdr, shutDur
}

// PublicURL 返回规范化后的对外公开访问基址（未配置或 Server 未初始化时返回空串）。
func (s *Server) PublicURL() string {
	if s == nil || !s.valid {
		return ""
	}
	return s.publicURL
}

func orString(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

// StartupReport 返回最近一次成功 Prepare 的启动期对账与恢复报告快照；未就绪时返回零值。
func (s *Server) StartupReport() StartupReport {
	if s == nil || !s.valid {
		return StartupReport{}
	}
	s.prepMu.Lock()
	defer s.prepMu.Unlock()
	return cloneStartupReport(s.report)
}

// Close 幂等优雅关闭 MCP Server，取消全部在途传输与会话并等待收敛（受 ctx 有界约束）：
// 尽力释放本 Server 追踪的非持久化活跃句柄（PTY/Forward/GUI/Mux）并清空本地索引，
// 故意不中止带 Journal 的可恢复 10 GiB 流式传输以保留断点续传与崩溃恢复契约（底层池句柄由 Engine.Close 统一回收）。
func (s *Server) Close(ctx context.Context) error {
	if s == nil || !s.valid {
		return ErrServerNotInitialized
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	s.closeOnce.Do(func() {
		s.stateMu.Lock()
		s.closing = true
		var waitCh chan struct{}
		if s.inflight > 0 {
			if s.drainCh == nil {
				s.drainCh = make(chan struct{})
			}
			waitCh = s.drainCh
		}
		s.stateMu.Unlock()

		s.lifeCancel(ErrServerClosed)
		s.registry.CloseEphemeralHandles(ctx)
		s.sessMu.Lock()
		clear(s.sessions)
		s.sessMu.Unlock()

		if waitCh != nil {
			select {
			case <-waitCh:
				s.registry.CloseEphemeralHandles(ctx)
			case <-ctx.Done():
				s.closeErr = ctx.Err()
			}
		}
	})
	return s.closeErr
}

// IsClosed 报告 MCP Server 是否已关闭；未初始化零值失败关闭返回 true。
func (s *Server) IsClosed() bool {
	if s == nil || !s.valid {
		return true
	}
	s.stateMu.Lock()
	closed := s.closing
	s.stateMu.Unlock()
	return closed
}
