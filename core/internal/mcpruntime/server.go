package mcpruntime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/mcpruntime/internal/session"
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
	defaultMaxMessageBytes    = ports.MCPDefaultMaxMessageBytes
	maxAllowedMessageBytes    = ports.MCPMaxMessageBytes
	defaultHTTPChunkSize      = ports.MCPDefaultHTTPChunkSize
	minHTTPChunkSize          = ports.MCPMinHTTPChunkSize
	maxHTTPChunkSize          = ports.MCPMaxHTTPChunkSize
	defaultMaxHTTPSessions    = ports.MCPDefaultMaxHTTPSessions
	defaultMaxAuthConcurrency = ports.MCPDefaultMaxAuthConcurrency
	maxAllowedAuthConcurrency = ports.MCPMaxAuthConcurrency
	defaultMaxStdioRequests   = ports.MCPDefaultMaxStdioRequests
	maxAllowedStdioRequests   = ports.MCPMaxStdioRequests
	defaultHTTPReadHeaderTime = 10 * time.Second
	defaultHTTPShutdownTime   = 5 * time.Second
)

type AuditReconcileFunc func(ctx context.Context) (ports.CrashReconcileReport, error)

type ServerConfig struct {
	Gate                    gate.Authorizer
	ReconcileAudits         AuditReconcileFunc
	AllowOptionalReconciler bool

	Inventory     *ucinv.Service
	Session       *ucsess.Service
	Transfer      *uctrans.Service
	Automation    *ucauto.Service
	Observability *ucobs.Service

	ScopedFS       ports.ScopedRootFS
	DiagnosticSink ports.DiagnosticSink
	TransferRoot   algebraic.Option[pathalg.LocalDir]
	ArtifactRoot   algebraic.Option[pathalg.LocalDir]

	Clock     ports.Clock
	Entropy   ports.Entropy
	SystemBus *events.SystemBus

	ServerName                   string
	ServerVersion                string
	Instructions                 string
	MaxMessageBytes              int64
	MaxTrackedHandles            int
	HTTPChunkSize                int64
	MaxHTTPSessions              int
	MaxConcurrentStdioRequests   int
	MaxQueuedApprovalsPerSession int
	AllowNonLoopbackHTTP         bool
	HTTPAllowedOrigins           []string
	HTTPAllowedHosts             []string
	HTTPReadHeaderTimeout        algebraic.Option[algebraic.Duration]
	HTTPShutdownTimeout          algebraic.Option[algebraic.Duration]
	SSEKeepaliveInterval         algebraic.Option[algebraic.Duration]
	PruneSupersededJournals      bool
	FailOnCorruptJournal         bool
	EnabledTools                 []string

	TokenVerifier      func(ctx context.Context, token []byte) (bool, error)
	PublicURL          string
	MaxAuthConcurrency int
}

type TransferRecoverySummary struct {
	TransferID        security.OperationID  `json:"transfer_id"`
	StateKind         fsm.TransferStateKind `json:"state_kind,omitzero"`
	SelectedGen       uint64                `json:"selected_gen"`
	PrunedGenerations []uint64              `json:"pruned_generations,omitzero"`
	UncertainCommit   bool                  `json:"uncertain_commit,omitzero"`
	Error             string                `json:"error,omitzero"`
}

//xops:opaque
//xops:failclosed
type StartupReport struct {
	auditReport        algebraic.Option[ports.CrashReconcileReport]
	recoveredTransfers []TransferRecoverySummary
	uncertainTransfers []TransferRecoverySummary
	corruptTransfers   []TransferRecoverySummary
	valid              bool
}

func (r StartupReport) IsValid() bool { return r.valid }

func (r StartupReport) IsZero() bool { return !r.valid }

func (r StartupReport) AuditReport() algebraic.Option[ports.CrashReconcileReport] {
	return r.auditReport
}

func (r StartupReport) RecoveredTransfers() []TransferRecoverySummary {
	return append([]TransferRecoverySummary(nil), r.recoveredTransfers...)
}

func (r StartupReport) UncertainTransfers() []TransferRecoverySummary {
	return append([]TransferRecoverySummary(nil), r.uncertainTransfers...)
}

func (r StartupReport) CorruptTransfers() []TransferRecoverySummary {
	return append([]TransferRecoverySummary(nil), r.corruptTransfers...)
}

//xops:opaque
//xops:failclosed
type Server struct {
	gate                    gate.Authorizer
	reconcileAudits         AuditReconcileFunc
	allowOptionalReconciler bool
	transferSvc             *uctrans.Service
	registry                *tools.Registry
	descriptors             []protocol.ToolDescriptor
	enabledToolSet          map[string]struct{}
	clock                   ports.Clock
	entropy                 ports.Entropy
	bus                     *events.SystemBus

	serverName            string
	serverVersion         string
	instructions          string
	maxMessageBytes       int64
	httpChunkSize         int64
	maxStdioRequests      int
	maxQueuedApprovals    int
	allowNonLoopbackHTTP  bool
	allowedOrigins        []string
	allowedHosts          []string
	publicURL             string
	tokenVerifier         func(ctx context.Context, token []byte) (bool, error)
	authSlots             chan struct{}
	httpReadHeaderTimeout time.Duration
	httpShutdownTimeout   time.Duration
	sseKeepaliveInterval  time.Duration
	pruneSuperseded       bool
	failOnCorruptJournal  bool

	prepMu   sync.Mutex
	prepared bool
	report   StartupReport

	sessionStore *session.Store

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

type resolvedServerDefaults struct {
	maxMsg       int64
	chunkSize    int64
	maxSess      int
	maxAuth      int
	maxStdio     int
	maxQueued    int
	readHdr      time.Duration
	shutDur      time.Duration
	sseKeepalive time.Duration
}

func NewServer(cfg ServerConfig) (*Server, error) {
	if err := validateServerConfig(cfg); err != nil {
		return nil, err
	}
	enabledNames, err := ResolveEnabledTools(cfg.EnabledTools)
	if err != nil {
		return nil, err
	}
	allDescriptors, err := protocol.ToolDescriptors()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	descriptors, enabledToolSet, err := filterDescriptorsByEnabledTools(allDescriptors, enabledNames)
	if err != nil {
		return nil, err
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
		return nil, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}
	publicOrigin, publicHost, err := parseCanonicalPublicURL(cfg.PublicURL)
	if err != nil {
		return nil, err
	}
	lim := resolveServerDefaults(cfg)
	lifeCtx, lifeCancel := context.WithCancelCause(context.Background())
	return &Server{
		gate:                    cfg.Gate,
		reconcileAudits:         cfg.ReconcileAudits,
		allowOptionalReconciler: cfg.AllowOptionalReconciler,
		transferSvc:             cfg.Transfer,
		registry:                reg,
		descriptors:             descriptors,
		enabledToolSet:          enabledToolSet,
		clock:                   cfg.Clock,
		entropy:                 cfg.Entropy,
		bus:                     cfg.SystemBus,
		serverName:              orString(cfg.ServerName, defaultServerName),
		serverVersion:           orString(cfg.ServerVersion, defaultServerVersion),
		instructions:            cfg.Instructions,
		maxMessageBytes:         lim.maxMsg,
		httpChunkSize:           lim.chunkSize,
		maxStdioRequests:        lim.maxStdio,
		maxQueuedApprovals:      lim.maxQueued,
		allowNonLoopbackHTTP:    cfg.AllowNonLoopbackHTTP,
		allowedOrigins:          appendUniqueCaseFold(cfg.HTTPAllowedOrigins, publicOrigin),
		allowedHosts:            appendUniqueCaseFold(cfg.HTTPAllowedHosts, publicHost),
		publicURL:               publicOrigin,
		tokenVerifier:           cfg.TokenVerifier,
		authSlots:               make(chan struct{}, lim.maxAuth),
		httpReadHeaderTimeout:   lim.readHdr,
		httpShutdownTimeout:     lim.shutDur,
		sseKeepaliveInterval:    lim.sseKeepalive,
		pruneSuperseded:         cfg.PruneSupersededJournals,
		failOnCorruptJournal:    cfg.FailOnCorruptJournal,
		sessionStore:            session.NewStore(lim.maxSess, lim.maxQueued),
		lifeCtx:                 lifeCtx,
		lifeCancel:              lifeCancel,
		valid:                   true,
	}, nil
}

func validateServerConfig(cfg ServerConfig) error {
	switch {
	case cfg.Gate == nil || cfg.Clock == nil || cfg.Entropy == nil:
		return fmt.Errorf("%w: Gate/Clock/Entropy is required", ErrInvalidConfig)
	case cfg.SystemBus != nil && cfg.SystemBus.IsClosed():
		return fmt.Errorf("%w: SystemBus is not initialized or already closed", ErrInvalidConfig)
	case cfg.MaxMessageBytes < 0 || cfg.MaxMessageBytes > maxAllowedMessageBytes:
		return fmt.Errorf("%w: MaxMessageBytes value %d is out of range [%d, %d]", ErrInvalidConfig, cfg.MaxMessageBytes, 0, maxAllowedMessageBytes)
	case cfg.HTTPChunkSize < 0 || (cfg.HTTPChunkSize > 0 && (cfg.HTTPChunkSize < minHTTPChunkSize || cfg.HTTPChunkSize > maxHTTPChunkSize)):
		return fmt.Errorf("%w: HTTPChunkSize value %d is out of range [%d, %d]", ErrInvalidConfig, cfg.HTTPChunkSize, minHTTPChunkSize, maxHTTPChunkSize)
	case cfg.MaxHTTPSessions < 0:
		return fmt.Errorf("%w: MaxHTTPSessions cannot be negative", ErrInvalidConfig)
	case cfg.MaxAuthConcurrency < 0 || cfg.MaxAuthConcurrency > maxAllowedAuthConcurrency:
		return fmt.Errorf("%w: MaxAuthConcurrency value %d is out of range [%d, %d]", ErrInvalidConfig, cfg.MaxAuthConcurrency, 0, maxAllowedAuthConcurrency)
	case cfg.MaxConcurrentStdioRequests < 0 || cfg.MaxConcurrentStdioRequests > maxAllowedStdioRequests:
		return fmt.Errorf("%w: MaxConcurrentStdioRequests value %d is out of range [%d, %d]", ErrInvalidConfig, cfg.MaxConcurrentStdioRequests, 0, maxAllowedStdioRequests)
	case cfg.MaxQueuedApprovalsPerSession < 0 || cfg.MaxQueuedApprovalsPerSession > session.MaxAllowedQueuedApprovals:
		return fmt.Errorf("%w: MaxQueuedApprovalsPerSession value %d is out of range [%d, %d]", ErrInvalidConfig, cfg.MaxQueuedApprovalsPerSession, 0, session.MaxAllowedQueuedApprovals)
	case cfg.AllowNonLoopbackHTTP && cfg.TokenVerifier == nil:
		return fmt.Errorf("%w: TokenVerifier is required", ErrInvalidConfig)
	}
	return validateServerTimeoutsAndURL(cfg)
}

func validateServerTimeoutsAndURL(cfg ServerConfig) error {
	if d, ok := cfg.HTTPReadHeaderTimeout.Get(); ok && !d.IsPositive() {
		return fmt.Errorf("%w: HTTPReadHeaderTimeout must be positive", ErrInvalidConfig)
	}
	if d, ok := cfg.HTTPShutdownTimeout.Get(); ok && !d.IsPositive() {
		return fmt.Errorf("%w: HTTPShutdownTimeout must be positive", ErrInvalidConfig)
	}
	if d, ok := cfg.SSEKeepaliveInterval.Get(); ok {
		if !d.IsPositive() || d.Std() < session.MinSSEKeepaliveInterval || d.Std() > session.MaxSSEKeepaliveInterval {
			return fmt.Errorf("%w: SSEKeepaliveInterval value %s is out of range [%s, %s]",
				ErrInvalidConfig, d.Std().String(), session.MinSSEKeepaliveInterval.String(), session.MaxSSEKeepaliveInterval.String())
		}
	}
	if _, _, err := parseCanonicalPublicURL(cfg.PublicURL); err != nil {
		return err
	}
	return nil
}

func resolveServerDefaults(cfg ServerConfig) resolvedServerDefaults {
	lim := resolvedServerDefaults{
		maxMsg:       orInt64(cfg.MaxMessageBytes, defaultMaxMessageBytes),
		chunkSize:    orInt64(cfg.HTTPChunkSize, defaultHTTPChunkSize),
		maxSess:      orInt(cfg.MaxHTTPSessions, defaultMaxHTTPSessions),
		maxAuth:      orInt(cfg.MaxAuthConcurrency, defaultMaxAuthConcurrency),
		maxStdio:     orInt(cfg.MaxConcurrentStdioRequests, defaultMaxStdioRequests),
		maxQueued:    orInt(cfg.MaxQueuedApprovalsPerSession, session.DefaultMaxQueuedApprovals),
		readHdr:      defaultHTTPReadHeaderTime,
		shutDur:      defaultHTTPShutdownTime,
		sseKeepalive: session.DefaultSSEKeepaliveInterval,
	}
	if d, ok := cfg.HTTPReadHeaderTimeout.Get(); ok {
		lim.readHdr = d.Std()
	}
	if d, ok := cfg.HTTPShutdownTimeout.Get(); ok {
		lim.shutDur = d.Std()
	}
	if d, ok := cfg.SSEKeepaliveInterval.Get(); ok {
		lim.sseKeepalive = d.Std()
	}
	return lim
}

func orInt(v, fallback int) int {
	if v == 0 {
		return fallback
	}
	return v
}

func orInt64(v, fallback int64) int64 {
	if v == 0 {
		return fallback
	}
	return v
}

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

func (s *Server) StartupReport() StartupReport {
	if s == nil || !s.valid {
		return StartupReport{}
	}
	s.prepMu.Lock()
	defer s.prepMu.Unlock()
	return cloneStartupReport(s.report)
}

func (s *Server) Close(ctx context.Context) error {
	if s == nil || !s.valid {
		return ErrServerNotInitialized
	}
	if ctx == nil {
		return ports.ErrNilContext
	}
	s.closeOnce.Do(func() {
		waitCh := s.beginCloseDrain()
		s.lifeCancel(ErrServerClosed)
		s.sessionStore.CloseAll(ErrServerClosed)
		s.closeEphemeralHandles(ctx)
		s.closeErr = s.awaitCloseDrain(ctx, waitCh)
	})
	return s.closeErr
}

func (s *Server) beginCloseDrain() chan struct{} {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.closing = true
	if s.inflight == 0 {
		return nil
	}
	if s.drainCh == nil {
		s.drainCh = make(chan struct{})
	}
	return s.drainCh
}

func (s *Server) closeEphemeralHandles(ctx context.Context) {
	if s.registry != nil {
		s.registry.CloseEphemeralHandles(ctx)
	}
}

func (s *Server) awaitCloseDrain(ctx context.Context, waitCh chan struct{}) error {
	if waitCh == nil {
		return nil
	}
	select {
	case <-waitCh:
		s.closeEphemeralHandles(ctx)
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) IsClosed() bool {
	if s == nil || !s.valid {
		return true
	}
	s.stateMu.Lock()
	closed := s.closing
	s.stateMu.Unlock()
	return closed
}

func (s *Server) OnGateHalted(cause error) {
	if s == nil || !s.valid {
		return
	}
	haltCause := gate.ErrGateHalted
	if cause != nil && !errors.Is(cause, gate.ErrGateHalted) {
		haltCause = fmt.Errorf("%w: %w", gate.ErrGateHalted, cause)
	}
	// Close sessions before clearing tracked handles so halt notifications never wait
	// behind registry handle cleanup.
	s.sessionStore.CloseAll(haltCause)
	if s.registry != nil {
		s.registry.ClearTrackedHandles()
	}
}

// DefaultCoreToolNames returns the canonical 6 headless core MCP tools (gui excluded).
func DefaultCoreToolNames() []string {
	return []string{
		protocol.ToolNameNodes,
		protocol.ToolNameTerminalExec,
		protocol.ToolNameTerminalSession,
		protocol.ToolNameFile,
		protocol.ToolNameTransfer,
		protocol.ToolNameTunnel,
	}
}

// AllToolNames returns all 7 canonical MCP tool names in descriptor order.
func AllToolNames() []string {
	return []string{
		protocol.ToolNameNodes,
		protocol.ToolNameTerminalExec,
		protocol.ToolNameTerminalSession,
		protocol.ToolNameFile,
		protocol.ToolNameTransfer,
		protocol.ToolNameTunnel,
		protocol.ToolNameGUI,
	}
}

// ResolveEnabledTools validates and expands tool names and presets ("core", "all")
// into deduplicated canonical descriptor order. A nil slice resolves to all 7 tools
// for direct Go library calls, whereas an explicit empty slice or unknown name fails closed.
func ResolveEnabledTools(raw []string) ([]string, error) {
	if raw == nil {
		return AllToolNames(), nil
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: EnabledTools must not be empty", ErrInvalidConfig)
	}
	allTools := AllToolNames()
	selected := make(map[string]struct{}, len(allTools))
	for _, item := range raw {
		if err := addEnabledToolToken(item, selected); err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(selected))
	for _, name := range allTools {
		if _, ok := selected[name]; ok {
			out = append(out, name)
		}
	}
	return out, nil
}

func addEnabledToolToken(item string, selected map[string]struct{}) error {
	if security.HasForbiddenStrictText(item) {
		return fmt.Errorf("%w: invalid MCP tool name %q", ErrInvalidConfig, item)
	}
	tok := strings.ToLower(strings.TrimSpace(item))
	switch tok {
	case "core":
		for _, name := range DefaultCoreToolNames() {
			selected[name] = struct{}{}
		}
		return nil
	case "all":
		for _, name := range AllToolNames() {
			selected[name] = struct{}{}
		}
		return nil
	case protocol.ToolNameNodes,
		protocol.ToolNameTerminalExec,
		protocol.ToolNameTerminalSession,
		protocol.ToolNameFile,
		protocol.ToolNameTransfer,
		protocol.ToolNameTunnel,
		protocol.ToolNameGUI:
		selected[tok] = struct{}{}
		return nil
	default:
		return fmt.Errorf("%w: unknown MCP tool or preset %q", ErrInvalidConfig, item)
	}
}

func isKnownToolName(name string) bool {
	switch name {
	case protocol.ToolNameNodes,
		protocol.ToolNameTerminalExec,
		protocol.ToolNameTerminalSession,
		protocol.ToolNameFile,
		protocol.ToolNameTransfer,
		protocol.ToolNameTunnel,
		protocol.ToolNameGUI:
		return true
	default:
		return false
	}
}

func filterDescriptorsByEnabledTools(
	all []protocol.ToolDescriptor,
	enabledNames []string,
) ([]protocol.ToolDescriptor, map[string]struct{}, error) {
	enabledSet := make(map[string]struct{}, len(enabledNames))
	for _, name := range enabledNames {
		enabledSet[name] = struct{}{}
	}
	filtered := make([]protocol.ToolDescriptor, 0, len(enabledSet))
	for _, d := range all {
		if _, ok := enabledSet[d.Name]; ok {
			filtered = append(filtered, d)
		}
	}
	if len(filtered) != len(enabledSet) {
		return nil, nil, fmt.Errorf("%w: enabled tools do not match protocol descriptors", ErrInvalidConfig)
	}
	return filtered, enabledSet, nil
}

func (s *Server) isToolEnabled(name string) bool {
	if s == nil || !s.valid {
		return false
	}
	_, ok := s.enabledToolSet[name]
	return ok
}
