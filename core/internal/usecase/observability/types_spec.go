// Package observability 实现系统诊断修复、远端指标/日志流与 GUI 转发会话用例服务。
package observability

import (
	"bytes"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/pathalg"
	"github.com/wentf9/xops-cli/core/domain/plan"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/core/internal/gate"
	"github.com/wentf9/xops-cli/core/internal/pool"
	"github.com/wentf9/xops-cli/core/internal/usecase/observability/internal/obsprobe"
	"github.com/wentf9/xops-cli/core/ports"
)

const (
	toolObservability        = "observability"
	maxProjectionBufferCap   = 16384
	defaultLogTailLines      = 100
	maxLogTailLines          = 10000
	defaultLogMaxBytes       = 4 << 20
	maxAllowedLogBytes       = 32 << 20
	defaultMetricsInterval   = 2 * time.Second
	minMetricsInterval       = 200 * time.Millisecond
	maxMetricsInterval       = 60 * time.Second
	defaultMetricsTopProcs   = 10
	maxMetricsTopProcs       = 50
	maxMetricsSamples        = 10000
	maxGUIScriptCaptureBytes = 48 << 20
	maxGUIDisplayNum         = 99
	outputChunkMaxSize       = 32 << 10
)

var (
	ErrNilContext            = domi18n.Sentinel(domi18n.KeyUCObsNilContext)
	ErrInvalidConfig         = domi18n.Sentinel(domi18n.KeyUCObsInvalidConfig)
	ErrServiceNotInitialized = domi18n.Sentinel(domi18n.KeyUCObsNotInitialized)
	ErrInvalidRequest        = obsprobe.ErrInvalidRequest
	ErrPOSIXShellRequired    = domi18n.Sentinel(domi18n.KeyUCObsPOSIXRequired)
	ErrInvalidLogTarget      = obsprobe.ErrInvalidLogTarget
	ErrInvalidGUIInput       = obsprobe.ErrInvalidGUIInput
	ErrScreenshotInvalid     = obsprobe.ErrScreenshotInvalid
	ErrScopedFSUnavailable   = domi18n.Sentinel(domi18n.KeyUCObsScopedFSUnavail)
	ErrForwarderUnavailable  = domi18n.Sentinel(domi18n.KeyUCObsForwarderUnavail)
	ErrProjectionClosed      = domi18n.Sentinel(domi18n.KeyUCObsProjectionClosed)
	ErrUncertainOutcome      = domi18n.Sentinel(domi18n.KeyUCObsUncertainOutcome)
	ErrSymlinkPolicyDenied   = domi18n.Sentinel(domi18n.KeyUCObsSymlinkDenied)
	errLogLimitReached       = domi18n.Sentinel(domi18n.KeyUCObsLogLimitReached)
)

type ServiceConfig struct {
	Gate       gate.Authorizer
	Pool       *pool.Pool
	Clock      ports.Clock
	Entropy    ports.Entropy
	Env        ports.EnvPort
	ScopedFS   ports.ScopedRootFS
	Forwarder  ports.ForwarderPort
	ShellProbe ports.ShellProbePort
	SystemBus  *events.SystemBus
}

type (
	LogTargetKind   = obsprobe.LogTargetKind
	ProcessSortBy   = obsprobe.ProcessSortBy
	GUIActionKind   = obsprobe.GUIActionKind
	ScrollDirection = obsprobe.ScrollDirection
	GUISessionKind  = obsprobe.GUISessionKind
	LogTarget       = obsprobe.LogTarget
)

const (
	LogTargetInvalid       = obsprobe.LogTargetInvalid
	LogTargetFile          = obsprobe.LogTargetFile
	LogTargetDocker        = obsprobe.LogTargetDocker
	ProcessSortInvalid     = obsprobe.ProcessSortInvalid
	ProcessSortCPU         = obsprobe.ProcessSortCPU
	ProcessSortMem         = obsprobe.ProcessSortMem
	GUIActionInvalid       = obsprobe.GUIActionInvalid
	GUIActionScreenshot    = obsprobe.GUIActionScreenshot
	GUIActionClick         = obsprobe.GUIActionClick
	GUIActionDoubleClick   = obsprobe.GUIActionDoubleClick
	GUIActionRightClick    = obsprobe.GUIActionRightClick
	GUIActionMove          = obsprobe.GUIActionMove
	GUIActionDrag          = obsprobe.GUIActionDrag
	GUIActionScroll        = obsprobe.GUIActionScroll
	GUIActionType          = obsprobe.GUIActionType
	GUIActionKey           = obsprobe.GUIActionKey
	ScrollDirectionInvalid = obsprobe.ScrollDirectionInvalid
	ScrollUp               = obsprobe.ScrollUp
	ScrollDown             = obsprobe.ScrollDown
	ScrollLeft             = obsprobe.ScrollLeft
	ScrollRight            = obsprobe.ScrollRight
	GUISessionInvalid      = obsprobe.GUISessionInvalid
	GUISessionX11          = obsprobe.GUISessionX11
	GUISessionVNC          = obsprobe.GUISessionVNC
)

func ParseLogTargetKind(raw string) (LogTargetKind, error) { return obsprobe.ParseLogTargetKind(raw) }

func ParseProcessSortBy(raw string) (ProcessSortBy, error) { return obsprobe.ParseProcessSortBy(raw) }

func ParseGUIActionKind(raw string) (GUIActionKind, error) { return obsprobe.ParseGUIActionKind(raw) }

func ParseScrollDirection(raw string) (ScrollDirection, error) {
	return obsprobe.ParseScrollDirection(raw)
}

func ParseGUISessionKind(raw string) (GUISessionKind, error) {
	return obsprobe.ParseGUISessionKind(raw)
}

func NewFileLogTarget(p pathalg.RemotePath) (LogTarget, error) { return obsprobe.NewFileLogTarget(p) }

func NewDockerLogTarget(container string) (LogTarget, error) {
	return obsprobe.NewDockerLogTarget(container)
}

type LogStreamRequest struct {
	Plan            plan.SealedConnectionPlan
	NodeID          string
	Profile         algebraic.Option[execution.LaunchProfile]
	Target          LogTarget
	TailLines       int
	Follow          bool
	MaxBytes        uint64
	Timeout         algebraic.Option[algebraic.Duration]
	Output          io.Writer
	Risk            algebraic.Option[security.RiskLevel]
	Approver        ports.ApprovalPort
	OperationStream *events.OperationStream
}

//xops:opaque
//xops:failclosed
type LogStreamResult struct {
	outcome          execution.ExecutionOutcome
	data             []byte
	duration         algebraic.Duration
	truncated, valid bool
}

func (r LogStreamResult) IsValid() bool {
	return r.valid && r.outcome != nil && r.outcome.IsValid() && !r.duration.IsNegative()
}
func (r LogStreamResult) IsZero() bool                        { return !r.IsValid() }
func (r LogStreamResult) Outcome() execution.ExecutionOutcome { return r.outcome }
func (r LogStreamResult) Data() []byte                        { return bytes.Clone(r.data) }
func (r LogStreamResult) Truncated() bool                     { return r.IsValid() && r.truncated }
func (r LogStreamResult) Duration() algebraic.Duration        { return r.duration }

type (
	DiskMetric           = obsprobe.DiskMetric
	ProcessMetric        = obsprobe.ProcessMetric
	HostMetricsFrame     = obsprobe.HostMetricsFrame
	MetricsStreamRequest struct {
		Plan                     plan.SealedConnectionPlan
		NodeID                   string
		Profile                  algebraic.Option[execution.LaunchProfile]
		Interval                 algebraic.Option[algebraic.Duration]
		MaxSamples, TopProcesses int
		SortBy                   algebraic.Option[ProcessSortBy]
		Timeout                  algebraic.Option[algebraic.Duration]
		OnFrame                  func(HostMetricsFrame)
		Risk                     algebraic.Option[security.RiskLevel]
		Approver                 ports.ApprovalPort
		OperationStream          *events.OperationStream
	}
)

//xops:opaque
//xops:failclosed
type MetricsStreamResult struct {
	frames   []HostMetricsFrame
	outcome  execution.ExecutionOutcome
	duration algebraic.Duration
	valid    bool
}

func (r MetricsStreamResult) IsValid() bool {
	return r.valid && r.outcome != nil && r.outcome.IsValid() && !r.duration.IsNegative()
}
func (r MetricsStreamResult) IsZero() bool                        { return !r.IsValid() }
func (r MetricsStreamResult) Frames() []HostMetricsFrame          { return slices.Clone(r.frames) }
func (r MetricsStreamResult) Outcome() execution.ExecutionOutcome { return r.outcome }
func (r MetricsStreamResult) Duration() algebraic.Duration        { return r.duration }

type (
	GUIActionSpec   = obsprobe.GUIActionSpec
	GUIArtifactDest struct {
		RootDir pathalg.LocalDir
		File    pathalg.LocalRootedDest
	}
	GUIExecRequest struct {
		Plan            plan.SealedConnectionPlan
		NodeID          string
		Profile         algebraic.Option[execution.LaunchProfile]
		Spec            GUIActionSpec
		Artifact        algebraic.Option[GUIArtifactDest]
		Timeout         algebraic.Option[algebraic.Duration]
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
	ProcessedScreenshot = obsprobe.ProcessedScreenshot
	GUISessionSpec      struct {
		Kind                                GUISessionKind
		DisplayNum                          int
		UseUnixSocket, AllowNonLoopbackBind bool
		LocalBindHost                       string
		LocalBindPort                       uint16
	}
	OpenGUISessionRequest struct {
		Plan            plan.SealedConnectionPlan
		NodeID          string
		Spec            GUISessionSpec
		Risk            algebraic.Option[security.RiskLevel]
		Approver        ports.ApprovalPort
		OperationStream *events.OperationStream
	}
)

//xops:opaque
//xops:failclosed
type GUIExecResult struct {
	action         GUIActionKind
	outcome        execution.ExecutionOutcome
	screenshot     algebraic.Option[ProcessedScreenshot]
	artifact       algebraic.Option[pathalg.LocalRootedDest]
	stdout, stderr string
	duration       algebraic.Duration
	valid          bool
}

func (r GUIExecResult) IsValid() bool {
	return r.valid && r.action.IsValid() && r.outcome != nil && r.outcome.IsValid() && !r.duration.IsNegative()
}
func (r GUIExecResult) IsZero() bool { return !r.IsValid() }
func (r GUIExecResult) Action() GUIActionKind {
	if !r.IsValid() {
		return GUIActionInvalid
	}
	return r.action
}
func (r GUIExecResult) Outcome() execution.ExecutionOutcome { return r.outcome }
func (r GUIExecResult) Screenshot() algebraic.Option[ProcessedScreenshot] {
	shot, ok := r.screenshot.Get()
	if !ok {
		return algebraic.None[ProcessedScreenshot]()
	}
	shot.Data = bytes.Clone(shot.Data)
	return algebraic.Some(shot)
}
func (r GUIExecResult) Artifact() algebraic.Option[pathalg.LocalRootedDest] { return r.artifact }
func (r GUIExecResult) Stdout() string                                      { return r.stdout }
func (r GUIExecResult) Stderr() string                                      { return r.stderr }
func (r GUIExecResult) Duration() algebraic.Duration                        { return r.duration }

//xops:opaque
//xops:failclosed
type GUISessionInfo struct {
	handle               plan.ManagedHandle[plan.KindTunnel]
	kind                 GUISessionKind
	display              int
	boundAddr, remoteEnd string
	valid                bool
}

func (i GUISessionInfo) IsValid() bool {
	return i.valid && i.handle.IsValid() && i.kind.IsValid() && i.boundAddr != ""
}
func (i GUISessionInfo) IsZero() bool { return !i.IsValid() }
func (i GUISessionInfo) Handle() plan.ManagedHandle[plan.KindTunnel] {
	return algebraic.OrZero(i.IsValid(), i.handle)
}
func (i GUISessionInfo) Kind() GUISessionKind {
	if !i.IsValid() {
		return GUISessionInvalid
	}
	return i.kind
}
func (i GUISessionInfo) DisplayNum() int      { return i.display }
func (i GUISessionInfo) BoundAddr() string    { return i.boundAddr }
func (i GUISessionInfo) RemoteTarget() string { return i.remoteEnd }

//xops:opaque
//xops:failclosed
type GUISessionStatus struct {
	handleStatus         pool.HandleStatus
	kind                 GUISessionKind
	display              int
	boundAddr, remoteEnd string
	active, valid        bool
	err                  error
}

func (s GUISessionStatus) IsValid() bool {
	return s.valid && s.handleStatus.IsValid() && s.kind.IsValid()
}
func (s GUISessionStatus) IsZero() bool                    { return !s.IsValid() }
func (s GUISessionStatus) HandleStatus() pool.HandleStatus { return s.handleStatus }
func (s GUISessionStatus) Kind() GUISessionKind {
	if !s.IsValid() {
		return GUISessionInvalid
	}
	return s.kind
}
func (s GUISessionStatus) DisplayNum() int      { return s.display }
func (s GUISessionStatus) BoundAddr() string    { return s.boundAddr }
func (s GUISessionStatus) RemoteTarget() string { return s.remoteEnd }
func (s GUISessionStatus) Active() bool         { return s.IsValid() && s.active }
func (s GUISessionStatus) Err() error           { return s.err }

type (
	ProjectionConfig struct {
		SystemBus                                                                          *events.SystemBus
		BusBuffer, MaxLogEntries, MaxDiagnostics, MaxPoolEvents, MaxOperations, MaxMetrics int
	}
	OperationView struct {
		OperationID  string             `json:"operation_id"`
		TraceID      string             `json:"trace_id"`
		NodeID       string             `json:"node_id,omitzero"`
		Tool         string             `json:"tool,omitzero"`
		Action       string             `json:"action,omitzero"`
		Summary      string             `json:"summary,omitzero"`
		Completed    bool               `json:"completed"`
		Succeeded    bool               `json:"succeeded"`
		Unknown      bool               `json:"unknown,omitzero"`
		LastCode     string             `json:"last_code,omitzero"`
		LastMessage  string             `json:"last_message,omitzero"`
		LastStepID   string             `json:"last_step_id,omitzero"`
		LastStepStat string             `json:"last_step_status,omitzero"`
		Duration     algebraic.Duration `json:"duration"`
		UpdatedAt    time.Time          `json:"updated_at"`
	}
	MetricPoint struct {
		Key        string             `json:"key"`
		NodeID     string             `json:"node_id,omitzero"`
		Name       string             `json:"name"`
		Unit       string             `json:"unit,omitzero"`
		Value      float64            `json:"value"`
		Interval   algebraic.Duration `json:"interval"`
		Labels     map[string]string  `json:"labels,omitzero"`
		OccurredAt time.Time          `json:"occurred_at"`
	}
	LogEntry struct {
		TraceID     string                  `json:"trace_id"`
		OperationID string                  `json:"operation_id,omitzero"`
		NodeID      string                  `json:"node_id,omitzero"`
		Stream      events.OutputStreamKind `json:"stream"`
		ChunkIndex  uint64                  `json:"chunk_index"`
		Data        string                  `json:"data"`
		Truncated   bool                    `json:"truncated,omitzero"`
		OccurredAt  time.Time               `json:"occurred_at"`
	}
	DiagnosticRecord struct {
		Scope      events.DiagnosticScope `json:"scope"`
		Severity   events.Severity        `json:"severity"`
		Code       string                 `json:"code"`
		Message    string                 `json:"message"`
		Attrs      map[string]string      `json:"attrs,omitzero"`
		OccurredAt time.Time              `json:"occurred_at"`
	}
	PoolRecord struct {
		Action       events.PoolEventAction `json:"action"`
		Endpoint     string                 `json:"endpoint,omitzero"`
		ActiveLeases uint32                 `json:"active_leases"`
		Latency      algebraic.Duration     `json:"latency"`
		Detail       string                 `json:"detail,omitzero"`
		OccurredAt   time.Time              `json:"occurred_at"`
	}
)

//xops:opaque
//xops:failclosed
type ProjectionSnapshot struct {
	wire  projectionSnapshotWire
	valid bool
}

func (s ProjectionSnapshot) IsValid() bool               { return s.valid }
func (s ProjectionSnapshot) IsZero() bool                { return !s.valid }
func (s ProjectionSnapshot) Version() uint64             { return s.wire.Version }
func (s ProjectionSnapshot) TotalEvents() uint64         { return s.wire.TotalEvents }
func (s ProjectionSnapshot) DroppedEvents() uint64       { return s.wire.DroppedEvents }
func (s ProjectionSnapshot) GateHalted() bool            { return s.valid && s.wire.GateHalted }
func (s ProjectionSnapshot) HasUnknownOutcome() bool     { return s.valid && s.wire.HasUnknownOutcome }
func (s ProjectionSnapshot) ActiveStreams() int          { return s.wire.ActiveStreams }
func (s ProjectionSnapshot) Operations() []OperationView { return slices.Clone(s.wire.Operations) }
func (s ProjectionSnapshot) Logs() []LogEntry            { return slices.Clone(s.wire.Logs) }
func (s ProjectionSnapshot) PoolEvents() []PoolRecord    { return slices.Clone(s.wire.PoolEvents) }
func (s ProjectionSnapshot) Metrics() []MetricPoint {
	out := slices.Clone(s.wire.Metrics)
	for i := range out {
		out[i].Labels = maps.Clone(out[i].Labels)
	}
	return out
}
func (s ProjectionSnapshot) Diagnostics() []DiagnosticRecord {
	out := slices.Clone(s.wire.Diagnostics)
	for i := range out {
		out[i].Attrs = maps.Clone(out[i].Attrs)
	}
	return out
}

type projectionSnapshotWire struct {
	Version           uint64             `json:"version"`
	TotalEvents       uint64             `json:"total_events"`
	DroppedEvents     uint64             `json:"dropped_events"`
	GateHalted        bool               `json:"gate_halted"`
	HasUnknownOutcome bool               `json:"has_unknown_outcome"`
	ActiveStreams     int                `json:"active_streams"`
	Operations        []OperationView    `json:"operations,omitzero"`
	Metrics           []MetricPoint      `json:"metrics,omitzero"`
	Logs              []LogEntry         `json:"logs,omitzero"`
	Diagnostics       []DiagnosticRecord `json:"diagnostics,omitzero"`
	PoolEvents        []PoolRecord       `json:"pool_events,omitzero"`
}

func (s ProjectionSnapshot) MarshalJSONTo(enc *jsontext.Encoder) error {
	if !s.valid {
		return ErrInvalidRequest
	}
	return jsonv2.MarshalEncode(enc, s.wire)
}
func (s ProjectionSnapshot) CanonicalJSON() ([]byte, error) {
	if !s.valid {
		return nil, ErrInvalidRequest
	}
	return jsonv2.Marshal(s, jsonv2.Deterministic(true))
}
