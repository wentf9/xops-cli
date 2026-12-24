package tui

import (
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuitheme"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
	"github.com/wentf9/xops-cli/internal/termstyle"
)

// chromeState holds viewport, theme, navigation, locale, filter bar, and status banner state.
type chromeState struct {
	width, height     int
	altScreen         bool
	requestColorProbe bool
	colorProfile      termstyle.Profile
	theme             tuitheme.Theme
	activeView        ViewKind
	prevView          ViewKind
	catalog           *i18n.Catalog
	locale            domi18n.Locale
	onLocaleChange    func(domi18n.Locale)
	onViewRender      func(string)
	filterBar         tuiform.FilterBar
	statusMsg         domi18n.Message
	lastErr           error
}

// sessionState holds workbench lifecycle, action dispatch channel, and terminal takeover state.
type sessionState struct {
	actions         chan<- actionRequest
	quitting        bool
	canTakeover     bool
	pendingTakeover algebraic.Option[TakeoverRequest]
}

// hostsState holds inventory revision, loaded hosts, reusable option catalog, cursor, multi-selection, and initial target state.
type hostsState struct {
	rev                  string
	loadSeq              uint64
	defaultIdentity      string
	items                []HostItem
	profiles             []ProfileItem
	options              tuiform.InventoryOptions
	selected             int
	selectedNodes        map[string]bool
	initialTarget        string
	initialTargetApplied bool
}

// streamSlot tracks monotonic sequence, activity flag, and target for a single live stream.
type streamSlot struct {
	active bool
	target string
	seq    uint64
}

// apply updates streamSlot from msg unless msg carries a stale sequence number.
func (s *streamSlot) apply(msg StreamStateMsg) bool {
	if msg.Seq > 0 && msg.Seq < s.seq {
		return false
	}
	if msg.Seq > s.seq {
		s.seq = msg.Seq
	}
	s.active = msg.Active
	if msg.Target != "" {
		s.target = msg.Target
	}
	return true
}

// reset clears streamSlot activity and sequence counter while preserving the last target label.
func (s *streamSlot) reset() {
	s.active = false
	s.seq = 0
}

// metricsState holds metrics stream slot, pause/sort controls, and latest host metrics frame.
type metricsState struct {
	slot        streamSlot
	paused      bool
	sort        tuiview.MetricsSortKey
	sortAsc     bool
	processSort engine.ProcessSortBy
	latestFrame algebraic.Option[engine.HostMetricsFrame]
}

// logsState holds log stream slot, scroll position, source label, filter/highlight toggles, and search cursor.
type logsState struct {
	slot        streamSlot
	scroll      int
	sourceLabel string
	filterOnly  bool
	highlight   bool
	matchCursor int
}

// safetyState holds gate halt status, halt diagnostics, and unknown outcome flags.
type safetyState struct {
	gateHalted    bool
	haltErr       error
	haltReason    string
	hasUnknownOut bool
}

// telemetryState holds projection snapshots, direct event overlays, and merged read-only views.
type telemetryState struct {
	maxLogs          int
	projVersion      uint64
	projSnap         ProjectionView
	directEvents     uint64
	directDropped    uint64
	totalEvents      uint64
	droppedEvents    uint64
	activeStreams    int
	operations       []engine.OperationView
	metrics          []engine.MetricPoint
	logs             []engine.LogEntry
	diagnostics      []engine.DiagnosticRecord
	poolEvents       []engine.PoolRecord
	directOpsByID    map[string]engine.OperationView
	directOpOrder    []string
	directMetricByID map[string]engine.MetricPoint
	directLogs       []engine.LogEntry
	directDiags      []engine.DiagnosticRecord
	directPool       []engine.PoolRecord
}

// modalState holds all active/inactive workbench modal sub-models by value.
type modalState struct {
	vault        tuiform.MaskedInputModal
	nodeForm     tuiform.NodeForm
	confirm      tuiform.ConfirmModal
	batchTag     tuiform.BatchTagModal
	profileBatch tuiform.ProfileBatchModal
	logSource    tuiform.LogSourceModal
}
