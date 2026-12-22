package tui

import (
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
)

type ProjectionView = tuiview.ProjectionView

type EventProjectedMsg = tuiview.EventProjectedMsg

type MetricsSortKey = tuiview.MetricsSortKey

type VaultOpKind uint8

const (
	VaultOpLock VaultOpKind = iota + 1
	VaultOpUnlock
)

type NodeMutationKind uint8

const (
	NodeMutationSave NodeMutationKind = iota + 1
	NodeMutationDelete
	NodeMutationDeleteHost
)

type (
	InventoryLoadedMsg struct {
		Revision        string
		DefaultIdentity string
		Hosts           []HostItem
		Profiles        []ProfileItem
		Options         tuiform.InventoryOptions
		LoadSeq         uint64
		Err             error
	}

	ProjectionUpdatedMsg struct {
		Snapshot engine.ProjectionSnapshot
	}

	ProjectionViewMsg struct {
		View ProjectionView
	}

	MetricsFrameMsg struct {
		Target string
		Frame  engine.HostMetricsFrame
	}

	LogChunkMsg struct {
		Target     string
		Stream     events.OutputStreamKind
		Text       string
		Truncated  bool
		OccurredAt time.Time
	}

	StreamStateMsg struct {
		Kind   StreamKind
		Target string
		Active bool
		Seq    uint64
		Err    error
	}

	SystemBusDroppedMsg struct {
		Delta uint64
		Total uint64
	}

	HaltedStateMsg struct {
		Err    error
		Reason string
	}

	TakeoverResultMsg struct {
		Target string
		Err    error
	}

	VaultOpResultMsg struct {
		Op  VaultOpKind
		Err error
	}

	NodeMutationResultMsg struct {
		Kind      NodeMutationKind
		Target    string
		Revision  string
		Seq       uint64
		Committed bool
		Refreshed *InventoryLoadedMsg
		Err       error
	}

	ProbeResultMsg struct {
		Target string
		Result engine.ShellProbeResult
		Err    error
	}

	BatchDeleteResultMsg struct {
		DeletedIDs  []string
		FailedCount int
		Revision    string
		Committed   bool
		Refreshed   *InventoryLoadedMsg
		Err         error
	}

	BatchProbeResultMsg struct {
		Succeeded   int
		Failed      int
		FirstFailed string
		Err         error
	}

	BatchTagResultMsg struct {
		Succeeded int
		Failed    int
		Refreshed *InventoryLoadedMsg
		Err       error
	}

	ProfileBatchResultMsg struct {
		IsDetach  bool
		Profiles  []string
		Updated   int
		Unchanged int
		Shadowed  []string
		Pruned    []string
		Retained  []string
		Refreshed *InventoryLoadedMsg
		Err       error
	}

	DockerContainersMsg struct {
		Target     string
		Containers []engine.DockerContainerSummary
		Err        error
	}
)

func ProjectionViewFromSnapshot(snap engine.ProjectionSnapshot) ProjectionView {
	return tuiview.ProjectionViewFromSnapshot(snap)
}

func ProjectEvent(ev events.Event) (tea.Msg, error) {
	return tuiview.ProjectEvent(ev, ErrInvalidEvent)
}

type actionKind uint8

const (
	actionNone actionKind = iota
	actionRefreshInventory
	actionStartMetrics
	actionStartLogs
	actionStopStreams
	actionVaultLock
	actionVaultUnlockPassphrase
	actionVaultUnlockKeyFile
	actionUpsertNodeBundle
	actionDeleteNode
	actionDeleteHost
	actionBatchDeleteNodes
	actionProbeShell
	actionBatchProbeShell
	actionBatchTag
	actionBatchAttachProfile
	actionBatchDetachProfile
	actionListDockerContainers
)

type actionRequest struct {
	kind           actionKind
	target         string
	sortBy         engine.ProcessSortBy
	logTarget      algebraic.Option[engine.LogTarget]
	store          string
	passphrase     []byte
	enrollPassword bool
	secretBytes    []byte
	bundle         *tuiform.NodeBundle
	expectedRev    string
	formSeq        uint64
	nodeIDs        []string
	addTags        []inventory.Tag
	removeTags     []inventory.Tag
	profileIDs     []inventory.ProfileID
	clearIdentity  bool
}
