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

// ProjectionView 是从 engine.ProjectionSnapshot 解包得到的纯值投影视图。
type ProjectionView = tuiview.ProjectionView

// EventProjectedMsg 封装由核心封闭 events.Event 直接投影得到的强类型 TUI 消息。
type EventProjectedMsg = tuiview.EventProjectedMsg

// MetricsSortKey 导出监控视图进程排序维度（CPU / Mem / PID），供测试与视图查询使用。
type MetricsSortKey = tuiview.MetricsSortKey

// VaultOpKind 标识异步 Vault 控制操作类型（锁定 / 解锁）。
type VaultOpKind uint8

const (
	// VaultOpLock 表示锁定凭据库操作。
	VaultOpLock VaultOpKind = iota + 1
	// VaultOpUnlock 表示解锁凭据库操作。
	VaultOpUnlock
)

// NodeMutationKind 标识异步节点写操作类型（原子保存 / 删除）。
type NodeMutationKind uint8

const (
	// NodeMutationSave 表示 3 实体原子 UpsertManagedNodeBundle。
	NodeMutationSave NodeMutationKind = iota + 1
	// NodeMutationDelete 表示 DeleteNode。
	NodeMutationDelete
)

// 以下为 TUI 工作台与核心流/引擎之间流转的强类型 Bubble Tea v2 消息（零明文、零裸 time.Duration）。
type (
	// InventoryLoadedMsg 携带异步加载的资产图快照、默认兜底身份与主机列表（或错误信息）。
	InventoryLoadedMsg struct {
		Revision        string
		DefaultIdentity string
		Hosts           []HostItem
		Err             error
	}

	// ProjectionUpdatedMsg 携带来自 engine.Projection.WaitUpdate 的最新不可变聚合快照。
	ProjectionUpdatedMsg struct {
		Snapshot engine.ProjectionSnapshot
	}

	// ProjectionViewMsg 携带解包后的 ProjectionView，供多轮快照折叠与无头集成测试直接驱动。
	ProjectionViewMsg struct {
		View ProjectionView
	}

	// MetricsFrameMsg 携带来自 Engine.StreamMetrics OnFrame 回调的实时主机指标帧。
	MetricsFrameMsg struct {
		Target string
		Frame  engine.HostMetricsFrame
	}

	// LogChunkMsg 携带来自 Engine.StreamLogs 输出流或 OutputChunkEvent 的日志文本行。
	LogChunkMsg struct {
		Target     string
		Stream     events.OutputStreamKind
		Text       string
		Truncated  bool
		OccurredAt time.Time
	}

	// StreamStateMsg 报告活跃远端流（metrics/logs）的启动、停止或出错状态；Seq 用于过滤切换目标后的陈旧状态消息。
	StreamStateMsg struct {
		Kind   StreamKind
		Target string
		Active bool
		Seq    uint64
		Err    error
	}

	// SystemBusDroppedMsg 报告 SystemBus 订阅者增量丢弃事件数（DropAndCount 背压可见性）。
	SystemBusDroppedMsg struct {
		Delta uint64
		Total uint64
	}

	// HaltedStateMsg 通知工作台底层安全门控已进入不可逆 Halted 熔断态。
	HaltedStateMsg struct {
		Err    error
		Reason string
	}

	// TakeoverResultMsg 携带交互会话接管结束后的状态摘要，用于恢复工作台后反馈给操作员。
	TakeoverResultMsg struct {
		Target string
		Err    error
	}

	// VaultOpResultMsg 携带异步 Vault 加解锁执行结果（绝不携带任何口令字节）。
	VaultOpResultMsg struct {
		Op  VaultOpKind
		Err error
	}

	// NodeMutationResultMsg 携带 3 实体原子保存或节点删除的异步结果。
	NodeMutationResultMsg struct {
		Kind     NodeMutationKind
		Target   string
		Revision string
		Err      error
	}

	// ProbeResultMsg 携带 Ctrl+T 异步 ProbeShell 连通性与远端 Shell 方言探测结果。
	ProbeResultMsg struct {
		Target string
		Result engine.ShellProbeResult
		Err    error
	}

	// BatchTagResultMsg 携带多选节点批量增/删标签的汇总结果。
	BatchTagResultMsg struct {
		Succeeded int
		Failed    int
		Err       error
	}

	// DockerContainersMsg 携带受控只读 Engine.ListDockerContainers 返回的远端容器列表。
	DockerContainersMsg struct {
		Target     string
		Containers []engine.DockerContainerSummary
		Err        error
	}
)

// ProjectionViewFromSnapshot 将不可变 engine.ProjectionSnapshot 解包为纯值 ProjectionView；零值或无效快照返回 Valid=false。
func ProjectionViewFromSnapshot(snap engine.ProjectionSnapshot) ProjectionView {
	return tuiview.ProjectionViewFromSnapshot(snap)
}

// ProjectEvent 穷尽匹配全部 12 类封闭 core/events.Event 变体并投影为强类型 EventProjectedMsg。
func ProjectEvent(ev events.Event) (tea.Msg, error) {
	return tuiview.ProjectEvent(ev, ErrInvalidEvent)
}

// actionKind 表示 Model 向受 Nursery 监督的异步控制器派发的副作用指令类型。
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
	actionProbeShell
	actionBatchTag
	actionListDockerContainers
)

type actionRequest struct {
	kind        actionKind
	target      string
	sortBy      engine.ProcessSortBy
	logTarget   algebraic.Option[engine.LogTarget]
	store       string
	passphrase  []byte
	bundle      *tuiform.NodeBundle
	expectedRev string
	nodeIDs     []string
	addTags     []inventory.Tag
	removeTags  []inventory.Tag
}
