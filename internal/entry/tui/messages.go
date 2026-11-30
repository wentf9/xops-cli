package tui

import (
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
)

// ProjectionView 是从 engine.ProjectionSnapshot 解包得到的纯值投影视图。
type ProjectionView = tuiview.ProjectionView

// EventProjectedMsg 封装由核心封闭 events.Event 直接投影得到的强类型 TUI 消息。
type EventProjectedMsg = tuiview.EventProjectedMsg

// 以下为 TUI 工作台与核心流/引擎之间流转的强类型 Bubble Tea v2 消息（零明文、零裸 time.Duration）。
type (
	// InventoryLoadedMsg 携带异步加载的资产图快照与主机列表（或错误信息）。
	InventoryLoadedMsg struct {
		Revision string
		Hosts    []HostItem
		Err      error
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
)

type actionRequest struct {
	kind   actionKind
	target string
	sortBy engine.ProcessSortBy
}
