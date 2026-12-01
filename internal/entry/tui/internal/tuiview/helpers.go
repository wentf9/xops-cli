package tuiview

import (
	"cmp"
	"slices"

	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// MetricsSortKey 表示监控视图中进程列表的排序维度（在 tuiview 层扩展支持 PID 与升降序）。
type MetricsSortKey uint8

const (
	// MetricsSortCPU 按 CPU 占用率排序。
	MetricsSortCPU MetricsSortKey = iota
	// MetricsSortMem 按内存占用率排序。
	MetricsSortMem
	// MetricsSortPID 按进程 PID 排序（core 仍按 CPU 采集，排序由 tuiview 本地执行）。
	MetricsSortPID
)

// Next 循环切换进程排序维度：CPU -> Mem -> PID -> CPU。
func (k MetricsSortKey) Next() MetricsSortKey {
	switch k {
	case MetricsSortCPU:
		return MetricsSortMem
	case MetricsSortMem:
		return MetricsSortPID
	default:
		return MetricsSortCPU
	}
}

// EngineSortBy 将视图排序维度投影为 core/engine StreamMetrics 支持的 ProcessSortBy（仅 CPU/Mem）。
func (k MetricsSortKey) EngineSortBy() engine.ProcessSortBy {
	if k == MetricsSortMem {
		return engine.ProcessSortMem
	}
	return engine.ProcessSortCPU
}

// LabelKey 返回进程排序维度对应的国际化 MessageID。
func (k MetricsSortKey) LabelKey() domi18n.MessageID {
	switch k {
	case MetricsSortMem:
		return i18n.KeyTUISortMem
	case MetricsSortPID:
		return i18n.KeyTUISortPID
	default:
		return i18n.KeyTUISortCPU
	}
}

// SortOrderKey 返回排序方向（升序 / 降序）对应的国际化 MessageID。
func SortOrderKey(asc bool) domi18n.MessageID {
	if asc {
		return i18n.KeyTUISortOrderAsc
	}
	return i18n.KeyTUISortOrderDesc
}

// ToggleStateKey 返回开关状态（开 / 关）对应的国际化 MessageID。
func ToggleStateKey(on bool) domi18n.MessageID {
	if on {
		return i18n.KeyTUIToggleOn
	}
	return i18n.KeyTUIToggleOff
}

// SortProcesses 返回按指定维度与升降序排列的进程切片防御性副本（以 PID 破平保证确定性）。
func SortProcesses(procs []engine.ProcessMetric, sortKey MetricsSortKey, asc bool) []engine.ProcessMetric {
	if len(procs) <= 1 {
		return slices.Clone(procs)
	}
	out := slices.Clone(procs)
	slices.SortFunc(out, func(a, b engine.ProcessMetric) int {
		var d int
		switch sortKey {
		case MetricsSortMem:
			d = cmp.Compare(a.MemPercent, b.MemPercent)
		case MetricsSortPID:
			d = cmp.Compare(a.PID, b.PID)
		default:
			d = cmp.Compare(a.CPUPercent, b.CPUPercent)
		}
		if !asc {
			d = -d
		}
		if d != 0 {
			return d
		}
		return cmp.Compare(a.PID, b.PID)
	})
	return out
}

// StreamActiveKey 返回流状态（流式传输中 / 空闲）对应的国际化 MessageID。
func StreamActiveKey(active bool) domi18n.MessageID {
	if active {
		return i18n.KeyTUIStreamStreaming
	}
	return i18n.KeyTUIStreamIdle
}

// ProcessSortKey 返回进程排序维度（CPU / 内存）对应的国际化 MessageID。
func ProcessSortKey(sortBy engine.ProcessSortBy) domi18n.MessageID {
	if sortBy == engine.ProcessSortMem {
		return i18n.KeyTUISortMem
	}
	return i18n.KeyTUISortCPU
}

// LocaleNameKey 返回语言切换提示名称对应的国际化 MessageID。
func LocaleNameKey(loc domi18n.Locale) domi18n.MessageID {
	if loc == domi18n.LocaleZh {
		return i18n.KeyTUILangNameZh
	}
	return i18n.KeyTUILangNameEn
}

// OperationStatusKey 返回操作视图状态标签对应的国际化 MessageID。
func OperationStatusKey(op engine.OperationView) domi18n.MessageID {
	switch {
	case op.Unknown:
		return i18n.KeyTUIOpStatusUnknown
	case op.Completed && op.Succeeded:
		return i18n.KeyTUIOpStatusOK
	case op.Completed:
		return i18n.KeyTUIOpStatusFailed
	default:
		return i18n.KeyTUIOpStatusRunning
	}
}

// SafeFloatParam 构造有限浮点参数；对 NaN/±Inf 降级为 "-" 占位串，防止单帧异常浮点导致整条消息失效。
func SafeFloatParam(key string, v float64, prec int) domi18n.Param {
	if p := i18n.Float(key, v, prec); p.IsValid() {
		return p
	}
	return i18n.Str(key, "-")
}

// TailSlice 返回切片末尾至多 n 个元素。
func TailSlice[T any](items []T, n int) []T {
	if len(items) <= n {
		return items
	}
	return items[len(items)-n:]
}

// ShortID 将操作 ID 截断至至多 12 个字节便于表格对齐展示。
func ShortID(id string) string {
	if len(id) <= 12 {
		return id
	}
	return id[:12]
}

// PickStr 返回非空的 a，否则回退 b。
func PickStr(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
