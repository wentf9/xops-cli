package tuiview

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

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
