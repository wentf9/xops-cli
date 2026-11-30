package tui

import (
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// ViewKind 标识工作台当前激活的子视图；零值 ViewInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type ViewKind uint8

const (
	// ViewInvalid 为未初始化零值（失败关闭）。
	ViewInvalid ViewKind = iota
	// ViewHosts 展示资产主机/节点清单、筛选与会话/监控入口。
	ViewHosts
	// ViewMetrics 展示实时主机指标帧与投影指标点。
	ViewMetrics
	// ViewLogs 展示实时远端日志流与操作输出分块。
	ViewLogs
	// ViewOperations 展示活跃/已完成操作、连接池状态与系统诊断。
	ViewOperations
	// ViewHelp 展示快捷键说明与运行期状态摘要。
	ViewHelp
)

// IsValid 报告 ViewKind 是否为有效工作台视图。
func (v ViewKind) IsValid() bool { return v >= ViewHosts && v <= ViewHelp }

// IsZero 报告 ViewKind 是否为无效零值。
func (v ViewKind) IsZero() bool { return v == ViewInvalid }

// String 返回视图的稳定英文标识符（供日志与诊断契约使用；界面展示请通过 LabelKey 本地化）。
func (v ViewKind) String() string {
	switch v {
	case ViewHosts:
		return "Hosts"
	case ViewMetrics:
		return "Metrics"
	case ViewLogs:
		return "Logs"
	case ViewOperations:
		return "Operations"
	case ViewHelp:
		return "Help"
	default:
		return "Invalid"
	}
}

// LabelKey 返回视图展示名称对应的国际化 MessageID，供 View() 按当前语种实时渲染。
func (v ViewKind) LabelKey() domi18n.MessageID {
	switch v {
	case ViewHosts:
		return i18n.KeyTUIViewHosts
	case ViewMetrics:
		return i18n.KeyTUIViewMetrics
	case ViewLogs:
		return i18n.KeyTUIViewLogs
	case ViewOperations:
		return i18n.KeyTUIViewOperations
	case ViewHelp:
		return i18n.KeyTUIViewHelp
	default:
		return i18n.KeyTUIViewInvalid
	}
}

// Next 返回顺时针切换后的下一个视图。
func (v ViewKind) Next() ViewKind {
	if !v.IsValid() || v == ViewHelp {
		return ViewHosts
	}
	return v + 1
}

// Prev 返回逆时针切换后的上一个视图。
func (v ViewKind) Prev() ViewKind {
	if !v.IsValid() || v == ViewHosts {
		return ViewHelp
	}
	return v - 1
}

// StreamKind 标识工作台远端实时流的封闭类型；零值 StreamKindInvalid 严格失败关闭。
//
//xops:opaque
//xops:failclosed
type StreamKind uint8

const (
	// StreamKindInvalid 表示未初始化或非法的远端流类型（零值失败关闭）。
	StreamKindInvalid StreamKind = iota
	// StreamKindMetrics 表示远端主机实时指标流。
	StreamKindMetrics
	// StreamKindLogs 表示远端实时日志跟随流。
	StreamKindLogs
)

// IsValid 报告 k 是否为已定义的合法远端流类型。
func (k StreamKind) IsValid() bool { return k == StreamKindMetrics || k == StreamKindLogs }

// IsZero 报告 k 是否处于无效零值态。
func (k StreamKind) IsZero() bool { return k == StreamKindInvalid }

// String 返回远端流类型的规范英文标识符。
func (k StreamKind) String() string {
	switch k {
	case StreamKindMetrics:
		return "metrics"
	case StreamKindLogs:
		return "logs"
	default:
		return "invalid"
	}
}

// LabelKey 返回远端流类型对应的国际化 MessageID；无效值返回 MessageIDInvalid。
func (k StreamKind) LabelKey() domi18n.MessageID {
	switch k {
	case StreamKindMetrics:
		return i18n.KeyTUIStreamKindMetrics
	case StreamKindLogs:
		return i18n.KeyTUIStreamKindLogs
	default:
		return domi18n.MessageIDInvalid
	}
}
