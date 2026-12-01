package tuiform

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/engine"
)

// FilterKeyOutcome 描述筛选输入框处理单个按键后的动作结果。
type FilterKeyOutcome uint8

const (
	// FilterKeyEdited 表示筛选串已更新或无模式切换。
	FilterKeyEdited FilterKeyOutcome = iota
	// FilterKeyCanceled 表示按下 Esc 清空筛选并退出编辑态。
	FilterKeyCanceled
	// FilterKeyApplied 表示按下 Enter 确认当前筛选串并退出编辑态。
	FilterKeyApplied
)

// StepFilterKey 将按键输入折叠到筛选字符串并返回是否退出编辑态。
func StepFilterKey(query string, msg tea.KeyPressMsg) (nextQuery string, active bool, outcome FilterKeyOutcome) {
	switch msg.String() {
	case "esc":
		return "", false, FilterKeyCanceled
	case "enter":
		return query, false, FilterKeyApplied
	case "backspace":
		runes := []rune(query)
		if len(runes) > 0 {
			return string(runes[:len(runes)-1]), true, FilterKeyEdited
		}
		return query, true, FilterKeyEdited
	default:
		if len(msg.Text) > 0 {
			return query + msg.Text, true, FilterKeyEdited
		}
		return query, true, FilterKeyEdited
	}
}

// FilterHosts 按关键词过滤主机列表；空筛选词原样返回原切片避免冗余拷贝。
func FilterHosts(hosts []HostItem, query string) []HostItem {
	if strings.TrimSpace(query) == "" {
		return hosts
	}
	out := make([]HostItem, 0, len(hosts))
	for _, h := range hosts {
		if h.MatchesFilter(query) {
			out = append(out, h)
		}
	}
	return out
}

// FilterLogs 按大小写不敏感关键词过滤日志条目（基于终端净化后的正文或节点 ID，与 MatchingLogIndices 保持一致）。
func FilterLogs(logs []engine.LogEntry, query string) []engine.LogEntry {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return logs
	}
	out := make([]engine.LogEntry, 0, len(logs))
	for _, l := range logs {
		clean := SanitizeLogLine(l.Data)
		if strings.Contains(strings.ToLower(clean), q) || strings.Contains(strings.ToLower(l.NodeID), q) {
			out = append(out, l)
		}
	}
	return out
}

// ClampIndex 将列表选中下标夹紧至 [0, total-1]（列表为空时返回 0）。
func ClampIndex(idx, total int) int {
	if total <= 0 {
		return 0
	}
	return min(max(idx, 0), total-1)
}

// VisibleWindow 计算居中滚动窗口的起止闭开区间 [start, end)。
func VisibleWindow(cursor, total, maxRows int) (int, int) {
	if total <= maxRows {
		return 0, total
	}
	start := max(cursor-maxRows/2, 0)
	if start+maxRows > total {
		start = total - maxRows
	}
	return start, start + maxRows
}
