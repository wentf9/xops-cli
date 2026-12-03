package tuiform

import (
	"slices"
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

// FilterHosts 按关键词过滤主机列表（覆盖有效身份用户名、Profile 名称、Profile.Tags 与 SyncSource）；
// 空筛选词原样返回原切片避免冗余拷贝。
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

// FindInitialHostIndex 在主机列表中按优先级定位与初始目标（NodeID / 别名 / HostID / 端点 / 裸主机）匹配的条目下标。
func FindInitialHostIndex(hosts []HostItem, target string) int {
	matchers := []func(HostItem) bool{
		func(h HostItem) bool { return h.NodeID == target },
		func(h HostItem) bool { return slices.Contains(h.Aliases, target) },
		func(h HostItem) bool { return h.HostID == target },
		func(h HostItem) bool { return slices.Contains(h.HostAliases, target) },
		func(h HostItem) bool { return h.Endpoint == target || h.TargetSpec == target },
		func(h HostItem) bool { return endpointHostMatches(h.Endpoint, target) },
	}
	for _, match := range matchers {
		if idx := slices.IndexFunc(hosts, match); idx >= 0 {
			return idx
		}
	}
	return -1
}

// endpointHostMatches 将裸 IP/主机名（或方括号无端口 IPv6）与 `host:port` 端点的主机部分比对。
func endpointHostMatches(endpoint, target string) bool {
	if endpoint == "" || target == "" {
		return false
	}
	host, ok := splitEndpointHost(endpoint)
	if !ok {
		return false
	}
	bare := strings.TrimSpace(target)
	if strings.HasPrefix(bare, "[") && strings.HasSuffix(bare, "]") {
		bare = bare[1 : len(bare)-1]
	}
	return bare != "" && strings.EqualFold(host, bare)
}

func splitEndpointHost(endpoint string) (string, bool) {
	if strings.HasPrefix(endpoint, "[") {
		closeIdx := strings.IndexByte(endpoint, ']')
		if closeIdx <= 1 || closeIdx+2 >= len(endpoint) || endpoint[closeIdx+1] != ':' {
			return "", false
		}
		return endpoint[1:closeIdx], true
	}
	colon := strings.LastIndexByte(endpoint, ':')
	if colon <= 0 || colon+1 >= len(endpoint) || strings.IndexByte(endpoint[:colon], ':') >= 0 {
		return "", false
	}
	return endpoint[:colon], true
}

// ToggleSelectAllVisible 对可见可写受管节点执行全选或全清操作；返回是否有任何可写节点参与切换。
func ToggleSelectAllVisible(selected map[string]bool, visible []HostItem) bool {
	allSelected, managedCount := true, 0
	for _, h := range visible {
		if !h.CanMutate() {
			continue
		}
		managedCount++
		if !selected[h.NodeID] {
			allSelected = false
		}
	}
	if managedCount == 0 {
		return false
	}
	for _, h := range visible {
		if !h.CanMutate() {
			continue
		}
		if allSelected {
			delete(selected, h.NodeID)
		} else {
			selected[h.NodeID] = true
		}
	}
	return true
}

// InvertVisibleSelection 对可见可写受管节点执行反选。
func InvertVisibleSelection(selected map[string]bool, visible []HostItem) {
	for _, h := range visible {
		if !h.CanMutate() {
			continue
		}
		if selected[h.NodeID] {
			delete(selected, h.NodeID)
		} else {
			selected[h.NodeID] = true
		}
	}
}

// PruneSelectionMap 移除已不存在或不可写的陈旧多选节点 ID。
func PruneSelectionMap(selected map[string]bool, hosts []HostItem) {
	if len(selected) == 0 {
		return
	}
	present := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		if h.CanMutate() {
			present[h.NodeID] = true
		}
	}
	for id := range selected {
		if !present[id] {
			delete(selected, id)
		}
	}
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
