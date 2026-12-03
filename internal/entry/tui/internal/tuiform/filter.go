package tuiform

import (
	"slices"
	"strings"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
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
// 端点与裸主机比对统一经 core/domain/netaddr 执行 RFC 5952 IPv6 与 RFC 1123 域名规范等价：
// 显式携带端口的目标优先精确比对 (Host, Port) 防止误命中同主机异端口条目，纯主机目标按规范化主机比对。
func FindInitialHostIndex(hosts []HostItem, target string) int {
	wantHP := parseHostPortOpt(target)
	wantHost := parseCanonicalHostOpt(target)
	matchers := []func(HostItem) bool{
		func(h HostItem) bool { return h.NodeID == target },
		func(h HostItem) bool { return slices.Contains(h.Aliases, target) },
		func(h HostItem) bool { return h.HostID == target },
		func(h HostItem) bool { return slices.Contains(h.HostAliases, target) },
		func(h HostItem) bool { return endpointHostPortMatches(h, target, wantHP) },
		func(h HostItem) bool { return endpointHostMatches(h.Endpoint, wantHost) },
	}
	for _, match := range matchers {
		if idx := slices.IndexFunc(hosts, match); idx >= 0 {
			return idx
		}
	}
	return -1
}

// endpointHostPortMatches 执行原始端点相等或显式 (Host, Port) 规范等价比对（严格区分端口）。
func endpointHostPortMatches(h HostItem, target string, wantHP algebraic.Option[netaddr.HostPort]) bool {
	if h.Endpoint == target || h.TargetSpec == target {
		return true
	}
	hp, ok := wantHP.Get()
	if !ok {
		return false
	}
	if ep, epOK := parseEndpointOpt(h.Endpoint).Get(); epOK && ep.HostPort().Equal(hp) {
		return true
	}
	if tsEP, tsOK := parseEndpointOpt(h.TargetSpec).Get(); tsOK && tsEP.HostPort().Equal(hp) {
		return true
	}
	return false
}

// endpointHostMatches 将已规范化的目标主机与端点的主机部分比对（覆盖非规范 IPv6 与大小写 DNS）。
func endpointHostMatches(endpoint string, wantHost algebraic.Option[netaddr.CanonicalHost]) bool {
	ch, ok := wantHost.Get()
	if !ok {
		return false
	}
	ep, epOK := parseEndpointOpt(endpoint).Get()
	return epOK && ep.Host().Equal(ch)
}

// parseEndpointOpt 尝试将输入裁剪空白后解析为规范 netaddr.Endpoint；失败返回 None（满足 failclosed 无 bool 吞错约束）。
func parseEndpointOpt(raw string) algebraic.Option[netaddr.Endpoint] {
	s := strings.TrimSpace(raw)
	if s == "" {
		return algebraic.None[netaddr.Endpoint]()
	}
	ep, err := netaddr.ParseEndpoint(s)
	if err != nil {
		return algebraic.None[netaddr.Endpoint]()
	}
	return algebraic.Some(ep)
}

// parseHostPortOpt 尝试将输入裁剪空白后解析为显式端口的规范 netaddr.HostPort；失败返回 None。
func parseHostPortOpt(raw string) algebraic.Option[netaddr.HostPort] {
	s := strings.TrimSpace(raw)
	if s == "" {
		return algebraic.None[netaddr.HostPort]()
	}
	hp, err := netaddr.ParseHostPort(s)
	if err != nil {
		return algebraic.None[netaddr.HostPort]()
	}
	return algebraic.Some(hp)
}

// parseCanonicalHostOpt 尝试将输入裁剪空白后解析为规范 netaddr.CanonicalHost；失败返回 None。
func parseCanonicalHostOpt(raw string) algebraic.Option[netaddr.CanonicalHost] {
	s := strings.TrimSpace(raw)
	if s == "" {
		return algebraic.None[netaddr.CanonicalHost]()
	}
	ch, err := netaddr.ParseCanonicalHost(s)
	if err != nil {
		return algebraic.None[netaddr.CanonicalHost]()
	}
	return algebraic.Some(ch)
}

// endpointsInputEqual 判断两个表单端点输入是否在 RFC 5952/1123 规范语义下等价，
// 消除非规范 IPv6（如 `2001:0db8::1` vs `[2001:db8::1]:22`）或大小写域名导致的假脏态与误判 HostChanged。
func endpointsInputEqual(a, b string) bool {
	epA, okA := parseEndpointOpt(a).Get()
	epB, okB := parseEndpointOpt(b).Get()
	if okA && okB {
		return epA.Equal(epB)
	}
	if okA != okB {
		return false
	}
	return strings.TrimSpace(a) == strings.TrimSpace(b)
}

// formatProbeEndpoint 将表单端点输入经 netaddr.ParseEndpoint 规整为规范端点字符串供探测使用；
// 若输入为空返回空串，若为非法端点则保留原始裁剪文本交引擎显式报错（杜绝静默剥离非法方括号）。
func formatProbeEndpoint(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if ep, ok := parseEndpointOpt(trimmed).Get(); ok {
		return ep.String()
	}
	return trimmed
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
