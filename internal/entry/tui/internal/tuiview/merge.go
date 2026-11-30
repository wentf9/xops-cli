package tuiview

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
)

// NormalizeProjectionView 深拷贝并按单行上限规整 ProjectionView，隔离外部切片突变。
func NormalizeProjectionView(view ProjectionView, maxLogs int) ProjectionView {
	out := ProjectionView{
		Valid:             true,
		Version:           view.Version,
		TotalEvents:       view.TotalEvents,
		DroppedEvents:     view.DroppedEvents,
		GateHalted:        view.GateHalted,
		HasUnknownOutcome: view.HasUnknownOutcome,
		ActiveStreams:     view.ActiveStreams,
		Operations:        slices.Clone(view.Operations),
		Metrics:           CloneMetricPoints(view.Metrics),
		Diagnostics:       slices.Clone(view.Diagnostics),
		PoolEvents:        slices.Clone(view.PoolEvents),
	}
	for _, entry := range view.Logs {
		out.Logs = AppendNormalizedLogEntry(out.Logs, entry, maxLogs)
	}
	return out
}

// CloneMetricPoints 深拷贝指标切片及其标签映射。
func CloneMetricPoints(src []engine.MetricPoint) []engine.MetricPoint {
	out := slices.Clone(src)
	for i := range out {
		out[i].Labels = maps.Clone(out[i].Labels)
	}
	return out
}

// MergeOperationView 将增量操作状态非空字段合并至既有 OperationView。
func MergeOperationView(cur, in engine.OperationView) engine.OperationView {
	cur.Tool = PickStr(in.Tool, cur.Tool)
	cur.Action = PickStr(in.Action, cur.Action)
	cur.Summary = PickStr(in.Summary, cur.Summary)
	cur.NodeID = PickStr(in.NodeID, cur.NodeID)
	cur.LastCode = PickStr(in.LastCode, cur.LastCode)
	cur.LastMessage = PickStr(in.LastMessage, cur.LastMessage)
	cur.LastStepID = PickStr(in.LastStepID, cur.LastStepID)
	cur.LastStepStat = PickStr(in.LastStepStat, cur.LastStepStat)
	if in.Completed {
		cur.Completed, cur.Succeeded, cur.Duration = true, in.Succeeded, in.Duration
	}
	cur.Unknown = cur.Unknown || in.Unknown
	if !in.UpdatedAt.IsZero() {
		cur.UpdatedAt = in.UpdatedAt
	}
	return cur
}

// UpsertDirectOp 在有界 FIFO 索引与映射中更新或插入单条直连操作记录。
func UpsertDirectOp(opsMap *map[string]engine.OperationView, order *[]string, in engine.OperationView, maxOps int) {
	if *opsMap == nil {
		*opsMap = make(map[string]engine.OperationView)
	}
	cur, exists := (*opsMap)[in.OperationID]
	if !exists {
		if len(*order) >= maxOps {
			delete(*opsMap, (*order)[0])
			*order = (*order)[1:]
		}
		*order = append(*order, in.OperationID)
		cur = in
	} else {
		cur = MergeOperationView(cur, in)
	}
	(*opsMap)[in.OperationID] = cur
}

// UpsertDirectMetric 在有界指标映射中更新或插入单条直连指标点。
func UpsertDirectMetric(metricMap *map[string]engine.MetricPoint, pt engine.MetricPoint, maxMetrics int) {
	if *metricMap == nil {
		*metricMap = make(map[string]engine.MetricPoint)
	}
	pt.Labels = maps.Clone(pt.Labels)
	if len(*metricMap) >= maxMetrics {
		if _, ok := (*metricMap)[pt.Key]; !ok {
			evictOldestMetricKey(*metricMap)
		}
	}
	(*metricMap)[pt.Key] = pt
}

func evictOldestMetricKey(m map[string]engine.MetricPoint) {
	var minKey string
	for k := range m {
		if minKey == "" || k < minKey {
			minKey = k
		}
	}
	if minKey != "" {
		delete(m, minKey)
	}
}

// MergeOperationSlices 合并投影操作切片与直连事件操作表并保持确定性顺序。
func MergeOperationSlices(projOps []engine.OperationView, directOrder []string, directMap map[string]engine.OperationView) []engine.OperationView {
	if len(directMap) == 0 {
		return slices.Clone(projOps)
	}
	if len(projOps) == 0 {
		out := make([]engine.OperationView, 0, len(directOrder))
		for _, id := range directOrder {
			if op, ok := directMap[id]; ok {
				out = append(out, op)
			}
		}
		return out
	}
	merged := make(map[string]engine.OperationView, len(projOps)+len(directMap))
	order := make([]string, 0, len(projOps)+len(directOrder))
	for _, op := range projOps {
		merged[op.OperationID] = op
		order = append(order, op.OperationID)
	}
	for _, id := range directOrder {
		op, ok := directMap[id]
		if !ok {
			continue
		}
		if existing, exists := merged[id]; exists {
			merged[id] = MergeOperationView(existing, op)
			continue
		}
		merged[id] = op
		order = append(order, id)
	}
	out := make([]engine.OperationView, 0, len(order))
	for _, id := range order {
		out = append(out, merged[id])
	}
	return out
}

// MergeMetricSlices 合并投影指标与直连指标并按 Key 字典序排序。
func MergeMetricSlices(projMetrics []engine.MetricPoint, directMap map[string]engine.MetricPoint) []engine.MetricPoint {
	if len(directMap) == 0 {
		return CloneMetricPoints(projMetrics)
	}
	merged := make(map[string]engine.MetricPoint, len(projMetrics)+len(directMap))
	for _, pt := range projMetrics {
		pt.Labels = maps.Clone(pt.Labels)
		merged[pt.Key] = pt
	}
	for k, pt := range directMap {
		pt.Labels = maps.Clone(pt.Labels)
		merged[k] = pt
	}
	out := make([]engine.MetricPoint, 0, len(merged))
	for _, pt := range merged {
		out = append(out, pt)
	}
	slices.SortFunc(out, func(a, b engine.MetricPoint) int { return cmp.Compare(a.Key, b.Key) })
	return out
}

// MergeBoundedSlices 将投影与直连两路切片有序拼接并保留末尾至多 maxLen 条。
func MergeBoundedSlices[T any](projItems, directItems []T, maxLen int) []T {
	total := len(projItems) + len(directItems)
	if total == 0 {
		return nil
	}
	combined := make([]T, 0, total)
	combined = append(combined, projItems...)
	combined = append(combined, directItems...)
	if maxLen > 0 && len(combined) > maxLen {
		combined = combined[len(combined)-maxLen:]
	}
	return combined
}

// AppendNormalizedLogEntry 将可能包含多行换行符的单条 LogEntry 拆分为单行记录并按环形上限截断。
func AppendNormalizedLogEntry(dst []engine.LogEntry, entry engine.LogEntry, maxLen int) []engine.LogEntry {
	norm := strings.ReplaceAll(entry.Data, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > 1 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i, line := range lines {
		if line == "" && !entry.Truncated {
			continue
		}
		item := entry
		item.Data = line
		item.Truncated = entry.Truncated && i == len(lines)-1
		dst = AppendBoundedSlice(dst, item, maxLen)
	}
	return dst
}

// AppendBoundedSlice 向有界环形切片末尾追加单个元素，超限时丢弃最旧记录。
func AppendBoundedSlice[T any](items []T, v T, maxLen int) []T {
	if maxLen <= 0 {
		return items
	}
	if len(items) >= maxLen {
		copy(items, items[len(items)-maxLen+1:])
		items = items[:maxLen-1]
	}
	return append(items, v)
}
