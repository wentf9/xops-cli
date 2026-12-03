package tuiview

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuitheme"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func renderHostsView(loc *i18n.Localizer, snap Snapshot) string {
	hosts := snap.FilteredHosts
	var b strings.Builder
	title := loc.T(
		i18n.KeyTUIHostsTitle,
		i18n.Int("shown", len(hosts)),
		i18n.Int("total", snap.TotalHosts),
		i18n.BoundStr("rev", PickStr(snap.InventoryRev, "-")),
	)
	b.WriteString(snap.Theme.Section.Render(title))
	if snap.DefaultIdentity != "" {
		b.WriteByte(' ')
		b.WriteString(snap.Theme.Muted.Render(loc.T(
			i18n.KeyTUIHostsDefaultIdentity,
			i18n.BoundStr("identity", SanitizeLogLine(snap.DefaultIdentity)),
		)))
	}
	if nSel := len(snap.SelectedNodeIDs); nSel > 0 {
		b.WriteByte(' ')
		b.WriteString(snap.Theme.MultiSelected.Render(loc.T(i18n.KeyTUIHostsSelectedCount, i18n.Int("count", nSel))))
	}
	b.WriteByte('\n')
	if len(hosts) == 0 {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIHostsEmpty)))
		return b.String()
	}
	maxRows := max(snap.Height-8, 5)
	start, end := tuiform.VisibleWindow(snap.SelectedHost, len(hosts), maxRows)
	for i := start; i < end; i++ {
		b.WriteString(renderHostRow(loc, snap, hosts[i], i == snap.SelectedHost))
		if i+1 < end {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func renderHostRow(loc *i18n.Localizer, snap Snapshot, h tuiform.HostItem, isCursor bool) string {
	prefix := "  "
	if isCursor {
		prefix = "> "
	}
	mark := "   "
	checked := snap.SelectedNodeIDs[h.NodeID]
	if h.CanMutate() {
		if checked {
			mark = "[x]"
		} else {
			mark = "[ ]"
		}
	}
	line := fmt.Sprintf("%s%s %-18s %-24s user=%-10s origin=%-8s%s",
		prefix, mark, h.NodeID, PickStr(h.Endpoint, "-"), PickStr(h.User, "-"), h.Origin, formatHostRowExtras(loc, h))
	switch {
	case isCursor:
		return snap.Theme.Selected.Render(line)
	case checked:
		return snap.Theme.MultiSelected.Render(line)
	default:
		return line
	}
}

func formatHostRowExtras(loc *i18n.Localizer, h tuiform.HostItem) string {
	var extra strings.Builder
	if len(h.Profiles) > 0 {
		extra.WriteByte(' ')
		extra.WriteString(loc.T(
			i18n.KeyTUIHostsProfilesLabel,
			i18n.BoundStr("profiles", SanitizeLogLine(strings.Join(h.Profiles, ","))),
		))
	}
	if h.SyncSourceLabel != "" {
		extra.WriteByte(' ')
		extra.WriteString(loc.T(
			i18n.KeyTUIHostsSyncSource,
			i18n.BoundStr("source", SanitizeLogLine(h.SyncSourceLabel)),
		))
	}
	if effTags := effectiveDisplayTags(h); len(effTags) > 0 {
		extra.WriteString(" [")
		extra.WriteString(SanitizeLogLine(strings.Join(effTags, ",")))
		extra.WriteByte(']')
	}
	return extra.String()
}

func effectiveDisplayTags(h tuiform.HostItem) []string {
	if len(h.EffectiveTags) > 0 {
		return h.EffectiveTags
	}
	if len(h.HostTags) == 0 {
		return h.Tags
	}
	if len(h.Tags) == 0 {
		return h.HostTags
	}
	seen := make(map[string]bool, len(h.Tags)+len(h.HostTags))
	out := make([]string, 0, len(h.Tags)+len(h.HostTags))
	for _, t := range h.Tags {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	for _, t := range h.HostTags {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

func renderMetricsView(loc *i18n.Localizer, snap Snapshot) string {
	var b strings.Builder
	title := loc.T(
		i18n.KeyTUIMetricsTitle,
		i18n.Str("state", loc.T(StreamActiveKey(snap.MetricsActive))),
		i18n.BoundStr("target", PickStr(snap.MetricsTarget, "-")),
		i18n.Str("sort", loc.T(snap.MetricsSort.LabelKey())),
	)
	b.WriteString(snap.Theme.Section.Render(title))
	b.WriteString(" " + snap.Theme.Muted.Render("("+loc.T(SortOrderKey(snap.MetricsSortAsc))+")"))
	if snap.MetricsPaused {
		b.WriteByte(' ')
		b.WriteString(snap.Theme.PausedBadge.Render(loc.T(i18n.KeyTUIMetricsPausedBadge)))
	}
	b.WriteByte('\n')
	if frame, ok := snap.LatestFrame.Get(); ok {
		b.WriteString(FormatMetricsFrameStyled(loc, frame, snap.Theme, snap.MetricsSort, snap.MetricsSortAsc))
		b.WriteByte('\n')
	}
	if len(snap.Metrics) == 0 && snap.LatestFrame.IsNone() {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIMetricsEmpty)))
		return b.String()
	}
	q := strings.ToLower(strings.TrimSpace(snap.FilterQuery))
	shown := 0
	for _, pt := range snap.Metrics {
		safeName := SanitizeLogLine(pt.Name)
		safeUnit := SanitizeLogLine(pt.Unit)
		if q != "" && !strings.Contains(strings.ToLower(safeName+pt.NodeID), q) {
			continue
		}
		fmt.Fprintf(&b, "  %-16s %-24s %.2f %s\n", PickStr(pt.NodeID, "-"), safeName, pt.Value, safeUnit)
		shown++
		if shown >= max(snap.Height-14, 5) {
			break
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// FormatMetricsFrame 将单帧主机监控快照格式化为带 CPU/内存/磁盘进度条与 Top 进程的多行本地化文本。
func FormatMetricsFrame(loc *i18n.Localizer, f engine.HostMetricsFrame) string {
	return FormatMetricsFrameStyled(loc, f, tuitheme.NewDefaultTheme(), MetricsSortCPU, false)
}

// FormatMetricsFrameStyled 按指定明暗主题、进程排序维度与升降序渲染单帧主机监控快照。
func FormatMetricsFrameStyled(
	loc *i18n.Localizer,
	f engine.HostMetricsFrame,
	theme tuitheme.Theme,
	sortKey MetricsSortKey,
	asc bool,
) string {
	var b strings.Builder
	b.WriteString(loc.T(
		i18n.KeyTUIMetricsFrameSummary,
		i18n.BoundStr("host", SanitizeLogLine(PickStr(f.Hostname, f.NodeID))),
		i18n.BoundStr("node", f.NodeID),
		SafeFloatParam("cpu", f.CPUPercent, 1),
		SafeFloatParam("load1", f.Load1, 2),
		SafeFloatParam("load5", f.Load5, 2),
		SafeFloatParam("load15", f.Load15, 2),
		SafeFloatParam("mem_pct", f.MemPercent, 1),
		i18n.Uint64("mem_used", f.MemUsed),
		i18n.Uint64("mem_total", f.MemTotal),
		i18n.BoundStr("uptime", f.Uptime.String()),
	))
	fmt.Fprintf(&b, "\n    %-4s %s %5.1f%%   %-4s %s %5.1f%%",
		loc.T(i18n.KeyTUIMetricsCPULabel),
		tuitheme.RenderProgressBar(theme, f.CPUPercent, tuitheme.DefaultProgressBarWidth),
		f.CPUPercent,
		loc.T(i18n.KeyTUIMetricsMemLabel),
		tuitheme.RenderProgressBar(theme, f.MemPercent, tuitheme.DefaultProgressBarWidth),
		f.MemPercent,
	)
	if len(f.Disks) > 0 {
		b.WriteByte('\n')
		b.WriteString(loc.T(i18n.KeyTUIMetricsDisks))
		for _, d := range f.Disks {
			fmt.Fprintf(&b, "\n    %-16s %s %5.1f%%", SanitizeLogLine(d.Mount), tuitheme.RenderProgressBar(theme, d.UsedPercent, 14), d.UsedPercent)
		}
	}
	if len(f.Processes) > 0 {
		b.WriteByte('\n')
		b.WriteString(loc.T(i18n.KeyTUIMetricsTopProcesses))
		sorted := SortProcesses(f.Processes, sortKey, asc)
		for i, p := range sorted {
			if i >= 8 {
				break
			}
			fmt.Fprintf(&b, "\n    pid=%-6d user=%-10s cpu=%5.1f%% mem=%5.1f%% %s", p.PID, SanitizeLogLine(p.User), p.CPUPercent, p.MemPercent, SanitizeLogLine(p.Command))
		}
	}
	return b.String()
}

func renderLogsView(loc *i18n.Localizer, snap Snapshot) string {
	var b strings.Builder
	logs := snap.FilteredLogs
	title := loc.T(
		i18n.KeyTUILogsTitle,
		i18n.Str("state", loc.T(StreamActiveKey(snap.LogsActive))),
		i18n.BoundStr("target", PickStr(snap.LogsTarget, "-")),
		i18n.Int("lines", len(logs)),
	)
	b.WriteString(snap.Theme.Section.Render(title))
	b.WriteByte('\n')
	matchesText := fmt.Sprintf("%d", snap.LogMatchCount)
	if snap.LogMatchCursor > 0 && snap.LogMatchCount > 0 {
		matchesText = fmt.Sprintf("%d/%d", snap.LogMatchCursor, snap.LogMatchCount)
	}
	toolbar := loc.T(
		i18n.KeyTUILogsToolbar,
		i18n.BoundStr("source", PickStr(snap.LogSourceLabel, "-")),
		i18n.Str("filter", loc.T(ToggleStateKey(snap.LogFilterOnly))),
		i18n.Str("highlight", loc.T(ToggleStateKey(snap.LogHighlight))),
		i18n.Str("matches", matchesText),
	)
	b.WriteString(snap.Theme.Muted.Render("  " + toolbar))
	b.WriteByte('\n')
	if len(logs) == 0 {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUILogsEmpty)))
		return b.String()
	}
	maxRows := max(snap.Height-9, 5)
	start := min(snap.LogScroll, max(len(logs)-maxRows, 0))
	end := min(start+maxRows, len(logs))
	truncLabel := " " + loc.T(i18n.KeyTUILogsTruncated)
	query := strings.TrimSpace(snap.FilterQuery)
	for i := start; i < end; i++ {
		l := logs[i]
		trunc := ""
		if l.Truncated {
			trunc = truncLabel
		}
		clean := SanitizeLogLine(l.Data)
		if snap.LogHighlight && query != "" {
			clean = HighlightLogLine(clean, query, snap.Theme.LogHighlight)
		}
		fmt.Fprintf(&b, "  [%s|%s] %s%s", PickStr(l.NodeID, "-"), l.Stream.String(), clean, trunc)
		if i+1 < end {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func renderOperationsView(loc *i18n.Localizer, snap Snapshot) string {
	var b strings.Builder
	title := loc.T(
		i18n.KeyTUIOpsTitle,
		i18n.Int("ops", len(snap.Operations)),
		i18n.Int("pool", len(snap.PoolEvents)),
		i18n.Int("diags", len(snap.Diagnostics)),
	)
	b.WriteString(snap.Theme.Section.Render(title))
	b.WriteByte('\n')
	if len(snap.Operations) == 0 && len(snap.PoolEvents) == 0 && len(snap.Diagnostics) == 0 {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIOpsEmpty)))
		return b.String()
	}
	q := strings.ToLower(strings.TrimSpace(snap.FilterQuery))
	for _, op := range snap.Operations {
		line := formatOperationLine(loc, op)
		if q != "" && !strings.Contains(strings.ToLower(line), q) {
			continue
		}
		b.WriteString("  " + line + "\n")
	}
	for _, d := range TailSlice(snap.Diagnostics, 4) {
		fmt.Fprintf(&b, "  [diag:%s/%s] %s: %s\n", d.Scope.String(), d.Severity.String(), d.Code, SanitizeLogLine(d.Message))
	}
	for _, pe := range TailSlice(snap.PoolEvents, 4) {
		fmt.Fprintf(&b, "  [pool:%s] ep=%s leases=%d %s\n", pe.Action.String(), PickStr(pe.Endpoint, "-"), pe.ActiveLeases, SanitizeLogLine(pe.Detail))
	}
	return strings.TrimRight(b.String(), "\n")
}

func formatOperationLine(loc *i18n.Localizer, op engine.OperationView) string {
	status := loc.T(OperationStatusKey(op))
	return fmt.Sprintf("%-8s %-12s %s.%s node=%s %s", status, ShortID(op.OperationID), PickStr(op.Tool, "-"), PickStr(op.Action, "-"), PickStr(op.NodeID, "-"), SanitizeLogLine(PickStr(op.LastMessage, op.Summary)))
}

func renderHelpView(loc *i18n.Localizer, snap Snapshot) string {
	var b strings.Builder
	b.WriteString(snap.Theme.Section.Render(loc.T(i18n.KeyTUIHelpTitle)))
	for line := range strings.SplitSeq(loc.T(i18n.KeyTUIHelpBody), "\n") {
		b.WriteString("\n  ")
		b.WriteString(line)
	}
	if ext := loc.T(i18n.KeyTUIHelpExtended); ext != "" {
		for line := range strings.SplitSeq(ext, "\n") {
			b.WriteString("\n  ")
			b.WriteString(line)
		}
	}
	return b.String()
}
