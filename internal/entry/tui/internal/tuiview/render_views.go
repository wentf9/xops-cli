package tuiview

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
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
	b.WriteByte('\n')
	if len(hosts) == 0 {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIHostsEmpty)))
		return b.String()
	}
	maxRows := max(snap.Height-8, 5)
	start, end := tuiform.VisibleWindow(snap.SelectedHost, len(hosts), maxRows)
	for i := start; i < end; i++ {
		h := hosts[i]
		prefix := "  "
		if i == snap.SelectedHost {
			prefix = "> "
		}
		tags := ""
		if len(h.Tags) > 0 {
			tags = " [" + strings.Join(h.Tags, ",") + "]"
		}
		line := fmt.Sprintf("%s%-18s %-24s user=%-10s origin=%-8s%s", prefix, h.NodeID, PickStr(h.Endpoint, "-"), PickStr(h.User, "-"), h.Origin, tags)
		if i == snap.SelectedHost {
			b.WriteString(snap.Theme.Selected.Render(line))
		} else {
			b.WriteString(line)
		}
		if i+1 < end {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func renderMetricsView(loc *i18n.Localizer, snap Snapshot) string {
	var b strings.Builder
	title := loc.T(
		i18n.KeyTUIMetricsTitle,
		i18n.Str("state", loc.T(StreamActiveKey(snap.MetricsActive))),
		i18n.BoundStr("target", PickStr(snap.MetricsTarget, "-")),
		i18n.Str("sort", loc.T(ProcessSortKey(snap.ProcessSort))),
	)
	b.WriteString(snap.Theme.Section.Render(title))
	b.WriteByte('\n')
	if frame, ok := snap.LatestFrame.Get(); ok {
		b.WriteString(FormatMetricsFrame(loc, frame))
		b.WriteByte('\n')
	}
	if len(snap.Metrics) == 0 && snap.LatestFrame.IsNone() {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIMetricsEmpty)))
		return b.String()
	}
	q := strings.ToLower(strings.TrimSpace(snap.FilterQuery))
	shown := 0
	for _, pt := range snap.Metrics {
		if q != "" && !strings.Contains(strings.ToLower(pt.Name+pt.NodeID), q) {
			continue
		}
		fmt.Fprintf(&b, "  %-16s %-24s %.2f %s\n", PickStr(pt.NodeID, "-"), pt.Name, pt.Value, pt.Unit)
		shown++
		if shown >= max(snap.Height-12, 5) {
			break
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// FormatMetricsFrame 将单帧主机监控快照格式化为带 CPU/内存/磁盘/Top 进程的多行本地化文本。
func FormatMetricsFrame(loc *i18n.Localizer, f engine.HostMetricsFrame) string {
	var b strings.Builder
	b.WriteString(loc.T(
		i18n.KeyTUIMetricsFrameSummary,
		i18n.BoundStr("host", PickStr(f.Hostname, f.NodeID)),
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
	if len(f.Disks) > 0 {
		b.WriteByte('\n')
		b.WriteString(loc.T(i18n.KeyTUIMetricsDisks))
		for _, d := range f.Disks {
			fmt.Fprintf(&b, " %s=%.1f%%", d.Mount, d.UsedPercent)
		}
	}
	if len(f.Processes) > 0 {
		b.WriteByte('\n')
		b.WriteString(loc.T(i18n.KeyTUIMetricsTopProcesses))
		for i, p := range f.Processes {
			if i >= 5 {
				break
			}
			fmt.Fprintf(&b, "\n    pid=%-6d user=%-10s cpu=%5.1f%% mem=%5.1f%% %s", p.PID, p.User, p.CPUPercent, p.MemPercent, p.Command)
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
	if len(logs) == 0 {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUILogsEmpty)))
		return b.String()
	}
	maxRows := max(snap.Height-8, 5)
	start := min(snap.LogScroll, max(len(logs)-maxRows, 0))
	end := min(start+maxRows, len(logs))
	truncLabel := " " + loc.T(i18n.KeyTUILogsTruncated)
	for i := start; i < end; i++ {
		l := logs[i]
		trunc := ""
		if l.Truncated {
			trunc = truncLabel
		}
		fmt.Fprintf(&b, "  [%s|%s] %s%s", PickStr(l.NodeID, "-"), l.Stream.String(), l.Data, trunc)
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
		fmt.Fprintf(&b, "  [diag:%s/%s] %s: %s\n", d.Scope.String(), d.Severity.String(), d.Code, d.Message)
	}
	for _, pe := range TailSlice(snap.PoolEvents, 4) {
		fmt.Fprintf(&b, "  [pool:%s] ep=%s leases=%d %s\n", pe.Action.String(), PickStr(pe.Endpoint, "-"), pe.ActiveLeases, pe.Detail)
	}
	return strings.TrimRight(b.String(), "\n")
}

func formatOperationLine(loc *i18n.Localizer, op engine.OperationView) string {
	status := loc.T(OperationStatusKey(op))
	return fmt.Sprintf("%-8s %-12s %s.%s node=%s %s", status, ShortID(op.OperationID), PickStr(op.Tool, "-"), PickStr(op.Action, "-"), PickStr(op.NodeID, "-"), PickStr(op.LastMessage, op.Summary))
}

func renderHelpView(loc *i18n.Localizer, snap Snapshot) string {
	var b strings.Builder
	b.WriteString(snap.Theme.Section.Render(loc.T(i18n.KeyTUIHelpTitle)))
	for line := range strings.SplitSeq(loc.T(i18n.KeyTUIHelpBody), "\n") {
		b.WriteString("\n  ")
		b.WriteString(line)
	}
	return b.String()
}
