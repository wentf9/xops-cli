package tuiview

import (
	"fmt"
	"strings"

	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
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
		i18n.BoundStr("rev", ShortRevision(PickStr(snap.InventoryRev, "-"))),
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
		visibleSel := 0
		for _, h := range hosts {
			if h.CanMutate() && snap.SelectedNodeIDs[h.NodeID] {
				visibleSel++
			}
		}
		if hidden := nSel - visibleSel; hidden > 0 {
			b.WriteString(snap.Theme.MultiSelected.Render(loc.T(
				i18n.KeyTUIHostsSelectedFiltered,
				i18n.Int("count", nSel),
				i18n.Int("hidden", hidden),
			)))
		} else {
			b.WriteString(snap.Theme.MultiSelected.Render(loc.T(i18n.KeyTUIHostsSelectedCount, i18n.Int("count", nSel))))
		}
	}
	b.WriteByte('\n')
	if len(hosts) == 0 {
		b.WriteString(snap.Theme.Muted.Render(loc.T(i18n.KeyTUIHostsEmpty)))
		return b.String()
	}
	maxRows := max(snap.Height-8, 5)
	start, end := tuiform.VisibleWindow(snap.SelectedHost, len(hosts), maxRows)
	visible := hosts[start:end]
	cols, aliasCells := computeHostColWidths(loc, visible, hostAliasMaxCols(snap.Width), effectiveFilterQuery(snap))
	for i := range visible {
		b.WriteString(renderHostRow(loc, snap, visible[i], aliasCells[i], start+i == snap.SelectedHost, cols))
		if i+1 < len(visible) {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

type hostColWidths struct {
	idW     int
	aliasW  int
	epW     int
	userW   int
	originW int
}

func computeHostColWidths(loc *i18n.Localizer, visible []tuiform.HostItem, maxAliasCols int, filterQuery string) (hostColWidths, []string) {
	w := hostColWidths{idW: 8, epW: 12, userW: 4, originW: 6}
	aliasCells := make([]string, len(visible))
	for i, h := range visible {
		w.idW = max(w.idW, min(termkit.StringWidth(h.NodeID), 18))
		if cell := formatHostAliasCell(loc, h, maxAliasCols, filterQuery); cell != "" {
			aliasCells[i] = cell
			cellW := termkit.StringWidth(cell)
			if maxAliasCols > 0 {
				w.aliasW = max(w.aliasW, cellW)
			} else {
				w.aliasW = max(w.aliasW, min(cellW, aliasColPadCapUnlimited))
			}
		}
		w.epW = max(w.epW, min(termkit.StringWidth(PickStr(h.Endpoint, "-")), 24))
		w.userW = max(w.userW, min(termkit.StringWidth(PickStr(h.User, "-")), 12))
		w.originW = max(w.originW, min(termkit.StringWidth(h.Origin), 8))
	}
	return w, aliasCells
}

func renderHostRow(loc *i18n.Localizer, snap Snapshot, h tuiform.HostItem, aliasCell string, isCursor bool, cols hostColWidths) string {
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
	var aliasCol string
	if cols.aliasW > 0 {
		aliasCol = " " + termkit.PadRightCols(aliasCell, cols.aliasW)
	}
	base := fmt.Sprintf("%s%s %s%s %s user=%s origin=%s",
		prefix, mark,
		termkit.PadRightCols(h.NodeID, cols.idW),
		aliasCol,
		termkit.PadRightCols(PickStr(h.Endpoint, "-"), cols.epW),
		termkit.PadRightCols(PickStr(h.User, "-"), cols.userW),
		termkit.PadRightCols(h.Origin, cols.originW),
	)
	remainCols := 0
	if snap.Width > 0 {
		remainCols = max(snap.Width-termkit.StringWidth(base), 0)
	}
	line := base + formatHostRowExtras(loc, h, remainCols)
	if snap.Width > 0 {
		line = TruncateColsEllipsis(line, snap.Width)
	}
	switch {
	case isCursor:
		return snap.Theme.Selected.Render(line)
	case checked:
		return snap.Theme.MultiSelected.Render(line)
	default:
		return line
	}
}

func formatHostRowExtras(loc *i18n.Localizer, h tuiform.HostItem, remainCols int) string {
	var extra strings.Builder
	var tagsPart string
	if effTags := effectiveDisplayTags(h); len(effTags) > 0 {
		tagsPart = " [" + SanitizeLogLine(strings.Join(effTags, ",")) + "]"
	}
	if len(h.Profiles) > 0 {
		extra.WriteByte(' ')
		extra.WriteString(loc.T(
			i18n.KeyTUIHostsProfilesLabel,
			i18n.BoundStr("profiles", SanitizeLogLine(strings.Join(h.Profiles, ","))),
		))
	}
	if h.SyncSourceLabel != "" {
		rawSrc := SanitizeLogLine(h.SyncSourceLabel)
		srcVal := rawSrc
		if remainCols > 0 {
			labelOverhead := termkit.StringWidth(loc.T(i18n.KeyTUIHostsSyncSource, i18n.BoundStr("source", ""))) + 1
			used := termkit.StringWidth(extra.String()) + termkit.StringWidth(tagsPart) + labelOverhead
			if avail := remainCols - used; avail >= 10 {
				srcVal = ShortenSyncSource(rawSrc, avail)
			}
		}
		extra.WriteByte(' ')
		extra.WriteString(loc.T(
			i18n.KeyTUIHostsSyncSource,
			i18n.BoundStr("source", srcVal),
		))
	}
	extra.WriteString(tagsPart)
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
	sortOrder := "(" + loc.T(SortOrderKey(snap.MetricsSortAsc)) + ")"
	pausedBadge := ""
	suffixCols := 1 + termkit.StringWidth(sortOrder)
	if snap.MetricsPaused {
		pausedBadge = snap.Theme.PausedBadge.Render(loc.T(i18n.KeyTUIMetricsPausedBadge))
		suffixCols += 1 + termkit.VisibleWidth(pausedBadge)
	}
	baseTitle := loc.T(
		i18n.KeyTUIMetricsTitle,
		i18n.Str("state", loc.T(StreamActiveKey(snap.MetricsActive))),
		i18n.BoundStr("target", PickStr(SanitizeLogLine(snap.MetricsTarget), "-")),
		i18n.Str("sort", loc.T(snap.MetricsSort.LabelKey())),
	)
	aliasBudget := resolveTargetAliasBudget(snap.Width, termkit.StringWidth(baseTitle)+suffixCols)
	title := loc.T(
		i18n.KeyTUIMetricsTitle,
		i18n.Str("state", loc.T(StreamActiveKey(snap.MetricsActive))),
		i18n.BoundStr("target", PickStr(formatTargetWithAliasBudget(snap, snap.MetricsTarget, targetLookupAny, aliasBudget), "-")),
		i18n.Str("sort", loc.T(snap.MetricsSort.LabelKey())),
	)
	if snap.Width > 0 && termkit.StringWidth(title)+suffixCols > snap.Width {
		title = TruncateColsEllipsis(title, max(snap.Width-suffixCols, 1))
	}
	b.WriteString(snap.Theme.Section.Render(title))
	b.WriteString(" " + snap.Theme.Muted.Render(sortOrder))
	if snap.MetricsPaused {
		b.WriteByte(' ')
		b.WriteString(pausedBadge)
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

func FormatMetricsFrame(loc *i18n.Localizer, f engine.HostMetricsFrame) string {
	return FormatMetricsFrameStyled(loc, f, tuitheme.NewDefaultTheme(), MetricsSortCPU, false)
}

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
		i18n.Str("mem_used", termkit.FormatIECUint64(f.MemUsed)),
		i18n.Str("mem_total", termkit.FormatIECUint64(f.MemTotal)),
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
	baseTitle := loc.T(
		i18n.KeyTUILogsTitle,
		i18n.Str("state", loc.T(StreamActiveKey(snap.LogsActive))),
		i18n.BoundStr("target", PickStr(SanitizeLogLine(snap.LogsTarget), "-")),
		i18n.Int("lines", len(logs)),
	)
	aliasBudget := resolveTargetAliasBudget(snap.Width, termkit.StringWidth(baseTitle))
	title := loc.T(
		i18n.KeyTUILogsTitle,
		i18n.Str("state", loc.T(StreamActiveKey(snap.LogsActive))),
		i18n.BoundStr("target", PickStr(formatTargetWithAliasBudget(snap, snap.LogsTarget, targetLookupAny, aliasBudget), "-")),
		i18n.Int("lines", len(logs)),
	)
	if snap.Width > 0 {
		title = TruncateColsEllipsis(title, snap.Width)
	}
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
	return fmt.Sprintf(
		"%-8s %-12s %s.%s node=%s %s",
		status,
		ShortID(op.OperationID),
		PickStr(op.Tool, "-"),
		PickStr(op.Action, "-"),
		PickStr(op.NodeID, "-"),
		SanitizeLogLine(PickStr(op.LastMessage, op.Summary)),
	)
}

type helpDisplayRow struct {
	key   string
	desc  string
	isKV  bool
	plain string
}

func renderHelpView(loc *i18n.Localizer, snap Snapshot) string {
	var b strings.Builder
	b.WriteString(snap.Theme.Section.Render(loc.T(i18n.KeyTUIHelpTitle)))
	rows, keyColW := parseHelpRows(collectHelpLines(loc), snap.Width)
	descAvail := 0
	if snap.Width > 0 {
		descAvail = max(snap.Width-2-keyColW-3, 20)
	}
	contIndent := "\n" + strings.Repeat(" ", 2+keyColW+3)
	for _, r := range rows {
		writeHelpDisplayRow(&b, r, keyColW, descAvail, snap.Width, contIndent)
	}
	return b.String()
}

func parseHelpRows(rawLines []string, width int) ([]helpDisplayRow, int) {
	rows := make([]helpDisplayRow, 0, len(rawLines))
	maxKeyW := 0
	for _, line := range rawLines {
		if k, d, ok := strings.Cut(line, ":"); ok && strings.TrimSpace(k) != "" && strings.TrimSpace(d) != "" {
			keyTrim := strings.TrimSpace(k)
			rows = append(rows, helpDisplayRow{key: keyTrim, desc: strings.TrimSpace(d), isKV: true})
			maxKeyW = max(maxKeyW, termkit.StringWidth(keyTrim))
			continue
		}
		rows = append(rows, helpDisplayRow{plain: line})
	}
	if width > 0 {
		maxKeyW = min(maxKeyW, max(width/3, 18))
	}
	return rows, maxKeyW
}

func writeHelpDisplayRow(b *strings.Builder, r helpDisplayRow, keyColW, descAvail, width int, contIndent string) {
	if !r.isKV {
		for _, wline := range WrapTextCols(r.plain, max(width-2, 0)) {
			b.WriteString("\n  ")
			b.WriteString(wline)
		}
		return
	}
	keyStr := termkit.PadRightCols(TruncateColsEllipsis(r.key, keyColW), keyColW)
	wrapped := WrapTextCols(r.desc, descAvail)
	b.WriteString("\n  ")
	b.WriteString(keyStr)
	b.WriteString(" : ")
	b.WriteString(wrapped[0])
	for _, cont := range wrapped[1:] {
		b.WriteString(contIndent)
		b.WriteString(cont)
	}
}

func collectHelpLines(loc *i18n.Localizer) []string {
	var out []string
	for line := range strings.SplitSeq(loc.T(i18n.KeyTUIHelpBody), "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	if ext := loc.T(i18n.KeyTUIHelpExtended); ext != "" {
		for line := range strings.SplitSeq(ext, "\n") {
			if strings.TrimSpace(line) != "" {
				out = append(out, line)
			}
		}
	}
	return out
}
