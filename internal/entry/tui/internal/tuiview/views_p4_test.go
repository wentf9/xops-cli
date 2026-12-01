package tuiview_test

import (
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
)

func TestSortProcesses_CPUMemPIDAndAscDescDeterministic(t *testing.T) {
	orig := []engine.ProcessMetric{
		{PID: 300, CPUPercent: 10.0, MemPercent: 50.0, Command: "java"},
		{PID: 100, CPUPercent: 45.0, MemPercent: 20.0, Command: "nginx"},
		{PID: 200, CPUPercent: 45.0, MemPercent: 80.0, Command: "postgres"},
	}
	// CPU 降序（同 CPU 按 PID 升序破平）
	byCPUDesc := tuiview.SortProcesses(orig, tuiview.MetricsSortCPU, false)
	if byCPUDesc[0].PID != 100 || byCPUDesc[1].PID != 200 || byCPUDesc[2].PID != 300 {
		t.Fatalf("CPU 降序排序异常: %+v", byCPUDesc)
	}
	// Mem 升序
	byMemAsc := tuiview.SortProcesses(orig, tuiview.MetricsSortMem, true)
	if byMemAsc[0].PID != 100 || byMemAsc[1].PID != 300 || byMemAsc[2].PID != 200 {
		t.Fatalf("Mem 升序排序异常: %+v", byMemAsc)
	}
	// PID 降序 & 升序
	byPIDDesc := tuiview.SortProcesses(orig, tuiview.MetricsSortPID, false)
	if byPIDDesc[0].PID != 300 || byPIDDesc[2].PID != 100 {
		t.Fatalf("PID 降序排序异常: %+v", byPIDDesc)
	}
	byPIDAsc := tuiview.SortProcesses(orig, tuiview.MetricsSortPID, true)
	if byPIDAsc[0].PID != 100 || byPIDAsc[2].PID != 300 {
		t.Fatalf("PID 升序排序异常: %+v", byPIDAsc)
	}
	// 确保原切片未被就地篡改
	if orig[0].PID != 300 {
		t.Fatalf("SortProcesses 不得修改入参切片")
	}
}

func TestSanitizeLogLine_StripsANSIAndControlSequences(t *testing.T) {
	raw := "\x1b[31mERROR\x1b[0m \x1b]0;pwned-title\x07\x1b[2Jhello\tworld\x00\x7f\u0085正常日志"
	got := tuiview.SanitizeLogLine(raw)
	if strings.Contains(got, "\x1b") || strings.Contains(got, "\x07") || strings.Contains(got, "\x00") || strings.Contains(got, "pwned-title") {
		t.Fatalf("未彻底剥离 ANSI/OSC/控制字符: %q", got)
	}
	if !strings.Contains(got, "ERROR") || !strings.Contains(got, "hello    world") || !strings.Contains(got, "正常日志") {
		t.Fatalf("净化误伤合法文本或 UTF-8: %q", got)
	}
}

func TestHighlightLogLineAndMatchingLogIndices(t *testing.T) {
	style := lipgloss.NewStyle().Bold(true)
	line := "Error: database error on node"
	hl := tuiview.HighlightLogLine(line, "ERROR", style)
	if !strings.Contains(hl, "Error") || !strings.Contains(hl, "error") {
		t.Fatalf("高亮破坏原始大小写内容: %q", hl)
	}
	logs := []engine.LogEntry{
		{NodeID: "web-01", Data: "\x1b[31mERROR\x1b[0m timeout"},
		{NodeID: "web-01", Data: "info ok"},
		{NodeID: "db-01", Data: "fatal error disk"},
	}
	idxs := tuiview.MatchingLogIndices(logs, "error")
	if len(idxs) != 2 || idxs[0] != 0 || idxs[1] != 2 {
		t.Fatalf("MatchingLogIndices 期望 [0 2]，实际=%v", idxs)
	}
}
