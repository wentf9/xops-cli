package tui_test

import (
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/core/events"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/i18n"
)

// TestModel_LiveChineseAllFiveModalsMetricsSanitizeAndLogScrollClamp 验证：
//  1. 按大写 L 热切简体中文后，全部 5 个模态弹窗（Vault/NodeForm/Confirm/BatchTag/LogSource）均实时渲染中文；
//  2. Metrics 视图对 Hostname/Disk.Mount/Process.User/Process.Command 及 MetricPoint.Name/Unit 执行完整终端转义与 Bidi 净化；
//  3. Logs 视图按 G 跳底后立即按 1 次 k 即可向上滚动 1 行（logScroll 上界已夹紧至 max(len-maxRows, 0)）。
func TestModel_LiveChineseAllFiveModalsMetricsSanitizeAndLogScrollClamp(t *testing.T) {
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	hosts := []tui.HostItem{
		{NodeID: "app-01", TargetSpec: "app-01", HostID: "h-1", IdentityID: "id-1", Endpoint: "10.0.0.1:22", User: "ops", Origin: "managed", IsManagedNode: true},
	}
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 120, InitialHeight: 20, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: hosts})

	// 1) 热切简体中文，逐一打开全部 5 个弹窗并断言中文实时生效。
	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	if m.Locale() != domi18n.LocaleZh {
		t.Fatalf("按 L 应切换为简体中文，实际=%s", m.Locale())
	}
	// Modal 1: Vault
	m = pressKey(m, tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	if !strings.Contains(m.View().Content, "解锁凭据库") {
		t.Fatalf("Vault 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	// Modal 2: NodeForm
	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})
	if !strings.Contains(m.View().Content, "新建托管节点") {
		t.Fatalf("NodeForm 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	// Modal 3: ConfirmModal
	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	if !strings.Contains(m.View().Content, "确认删除托管节点") {
		t.Fatalf("ConfirmModal 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	// Modal 4: BatchTagModal
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	m = pressKey(m, tea.KeyPressMsg{Code: 'g', Text: "g"})
	if !strings.Contains(m.View().Content, "批量更新标签") {
		t.Fatalf("BatchTagModal 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	// Modal 5: LogSourceModal
	m = pressKey(m, tea.KeyPressMsg{Code: '3', Text: "3"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'l', Text: "l"})
	if !strings.Contains(m.View().Content, "选择日志源") {
		t.Fatalf("LogSourceModal 弹窗未渲染中文:\n%s", m.View().Content)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	// 2) Metrics 视图：验证 Hostname/Mount/User/Command/MetricPoint 全面清洗 ANSI/OSC/Bidi。
	m = pressKey(m, tea.KeyPressMsg{Code: '2', Text: "2"})
	m = sendMsgToModel(m, tui.MetricsFrameMsg{
		Target: "app-01",
		Frame: engine.HostMetricsFrame{
			NodeID:     "app-01",
			Hostname:   "host-\x1b]0;evil-host\x07\u202eok",
			CPUPercent: 12.5,
			MemPercent: 34.0,
			Uptime:     algebraic.FromStdDuration(time.Minute),
			Disks: []engine.DiskMetric{
				{Mount: "/data\x1b[31m\u202e", UsedPercent: 40},
			},
			Processes: []engine.ProcessMetric{
				{PID: 42, User: "root\x1b]0;u\x07\u202e", CPUPercent: 5, MemPercent: 2, Command: "nginx\u009b2J"},
			},
		},
	})
	m = sendMsgToModel(m, tui.ProjectionViewMsg{
		View: tui.ProjectionView{
			Valid:   true,
			Version: 1,
			Metrics: []engine.MetricPoint{{Key: "k1", NodeID: "app-01", Name: "cpu\x1b[31m_util\x1b[0m", Value: 12.5, Unit: "%\u202e"}},
		},
	})
	mv := m.View().Content
	if strings.Contains(mv, "evil-host") || strings.Contains(mv, "\x1b]0;") || strings.ContainsAny(mv, "\u202e\u009b") {
		t.Fatalf("Metrics 视图未清洗远端恶意转义或 Bidi 字符:\n%q", mv)
	}

	// 3) Logs 视图滚动上界夹紧：25 行日志、高度 20（maxRows=11，maxScroll=14），按 G 跳底后按 1 次 k 须立刻向上滚动 1 行。
	m = pressKey(m, tea.KeyPressMsg{Code: '3', Text: "3"})
	for i := range 25 {
		m = sendMsgToModel(m, tui.LogChunkMsg{
			Target: "app-01",
			Stream: events.OutputStreamStdout,
			Text:   "line-" + string(rune('A'+i)),
		})
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'G', Text: "G"})
	bottomView := m.View().Content
	if !strings.Contains(bottomView, "line-Y") {
		t.Fatalf("按 G 跳底应展示末尾行 line-Y:\n%s", bottomView)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: 'k', Text: "k"})
	afterUp := m.View().Content
	if strings.Contains(afterUp, "line-Y") {
		t.Fatalf("按 G 后按 1 次 k 必须立刻向上滚出末尾行 line-Y（logScroll 未夹紧）:\n%s", afterUp)
	}
}
