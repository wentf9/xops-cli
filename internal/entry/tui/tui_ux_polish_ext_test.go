package tui_test

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func TestModel_HelpToggleAndEscRestorePrevView(t *testing.T) {
	cat := mustLoadCatalog(t)
	m := tui.NewModel(tui.ModelOptions{
		InitialView: tui.ViewHosts, InitialWidth: 100, InitialHeight: 30, Catalog: cat, Locale: domi18n.LocaleEn,
	})

	m = pressKey(m, tea.KeyPressMsg{Code: '?', Text: "?"})
	if m.ActiveView() != tui.ViewHelp {
		t.Fatalf("first ? should open ViewHelp, got %v", m.ActiveView())
	}
	m = pressKey(m, tea.KeyPressMsg{Code: '?', Text: "?"})
	if m.ActiveView() != tui.ViewHosts {
		t.Fatalf("second ? should toggle back to ViewHosts, got %v", m.ActiveView())
	}

	m = pressKey(m, tea.KeyPressMsg{Code: '2', Text: "2"})
	if m.ActiveView() != tui.ViewMetrics {
		t.Fatalf("expected ViewMetrics, got %v", m.ActiveView())
	}
	m = pressKey(m, tea.KeyPressMsg{Code: '?', Text: "?"})
	if m.ActiveView() != tui.ViewHelp {
		t.Fatalf("expected ViewHelp, got %v", m.ActiveView())
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.ActiveView() != tui.ViewMetrics {
		t.Fatalf("Esc in Help should return to prevView ViewMetrics, got %v", m.ActiveView())
	}
}

func TestModel_100ColumnLayoutShortRevAndZeroDevJargon(t *testing.T) {
	cat := mustLoadCatalog(t)
	longRev := "v2-13-9ceb2b6dd0026dc8905badc8c2e56f91"
	hosts := []tui.HostItem{
		{
			NodeID: "ubuntu", TargetSpec: "ubuntu", HostID: "host-ubuntu",
			Endpoint: "192.168.100.25:22", User: "wuyue", Origin: "managed",
			SyncSourceLabel: "openssh:/home/wuyue/.ssh/config#ubuntu-prod",
			EffectiveTags:   []string{"linux", "prod"},
		},
		{
			NodeID: "bsd", TargetSpec: "bsd", HostID: "host-bsd",
			Endpoint: "192.168.100.26:22", User: "wuyue", Origin: "managed",
			SyncSourceLabel: "openssh:/home/wuyue/.ssh/config#freebsd-edge",
			EffectiveTags:   []string{"bsd"},
		},
	}

	for _, loc := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		assert100ColLayoutAndCleanChrome(t, cat, loc, longRev, hosts)
	}
}

func assert100ColLayoutAndCleanChrome(t *testing.T, cat *i18n.Catalog, loc domi18n.Locale, longRev string, hosts []tui.HostItem) {
	t.Helper()
	m := tui.NewModel(tui.ModelOptions{
		InitialView: tui.ViewHosts, InitialWidth: 100, InitialHeight: 30, Catalog: cat, Locale: loc,
	})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: longRev, Hosts: hosts})
	hostsContent := m.View().Content

	if strings.Contains(hostsContent, longRev) {
		t.Fatalf("%s Hosts view leaked full 40-char revision hash:\n%s", loc, hostsContent)
	}
	if strings.Count(hostsContent, "v2-13-9ceb2b6") != 1 {
		t.Fatalf("%s Hosts view should show single short rev badge v2-13-9ceb2b6:\n%s", loc, hostsContent)
	}
	assertMaxLineWidth(t, string(loc)+" Hosts", hostsContent, 100)

	m = pressKey(m, tea.KeyPressMsg{Code: '?', Text: "?"})
	helpContent := m.View().Content
	assertMaxLineWidth(t, string(loc)+" Help", helpContent, 100)

	for _, jargon := range []string{"(if wired)", "masked []byte", "纯字节掩码", "atomic CAS", "原子 CAS", "from Engine", "从引擎", "Bubble Tea v2"} {
		if strings.Contains(helpContent, jargon) || strings.Contains(hostsContent, jargon) {
			t.Fatalf("%s TUI leaked dev jargon %q", loc, jargon)
		}
	}
}

func assertMaxLineWidth(t *testing.T, label, content string, maxCols int) {
	t.Helper()
	for i, rawLine := range strings.Split(content, "\n") {
		plain := termkit.SanitizeDisplay(rawLine)
		if w := termkit.StringWidth(plain); w > maxCols {
			t.Fatalf("%s line %d exceeded %d cols (%d): %q", label, i, maxCols, w, plain)
		}
	}
}

func TestModel_100ColumnAliasesDisplayBilingualFilterAndTargetHints(t *testing.T) {
	cat := mustLoadCatalog(t)
	hosts := []tui.HostItem{
		{
			NodeID: "root-10.0.0.1-10039", TargetSpec: "root-10.0.0.1-10039", HostID: "h-39",
			Endpoint: "10.0.0.1:10039", User: "root", Origin: "managed",
			Aliases: []string{"vm39", "prod-api-primary", "hk-edge"}, EffectiveTags: []string{"prod"},
			IsManagedNode: true,
		},
		{
			NodeID: "bastion", TargetSpec: "bastion", HostID: "h-bast",
			Endpoint: "10.0.0.2:22", User: "deploy", Origin: "managed",
			EffectiveTags: []string{"infra"}, IsManagedNode: true,
		},
	}

	m := tui.NewModel(tui.ModelOptions{
		InitialView: tui.ViewHosts, InitialWidth: 100, InitialHeight: 30, Catalog: cat, Locale: domi18n.LocaleEn,
	})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-8", Hosts: hosts})

	enView := m.View().Content
	assertContainsAll(t, "EN 100-col hosts with alias", enView, "alias=vm39,+2", "10.0.0.1:10039", "10.0.0.2:22")
	assertMaxLineWidth(t, "EN 100-col hosts with alias", enView, 100)

	// Live toggle to ZH switches alias= -> 别名= cleanly within 100 cols.
	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	zhView := m.View().Content
	assertContainsAll(t, "ZH 100-col hosts with alias", zhView, "别名=vm39,+2", "10.0.0.1:10039")
	assertMaxLineWidth(t, "ZH 100-col hosts with alias", zhView, 100)

	// Filtering by a compacted alias surfaces it first in the row.
	for _, r := range "/hk-edge" {
		m = pressKey(m, tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEnter})
	filteredView := m.View().Content
	assertContainsAll(t, "ZH filtered alias promotion", filteredView, "别名=hk-edge,vm39,+1")
	assertMaxLineWidth(t, "ZH filtered 100-col hosts", filteredView, 100)

	// Single-node delete confirm shows canonical target alongside alias hint.
	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	delView := m.View().Content
	assertContainsAll(t, "ZH delete confirm alias hint", delView, "root-10.0.0.1-10039 (vm39,prod-api-primary,+1)")
	assertMaxLineWidth(t, "ZH delete confirm 100-col", delView, 100)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	// Metrics & Logs views show target alias hint and respect 100-col limit (including EN streaming + paused).
	m = pressKey(m, tea.KeyPressMsg{Code: 'm', Text: "m"})
	zhMetrics := m.View().Content
	assertContainsAll(t, "ZH metrics target alias hint", zhMetrics, "目标=root-10.0.0.1-10039 (vm39,prod-api-primary,+1)")
	assertMaxLineWidth(t, "ZH metrics 100-col", zhMetrics, 100)

	m = sendMsgToModel(m, tui.StreamStateMsg{Kind: tui.StreamKindMetrics, Target: "root-10.0.0.1-10039", Active: true, Seq: 1})
	m = pressKey(m, tea.KeyPressMsg{Code: 'p', Text: "p"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	enPausedMetrics := m.View().Content
	assertContainsAll(t, "EN paused metrics alias budget", enPausedMetrics, "target=root-10.0.0.1-10039 (vm39,+2)", "[PAUSED]")
	assertMaxLineWidth(t, "EN paused metrics 100-col", enPausedMetrics, 100)

	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'l', Text: "l"})
	zhLogs := m.View().Content
	assertContainsAll(t, "ZH logs target alias hint", zhLogs, "目标=root-10.0.0.1-10039 (vm39,prod-api-primary,+1)")
	assertMaxLineWidth(t, "ZH logs 100-col", zhLogs, 100)
}
