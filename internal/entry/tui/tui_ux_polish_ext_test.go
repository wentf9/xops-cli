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
