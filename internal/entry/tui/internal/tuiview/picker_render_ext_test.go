package tuiview_test

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
)

func assertMaxCols(t *testing.T, label, content string, maxCols int) {
	t.Helper()
	for i, raw := range strings.Split(content, "\n") {
		plain := termkit.SanitizeDisplay(raw)
		if w := termkit.StringWidth(plain); w > maxCols {
			t.Fatalf("%s 第 %d 行超过 %d 列（%d）: %q", label, i, maxCols, w, plain)
		}
	}
}

func TestRenderPickers_BilingualLayout100ColsCursorAndSanitization(t *testing.T) {
	enLoc := mustLoc(t, domi18n.LocaleEn)
	zhLoc := mustLoc(t, domi18n.LocaleZh)

	opts := tuiform.InventoryOptions{
		Profiles: []tuiform.ProfileItem{
			{
				ID: "corp-base", User: "corpops", ProxyLabel: "jump=gw-01",
				PrivilegeLabel: "sudo-nopass", Tags: []string{"corp"},
				Description: "evil-\x1b]0;hijack\x07\u202e" + strings.Repeat("long-desc-", 12),
			},
			{ID: "prod-bastion", User: "ops", Tags: []string{"prod"}},
		},
		Tags:       []string{"canary", "group-backend", "legacy", "prod"},
		NodeTags:   []string{"canary", "legacy", "prod"},
		Groups:     []string{"backend", "frontend"},
		Users:      []string{"deploy", "ops"},
		SecretRefs: []string{"off/prod_pw"},
		KeyPaths:   []string{"~/.ssh/id_ed25519"},
	}

	// 1. NodeForm preview + picker cursor + sanitization + 100-col layout.
	var nf tuiform.NodeForm
	nf.OpenCreateWithOptions(opts)
	for nf.Focus() != tuiform.NodeFieldProfiles {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	snap := baseSnap(100, 30, true)
	snap.NodeForm = &nf

	for _, loc := range []*struct {
		name string
		l    domi18n.Locale
	}{{"EN", domi18n.LocaleEn}, {"ZH", domi18n.LocaleZh}} {
		l := mustLoc(t, loc.l)
		previewView := tuiview.RenderWorkbench(l, snap)
		assertMaxCols(t, "NodeForm preview "+loc.name, previewView.Content, 100)
		if !strings.Contains(previewView.Content, "corp-base") {
			t.Fatalf("NodeForm %s 预览条缺少 corp-base:\n%s", loc.name, previewView.Content)
		}
	}

	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	nf.HandlePaste("corp")
	vEn := tuiview.RenderWorkbench(enLoc, snap)
	vZh := tuiview.RenderWorkbench(zhLoc, snap)
	assertMaxCols(t, "NodeForm picker EN", vEn.Content, 100)
	assertMaxCols(t, "NodeForm picker ZH", vZh.Content, 100)
	// Row 0 header, Row 1 top border, Row 2 picker title, Row 3 filter row.
	// "> Filter: corp" -> prefix 10 + 4 = 14 + frame.left(2) = 16.
	assertCursorXY(t, "Picker filter EN", vEn.Cursor, 16, 3)
	// "> 筛选: corp" -> prefix 8 + 4 = 12 + frame.left(2) = 14.
	assertCursorXY(t, "Picker filter ZH", vZh.Cursor, 14, 3)

	if strings.Contains(vEn.Content, "hijack") || strings.Contains(vEn.Content, "\x1b]0;") || strings.ContainsAny(vEn.Content, "\u202e\u009b") {
		t.Fatalf("选择器渲染未清洗恶意控制/Bidi 字符:\n%q", vEn.Content)
	}

	// 2. BatchTagModal inline checklist (Add + Remove) 100-col check.
	var bm tuiform.BatchTagModal
	bm.OpenWithOptions(
		[]string{"n1", "n2"},
		tuiform.BuildBatchTagAddChoices(opts.Tags, []tuiform.HostItem{{NodeID: "n1", Tags: []string{"prod"}}, {NodeID: "n2", Tags: []string{"prod", "legacy"}}}),
		tuiform.BuildBatchTagRemoveChoices([]tuiform.HostItem{{NodeID: "n1", Tags: []string{"prod"}}, {NodeID: "n2", Tags: []string{"prod", "legacy"}}}),
	)
	snapBT := baseSnap(100, 30, true)
	snapBT.BatchTagModal = &bm
	for _, tc := range []struct {
		name string
		loc  domi18n.Locale
		want string
	}{{"EN", domi18n.LocaleEn, "(2/2)"}, {"ZH", domi18n.LocaleZh, "已有标签"}} {
		v := tuiview.RenderWorkbench(mustLoc(t, tc.loc), snapBT)
		assertMaxCols(t, "BatchTag "+tc.name, v.Content, 100)
		if !strings.Contains(v.Content, tc.want) {
			t.Fatalf("BatchTag %s 缺少 %q:\n%s", tc.name, tc.want, v.Content)
		}
	}

	// 3. ProfileBatchModal inline checklist (Attach + Detach) 100-col check & single cursor indicator.
	var pm tuiform.ProfileBatchModal
	targets := []tuiform.HostItem{{NodeID: "n1", Profiles: []string{"corp-base"}}}
	pm.OpenWithOptions(
		[]string{"n1"},
		tuiform.BuildBatchProfileChoices(opts.Profiles, targets, false),
		tuiform.BuildBatchProfileChoices(opts.Profiles, targets, true),
	)
	snapPB := baseSnap(100, 30, true)
	snapPB.ProfileBatchModal = &pm
	vPBEn := tuiview.RenderWorkbench(enLoc, snapPB)
	vPBZh := tuiview.RenderWorkbench(zhLoc, snapPB)
	assertMaxCols(t, "ProfileBatch EN", vPBEn.Content, 100)
	assertMaxCols(t, "ProfileBatch ZH", vPBZh.Content, 100)
	if !strings.Contains(vPBEn.Content, "(attached)") || !strings.Contains(vPBZh.Content, "(已挂载)") {
		t.Fatalf("ProfileBatch 单节点已挂载标记缺失:\nEN:\n%s\nZH:\n%s", vPBEn.Content, vPBZh.Content)
	}
	// Move focus away from Profiles -> option rows must NOT render an active "> " cursor.
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	unfocusedLines := strippedLines(tuiview.RenderWorkbench(enLoc, snapPB).Content)
	for _, line := range unfocusedLines {
		if (strings.Contains(line, "prod-bastion") || strings.Contains(line, "corp-base")) &&
			(strings.Contains(line, "> [ ]") || strings.Contains(line, "> [x]")) {
			t.Fatalf("焦点移出 Profiles 后选项行不得保留活动光标 '> ': %q", line)
		}
	}
}
