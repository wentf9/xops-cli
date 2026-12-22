package tuiview_test

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuitheme"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiview"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func mustLoc(t *testing.T, locale domi18n.Locale) *i18n.Localizer {
	t.Helper()
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	return cat.For(locale)
}

func baseSnap(w, h int, alt bool) tuiview.Snapshot {
	return tuiview.Snapshot{
		Width:              w,
		Height:             h,
		AltScreen:          alt,
		Section:            tuiview.SectionHosts,
		ActiveViewLabelKey: i18n.KeyTUIViewHosts,
		Tabs: []tuiview.TabSpec{
			{Index: 1, Active: true, LabelKey: i18n.KeyTUIViewHosts},
		},
		Theme:     tuitheme.NewDefaultTheme(),
		StatusMsg: i18n.NewMessage(i18n.KeyTUIStatusReady),
	}
}

func strippedLines(content string) []string {
	raw := strings.Split(content, "\n")
	out := make([]string, len(raw))
	for i, line := range raw {
		out[i] = termkit.SanitizeDisplay(line)
	}
	return out
}

func TestRenderWorkbench_HardwareCursorAllFiveStatesAndNilCases(t *testing.T) {
	enLoc := mustLoc(t, domi18n.LocaleEn)
	zhLoc := mustLoc(t, domi18n.LocaleZh)

	snap := baseSnap(120, 36, true)
	if v := tuiview.RenderWorkbench(enLoc, snap); v.Cursor != nil {
		t.Fatalf("无焦点态期望 Cursor=nil，实际=%+v", v.Cursor)
	}

	assertVaultModalCursor(t, enLoc, zhLoc)

	assertNodeFormCursors(t, enLoc, zhLoc)

	assertBatchTagModalCursor(t, enLoc, zhLoc)

	assertLogSourceModalCursor(t, enLoc, zhLoc)

	assertFilterBarCursor(t, enLoc, zhLoc)

	var cm tuiform.ConfirmModal
	cm.Open("web-01")
	fb := tuiform.NewFilterBar()
	fb.Activate()
	sConf := baseSnap(120, 36, true)
	sConf.FilterActive = true
	sConf.FilterBar = &fb
	sConf.ConfirmModal = &cm
	if v := tuiview.RenderWorkbench(enLoc, sConf); v.Cursor != nil {
		t.Fatalf("ConfirmModal 激活时即使 FilterActive 也必须返回 nil 光标，实际=%+v", v.Cursor)
	}
}

func assertVaultModalCursor(t *testing.T, enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	var vm tuiform.MaskedInputModal
	vm.Open("default")
	vm.HandlePaste("secret")
	vm.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})

	snap := baseSnap(120, 36, true)
	snap.VaultModal = &vm

	vEn := tuiview.RenderWorkbench(enLoc, snap)
	assertCursorXY(t, "Vault EN", vEn.Cursor, 19, 4)

	vZh := tuiview.RenderWorkbench(zhLoc, snap)
	assertCursorXY(t, "Vault ZH", vZh.Cursor, 13, 4)

	vm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	if v := tuiview.RenderWorkbench(enLoc, snap); v.Cursor != nil {
		t.Fatalf("Vault KeyFile 模式期望 Cursor=nil，实际=%+v", v.Cursor)
	}
}

func assertNodeFormCursors(t *testing.T, enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	var nf tuiform.NodeForm
	nf.OpenCreate()
	snap := baseSnap(120, 36, true)
	snap.NodeForm = &nf

	for i := range tuiform.NodeFormFieldCount {
		field := tuiform.NodeFormField(i)
		for nf.Focus() != field {
			nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
		}
		if field.IsEnumField() || nf.FieldReadOnly(field) {
			if v := tuiview.RenderWorkbench(enLoc, snap); v.Cursor != nil {
				t.Fatalf("NodeForm 枚举/只读字段 %d 期望 Cursor=nil，实际=%+v", field, v.Cursor)
			}
			continue
		}
		nf.HandlePaste("中文a")
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
		vEn := tuiview.RenderWorkbench(enLoc, snap)
		vZh := tuiview.RenderWorkbench(zhLoc, snap)
		wantX, wantY := 32+4, 3+i
		assertCursorXY(t, "NodeForm EN", vEn.Cursor, wantX, wantY)
		assertCursorXY(t, "NodeForm ZH", vZh.Cursor, wantX, wantY)
	}
}

func assertBatchTagModalCursor(t *testing.T, enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	var bm tuiform.BatchTagModal
	bm.Open([]string{"web-01"})
	bm.HandlePaste("prod")
	snap := baseSnap(120, 36, true)
	snap.BatchTagModal = &bm

	assertCursorXY(t, "BatchTag Add EN", tuiview.RenderWorkbench(enLoc, snap).Cursor, 26, 3)
	assertCursorXY(t, "BatchTag Add ZH", tuiview.RenderWorkbench(zhLoc, snap).Cursor, 30, 3)

	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	bm.HandlePaste("old")
	assertCursorXY(t, "BatchTag Rem EN", tuiview.RenderWorkbench(enLoc, snap).Cursor, 28, 4)
	assertCursorXY(t, "BatchTag Rem ZH", tuiview.RenderWorkbench(zhLoc, snap).Cursor, 29, 4)
}

func assertLogSourceModalCursor(t *testing.T, enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	var lm tuiform.LogSourceModal
	lm.Open("web-01", "/var/log/a", tuiform.LogSourceManualPath)
	snap := baseSnap(120, 36, true)
	snap.LogSourceModal = &lm

	assertCursorXY(t, "LogSource EN", tuiview.RenderWorkbench(enLoc, snap).Cursor, 32, 4)
	assertCursorXY(t, "LogSource ZH", tuiview.RenderWorkbench(zhLoc, snap).Cursor, 28, 4)

	lm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	if v := tuiview.RenderWorkbench(enLoc, snap); v.Cursor != nil {
		t.Fatalf("Docker 容器选项卡期望 Cursor=nil，实际=%+v", v.Cursor)
	}
}

func assertFilterBarCursor(t *testing.T, enLoc, zhLoc *i18n.Localizer) {
	t.Helper()
	fb := tuiform.NewFilterBar()
	fb.Activate()
	fb.HandlePaste("主机1")
	snap := baseSnap(120, 36, true)
	snap.FilterActive = true
	snap.FilterQuery = fb.Query()
	snap.FilterBar = &fb
	snap.GateHalted = true
	snap.HasUnknownOut = true

	assertCursorXY(t, "Filter EN", tuiview.RenderWorkbench(enLoc, snap).Cursor, 25, 3)
	assertCursorXY(t, "Filter ZH", tuiview.RenderWorkbench(zhLoc, snap).Cursor, 23, 3)

	fb.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	snap.FilterActive = false
	if v := tuiview.RenderWorkbench(enLoc, snap); v.Cursor != nil {
		t.Fatalf("非编辑态筛选栏期望 Cursor=nil，实际=%+v", v.Cursor)
	}
}

func TestRenderNodeFormModal_BilingualColonAlignment(t *testing.T) {
	var nf tuiform.NodeForm
	nf.OpenEdit(tuiform.HostItem{
		NodeID:           "web-01",
		HostID:           "h-1",
		DirectIdentityID: algebraic.Some("id-1"),
		Endpoint:         "10.0.0.1:22",
		User:             "ops",
		AuthMode:         tuiform.AuthModeAgent,
		SyncSourceLabel:  "openssh:~/.ssh/config",
		IsManagedNode:    true,
	})
	snap := baseSnap(120, 36, true)
	snap.NodeForm = &nf

	for _, locale := range []domi18n.Locale{domi18n.LocaleEn, domi18n.LocaleZh} {
		view := tuiview.RenderWorkbench(mustLoc(t, locale), snap)
		lines := strippedLines(view.Content)
		for row := 3; row <= 14; row++ {
			if row >= len(lines) {
				t.Fatalf("locale=%s 渲染行数不足: len=%d", locale, len(lines))
			}
			before, _, ok := strings.Cut(lines[row], ": ")
			if !ok {
				t.Fatalf("locale=%s 行 %d 缺少 ': ' 分隔符: %q", locale, row, lines[row])
			}
			if gotCols := termkit.StringWidth(before); gotCols != 30 {
				t.Fatalf("locale=%s 行 %d 冒号列错位: got=%d want=30 line=%q", locale, row, gotCols, lines[row])
			}
		}
	}
}

func TestRenderWorkbench_NonAltScreenTopClippingAndWidthClamp(t *testing.T) {
	enLoc := mustLoc(t, domi18n.LocaleEn)
	var nf tuiform.NodeForm
	nf.OpenCreate()
	for nf.Focus() != tuiform.NodeFieldDescription {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	nf.HandlePaste("hello")

	fullSnap := baseSnap(120, 36, false)
	fullSnap.NodeForm = &nf
	fullView := tuiview.RenderWorkbench(enLoc, fullSnap)
	totalLines := strings.Count(fullView.Content, "\n") + 1
	assertCursorXY(t, "NonAlt full", fullView.Cursor, 32+5, 13)

	clipSnap := baseSnap(120, totalLines-4, false)
	clipSnap.NodeForm = &nf
	clipView := tuiview.RenderWorkbench(enLoc, clipSnap)
	assertCursorXY(t, "NonAlt clipped", clipView.Cursor, 32+5, 13-4)

	for nf.Focus() != tuiform.NodeFieldID {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	if v := tuiview.RenderWorkbench(enLoc, clipSnap); v.Cursor != nil {
		t.Fatalf("顶行裁切后不可见输入行必须返回 Cursor=nil，实际=%+v", v.Cursor)
	}

	narrowSnap := baseSnap(20, 36, true)
	narrowSnap.NodeForm = &nf
	assertCursorXY(t, "Narrow clamped", tuiview.RenderWorkbench(enLoc, narrowSnap).Cursor, 19, 3)
}

func assertCursorXY(t *testing.T, label string, cur *tea.Cursor, wantX, wantY int) {
	t.Helper()
	if cur == nil {
		t.Fatalf("%s: 期望非 nil 光标 (%d, %d)，实际为 nil", label, wantX, wantY)
	}
	if cur.X != wantX || cur.Y != wantY {
		t.Fatalf("%s: 光标坐标失配: got=(%d, %d) want=(%d, %d)", label, cur.X, cur.Y, wantX, wantY)
	}
}
