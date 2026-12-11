package tui_test

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/internal/entry/tui"
)

func TestModel_PasteMsgRoutingAndHardwareCursorEndToEnd(t *testing.T) {
	cat := mustLoadCatalog(t)
	m := tui.NewModel(tui.ModelOptions{
		InitialView:   tui.ViewHosts,
		InitialWidth:  120,
		InitialHeight: 36,
		Catalog:       cat,
		Locale:        domi18n.LocaleEn,
	})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: buildSampleInventoryItems(t)})

	m = assertModelFilterPasteAndCursor(t, m)
	m = assertModelNodeFormPasteAndCursor(t, m)
	m = assertModelBatchTagAndConfirmPaste(t, m)
	m = assertModelLogSourcePasteAndCursor(t, m)
	assertModelVaultPasteAndCursor(t, m)
}

func assertModelFilterPasteAndCursor(t *testing.T, m tui.Model) tui.Model {
	t.Helper()
	if m.View().Cursor != nil {
		t.Fatalf("初始无输入焦点期望 Cursor=nil，实际=%+v", m.View().Cursor)
	}
	m = sendMsgToModel(m, tea.PasteMsg{Content: "ignored"})
	if m.FilterQuery() != "" {
		t.Fatalf("未进入筛选态不得接收粘贴: got=%q", m.FilterQuery())
	}

	m = pressKey(m, tea.KeyPressMsg{Code: '/', Text: "/"})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "db\r\n\x1b[31m-01\x1b[0m"})
	if m.FilterQuery() != "db-01" {
		t.Fatalf("筛选栏粘贴清洗异常: got=%q", m.FilterQuery())
	}
	assertModelCursor(t, "FilterBar", m.View().Cursor, 25, 1)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.View().Cursor != nil {
		t.Fatalf("退出筛选后期望 Cursor=nil，实际=%+v", m.View().Cursor)
	}
	return m
}

func assertModelNodeFormPasteAndCursor(t *testing.T, m tui.Model) tui.Model {
	t.Helper()
	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "api-01\n"})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyLeft})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyLeft})
	m = pressKey(m, tea.KeyPressMsg{Code: 'x', Text: "x"})
	vEn := m.View()
	if !strings.Contains(vEn.Content, "api-x01") {
		t.Fatalf("NodeForm 粘贴中插未生效:\n%s", vEn.Content)
	}
	assertModelCursor(t, "NodeForm EN", vEn.Cursor, 37, 3)

	for range 3 {
		m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab})
	}
	m = sendMsgToModel(m, tea.PasteMsg{Content: "invalid"})
	if m.View().Cursor != nil {
		t.Fatalf("NodeForm 枚举字段期望 Cursor=nil，实际=%+v", m.View().Cursor)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "api-x"})
	assertModelCursor(t, "NodeForm ZH", m.View().Cursor, 37, 3)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	return m
}

func assertModelBatchTagAndConfirmPaste(t *testing.T, m tui.Model) tui.Model {
	t.Helper()
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	m = pressKey(m, tea.KeyPressMsg{Code: 'g', Text: "g"})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "canary\n"})
	assertModelCursor(t, "BatchTag Add", m.View().Cursor, 28, 3)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "legacy"})
	assertModelCursor(t, "BatchTag Remove", m.View().Cursor, 31, 4)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "y"})
	if !m.ConfirmModalActive() || m.View().Cursor != nil {
		t.Fatalf("ConfirmModal 不得被粘贴触发且 Cursor 应为 nil: active=%v cur=%+v", m.ConfirmModalActive(), m.View().Cursor)
	}
	return pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
}

func assertModelLogSourcePasteAndCursor(t *testing.T, m tui.Model) tui.Model {
	t.Helper()
	m = pressKey(m, tea.KeyPressMsg{Code: '3', Text: "3"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'l', Text: "l"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "/var/log/app.log\r\n"})
	vLog := m.View()
	if !strings.Contains(vLog.Content, "/var/log/app.log") {
		t.Fatalf("LogSourceModal 粘贴路径未生效:\n%s", vLog.Content)
	}
	assertModelCursor(t, "LogSource path", vLog.Cursor, 38, 4)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab})
	if m.View().Cursor != nil {
		t.Fatalf("Docker 选项卡期望 Cursor=nil，实际=%+v", m.View().Cursor)
	}
	return pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
}

func assertModelVaultPasteAndCursor(t *testing.T, m tui.Model) {
	t.Helper()
	m = pressKey(m, tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "\x1b[31mTopSecret\r\n123\x1b[0m"})
	vVault := m.View()
	if strings.Contains(vVault.Content, "TopSecret") || !strings.Contains(vVault.Content, "************") {
		t.Fatalf("Vault 弹窗不得泄露粘贴明文且应显示 12 个星号:\n%s", vVault.Content)
	}
	if m.VaultModalByteLen() != 12 {
		t.Fatalf("Vault 粘贴后字节数期望 12，实际=%d", m.VaultModalByteLen())
	}
	assertModelCursor(t, "Vault pass", vVault.Cursor, 26, 4)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	if m.VaultModalActive() || m.VaultModalByteLen() != 0 || m.View().Cursor != nil {
		t.Fatalf("Esc 关闭 Vault 弹窗后必须清零并隐藏光标: active=%v bytes=%d cur=%+v",
			m.VaultModalActive(), m.VaultModalByteLen(), m.View().Cursor)
	}
}

func assertModelCursor(t *testing.T, label string, cur *tea.Cursor, wantX, wantY int) {
	t.Helper()
	if cur == nil || cur.X != wantX || cur.Y != wantY {
		t.Fatalf("%s 光标坐标失配: got=%+v want=(%d, %d)", label, cur, wantX, wantY)
	}
}
