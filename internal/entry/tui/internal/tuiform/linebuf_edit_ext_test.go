package tuiform_test

import (
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

func TestNodeForm_LeftRightTextCursorVsEnumCycle(t *testing.T) {
	var nf tuiform.NodeForm
	nf.OpenCreate()

	assertNodeFormNineTextFields(t, &nf)
	assertNodeFormCJKEditAndShortcuts(t, &nf)
	assertNodeFormEnumFieldsCycle(t, &nf)
}

func assertNodeFormNineTextFields(t *testing.T, nf *tuiform.NodeForm) {
	t.Helper()
	textFields := []tuiform.NodeFormField{
		tuiform.NodeFieldID,
		tuiform.NodeFieldEndpoint,
		tuiform.NodeFieldUser,
		tuiform.NodeFieldAliases,
		tuiform.NodeFieldTags,
		tuiform.NodeFieldGroup,
		tuiform.NodeFieldProfiles,
		tuiform.NodeFieldDescription,
	}
	for _, field := range textFields {
		focusNodeField(nf, field)
		if !nf.FocusedIsText() {
			t.Fatalf("字段 %d 应识别为文本字段", field)
		}
		typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "ab")
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
		nf.HandleKey(tea.KeyPressMsg{Code: 'X', Text: "X"})
		if got := nf.Value(field); got != "aXb" || nf.CursorCol() != 2 {
			t.Fatalf("字段 %d 中间插入失败: got=%q col=%d", field, got, nf.CursorCol())
		}
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyDelete})
		if got := nf.Value(field); got != "aX" {
			t.Fatalf("字段 %d Delete 失败: got=%q want=aX", field, got)
		}
	}
	focusNodeField(nf, tuiform.NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	focusNodeField(nf, tuiform.NodeFieldCredential)
	if !nf.FocusedIsText() {
		t.Fatal("private_key 模式下 Credential 应识别为文本字段")
	}
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "ab")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	nf.HandleKey(tea.KeyPressMsg{Code: 'X', Text: "X"})
	if got := nf.Value(tuiform.NodeFieldCredential); got != "aXb" || nf.CursorCol() != 2 {
		t.Fatalf("Credential 中间插入失败: got=%q col=%d", got, nf.CursorCol())
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyDelete})
	if got := nf.Value(tuiform.NodeFieldCredential); got != "aX" {
		t.Fatalf("Credential Delete 失败: got=%q want=aX", got)
	}
	focusNodeField(nf, tuiform.NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
}

func assertNodeFormCJKEditAndShortcuts(t *testing.T, nf *tuiform.NodeForm) {
	t.Helper()
	focusNodeField(nf, tuiform.NodeFieldDescription)
	nf.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	if nf.Value(tuiform.NodeFieldDescription) != "" {
		t.Fatalf("Ctrl+U 未清空描述字段: %q", nf.Value(tuiform.NodeFieldDescription))
	}
	if !nf.HandlePaste("\x1b[31m生产\n集群\x1b[0m") {
		t.Fatal("描述字段 HandlePaste 应返回 true")
	}
	if got := nf.Value(tuiform.NodeFieldDescription); got != "生产集群" || nf.CursorCol() != 8 {
		t.Fatalf("CJK 粘贴结果异常: val=%q col=%d", got, nf.CursorCol())
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	nf.HandleKey(tea.KeyPressMsg{Code: '新', Text: "新"})
	if got := nf.Value(tuiform.NodeFieldDescription); got != "生产新集群" || nf.CursorCol() != 6 {
		t.Fatalf("中文中间插入异常: val=%q col=%d", got, nf.CursorCol())
	}
	nf.HandleKey(tea.KeyPressMsg{Code: 'k', Mod: tea.ModCtrl})
	nf.HandleKey(tea.KeyPressMsg{Code: 'a', Mod: tea.ModCtrl})
	if nf.CursorCol() != 0 {
		t.Fatalf("Ctrl+A 后 CursorCol 期望 0，实际=%d", nf.CursorCol())
	}
	nf.HandleKey(tea.KeyPressMsg{Code: 'e', Mod: tea.ModCtrl})
	nf.HandleKey(tea.KeyPressMsg{Code: ' ', Text: " "})
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "tail")
	nf.HandleKey(tea.KeyPressMsg{Code: 'w', Mod: tea.ModCtrl})
	if got := nf.Value(tuiform.NodeFieldDescription); got != "生产新 " {
		t.Fatalf("Ctrl+K/Ctrl+W 组合后期望 '生产新 '，实际=%q", got)
	}
}

func assertNodeFormEnumFieldsCycle(t *testing.T, nf *tuiform.NodeForm) {
	t.Helper()
	focusNodeField(nf, tuiform.NodeFieldAuthMode)
	if nf.FocusedIsText() || nf.HandlePaste("private_key") {
		t.Fatal("AuthMode 枚举字段不应识别为文本且须忽略粘贴")
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	if nf.Value(tuiform.NodeFieldAuthMode) != tuiform.AuthModePrivateKey {
		t.Fatalf("AuthMode Right 期望 private_key，实际=%q", nf.Value(tuiform.NodeFieldAuthMode))
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	if nf.Value(tuiform.NodeFieldAuthMode) != tuiform.AuthModeAgent {
		t.Fatalf("AuthMode Left 期望回到 agent，实际=%q", nf.Value(tuiform.NodeFieldAuthMode))
	}

	focusNodeField(nf, tuiform.NodeFieldPrivilege)
	if nf.FocusedIsText() || nf.HandlePaste("sudo") {
		t.Fatal("Privilege 枚举字段不应识别为文本且须忽略粘贴")
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	if nf.Value(tuiform.NodeFieldPrivilege) != "sudo" {
		t.Fatalf("Privilege Right 期望 sudo，实际=%q", nf.Value(tuiform.NodeFieldPrivilege))
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	if nf.Value(tuiform.NodeFieldPrivilege) != "none" {
		t.Fatalf("Privilege Left 期望回到 none，实际=%q", nf.Value(tuiform.NodeFieldPrivilege))
	}
}

func focusNodeField(nf *tuiform.NodeForm, target tuiform.NodeFormField) {
	for range tuiform.NodeFormFieldCount {
		if nf.Focus() == target {
			return
		}
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
}

func TestFilterBar_BatchTag_LogSource_LineBufAndViewport(t *testing.T) {
	assertFilterBarEditing(t)
	assertBatchTagModalEditing(t)
	assertLogSourceModalEditing(t)
}

func assertFilterBarEditing(t *testing.T) {
	t.Helper()
	fb := tuiform.NewFilterBar()
	if fb.HandlePaste("ignored") {
		t.Fatal("未激活筛选栏不得接收粘贴")
	}
	fb.Activate()
	if !fb.HandlePaste("prod-\x1b[31m主机\r\n01\x1b[0m") {
		t.Fatal("激活筛选栏粘贴失败")
	}
	if fb.Query() != "prod-主机01" || fb.CursorCol() != 11 {
		t.Fatalf("FilterBar 粘贴结果异常: q=%q col=%d", fb.Query(), fb.CursorCol())
	}
	fb.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	fb.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	fb.HandleKey(tea.KeyPressMsg{Code: '-', Text: "-"})
	if fb.Query() != "prod-主机-01" || fb.CursorCol() != 10 {
		t.Fatalf("FilterBar 中间插入异常: q=%q col=%d", fb.Query(), fb.CursorCol())
	}
	if vis, col := fb.Viewport(8); col >= 8 || len(vis) == 0 {
		t.Fatalf("FilterBar Viewport(8) 异常: vis=%q col=%d", vis, col)
	}
	if out := fb.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter}); out != tuiform.FilterKeyApplied || fb.Active() {
		t.Fatalf("Enter 应应用筛选并退出编辑态: out=%v active=%v", out, fb.Active())
	}
	fb.Activate()
	if out := fb.HandleKey(tea.KeyPressMsg{Code: tea.KeyEscape}); out != tuiform.FilterKeyCanceled || fb.Query() != "" {
		t.Fatalf("Esc 应清空筛选: out=%v q=%q", out, fb.Query())
	}
}

func assertBatchTagModalEditing(t *testing.T) {
	t.Helper()
	var bm tuiform.BatchTagModal
	bm.Open([]string{"web-01"})
	bm.HandlePaste("alpha\nbeta")
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeyHome})
	bm.HandleKey(tea.KeyPressMsg{Code: 'x', Text: "x"})
	if bm.AddText() != "xalphabeta" || bm.CursorCol() != 1 {
		t.Fatalf("BatchTagModal Add 中插异常: add=%q col=%d", bm.AddText(), bm.CursorCol())
	}
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	bm.HandlePaste("old1,old2")
	bm.HandleKey(tea.KeyPressMsg{Code: 'w', Mod: tea.ModCtrl})
	if bm.RemoveText() != "old1," {
		t.Fatalf("BatchTagModal Remove Ctrl+W 异常: rem=%q", bm.RemoveText())
	}
}

func assertLogSourceModalEditing(t *testing.T) {
	t.Helper()
	var lm tuiform.LogSourceModal
	lm.Open("web-01", "/var/log/app.log", tuiform.LogSourceManualPath)
	lm.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	lm.HandlePaste("/srv/\x1b[32mnginx.log\x1b[0m\n")
	if lm.PathInput() != "/srv/nginx.log" || lm.CursorCol() != len("/srv/nginx.log") {
		t.Fatalf("LogSourceModal 路径粘贴异常: path=%q col=%d", lm.PathInput(), lm.CursorCol())
	}
	lm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	if lm.HandlePaste("/ignored") || lm.CursorCol() != 0 {
		t.Fatal("Docker 选项卡下必须忽略粘贴且 CursorCol 为 0")
	}
}
