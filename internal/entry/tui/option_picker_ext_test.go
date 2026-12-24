package tui_test

import (
	"context"
	"slices"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui"
)

func TestModel_OptionPickersInBatchTagProfileBatchAndNodeForm(t *testing.T) {
	cat := mustLoadCatalog(t)
	hosts := []tui.HostItem{
		{
			NodeID: "app-01", TargetSpec: "app-01", HostID: "h-1",
			DirectIdentityID: algebraic.Some("id-1"), Endpoint: "10.0.0.1:22",
			User: "ops", Origin: "managed", IsManagedNode: true,
			Tags: []string{"legacy", "group-backend"}, Profiles: []string{"prof-attached"},
		},
		{
			NodeID: "web-01", TargetSpec: "web-01", HostID: "h-2",
			DirectIdentityID: algebraic.Some("id-2"), Endpoint: "10.0.0.2:22",
			User: "deploy", Origin: "managed", IsManagedNode: true,
			Tags: []string{"prod", "group-frontend"}, KeyPath: "~/.ssh/id_ed25519",
		},
	}
	profiles := []tui.ProfileItem{
		{ID: "prof-attached", User: "ops", Tags: []string{"corp"}},
		{ID: "prof-unbound", User: "deploy", ProxyLabel: "jump=bastion-01", Description: "bastion route"},
	}

	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 100, InitialHeight: 30, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: hosts, Profiles: profiles})

	// 1. BatchTag on app-01: sees existing inventory tags and target's removable tags.
	m = pressKey(m, tea.KeyPressMsg{Code: 'g', Text: "g"})
	assertContainsAll(t, "EN batch tag options", m.View().Content, "Existing tags", "prod", "corp", "(present)")
	assertMaxLineWidth(t, "EN batch tag 100 cols", m.View().Content, 100)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	assertContainsAll(t, "EN batch tag checked", m.View().Content, "[x]")
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab})
	assertContainsAll(t, "EN batch tag remove options", m.View().Content, "Tags on targets", "legacy", "group-backend")
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	// 2. ProfileBatch on app-01: sees unbound profile first, then attached profile; Detach shows attached only.
	m = pressKey(m, tea.KeyPressMsg{Code: 'P', Text: "P"})
	assertContainsAll(t, "EN profile batch options", m.View().Content, "Available profiles", "prof-unbound", "prof-attached", "(attached)")
	assertMaxLineWidth(t, "EN profile batch 100 cols", m.View().Content, 100)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	detachView := m.View().Content
	assertContainsAll(t, "EN profile detach options", detachView, "Attached profiles", "prof-attached")
	assertContainsNone(t, "EN detach omits unbound", detachView, "prof-unbound")
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	// 3. Switch to ZH and open NodeForm picker for Profiles & Group.
	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})
	for range 9 { // Tab to Profiles
		m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab})
	}
	assertContainsAll(t, "ZH node form profiles preview", m.View().Content, "已有选项（按 Space 选择）", "prof-unbound")
	assertMaxLineWidth(t, "ZH node form preview 100 cols", m.View().Content, 100)

	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if !m.NodeFormPickerActive() {
		t.Fatal("按 Space 应激活 NodeForm 选项选择器")
	}
	assertContainsAll(t, "ZH profiles picker modal", m.View().Content, "选择 复用模板", "prof-unbound", "jump=bastion-01")
	assertMaxLineWidth(t, "ZH profiles picker 100 cols", m.View().Content, 100)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyDown})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEnter})
	if m.NodeFormPickerActive() || !m.NodeFormActive() {
		t.Fatalf("确认选择器后应返回节点表单: picker=%v form=%v", m.NodeFormPickerActive(), m.NodeFormActive())
	}
	assertContainsAll(t, "ZH node form filled profile", m.View().Content, "prof-unbound")
}

type profileListFakeEngine struct {
	*fakeProfileBatchEngine
	profiles []inventory.Profile
}

func (f *profileListFakeEngine) ListProfiles(_ context.Context, _ engine.InventoryQueryRequest) ([]inventory.Profile, engine.Revision, error) {
	rev, _ := engine.ParseRevision("rev-prof-1")
	return slices.Clone(f.profiles), rev, nil
}

func TestRun_PickExistingProfileAndTagsWithoutTyping_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	base := newFullP4FakeEngine(t)
	pUnboundID, _ := inventory.ParseProfileID("prof-unbound")
	tagBlue, _ := inventory.ParseTag("blue")
	pUnbound, err := inventory.NewProfile(inventory.ProfileSpec{ID: pUnboundID, Tags: []inventory.Tag{tagBlue}, Description: "new jump"})
	if err != nil {
		t.Fatalf("NewProfile: %v", err)
	}
	eng := &profileListFakeEngine{
		fakeProfileBatchEngine: &fakeProfileBatchEngine{fullP4FakeEngine: base, doneCh: make(chan string, 4)},
		profiles:               []inventory.Profile{pUnbound},
	}
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)

	runErr := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := bindFullP4(tui.Config{
				Output: out, OnViewRender: out.ObserveView, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 100, InitialHeight: 30, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				ExternalMsgs: extMsgs,
			}, eng.fullP4FakeEngine)
			cfg.Inventory = eng
			cfg.ProfileBatch = eng
			runErrCh <- tui.Run(tCtx, cfg)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-eng.listCalledCh
		if !out.waitContains(ctx, "web-02") {
			t.Error("等待首屏渲染超时")
			return nil
		}

		// Open P on app-01 and pick prof-unbound with Space + Enter (ZERO typing!).
		extMsgs <- tea.KeyPressMsg{Code: 'P', Text: "P"}
		if !out.waitContains(ctx, "prof-unbound") {
			t.Error("批量模板弹窗未列出未挂载的已有模板 prof-unbound")
			return nil
		}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
		if got := <-eng.doneCh; got != "prof-unbound" {
			t.Errorf("无输入直接勾选模板期望 prof-unbound，实际=%q", got)
		}
		<-eng.listCalledCh
		if !out.waitContains(ctx, "Profile attach complete") {
			t.Error("等待模板挂载完成状态超时")
			return nil
		}

		// Open g on web-02 (move down 1 row), pick existing tag 'blue' via Space, Tab -> Remove 'legacy' via Space -> Enter.
		extMsgs <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		extMsgs <- tea.KeyPressMsg{Code: 'g', Text: "g"}
		if !out.waitContains(ctx, "Existing tags") {
			t.Error("批量标签弹窗未展示已有标签列表")
			return nil
		}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // picks "blue" (alphabetically first non-present tag)
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "} // picks "legacy" (only tag on web-02)
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
		if gotNode := <-eng.batchTagDoneCh; gotNode != "web-02" {
			t.Errorf("批量标签更新目标期望 web-02，实际=%q", gotNode)
		}
		<-eng.listCalledCh
		if !out.waitContains(ctx, "Batch tag update complete") {
			t.Error("等待批量标签更新完成状态超时")
			return nil
		}

		extMsgs <- tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		close(extMsgs)
		return nil
	})
	if runErr != nil {
		t.Fatalf("conc.RunWait: %v", runErr)
	}
	if rErr := <-runErrCh; rErr != nil {
		t.Fatalf("tui.Run: %v", rErr)
	}

	eng.opMu.Lock()
	defer eng.opMu.Unlock()
	if len(eng.updateNodeReqs) != 1 {
		t.Fatalf("期望 1 次 UpdateNode，实际=%d", len(eng.updateNodeReqs))
	}
	gotTags := make([]string, 0, len(eng.updateNodeReqs[0].Node.Tags()))
	for _, tg := range eng.updateNodeReqs[0].Node.Tags() {
		gotTags = append(gotTags, tg.String())
	}
	if !slices.Equal(gotTags, []string{"blue"}) {
		t.Fatalf("web-02 直接勾选新增 blue 并移除 legacy 后，期望标签 [blue]，实际=%v", gotTags)
	}
}
