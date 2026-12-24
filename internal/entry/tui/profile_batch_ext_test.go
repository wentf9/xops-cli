package tui_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

type fakeProfileBatchEngine struct {
	*fullP4FakeEngine
	mu         sync.Mutex
	reqs       []engine.BatchProfileRequest
	detachReqs []engine.BatchProfileRequest
	doneCh     chan string
}

var _ tui.ProfileBatchClient = (*fakeProfileBatchEngine)(nil)

func (f *fakeProfileBatchEngine) BatchAttachProfile(_ context.Context, req engine.BatchProfileRequest) (engine.BatchProfileResult, error) {
	f.mu.Lock()
	f.reqs = append(f.reqs, req)
	f.mu.Unlock()
	parts := make([]string, len(req.ProfileIDs))
	for i, pid := range req.ProfileIDs {
		parts[i] = pid.String()
	}
	f.doneCh <- strings.Join(parts, ",")
	return algebraic.Zero[engine.BatchProfileResult](), nil
}

func (f *fakeProfileBatchEngine) BatchDetachProfile(_ context.Context, req engine.BatchProfileRequest) (engine.BatchProfileResult, error) {
	f.mu.Lock()
	f.detachReqs = append(f.detachReqs, req)
	f.mu.Unlock()
	parts := make([]string, len(req.ProfileIDs))
	for i, pid := range req.ProfileIDs {
		parts[i] = pid.String()
	}
	f.doneCh <- "detach:" + strings.Join(parts, ",")
	return algebraic.Zero[engine.BatchProfileResult](), nil
}

func TestProfileBatchModal_EditingToggleAndValidation(t *testing.T) {
	var pm tuiform.ProfileBatchModal
	pm.Open([]string{"web-1", "web-2"})
	if !pm.Active() || pm.ClearIdentity() {
		t.Fatal("打开弹窗初始态异常")
	}
	if _, err := pm.ParseProfiles(); err == nil {
		t.Fatal("空模板列表必须报错")
	}
	if !pm.HandlePaste("corp-base, prod-bastion\n") {
		t.Fatal("HandlePaste 应返回 true")
	}
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if !pm.ClearIdentity() {
		t.Fatal("Space 应切换 ClearIdentity 勾选态")
	}
	profs, err := pm.ParseProfiles()
	if err != nil || len(profs) != 2 || profs[0].String() != "corp-base" || profs[1].String() != "prod-bastion" {
		t.Fatalf("ParseProfiles 异常: profs=%v err=%v", profs, err)
	}
	if pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyEscape}) != tuiform.ModalCanceled || pm.Active() {
		t.Fatal("Esc 应关闭弹窗")
	}
}

func TestModel_ProfileBatchHotkeyAndBilingualRender(t *testing.T) {
	cat := mustLoadCatalog(t)
	hosts := buildSampleInventoryItems(t)
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 120, InitialHeight: 36, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: hosts})

	m = pressKey(m, tea.KeyPressMsg{Code: 'P', Text: "P"})
	if !m.ProfileBatchModalActive() {
		t.Fatal("按 P 应打开批量挂载模板弹窗")
	}
	assertContainsAll(t, "EN profile batch modal", m.View().Content, "Batch Attach Profiles (1 nodes)", "Clear direct identity")
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	assertContainsAll(t, "EN checkbox checked", m.View().Content, "[x]")
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'P', Text: "P"})
	assertContainsAll(t, "ZH profile batch modal", m.View().Content, "批量挂载复用模板", "清除节点独立身份")
	m = sendMsgToModel(m, tui.ProfileBatchResultMsg{Profiles: []string{"corp"}, Updated: 1, Shadowed: []string{"db-01"}})
	assertContainsAll(t, "ZH shadowed status", m.View().Content, "1 个节点仍保留直接身份遮蔽模板身份")
}

func TestRun_ProfileBatchControllerFlow_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)
	eng := &fakeProfileBatchEngine{fullP4FakeEngine: newFullP4FakeEngine(t), doneCh: make(chan string, 4)}
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := bindFullP4(tui.Config{
				Output: out, OnViewRender: out.ObserveView, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				ExternalMsgs: extMsgs,
			}, eng.fullP4FakeEngine)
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
		extMsgs <- tea.KeyPressMsg{Code: 'a', Text: "a"}
		extMsgs <- tea.KeyPressMsg{Code: 'P', Text: "P"}
		if !out.waitContains(ctx, "Batch Attach Profiles") {
			t.Error("等待批量模板弹窗超时")
			return nil
		}
		sendTextKeys(extMsgs, "jump-only,corp-base")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}

		select {
		case got := <-eng.doneCh:
			if got != "jump-only,corp-base" {
				t.Errorf("ProfileIDs 期望 jump-only,corp-base，实际=%q", got)
			}
		case <-ctx.Done():
			t.Error("等待 BatchAttachProfile 超时")
			return nil
		}
		if !out.waitContains(ctx, "Profile attach complete") {
			t.Error("等待模板挂载完成状态栏超时")
		}
		extMsgs <- tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		close(extMsgs)
		return nil
	})
	if err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if rErr := <-runErrCh; rErr != nil {
		t.Fatalf("tui.Run: %v", rErr)
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.reqs) != 1 || !eng.reqs[0].ClearIdentity || !slices.Equal(eng.reqs[0].NodeIDs, []string{"app-01", "web-02"}) {
		t.Fatalf("BatchAttachProfile 必须仅触发 1 次原子调用: %+v", eng.reqs)
	}
	if len(eng.reqs[0].ProfileIDs) != 2 || eng.reqs[0].ProfileIDs[0].String() != "jump-only" || eng.reqs[0].ProfileIDs[1].String() != "corp-base" {
		t.Fatalf("ProfileIDs 失配: %+v", eng.reqs[0].ProfileIDs)
	}
	if strings.TrimSpace(eng.reqs[0].ScopeSummary) == "" {
		t.Fatal("ScopeSummary 不得为空")
	}
}
