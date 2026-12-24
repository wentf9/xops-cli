package tui_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/security"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui"
)

func TestModel_M9_PostCommitGCFailureClosesModalAndSurfacesError(t *testing.T) {
	cat := mustLoadCatalog(t)
	item := tui.HostItem{
		NodeID: "web-01", TargetSpec: "web-01", HostID: "host-web-01",
		Endpoint: "10.0.0.10:22", Origin: "managed",
	}
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 120, InitialHeight: 36, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: []tui.HostItem{item}})

	m = pressKey(m, tea.KeyPressMsg{Code: 'e', Text: "e"})
	if !m.NodeFormActive() {
		t.Fatal("按 e 应打开节点编辑表单")
	}
	m = sendMsgToModel(m, tui.NodeMutationResultMsg{
		Kind: tui.NodeMutationSave, Target: "web-01", Revision: "rev-2", Committed: true, Err: engine.ErrVaultLocked,
	})
	if m.NodeFormActive() {
		t.Fatal("M9 回归：YAML 已提交后置 GC 失败时必须关闭节点表单防止重复提交")
	}
	assertContainsAll(t, "M9 save post-commit GC err", m.View().Content, "web-01", "vault is locked")

	m = pressKey(m, tea.KeyPressMsg{Code: ' ', Text: " "})
	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	if !m.ConfirmModalActive() {
		t.Fatal("按 d 应打开删除确认弹窗")
	}
	m = sendMsgToModel(m, tui.NodeMutationResultMsg{
		Kind: tui.NodeMutationDelete, Target: "web-01", Revision: "rev-3", Committed: true, Err: engine.ErrVaultLocked,
	})
	if m.ConfirmModalActive() {
		t.Fatal("M9 回归：YAML 删除已提交后置 GC 失败时必须关闭删除确认弹窗")
	}
	if len(m.SelectedNodeIDs()) != 0 {
		t.Fatalf("M9 回归：已提交删除的节点应从选中集移除，实际=%v", m.SelectedNodeIDs())
	}
	assertContainsAll(t, "M9 delete post-commit GC err", m.View().Content, "web-01", "vault is locked")
}

func TestRun_H4_CreateAndBindHostSetCreateOnlyFlag(t *testing.T) {
	defer goleak.VerifyNone(t)

	eng := newStandaloneHostFakeEngine(t)
	defer eng.bus.Close()
	items := tui.BuildHostItemsFromEntities(eng.hosts, eng.idents, eng.nodes)
	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			runErrCh <- tui.Run(tCtx, bindStandalone(tui.Config{
				Output: out, OnViewRender: out.ObserveView, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				InitialTarget: "app-01", ExternalMsgs: extMsgs,
			}, eng))
			return nil
		}); gErr != nil {
			return gErr
		}
		<-eng.listCalledCh
		extMsgs <- tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: items}
		driveH4CreateOnlyFlows(t, ctx, eng, out, extMsgs)

		extMsgs <- tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		close(extMsgs)
		return nil
	})
	if err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf("tui.Run: %v", runErr)
	}
	assertH4RecordedUpsertFlags(t, eng)
}

func driveH4CreateOnlyFlows(t *testing.T, ctx context.Context, eng *standaloneHostFakeEngine, out *syncOutputRecorder, extMsgs chan<- tea.Msg) {
	t.Helper()
	if !out.waitContains(ctx, "bare-edge") {
		t.Error("等待首屏渲染主机列表超时")
		return
	}
	extMsgs <- tea.KeyPressMsg{Code: 'e', Text: "e"}
	if !out.waitContains(ctx, "Edit Managed Node") {
		t.Error("等待编辑节点弹窗超时")
		return
	}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	waitUpsertAndSaved(t, ctx, eng, out, "app-01")

	extMsgs <- tea.KeyPressMsg{Code: 'n', Text: "n"}
	if !out.waitContains(ctx, "New Managed Node") {
		t.Error("等待新建节点弹窗超时")
		return
	}
	sendTextKeys(extMsgs, "new-node-1")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	sendTextKeys(extMsgs, "10.99.0.1:22")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	sendTextKeys(extMsgs, "ops")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	waitUpsertAndSaved(t, ctx, eng, out, "new-node-1")

	extMsgs <- tea.KeyPressMsg{Code: 'j', Text: "j"}
	extMsgs <- tea.KeyPressMsg{Code: 'e', Text: "e"}
	if !out.waitContains(ctx, "Bind Standalone Host") {
		t.Error("等待补绑独立主机弹窗超时")
		return
	}
	sendTextKeys(extMsgs, "bound-node-2")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	waitUpsertAndSaved(t, ctx, eng, out, "bound-node-2")
}

func waitUpsertAndSaved(t *testing.T, ctx context.Context, eng *standaloneHostFakeEngine, out *syncOutputRecorder, wantTarget string) {
	t.Helper()
	if got := <-eng.upsertDoneCh; got != wantTarget {
		t.Errorf("Upsert 目标期望 %s，实际=%q", wantTarget, got)
	}
	<-eng.listCalledCh
	if !out.waitContains(ctx, "Saved node "+wantTarget) {
		t.Errorf("等待保存完成关闭弹窗超时: target=%s", wantTarget)
	}
}

func assertH4RecordedUpsertFlags(t *testing.T, eng *standaloneHostFakeEngine) {
	t.Helper()
	eng.opMu.Lock()
	defer eng.opMu.Unlock()
	if len(eng.upsertReqs) != 3 {
		t.Fatalf("期望 3 次 Upsert 请求，实际=%d", len(eng.upsertReqs))
	}
	if eng.upsertReqs[0].CreateOnly || eng.upsertReqs[0].AllowBindExistingHost || eng.upsertReqs[0].SharedRefPolicy != engine.SharedRefPolicyForkDedicated {
		t.Fatalf("编辑既有托管节点必须置 CreateOnly=false, AllowBindExistingHost=false, SharedRefPolicy=ForkDedicated: got=%+v", eng.upsertReqs[0])
	}
	if !eng.upsertReqs[1].CreateOnly || eng.upsertReqs[1].AllowBindExistingHost || eng.upsertReqs[1].SharedRefPolicy != engine.SharedRefPolicyReject {
		t.Fatalf("新建节点必须置 CreateOnly=true, AllowBindExistingHost=false, SharedRefPolicy=Reject: got=%+v", eng.upsertReqs[1])
	}
	if !eng.upsertReqs[2].CreateOnly || !eng.upsertReqs[2].AllowBindExistingHost || eng.upsertReqs[2].SharedRefPolicy != engine.SharedRefPolicyReject {
		t.Fatalf("补绑独立主机必须置 CreateOnly=true, AllowBindExistingHost=true, SharedRefPolicy=Reject: got=%+v", eng.upsertReqs[2])
	}
}

func TestModel_M11_StaleFormSeqIgnoredAndRevisionNeverRegresses(t *testing.T) {
	cat := mustLoadCatalog(t)
	item := tui.HostItem{
		NodeID: "web-01", TargetSpec: "web-01", HostID: "host-web-01",
		Endpoint: "10.0.0.10:22", Origin: "managed",
	}
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 120, InitialHeight: 36, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "v2-5-abcd1234", LoadSeq: 2, Hosts: []tui.HostItem{item}})

	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	m = pressKey(m, tea.KeyPressMsg{Code: 'e', Text: "e"})
	if !m.NodeFormActive() {
		t.Fatal("重开编辑表单后应处于激活态")
	}

	m = sendMsgToModel(m, tui.NodeMutationResultMsg{
		Kind: tui.NodeMutationSave, Target: "stale-node", Seq: 1, Err: errors.New("stale-save-boom"),
	})
	if !m.NodeFormActive() {
		t.Fatal("M11 回归：陈旧 Seq 失败回调不得关闭新打开的表单")
	}
	if strings.Contains(m.View().Content, "stale-save-boom") {
		t.Fatalf("M11 回归：陈旧 Seq 错误不得污染新表单视图:\n%s", m.View().Content)
	}

	m = sendMsgToModel(m, tui.NodeMutationResultMsg{
		Kind: tui.NodeMutationSave, Target: "stale-node", Seq: 1, Revision: "v2-3-older999", Committed: true,
	})
	if !m.NodeFormActive() {
		t.Fatal("M11 回归：陈旧 Seq 成功回调不得关闭新打开的表单")
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "v2-1-stale000", LoadSeq: 1, Hosts: nil})
	assertContainsAll(t, "M11 ignore stale LoadSeq", m.View().Content, "web-01", "v2-5-abcd1234")

	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "v2-4-older888", LoadSeq: 3, Hosts: []tui.HostItem{item}})
	assertContainsAll(t, "M11 no rev regression on load", m.View().Content, "v2-5-abcd1234")

	refreshed := tui.InventoryLoadedMsg{Revision: "v2-6-newer111", LoadSeq: 4, Hosts: []tui.HostItem{item}}
	m = sendMsgToModel(m, tui.NodeMutationResultMsg{
		Kind: tui.NodeMutationDelete, Target: "web-01", Revision: "v2-2-older777", Committed: true, Refreshed: &refreshed,
	})
	assertContainsAll(t, "M11 no rev regression on mutation", m.View().Content, "v2-6-newer111")
}

type partialBatchTagFakeEngine struct {
	*fullP4FakeEngine
	failNodeID string
	updateErr  error
	mu         sync.Mutex
	events     []string
}

func (f *partialBatchTagFakeEngine) UpdateNode(_ context.Context, req engine.NodeMutationRequest) (engine.MutationResult, error) {
	f.mu.Lock()
	f.events = append(f.events, "update:"+req.Node.ID().String())
	f.mu.Unlock()
	if req.Node.ID().String() == f.failNodeID {
		return algebraic.Zero[engine.MutationResult](), f.updateErr
	}
	return algebraic.Zero[engine.MutationResult](), nil
}

func (f *partialBatchTagFakeEngine) ListNodes(ctx context.Context, req engine.InventoryQueryRequest) ([]inventory.Node, engine.Revision, error) {
	f.mu.Lock()
	f.events = append(f.events, "refresh")
	f.mu.Unlock()
	return f.fullP4FakeEngine.ListNodes(ctx, req)
}

type syncOutputRecorder struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	views    strings.Builder
	notifyCh chan struct{}
}

func (w *syncOutputRecorder) Write(p []byte) (int, error) {
	w.mu.Lock()
	n, err := w.buf.Write(p)
	w.mu.Unlock()
	w.signal()
	return n, err
}

func (w *syncOutputRecorder) ObserveView(content string) {
	plain := security.StripTerminalEscapes(content, security.TerminalStripOptions{PreserveNewlines: true})
	w.mu.Lock()
	w.views.WriteString(plain)
	w.views.WriteByte('\n')
	w.mu.Unlock()
	w.signal()
}

func (w *syncOutputRecorder) signal() {
	select {
	case w.notifyCh <- struct{}{}:
	default:
	}
}

func (w *syncOutputRecorder) allText() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.views.Len() == 0 {
		return w.buf.String()
	}
	return w.views.String() + "\n" + w.buf.String()
}

func (w *syncOutputRecorder) waitContains(ctx context.Context, sub string) bool {
	for {
		w.mu.Lock()
		var has bool
		if w.views.Len() > 0 {
			has = strings.Contains(w.views.String(), sub)
		} else {
			has = strings.Contains(w.buf.String(), sub)
		}
		w.mu.Unlock()
		if has {
			return true
		}
		select {
		case <-w.notifyCh:
		case <-ctx.Done():
			return false
		}
	}
}

func (w *syncOutputRecorder) waitRawContains(ctx context.Context, sub string) bool {
	for {
		w.mu.Lock()
		has := strings.Contains(w.buf.String(), sub)
		w.mu.Unlock()
		if has {
			return true
		}
		select {
		case <-w.notifyCh:
		case <-ctx.Done():
			return false
		}
	}
}

func TestRun_M11_BatchTagPartialFailureRefreshesBeforeResultAndPreservesError(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	base := newFullP4FakeEngine(t)
	defer base.bus.Close()
	h2ID, _ := inventory.ParseHostID("host-app-02")
	ep2, _ := netaddr.ParseEndpoint("10.0.0.12:22")
	h2, _ := inventory.NewHost(inventory.HostSpec{ID: h2ID, Endpoint: ep2})
	n2ID, _ := inventory.ParseNodeID("app-02")
	n2, _ := inventory.NewNode(inventory.NodeSpec{
		ID: n2ID, HostRef: h2ID, IdentityRef: base.nodes[0].IdentityRef(), Origin: inventory.NewOriginManaged(),
	})
	base.hosts = append(base.hosts, h2)
	base.nodes = append(base.nodes, n2)

	eng := &partialBatchTagFakeEngine{
		fullP4FakeEngine: base,
		failNodeID:       "app-02",
		updateErr:        errors.New("batch-partial-boom"),
	}
	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := bindFullP4(tui.Config{
				Output: out, OnViewRender: out.ObserveView, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn, ExternalMsgs: extMsgs,
			}, eng.fullP4FakeEngine)
			cfg.InventoryMutator = eng
			runErrCh <- tui.Run(tCtx, cfg)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-eng.listCalledCh
		if !out.waitContains(ctx, "app-02") {
			t.Error("等待初始主机列表渲染 app-02 超时")
			return nil
		}

		extMsgs <- tea.KeyPressMsg{Code: 'a', Text: "a"}
		extMsgs <- tea.KeyPressMsg{Code: 'g', Text: "g"}
		sendTextKeys(extMsgs, "prod")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}

		select {
		case <-eng.listCalledCh:
		case <-ctx.Done():
			t.Error("等待 batch tag 后置 refreshInventory 超时")
			return nil
		}

		if !out.waitContains(ctx, "batch-partial-boom") {
			t.Error("M11 回归：部分失败批量打标后渲染视图未保留错误文本 batch-partial-boom")
		}
		extMsgs <- tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		close(extMsgs)
		return nil
	})
	if err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf("tui.Run: %v", runErr)
	}
}

func TestTUI_InvalidExpectedRevisionFailsClosedBeforeMutation(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	eng := newStandaloneHostFakeEngine(t)
	defer eng.bus.Close()
	items := tui.BuildHostItemsFromEntities(eng.hosts, eng.idents, eng.nodes)
	extMsgs := make(chan tea.Msg, 32)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			runErrCh <- tui.Run(tCtx, bindStandalone(tui.Config{
				Output: out, OnViewRender: out.ObserveView, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				InitialTarget: "app-01", ExternalMsgs: extMsgs,
			}, eng))
			return nil
		}); gErr != nil {
			return gErr
		}
		<-eng.listCalledCh
		if !out.waitContains(ctx, "bare-edge") {
			t.Error("等待首屏主机列表渲染超时")
			return nil
		}
		extMsgs <- tui.InventoryLoadedMsg{Revision: "bad rev", LoadSeq: 99, Hosts: items}
		if !out.waitContains(ctx, "bad rev") {
			t.Error("等待非法 Revision 快照应用超时")
			return nil
		}
		extMsgs <- tea.KeyPressMsg{Code: 'e', Text: "e"}
		if !out.waitContains(ctx, "Edit Managed Node") {
			t.Error("等待编辑弹窗超时")
			return nil
		}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
		if !out.waitContains(ctx, "invalid") {
			t.Error("非法 Revision 期望界面展示错误提示并阻止保存")
		}
		extMsgs <- tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}
		close(extMsgs)
		return nil
	})
	if err != nil {
		t.Fatalf("conc.RunWait: %v", err)
	}
	if runErr := <-runErrCh; runErr != nil {
		t.Fatalf("tui.Run: %v", runErr)
	}
	eng.opMu.Lock()
	defer eng.opMu.Unlock()
	if len(eng.upsertReqs) != 0 {
		t.Fatalf("非法 Revision 必须阻断提交，实际发起了 %d 次 UpsertManagedNodeBundle", len(eng.upsertReqs))
	}
}
