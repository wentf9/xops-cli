package tui_test

import (
	"context"
	"errors"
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

type fakeBatchOpsEngine struct {
	*fakeProfileBatchEngine
	batchMu           sync.Mutex
	batchDeleteReqs   []engine.BatchDeleteNodesRequest
	batchDeleteErr    error
	batchDeleteDone   chan []string
	failProbeTargets  map[string]error
	panicProbeTargets map[string]string
	blockProbeTargets map[string]bool
}

var (
	_ tui.NodeBatchDeleterClient = (*fakeBatchOpsEngine)(nil)
	_ tui.ProfileBatchClient     = (*fakeBatchOpsEngine)(nil)
)

func newFakeBatchOpsEngine(t *testing.T) *fakeBatchOpsEngine {
	t.Helper()
	return &fakeBatchOpsEngine{
		fakeProfileBatchEngine: &fakeProfileBatchEngine{
			fullP4FakeEngine: newFullP4FakeEngine(t),
			doneCh:           make(chan string, 8),
		},
		batchDeleteDone: make(chan []string, 8),
	}
}

func (f *fakeBatchOpsEngine) BatchDeleteNodes(_ context.Context, req engine.BatchDeleteNodesRequest) (engine.MutationResult, error) {
	f.batchMu.Lock()
	f.batchDeleteReqs = append(f.batchDeleteReqs, req)
	err := f.batchDeleteErr
	f.batchMu.Unlock()
	f.batchDeleteDone <- slices.Clone(req.IDs)
	return algebraic.Zero[engine.MutationResult](), err
}

func (f *fakeBatchOpsEngine) ProbeShell(ctx context.Context, req engine.ProbeShellRequest) (engine.ShellProbeResult, error) {
	f.batchMu.Lock()
	panicMsg, shouldPanic := f.panicProbeTargets[req.TargetSpec]
	shouldBlock := f.blockProbeTargets[req.TargetSpec]
	pErr := f.failProbeTargets[req.TargetSpec]
	f.batchMu.Unlock()
	if shouldPanic {
		panic(panicMsg)
	}
	if shouldBlock {
		<-ctx.Done()
		return algebraic.Zero[engine.ShellProbeResult](), ctx.Err()
	}
	if pErr != nil {
		f.opMu.Lock()
		f.probeTargets = append(f.probeTargets, req.TargetSpec)
		f.opMu.Unlock()
		f.probeDoneCh <- req.TargetSpec
		return algebraic.Zero[engine.ShellProbeResult](), pErr
	}
	return f.fullP4FakeEngine.ProbeShell(ctx, req)
}

func TestModel_BatchDeleteTargetsSelectedNeverCursorAndHandlesFilteredAndResults(t *testing.T) {
	cat := mustLoadCatalog(t)
	hosts := []tui.HostItem{
		{NodeID: "app-01", TargetSpec: "app-01", HostID: "h-1", Endpoint: "10.0.0.1:22", User: "ops", Origin: "managed", IsManagedNode: true},
		{NodeID: "db-01", TargetSpec: "db-01", HostID: "h-2", Endpoint: "10.0.0.2:22", User: "ops", Origin: "managed", IsManagedNode: true},
		{NodeID: "web-01", TargetSpec: "web-01", HostID: "h-3", Endpoint: "10.0.0.3:22", User: "ops", Origin: "managed", IsManagedNode: true},
		{NodeID: "bare-edge", TargetSpec: "10.0.0.9:22", HostID: "bare-edge", Endpoint: "10.0.0.9:22", Origin: "host", IsStandaloneHost: true},
	}
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 100, InitialHeight: 30, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "v2-1-aaaa1111", Hosts: hosts})

	// 1. Check 1 node (app-01), move cursor to unchecked db-01, press d -> MUST target app-01, NOT db-01.
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	m = pressKey(m, tea.KeyPressMsg{Code: 'j', Text: "j"})
	vBatchBar := m.View().Content
	assertContainsAll(t, "EN batch footer hint", vBatchBar, "batch (1): d delete | g tags | P profiles | Ctrl+T probe | Esc clear")
	assertMaxLineWidth(t, "EN batch footer 100 cols", vBatchBar, 100)

	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	if !m.ConfirmModalActive() {
		t.Fatal("选中 1 节点按 d 应打开删除确认弹窗")
	}
	singleSelView := m.View().Content
	if !strings.Contains(singleSelView, "app-01") || strings.Contains(singleSelView, "db-01") {
		t.Fatalf("仅勾选 app-01 而光标停在 db-01 时，按 d 必须删除 app-01 而非光标行:\n%s", singleSelView)
	}
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	// 2. Check db-01 as well (now app-01 + db-01 checked), move cursor to standalone bare-edge, press d -> batch modal for [app-01, db-01].
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	m = pressKey(m, tea.KeyPressMsg{Code: 'j', Text: "j"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'j', Text: "j"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	enBatchModal := m.View().Content
	assertContainsAll(t, "EN batch delete modal", enBatchModal, "Confirm Batch Node Deletion (2 nodes)", "app-01, db-01")
	if strings.Contains(enBatchModal, "bare-edge") || strings.Contains(enBatchModal, "standalone") {
		t.Fatalf("多选状态下光标停在独立主机按 d 必须针对已选托管节点而非光标行:\n%s", enBatchModal)
	}
	assertMaxLineWidth(t, "EN batch delete modal 100 cols", enBatchModal, 100)

	// 3. Pre-commit error keeps modal open and preserves selection.
	m = sendMsgToModel(m, tui.BatchDeleteResultMsg{FailedCount: 2, Err: engine.ErrStillReferenced})
	if !m.ConfirmModalActive() {
		t.Fatal("提交前失败必须保留批量删除确认弹窗以展示错误")
	}
	if !slices.Equal(m.SelectedNodeIDs(), []string{"app-01", "db-01"}) {
		t.Fatalf("提交前失败不得清空已选节点: got=%v", m.SelectedNodeIDs())
	}

	// 4. Switch to ZH live inside modal and verify Chinese batch delete modal & 100-col layout.
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})
	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	vZhBar := m.View().Content
	assertContainsAll(t, "ZH batch footer hint", vZhBar, "批量(2): d 删除 | g 标签 | P 模板 | Ctrl+T 探测 | Esc 清除")
	assertMaxLineWidth(t, "ZH batch footer 100 cols", vZhBar, 100)

	// Filter to "db" so app-01 is hidden by filter -> header must warn 1 hidden by filter!
	for _, k := range []tea.KeyPressMsg{
		{Code: '/', Text: "/"}, {Code: 'd', Text: "d"}, {Code: 'b', Text: "b"}, {Code: tea.KeyEnter},
	} {
		m = pressKey(m, k)
	}
	assertContainsAll(t, "ZH filtered selection warning", m.View().Content, "已选 2 项，1 项被过滤隐藏")

	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	zhBatchModal := m.View().Content
	assertContainsAll(t, "ZH batch delete modal", zhBatchModal, "确认批量删除节点（2 个）", "app-01, db-01")
	assertMaxLineWidth(t, "ZH batch delete modal 100 cols", zhBatchModal, 100)

	// 5. Committed batch delete with post-commit GC error (M9) closes modal, clears deleted IDs, updates rev, surfaces error.
	m = sendMsgToModel(m, tui.BatchDeleteResultMsg{
		DeletedIDs: []string{"app-01", "db-01"},
		Revision:   "v2-2-bbbb2222",
		Committed:  true,
		Err:        engine.ErrVaultLocked,
	})
	if m.ConfirmModalActive() {
		t.Fatal("M9：批量删除已提交但后置 GC 失败时必须关闭弹窗")
	}
	if len(m.SelectedNodeIDs()) != 0 {
		t.Fatalf("已提交批量删除的节点必须从选中集移除: got=%v", m.SelectedNodeIDs())
	}
	assertContainsAll(t, "ZH post-commit GC error surfaced", m.View().Content, "批量删除节点", "v2-2-bbbb2222")
}

func TestForm_TargetPreviewTruncationAndProfileBatchDetachToggle(t *testing.T) {
	if got := tuiform.FormatTargetPreview([]string{"n1", "n2", "n3", "n4", "n5", "n6", "n7"}, 5); got != "n1, n2, n3, n4, n5, ... (+2)" {
		t.Fatalf("FormatTargetPreview 截断格式异常: got=%q", got)
	}

	var pm tuiform.ProfileBatchModal
	pm.Open([]string{"n1", "n2"})
	if pm.IsDetach() || pm.ClearIdentity() {
		t.Fatal("初始应为 Attach 模式且 ClearIdentity=false")
	}
	// Tab 1 -> ClearIdentity, Space -> checked.
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if !pm.ClearIdentity() {
		t.Fatal("Attach 模式 Tab+Space 应勾选 ClearIdentity")
	}
	// Tab 2 -> Mode, Space -> Detach (must force ClearIdentity() == false).
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if !pm.IsDetach() || pm.ClearIdentity() {
		t.Fatalf("切换为 Detach 后 ClearIdentity 必须强制 false: detach=%v clear=%v", pm.IsDetach(), pm.ClearIdentity())
	}
	// In Detach mode, Tab cycles directly back to Profiles (skipping ClearIdentity).
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	if pm.Focus() != tuiform.ProfileBatchFocusProfiles {
		t.Fatalf("Detach 模式下 Tab 应跳过 ClearIdentity 直接回到 Profiles，实际=%v", pm.Focus())
	}
	pm.HandlePaste("prof-a")
	if _, err := pm.ParseProfiles(); err != nil {
		t.Fatalf("ParseProfiles: %v", err)
	}
}

func TestModel_ProfileBatchDetachAndBatchProbeBilingualRender(t *testing.T) {
	cat := mustLoadCatalog(t)
	hosts := []tui.HostItem{
		{NodeID: "app-01", TargetSpec: "app-01", HostID: "h-1", Endpoint: "10.0.0.1:22", User: "ops", Origin: "managed", IsManagedNode: true},
		{NodeID: "web-01", TargetSpec: "web-01", HostID: "h-2", Endpoint: "10.0.0.2:22", User: "ops", Origin: "managed", IsManagedNode: true},
	}
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 100, InitialHeight: 30, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: hosts})

	m = pressKey(m, tea.KeyPressMsg{Code: 'a', Text: "a"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'P', Text: "P"})
	assertContainsAll(t, "EN attach modal with targets", m.View().Content, "Batch Attach Profiles (2 nodes)", "Targets: app-01, web-01", "[Attach] / Detach")

	// Shift+Tab jumps straight to Action mode row; Space switches to Detach.
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	assertContainsAll(t, "EN detach modal", m.View().Content, "Batch Detach Profiles (2 nodes)", "(not applicable for detach)", "Attach / [Detach]")
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'P', Text: "P"})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	assertContainsAll(t, "ZH detach modal", m.View().Content, "批量解绑复用模板（2 个节点）", "目标节点：app-01, web-01", "挂载 / [解绑]", "解绑模式不适用")

	m = sendMsgToModel(m, tui.ProfileBatchResultMsg{IsDetach: true, Updated: 2, Unchanged: 0})
	assertContainsAll(t, "ZH detach status", m.View().Content, "模板解绑完成：更新 2，未变 0")
	if len(m.SelectedNodeIDs()) != 0 {
		t.Fatalf("解绑完成后应清空多选: got=%v", m.SelectedNodeIDs())
	}

	// Batch probe preserves selection and surfaces partial errors.
	m = pressKey(m, tea.KeyPressMsg{Code: 'a', Text: "a"})
	m = sendMsgToModel(m, tui.BatchProbeResultMsg{Succeeded: 1, Failed: 1, FirstFailed: "web-01", Err: errors.New("dial timeout")})
	if !slices.Equal(m.SelectedNodeIDs(), []string{"app-01", "web-01"}) {
		t.Fatalf("只读批量探测完成后必须保留多选状态: got=%v", m.SelectedNodeIDs())
	}
	assertContainsAll(t, "ZH batch probe partial err", m.View().Content, "批量探测（1 项失败，如 web-01）", "dial timeout")
}

func TestRun_AtomicBatchDeleteProfileDetachAndBatchProbe_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	eng := newFakeBatchOpsEngine(t)
	eng.failProbeTargets = map[string]error{"web-02": errors.New("ssh refused")}
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := bindFullP4(tui.Config{
				Output: out, OnViewRender: out.ObserveView, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				ExternalMsgs: extMsgs,
			}, eng.fullP4FakeEngine)
			cfg.NodeBatchDeleter = eng
			cfg.ProfileBatch = eng
			cfg.Probe = eng
			runErrCh <- tui.Run(tCtx, cfg)
			return nil
		}); gErr != nil {
			return gErr
		}
		driveAtomicBatchOpsFlow(t, ctx, eng, out, extMsgs)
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
	assertAtomicBatchOpsRecorded(t, eng)
}

func driveAtomicBatchOpsFlow(t *testing.T, ctx context.Context, eng *fakeBatchOpsEngine, out *syncOutputRecorder, extMsgs chan<- tea.Msg) {
	t.Helper()
	<-eng.listCalledCh
	if !out.waitContains(ctx, "web-02") {
		t.Error("等待首屏渲染超时")
		return
	}

	// 1. Select all -> Ctrl+T batch probe (verifies concurrent probe + partial error + selection retained).
	extMsgs <- tea.KeyPressMsg{Code: 'a', Text: "a"}
	extMsgs <- tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl}
	probed := []string{<-eng.probeDoneCh, <-eng.probeDoneCh}
	slices.Sort(probed)
	if !slices.Equal(probed, []string{"app-01", "web-02"}) {
		t.Errorf("批量探测目标失配: got=%v", probed)
	}
	if !out.waitContains(ctx, "batch probe (1 failed; e.g. web-02)") {
		t.Error("等待批量探测失败摘要超时")
		return
	}

	// 2. Selection still active -> P -> type prof -> Shift+Tab -> Space (Detach) -> Enter.
	extMsgs <- tea.KeyPressMsg{Code: 'P', Text: "P"}
	if !out.waitContains(ctx, "Batch Attach Profiles (2 nodes)") {
		t.Error("等待批量模板弹窗超时")
		return
	}
	sendTextKeys(extMsgs, "corp-base")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift}
	// 等待底层增量终端渲染器先刷出焦点切至 Action 行的中间帧，确定性复现跨帧 diff 跳过 "> Action: " 公共前缀的场景。
	if !out.waitRawContains(ctx, "> Action: [Attach] / Detach") {
		t.Error("等待 Action 焦点中间帧刷出超时")
		return
	}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}
	if !out.waitContains(ctx, "> Action: Attach / [Detach]") {
		t.Error("等待切换至解绑模式超时")
		return
	}
	if !out.waitContains(ctx, "Batch Detach Profiles (2 nodes)") {
		t.Error("等待解绑标题完整视图渲染超时")
		return
	}
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	if got := <-eng.doneCh; got != "detach:corp-base" {
		t.Errorf("期望调用 BatchDetachProfile(corp-base)，实际=%q", got)
	}
	<-eng.listCalledCh
	if !out.waitContains(ctx, "Profile detach complete") {
		t.Error("等待解绑完成状态超时")
		return
	}

	// 3. Re-select all -> d -> y triggers ONE atomic BatchDeleteNodes call.
	extMsgs <- tea.KeyPressMsg{Code: 'a', Text: "a"}
	extMsgs <- tea.KeyPressMsg{Code: 'd', Text: "d"}
	if !out.waitContains(ctx, "Confirm Batch Node Deletion (2 nodes)") {
		t.Error("等待批量删除确认弹窗超时")
		return
	}
	extMsgs <- tea.KeyPressMsg{Code: 'y', Text: "y"}
	gotDel := <-eng.batchDeleteDone
	if !slices.Equal(gotDel, []string{"app-01", "web-02"}) {
		t.Errorf("BatchDeleteNodes 目标失配: got=%v", gotDel)
	}
	<-eng.listCalledCh
	if !out.waitContains(ctx, "Deleted 2 node(s)") {
		t.Error("等待批量删除完成状态超时")
	}
}

func assertAtomicBatchOpsRecorded(t *testing.T, eng *fakeBatchOpsEngine) {
	t.Helper()
	eng.batchMu.Lock()
	defer eng.batchMu.Unlock()
	if len(eng.batchDeleteReqs) != 1 || !eng.batchDeleteReqs[0].PruneOrphanedEntities || !eng.batchDeleteReqs[0].DeleteUnusedSecrets {
		t.Fatalf("期望 1 次原子 BatchDeleteNodes 且开启级联清理: %+v", eng.batchDeleteReqs)
	}
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if len(eng.detachReqs) != 1 || eng.detachReqs[0].ClearIdentity || !slices.Equal(eng.detachReqs[0].NodeIDs, []string{"app-01", "web-02"}) {
		t.Fatalf("期望 1 次原子 BatchDetachProfile(ClearIdentity=false): %+v", eng.detachReqs)
	}
}

type partialDeleteFakeEngine struct {
	*fullP4FakeEngine
	failNodeID string
	delErr     error
}

func (f *partialDeleteFakeEngine) DeleteNode(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error) {
	if req.ID == f.failNodeID {
		f.opMu.Lock()
		f.deleteReqs = append(f.deleteReqs, req)
		f.opMu.Unlock()
		f.deleteDoneCh <- req.ID
		return algebraic.Zero[engine.MutationResult](), f.delErr
	}
	return f.fullP4FakeEngine.DeleteNode(ctx, req)
}

func TestRun_BatchDeleteSequentialFallbackPartialFailure_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	eng := &partialDeleteFakeEngine{
		fullP4FakeEngine: newFullP4FakeEngine(t),
		failNodeID:       "web-02",
		delErr:           errors.New("fallback-del-boom"),
	}
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := bindFullP4(tui.Config{
				Output: out, OnViewRender: out.ObserveView, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				ExternalMsgs: extMsgs,
			}, eng.fullP4FakeEngine)
			// Intentionally omit NodeBatchDeleter to exercise sequential InventoryMutator fallback.
			cfg.InventoryMutator = eng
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
		extMsgs <- tea.KeyPressMsg{Code: 'd', Text: "d"}
		if !out.waitContains(ctx, "Confirm Batch Node Deletion (2 nodes)") {
			t.Error("等待批量删除确认弹窗超时")
			return nil
		}
		extMsgs <- tea.KeyPressMsg{Code: 'y', Text: "y"}
		got := []string{<-eng.deleteDoneCh, <-eng.deleteDoneCh}
		if !slices.Equal(got, []string{"app-01", "web-02"}) {
			t.Errorf("降级顺序删除目标失配: got=%v", got)
		}
		<-eng.listCalledCh
		if !out.waitContains(ctx, "fallback-del-boom") {
			t.Error("等待顺序批量删除部分失败错误渲染超时")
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
}

func TestRun_BatchProbePanicFailsClosedNotFalseSuccess_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	eng := newFakeBatchOpsEngine(t)
	eng.blockProbeTargets = map[string]bool{"app-01": true}
	eng.panicProbeTargets = map[string]string{"web-02": "probe-driver-panic"}
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := bindFullP4(tui.Config{
				Output: out, OnViewRender: out.ObserveView, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 160, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				ExternalMsgs: extMsgs,
			}, eng.fullP4FakeEngine)
			cfg.Probe = eng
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
		extMsgs <- tea.KeyPressMsg{Code: 't', Mod: tea.ModCtrl}
		if !out.waitContains(ctx, "batch probe (2 failed; e.g. web-02)") {
			t.Error("子探测 panic 时必须以失败关闭上报 web-02 且不得将 panic 计为成功")
			return nil
		}
		if !out.waitContains(ctx, "probe-driver-panic") {
			t.Error("子探测 panic 详情 probe-driver-panic 未展示至错误栏")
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
	rendered := out.allText()
	if strings.Contains(rendered, "Batch probe complete: 2 succeeded") {
		t.Fatalf("发生子探测 panic 时绝不可渲染假成功:\n%s", rendered)
	}
}
