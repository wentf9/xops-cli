package tui_test

import (
	"context"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/internal/termkit"
	"github.com/wentf9/xops-cli/internal/entry/tui"
)

type fakeVaultSagaEngine struct {
	*fullP4FakeEngine
	mu              sync.Mutex
	storeName       string
	sagaErr         error
	sagaCalls       int
	seenSecrets     [][]byte
	rawSecretSlices [][]byte
	seenReqs        []engine.VaultSagaRequest
	snapCalls       atomic.Int64
	snap            engine.InventorySnapshot
	sagaDoneCh      chan string
}

var _ tui.VaultSagaClient = (*fakeVaultSagaEngine)(nil)

func newFakeVaultSagaEngine(t *testing.T) *fakeVaultSagaEngine {
	t.Helper()
	base := newFullP4FakeEngine(t)
	return &fakeVaultSagaEngine{
		fullP4FakeEngine: base,
		storeName:        "off",
		sagaDoneCh:       make(chan string, 8),
	}
}

func (f *fakeVaultSagaEngine) DefaultVaultStore() string {
	return f.storeName
}

func (f *fakeVaultSagaEngine) GetInventorySnapshot(_ context.Context, _ engine.InventoryQueryRequest) (engine.InventorySnapshot, error) {
	f.snapCalls.Add(1)
	return f.snap, nil
}

func (f *fakeVaultSagaEngine) ExecuteVaultSagaFromBytes(_ context.Context, req engine.VaultSagaRequest, rawSecret []byte) (engine.SagaResult, error) {
	copied := slices.Clone(rawSecret)
	f.mu.Lock()
	f.sagaCalls++
	f.seenSecrets = append(f.seenSecrets, copied)
	f.rawSecretSlices = append(f.rawSecretSlices, rawSecret)
	f.seenReqs = append(f.seenReqs, req)
	err := f.sagaErr
	f.mu.Unlock()
	f.sagaDoneCh <- req.NodeID
	return algebraic.Zero[engine.SagaResult](), err
}

func TestModel_NodeFormDynamicLabelsReadOnlyMaskedAndLockedVaultHint(t *testing.T) {
	cat := mustLoadCatalog(t)
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 120, InitialHeight: 36, Catalog: cat, Locale: domi18n.LocaleEn})
	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})

	// Default agent mode: read-only hint, nil cursor, colon aligned at col 30.
	assertContainsAll(t, "EN agent ro", m.View().Content, "Credential", "(not required for agent)")
	assertColonAt30(t, "EN agent", m.View().Content)
	for range 4 {
		m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab})
	}
	if m.View().Cursor != nil {
		t.Fatalf("agent 只读凭据行期望 Cursor=nil，实际=%+v", m.View().Cursor)
	}

	// Switch to password mode and enter masked password.
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyRight})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyRight})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "MySecret!42"})
	vPass := m.View()
	assertContainsAll(t, "EN password label", vPass.Content, "Password (masked)", "***********")
	assertContainsNone(t, "EN password must not leak", vPass.Content, "MySecret!42")
	assertColonAt30(t, "EN password", vPass.Content)
	assertModelCursor(t, "EN password cursor", vPass.Cursor, 43, 7)

	// Switch to password_ref & password_prompt labels.
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyRight})
	assertContainsAll(t, "EN password_ref label", m.View().Content, "Secret Ref (store/item)")
	assertColonAt30(t, "EN password_ref", m.View().Content)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyRight})
	assertContainsAll(t, "EN password_prompt ro", m.View().Content, "(prompted on connect)")
	assertColonAt30(t, "EN password_prompt", m.View().Content)

	// Simulate ErrVaultLocked on save: keeps form active with non-secret fields and shows unlock hint.
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = sendMsgToModel(m, tea.PasteMsg{Content: "keep-node"})
	m = sendMsgToModel(m, tui.NodeMutationResultMsg{Kind: tui.NodeMutationSave, Target: "keep-node", Err: engine.ErrVaultLocked})
	if !m.NodeFormActive() {
		t.Fatal("ErrVaultLocked（未提交）必须保留节点表单供用户解锁或切换模式")
	}
	assertContainsAll(t, "EN locked hint", m.View().Content, "keep-node", "Esc", "Ctrl+U", "password_prompt")
}

func assertColonAt30(t *testing.T, label, content string) {
	t.Helper()
	for i, line := range strings.Split(content, "\n") {
		clean := termkit.SanitizeDisplay(line)
		if i < 3 || i > 13 {
			continue
		}
		before, _, ok := strings.Cut(clean, ": ")
		if !ok {
			t.Fatalf("%s 行 %d 缺少 ': ': %q", label, i, clean)
		}
		if cols := termkit.StringWidth(before); cols != 30 {
			t.Fatalf("%s 行 %d 冒号列错位: got=%d want=30 line=%q", label, i, cols, clean)
		}
	}
}

func TestRun_PasswordNodeUsesVaultSagaAndWipesSecretBytes_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)
	eng := newFakeVaultSagaEngine(t)
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := bindFullP4(tui.Config{
				Output: out, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				InitialTarget: "app-01", ExternalMsgs: extMsgs,
			}, eng.fullP4FakeEngine)
			cfg.VaultSaga = eng
			runErrCh <- tui.Run(tCtx, cfg)
			return nil
		}); gErr != nil {
			return gErr
		}

		<-eng.listCalledCh
		if !out.waitContains(ctx, "app-01") {
			t.Error("等待首屏渲染超时")
			return nil
		}
		extMsgs <- tea.KeyPressMsg{Code: 'n', Text: "n"}
		if !out.waitContains(ctx, "New Managed Node") {
			t.Error("等待新建节点弹窗超时")
			return nil
		}
		sendTextKeys(extMsgs, "pw-srv-1")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTextKeys(extMsgs, "10.80.0.1:22")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTextKeys(extMsgs, "deploy")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyRight}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyRight}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTextKeys(extMsgs, "SagaSecret!77")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}

		select {
		case got := <-eng.sagaDoneCh:
			if got != "pw-srv-1" {
				t.Errorf("VaultSaga 目标期望 pw-srv-1，实际=%q", got)
			}
		case <-ctx.Done():
			t.Error("等待 VaultSaga 完成超时")
			return nil
		}
		if !out.waitContains(ctx, "Saved node pw-srv-1") {
			t.Error("等待密码节点保存完成关闭弹窗超时")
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
	assertPasswordSagaRecorded(t, eng)
}

func assertPasswordSagaRecorded(t *testing.T, eng *fakeVaultSagaEngine) {
	t.Helper()
	eng.mu.Lock()
	defer eng.mu.Unlock()
	if eng.sagaCalls != 1 || len(eng.upsertReqs) != 0 {
		t.Fatalf("password 模式必须走 VaultSaga 而非 UpsertManagedNodeBundle: saga=%d upsert=%d", eng.sagaCalls, len(eng.upsertReqs))
	}
	if string(eng.seenSecrets[0]) != "SagaSecret!77" {
		t.Fatalf("VaultSaga 收到的密码失配: %q", string(eng.seenSecrets[0]))
	}
	for i, b := range eng.rawSecretSlices[0] {
		if b != 0 {
			t.Fatalf("ExecuteVaultSagaFromBytes 返回后控制器未清零 secretBytes: idx=%d val=%d", i, b)
		}
	}
	if eng.seenReqs[0].ResolveOldRefs == nil || eng.seenReqs[0].MutateGraph == nil || eng.seenReqs[0].TargetStore != "off" {
		t.Fatalf("VaultSagaRequest 参数异常: %+v", eng.seenReqs[0])
	}
	beforeSnap := eng.snapCalls.Load()
	if _, _, rErr := eng.seenReqs[0].ResolveOldRefs(context.Background(), algebraic.Zero[engine.InventorySnapshot]()); rErr == nil {
		t.Fatal("无效快照下 ResolveOldRefs 必须失败关闭")
	}
	if _, mErr := eng.seenReqs[0].MutateGraph(context.Background(), algebraic.Zero[engine.InventorySnapshot](), mustRef(t, "off/k1")); mErr == nil {
		t.Fatal("无效快照下 MutateGraph 必须失败关闭")
	}
	if eng.snapCalls.Load() != beforeSnap {
		t.Fatalf("VaultSaga 回调严禁重入 GetInventorySnapshot: before=%d after=%d", beforeSnap, eng.snapCalls.Load())
	}
}

func TestRun_PasswordNodeLockedVaultAndUnsupportedSagaFailClosed(t *testing.T) {
	defer goleak.VerifyNone(t)
	eng := newFakeVaultSagaEngine(t)
	eng.sagaErr = engine.ErrVaultLocked
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := bindFullP4(tui.Config{
				Output: out, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				ExternalMsgs: extMsgs,
			}, eng.fullP4FakeEngine)
			cfg.VaultSaga = eng
			runErrCh <- tui.Run(tCtx, cfg)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-eng.listCalledCh
		if !out.waitContains(ctx, "app-01") {
			t.Error("等待首屏渲染超时")
			return nil
		}
		extMsgs <- tea.KeyPressMsg{Code: 'n', Text: "n"}
		sendTextKeys(extMsgs, "locked-n1")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTextKeys(extMsgs, "10.80.0.5:22")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTextKeys(extMsgs, "ops")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyRight}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyRight}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTextKeys(extMsgs, "LockedPass!1")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}

		<-eng.sagaDoneCh
		if !out.waitContains(ctx, "Ctrl+U") {
			t.Error("锁库失败后界面未展示 Ctrl+U 解锁引导")
		}
		out.mu.Lock()
		rendered := out.buf.String()
		out.mu.Unlock()
		if strings.Contains(rendered, "LockedPass!1") {
			t.Error("锁库失败后渲染输出泄露了密码明文")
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

func TestRun_PasswordNodeUnsupportedVaultSagaFailsClosedAndWipesSecret(t *testing.T) {
	defer goleak.VerifyNone(t)
	eng := newFullP4FakeEngine(t)
	defer eng.bus.Close()

	extMsgs := make(chan tea.Msg, 64)
	out := &syncOutputRecorder{notifyCh: make(chan struct{}, 1)}
	runErrCh := make(chan error, 1)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	err := conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := bindFullP4(tui.Config{
				Output: out, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 36, Catalog: mustLoadCatalog(t), Locale: domi18n.LocaleEn,
				ExternalMsgs: extMsgs,
			}, eng)
			// VaultSaga deliberately left nil.
			runErrCh <- tui.Run(tCtx, cfg)
			return nil
		}); gErr != nil {
			return gErr
		}
		<-eng.listCalledCh
		if !out.waitContains(ctx, "app-01") {
			t.Error("等待首屏渲染超时")
			return nil
		}
		extMsgs <- tea.KeyPressMsg{Code: 'n', Text: "n"}
		sendTextKeys(extMsgs, "nosaga-n1")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTextKeys(extMsgs, "10.80.0.8:22")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTextKeys(extMsgs, "ops")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyRight}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyRight}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
		sendTextKeys(extMsgs, "NoSagaPass!1")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}

		if !out.waitContains(ctx, "vault lock/unlock control is not supported") {
			t.Error("VaultSaga 为空时必须报错且不得静默降级")
		}
		out.mu.Lock()
		rendered := out.buf.String()
		out.mu.Unlock()
		if strings.Contains(rendered, "NoSagaPass!1") {
			t.Error("渲染输出泄露了密码明文")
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
	eng.opMu.Lock()
	defer eng.opMu.Unlock()
	if len(eng.upsertReqs) != 0 {
		t.Fatalf("VaultSaga 为空时严禁退回 UpsertManagedNodeBundle: got=%d", len(eng.upsertReqs))
	}
}

func TestModel_PostCommitSagaUncertainClosesModal(t *testing.T) {
	cat := mustLoadCatalog(t)
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 120, InitialHeight: 36, Catalog: cat, Locale: domi18n.LocaleEn})
	m = pressKey(m, tea.KeyPressMsg{Code: 'n', Text: "n"})
	m = sendMsgToModel(m, tui.NodeMutationResultMsg{
		Kind: tui.NodeMutationSave, Target: "pw-gc", Revision: "rev-2", Committed: true, Err: engine.ErrUncertainDurability,
	})
	if m.NodeFormActive() {
		t.Fatal("已提交但后置 GC 失败时必须关闭节点表单防止重复提交")
	}
	assertContainsAll(t, "post-commit saga err", m.View().Content, "pw-gc")
}

func mustRef(t *testing.T, raw string) secret.Ref {
	t.Helper()
	r, err := secret.ParseRef(raw)
	if err != nil {
		t.Fatalf("ParseRef(%q): %v", raw, err)
	}
	return r
}
