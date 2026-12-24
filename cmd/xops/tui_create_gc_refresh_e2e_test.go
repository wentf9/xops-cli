package main

import (
	"context"
	"errors"
	"io"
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
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/cli"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/i18n"
)

type tuiTrack3Observer struct {
	*engine.InventoryFacade
	mu         sync.Mutex
	snapCount  int
	snapCh     chan int
	upsertDone chan error
	deleteDone chan error
}

func (o *tuiTrack3Observer) GetInventorySnapshot(ctx context.Context, req engine.InventoryQueryRequest) (engine.InventorySnapshot, error) {
	snap, err := o.InventoryFacade.GetInventorySnapshot(ctx, req)
	if err == nil {
		o.mu.Lock()
		o.snapCount++
		cnt := o.snapCount
		o.mu.Unlock()
		select {
		case o.snapCh <- cnt:
		default:
		}
	}
	return snap, err
}

func (o *tuiTrack3Observer) UpsertManagedNodeBundle(ctx context.Context, req engine.UpsertManagedNodeBundleRequest) (engine.MutationResult, error) {
	res, err := o.InventoryFacade.UpsertManagedNodeBundle(ctx, req)
	select {
	case o.upsertDone <- err:
	default:
	}
	return res, err
}

func (o *tuiTrack3Observer) DeleteNode(ctx context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error) {
	res, err := o.InventoryFacade.DeleteNode(ctx, req)
	select {
	case o.deleteDone <- err:
	default:
	}
	return res, err
}

func TestTUI_RealEngineCreateOnlyCollisionAndLockedVaultGCRefresh(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	setupInitializedRootEnv(t)
	cat, err := i18n.LoadCatalog()
	if err != nil {
		t.Fatalf("LoadCatalog: %v", err)
	}
	rt, err := wireRuntimeWith(ctx, cli.EngineInitOptions{}, runtimeModeCLI, strings.NewReader(""), io.Discard, runtimeWireExtra{stderr: io.Discard, loc: cat.For(domi18n.LocaleEn)})
	if err != nil {
		t.Fatalf("wireRuntimeWith: %v", err)
	}
	defer func() { _ = rt.Close(ctx) }()

	nID := seedTrack3TUIVaultNode(t, ctx, rt.engine)
	obs := &tuiTrack3Observer{
		InventoryFacade: rt.engine.Inventory(),
		snapCh:          make(chan int, 16),
		upsertDone:      make(chan error, 4),
		deleteDone:      make(chan error, 4),
	}
	outObs := &tuiOutputObserver{notifyCh: make(chan struct{}, 1)}
	extMsgs := make(chan tea.Msg, 64)
	runErrCh := make(chan error, 1)

	err = conc.RunWait(ctx, func(_ context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(tCtx context.Context) error {
			cfg := tui.Config{
				InventorySnap: obs, InventoryMutator: obs, Output: outObs, OnViewRender: outObs.ObserveView, Environment: []string{"TERM=dumb", "NO_COLOR=1"},
				DisableInput: true, DisableRenderer: false, DisableAltScreen: true, DisableSignalHandler: true,
				InitialWidth: 120, InitialHeight: 40, Catalog: cat, Locale: domi18n.LocaleEn, ExternalMsgs: extMsgs,
			}
			tui.BindEngine(&cfg, rt.engine)
			runErrCh <- tui.Run(tCtx, cfg)
			return nil
		}); gErr != nil {
			return gErr
		}
		driveTrack3TUIScenarios(t, ctx, rt.engine, nID, obs, outObs, extMsgs)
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
	if _, _, err := rt.engine.Inventory().GetNode(ctx, nID, engine.InventoryQueryRequest{}); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("YAML 删除提交后 web-01 应已从配置移除，实际 err=%v", err)
	}
}

func seedTrack3TUIVaultNode(t *testing.T, ctx context.Context, eng *engine.Engine) inventory.NodeID {
	t.Helper()
	if err := eng.Vault().VaultInitFromBytes(ctx, engine.VaultOpRequest{Store: "offline"}, []byte("master-pass-track3")); err != nil {
		t.Fatalf("VaultInitFromBytes: %v", err)
	}
	privRef, _ := secret.ParseRef("offline/web01-sudo")
	hID, _ := inventory.ParseHostID("host-web-01")
	ep, _ := netaddr.ParseEndpoint("10.90.0.1:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-web-01")
	user, _ := option.ParseUsername("ops")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: user, Auth: agentAuth})
	nID, _ := inventory.ParseNodeID("web-01")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID),
		PrivilegePasswordRef: algebraic.Some(privRef), Origin: inventory.NewOriginManaged(),
	})
	if _, err := eng.Vault().ExecuteVaultSagaFromBytes(ctx, engine.VaultSagaRequest{
		NewRef: privRef,
		MutateGraph: func(_ context.Context, snap engine.InventorySnapshot, _ secret.Ref) (inventory.Graph, error) {
			return inventory.NewGraph(inventory.GraphSpec{
				Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
				Nodes: []inventory.Node{node}, KnownStores: snap.Graph().KnownStores(),
			})
		},
	}, []byte("sudo-secret-track3")); err != nil {
		t.Fatalf("ExecuteVaultSagaFromBytes: %v", err)
	}
	return nID
}

func sendTrack3Text(extMsgs chan<- tea.Msg, text string) {
	for _, r := range text {
		extMsgs <- tea.KeyPressMsg{Code: r, Text: string(r)}
	}
}

func driveTrack3TUIScenarios(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	nID inventory.NodeID,
	obs *tuiTrack3Observer,
	outObs *tuiOutputObserver,
	extMsgs chan<- tea.Msg,
) {
	t.Helper()
	outObs.waitContains(t, "web-01", 8*time.Second, "TUI 首屏主机列表渲染")

	extMsgs <- tea.KeyPressMsg{Code: 'n', Text: "n"}
	sendTrack3Text(extMsgs, "web-01")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	sendTrack3Text(extMsgs, "10.90.0.99:22")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	sendTrack3Text(extMsgs, "root")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	outObs.waitContains(t, "duplicate node: web-01", 8*time.Second, "TUI 新建重名节点碰撞错误提示")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}
	if gotNode, _, gErr := eng.Inventory().GetNode(ctx, nID, engine.InventoryQueryRequest{}); gErr != nil || !gotNode.PrivilegePasswordRef().IsSome() {
		t.Errorf("H4 回归：碰撞失败后 web-01 及其 PrivilegePasswordRef 须完好: err=%v ref=%v", gErr, gotNode.PrivilegePasswordRef())
	}

	driveTrack3C1DisambiguationStep(t, ctx, eng, obs, outObs, extMsgs)

	if lErr := eng.Vault().VaultLock(ctx, engine.VaultOpRequest{Store: "offline"}); lErr != nil {
		t.Errorf("VaultLock: %v", lErr)
	}
	drainSnapCh(obs.snapCh)
	extMsgs <- tea.KeyPressMsg{Code: 'd', Text: "d"}
	extMsgs <- tea.KeyPressMsg{Code: 'y', Text: "y"}
	if delErr := <-obs.deleteDone; !errors.Is(delErr, engine.ErrVaultLocked) {
		t.Errorf("M9 回归：锁定库后删除带提权凭据节点期望后置 GC ErrVaultLocked，实际=%v", delErr)
	}
	waitSnapCh(t, ctx, obs.snapCh, "M9 回归：后置 GC 失败但 YAML 已提交时未触发 refreshInventory")
	outObs.waitContains(t, "vault is locked", 8*time.Second, "TUI 后置 GC 锁定错误展示")
}

func driveTrack3C1DisambiguationStep(
	t *testing.T,
	ctx context.Context,
	eng *engine.Engine,
	obs *tuiTrack3Observer,
	outObs *tuiOutputObserver,
	extMsgs chan<- tea.Msg,
) {
	t.Helper()
	hColID, _ := inventory.ParseHostID("host-fresh-c1")
	epCol, _ := netaddr.ParseEndpoint("10.90.0.50:22")
	hCol, _ := inventory.NewHost(inventory.HostSpec{ID: hColID, Endpoint: epCol})
	if _, cErr := eng.Inventory().CreateHost(ctx, engine.HostMutationRequest{Host: hCol}); cErr != nil {
		t.Errorf("CreateHost(host-fresh-c1): %v", cErr)
	}
	idColID, _ := inventory.ParseIdentityID("id-fresh-c1")
	uCol, _ := option.ParseUsername("keep-ops")
	agCol, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idCol, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idColID, User: uCol, Auth: agCol})
	if _, cErr := eng.Inventory().CreateIdentity(ctx, engine.IdentityMutationRequest{Identity: idCol}); cErr != nil {
		t.Errorf("CreateIdentity(id-fresh-c1): %v", cErr)
	}
	triggerTrack3Refresh(t, ctx, obs.snapCh, extMsgs, "刷新最新 Revision 超时")
	extMsgs <- tea.KeyPressMsg{Code: 'n', Text: "n"}
	sendTrack3Text(extMsgs, "fresh-c1")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	sendTrack3Text(extMsgs, "10.90.0.51:22")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyTab}
	sendTrack3Text(extMsgs, "new-user")
	extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
	if upErr := <-obs.upsertDone; upErr != nil {
		t.Errorf("C1 回归：TUI 新建 fresh-c1 应自动避让冲突实体并成功落盘，实际=%v", upErr)
	}
	outObs.waitContains(t, "fresh-c1", 8*time.Second, "TUI 渲染新建避让节点 fresh-c1")
	if gotID, _, gErr := eng.Inventory().GetIdentity(ctx, idColID, engine.InventoryQueryRequest{}); gErr != nil || gotID.User().String() != "keep-ops" {
		t.Errorf("C1 回归：既有 id-fresh-c1 不得被新建节点覆写: err=%v user=%s", gErr, gotID.User())
	}
	if gotNew, _, gErr := eng.Inventory().LookupNode(ctx, "fresh-c1", engine.InventoryQueryRequest{}); gErr != nil || gotNew.HostRef().Equal(hColID) {
		t.Errorf("C1 回归：新建 fresh-c1 应指向分叉 HostID 而非既有 host-fresh-c1: err=%v hostRef=%s", gErr, gotNew.HostRef())
	}
	if _, dErr := eng.Inventory().DeleteNode(ctx, engine.DeleteAssetRequest{ID: "fresh-c1", PruneOrphanedEntities: true}); dErr != nil {
		t.Errorf("DeleteNode(fresh-c1): %v", dErr)
	}
	if _, dErr := eng.Inventory().DeleteHost(ctx, engine.DeleteAssetRequest{ID: "host-fresh-c1"}); dErr != nil {
		t.Errorf("DeleteHost(host-fresh-c1): %v", dErr)
	}
	triggerTrack3Refresh(t, ctx, obs.snapCh, extMsgs, "刷新恢复 web-01 列表超时")
}

func drainSnapCh(ch <-chan int) {
	for len(ch) > 0 {
		<-ch
	}
}

func waitSnapCh(t *testing.T, ctx context.Context, ch <-chan int, msg string) {
	t.Helper()
	select {
	case <-ch:
	case <-ctx.Done():
		t.Error(msg)
	}
}

func triggerTrack3Refresh(t *testing.T, ctx context.Context, ch <-chan int, extMsgs chan<- tea.Msg, msg string) {
	t.Helper()
	drainSnapCh(ch)
	extMsgs <- tea.KeyPressMsg{Code: 'r', Text: "r"}
	waitSnapCh(t, ctx, ch, msg)
}
