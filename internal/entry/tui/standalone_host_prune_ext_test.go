package tui_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"go.uber.org/goleak"
)

type standaloneHostFakeEngine struct {
	*fullP4FakeEngine
	deleteHostReqs []engine.DeleteAssetRequest
	deleteHostDone chan string
}

var _ tui.HostDeleterClient = (*standaloneHostFakeEngine)(nil)

func newStandaloneHostFakeEngine(t *testing.T) *standaloneHostFakeEngine {
	t.Helper()
	base := newFullP4FakeEngine(t)
	hBareID, _ := inventory.ParseHostID("bare-edge")
	epBare, _ := netaddr.ParseEndpoint("10.55.0.8:2222")
	aliasBare, _ := inventory.ParseAlias("edge-alias")
	tagBare, _ := inventory.ParseTag("dc-bj")
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "openssh", SourceKey: "/home/ops/.ssh/config", ExternalID: "bare-edge",
	})
	if err != nil {
		t.Fatalf("NewSyncSource: %v", err)
	}
	hBare, err := inventory.NewHost(inventory.HostSpec{
		ID:          hBareID,
		Endpoint:    epBare,
		Aliases:     []inventory.Alias{aliasBare},
		Tags:        []inventory.Tag{tagBare},
		SyncSource:  algebraic.Some(ss),
		Description: "bare edge server",
	})
	if err != nil {
		t.Fatalf("NewHost bare: %v", err)
	}
	base.hosts = append(base.hosts, hBare)
	return &standaloneHostFakeEngine{
		fullP4FakeEngine: base,
		deleteHostDone:   make(chan string, 4),
	}
}

func (f *standaloneHostFakeEngine) DeleteHost(_ context.Context, req engine.DeleteAssetRequest) (engine.MutationResult, error) {
	f.opMu.Lock()
	f.deleteHostReqs = append(f.deleteHostReqs, req)
	f.opMu.Unlock()
	f.deleteHostDone <- req.ID
	return algebraic.Zero[engine.MutationResult](), nil
}

func TestModel_StandaloneHostBilingualModalsAndResultStatus(t *testing.T) {
	cat := mustLoadCatalog(t)
	bare := tui.HostItem{
		NodeID: "bare-edge", TargetSpec: "10.55.0.8:2222", HostID: "bare-edge",
		Endpoint: "10.55.0.8:2222", Origin: "host", Description: "bare edge server",
		SyncSourceLabel: "openssh:~/.ssh/config#bare-edge", IsStandaloneHost: true,
	}
	m := tui.NewModel(tui.ModelOptions{InitialView: tui.ViewHosts, InitialWidth: 120, InitialHeight: 36, Catalog: cat, Locale: domi18n.LocaleEn})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-3", Hosts: []tui.HostItem{bare}})

	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	if !m.ConfirmModalActive() {
		t.Fatal("独立 Host 按 d 应打开确认删除弹窗")
	}
	assertContainsAll(t, "EN delete host modal", m.View().Content, "Confirm Host Deletion", "Delete standalone host bare-edge?")
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	m = pressKey(m, tea.KeyPressMsg{Code: 'd', Text: "d"})
	assertContainsAll(t, "ZH delete host modal", m.View().Content, "确认删除独立主机", "确认删除独立主机 bare-edge？")
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = pressKey(m, tea.KeyPressMsg{Code: 'e', Text: "e"})
	if !m.NodeFormActive() {
		t.Fatal("独立 Host 按 e 应打开补绑节点表单")
	}
	assertContainsAll(t, "ZH bind host modal", m.View().Content, "将独立主机补绑为托管节点 — bare-edge", "10.55.0.8:2222", "bare edge server")
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	m = sendMsgToModel(m, tui.NodeMutationResultMsg{Kind: tui.NodeMutationDeleteHost, Target: "bare-edge", Revision: "rev-4"})
	assertContainsAll(t, "ZH host deleted status", m.View().Content, "已删除独立主机 bare-edge")
	m = sendMsgToModel(m, tui.NodeMutationResultMsg{Kind: tui.NodeMutationDeleteHost, Target: "bare-edge", Err: errors.New("still referenced")})
	assertContainsAll(t, "ZH host delete err", m.View().Content, "删除独立主机（bare-edge）", "still referenced")
}

func TestRun_StandaloneHostDeleteBindAndNodeCascadePrune_ZeroLeaks(t *testing.T) {
	defer goleak.VerifyNone(t)

	eng := newStandaloneHostFakeEngine(t)
	defer eng.bus.Close()

	items := tui.BuildHostItemsFromEntities(eng.hosts, eng.idents, eng.nodes)
	extMsgs := make(chan tea.Msg, 64)
	var out bytes.Buffer
	runErrCh := make(chan error, 1)

	err := conc.RunWait(context.Background(), func(_ context.Context, n *conc.Nursery) error {
		if err := n.Go(func(_ context.Context) error {
			runErrCh <- tui.Run(context.Background(), bindStandalone(tui.Config{
				Output: &out, DisableInput: true, DisableRenderer: true,
				DisableAltScreen: true, DisableSignalHandler: true, InitialTarget: "app-01", ExternalMsgs: extMsgs,
			}, eng))
			return nil
		}); err != nil {
			return err
		}

		<-eng.listCalledCh
		extMsgs <- tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: items}

		extMsgs <- tea.KeyPressMsg{Code: 'd', Text: "d"}
		extMsgs <- tea.KeyPressMsg{Code: 'y', Text: "y"}
		if got := <-eng.deleteDoneCh; got != "app-01" {
			t.Errorf("DeleteNode 目标期望 app-01，实际=%q", got)
		}
		<-eng.listCalledCh
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}

		extMsgs <- tea.KeyPressMsg{Code: 'j', Text: "j"}
		extMsgs <- tea.KeyPressMsg{Code: 'd', Text: "d"}
		extMsgs <- tea.KeyPressMsg{Code: 'y', Text: "y"}
		if got := <-eng.deleteHostDone; got != "bare-edge" {
			t.Errorf("DeleteHost 目标期望 bare-edge，实际=%q", got)
		}
		<-eng.listCalledCh
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEscape}

		extMsgs <- tea.KeyPressMsg{Code: 'e', Text: "e"}
		sendTextKeys(extMsgs, "edge-bound")
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
		if got := <-eng.upsertDoneCh; got != "edge-bound" {
			t.Errorf("补绑节点目标期望 edge-bound，实际=%q", got)
		}
		<-eng.listCalledCh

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
	assertStandaloneHostRecordedCalls(t, eng)
}

func assertStandaloneHostRecordedCalls(t *testing.T, eng *standaloneHostFakeEngine) {
	t.Helper()
	eng.opMu.Lock()
	defer eng.opMu.Unlock()

	if len(eng.deleteReqs) != 1 || eng.deleteReqs[0].ID != "app-01" ||
		!eng.deleteReqs[0].PruneOrphanedEntities || !eng.deleteReqs[0].DeleteUnusedSecrets {
		t.Fatalf("DeleteNode 级联清理标记失配: %+v", eng.deleteReqs)
	}
	if len(eng.deleteHostReqs) != 1 || eng.deleteHostReqs[0].ID != "bare-edge" {
		t.Fatalf("DeleteHost 请求失配: %+v", eng.deleteHostReqs)
	}
	if len(eng.upsertReqs) != 1 {
		t.Fatalf("期望 1 次补绑 Upsert 请求，实际=%d", len(eng.upsertReqs))
	}
	up := eng.upsertReqs[0]
	if !up.GCUnreferencedOldSecrets || up.PruneOrphanedEntities {
		t.Fatalf("补绑 Upsert 标记失配: gc=%v prune=%v", up.GCUnreferencedOldSecrets, up.PruneOrphanedEntities)
	}
	if up.Host.ID().String() != "bare-edge" || up.Node.ID().String() != "edge-bound" || !up.Node.HostRef().Equal(up.Host.ID()) {
		t.Fatalf("补绑节点与原 Host 关联失配: host=%s node=%s ref=%s", up.Host.ID(), up.Node.ID(), up.Node.HostRef())
	}
	var gotAliases, gotTags []string
	for _, a := range up.Host.Aliases() {
		gotAliases = append(gotAliases, a.String())
	}
	for _, tag := range up.Host.Tags() {
		gotTags = append(gotTags, tag.String())
	}
	if !slices.Equal(gotAliases, []string{"edge-alias"}) || !slices.Equal(gotTags, []string{"dc-bj"}) || up.Host.SyncSource().IsNone() {
		t.Fatalf("补绑未保留原 Host 元数据: aliases=%v tags=%v sync=%v", gotAliases, gotTags, up.Host.SyncSource())
	}
	if !strings.Contains(up.ScopeSummary, "edge-bound") {
		t.Fatalf("ScopeSummary 异常: %q", up.ScopeSummary)
	}
}
