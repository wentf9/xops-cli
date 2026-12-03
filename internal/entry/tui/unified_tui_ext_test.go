package tui_test

import (
	"bytes"
	"context"
	"slices"
	"strings"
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
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

// TestTUI_UnifiedViewProfileTagsEffectiveIdentityAndBilingualRender 验证 ADR-021 统一资产视图与双语渲染：
//  1. Host.Aliases/Host.Tags 与 Profile.Tags 完整参与 MatchesFilter 与列表展示，但 OpenEdit 绝不污染可编辑 Node.Aliases/Node.Tags；
//  2. 省略 Node.IdentityRef 的节点统一经 Graph.EffectiveNodeIdentity 解析用户展示，而 OpenEdit 保持 SSH User 留空；
//  3. Hosts 视图与 NodeForm 弹窗在英文与简体中文间热切时完整展示 DefaultIdentity、Profiles、只读 SyncSource 与可选身份提示。
func TestTUI_UnifiedViewProfileTagsEffectiveIdentityAndBilingualRender(t *testing.T) {
	defer goleak.VerifyNone(t)

	hID, _ := inventory.ParseHostID("h-web")
	hAlias, _ := inventory.ParseAlias("h-web-vip")
	hTag, _ := inventory.ParseTag("host-zone-a")
	hEP, _ := netaddr.ParseEndpoint("10.20.0.1:22")
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: hID, Endpoint: hEP, Aliases: []inventory.Alias{hAlias}, Tags: []inventory.Tag{hTag},
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	iID, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: uOps, Auth: authAg})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pID, _ := inventory.ParseProfileID("prod-base")
	pTag, _ := inventory.ParseTag("profile-prod")
	prof, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pID, IdentityRef: algebraic.Some(iID), Tags: []inventory.Tag{pTag},
	})
	if err != nil {
		t.Fatalf("NewProfile: %v", err)
	}
	nSync, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "openssh", SourceKey: "/home/ops/.ssh/config", ExternalID: "web-1",
	})
	if err != nil {
		t.Fatalf("NewSyncSource: %v", err)
	}
	nID, _ := inventory.ParseNodeID("web-1")
	nAlias, _ := inventory.ParseAlias("web-alias")
	nTag, _ := inventory.ParseTag("node-app")
	nManaged, err := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{pID}, Aliases: []inventory.Alias{nAlias}, Tags: []inventory.Tag{nTag},
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(nSync),
	})
	if err != nil {
		t.Fatalf("NewNode: %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Profiles: []inventory.Profile{prof}, DefaultIdentity: algebraic.Some(iID),
		Nodes: []inventory.Node{nManaged},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	items := tui.BuildHostItemsFromGraph(g)
	assertTUIUnifiedHostIsolation(t, items)
	assertTUIUnifiedBilingualViews(t, items)
}

func assertTUIUnifiedHostIsolation(t *testing.T, items []tui.HostItem) {
	t.Helper()
	if len(items) != 1 {
		t.Fatalf("期望 1 条托管主机，实际=%d", len(items))
	}
	webItem := items[0]
	if !slices.Equal(webItem.HostAliases, []string{"h-web-vip"}) || !slices.Equal(webItem.HostTags, []string{"host-zone-a"}) {
		t.Fatalf("HostItem 只读 HostAliases/HostTags 失配: aliases=%v tags=%v", webItem.HostAliases, webItem.HostTags)
	}
	if !webItem.IdentityInherited || webItem.User != "ops" || !slices.Equal(webItem.Profiles, []string{"prod-base"}) {
		t.Fatalf("HostItem 继承身份或模板失配: %+v", webItem)
	}
	if !webItem.MatchesFilter("h-web-vip") || !webItem.MatchesFilter("host-zone-a") ||
		!webItem.MatchesFilter("profile-prod") || !webItem.MatchesFilter("prod-base") || !webItem.MatchesFilter("ops") {
		t.Fatal("MatchesFilter 必须支持匹配 Host.Aliases/Host.Tags/Profile.Tags/Profiles 与 EffectiveNodeIdentity")
	}
	var form tuiform.NodeForm
	form.OpenEdit(webItem)
	if form.Value(tuiform.NodeFieldAliases) != "web-alias" || form.Value(tuiform.NodeFieldTags) != "node-app" ||
		form.Value(tuiform.NodeFieldUser) != "" || form.Value(tuiform.NodeFieldProfiles) != "prod-base" {
		t.Fatalf("OpenEdit 不得污染 Node.Aliases/Tags 或覆盖继承身份留空语义: aliases=%q tags=%q user=%q profiles=%q",
			form.Value(tuiform.NodeFieldAliases), form.Value(tuiform.NodeFieldTags),
			form.Value(tuiform.NodeFieldUser), form.Value(tuiform.NodeFieldProfiles))
	}
}

func assertTUIUnifiedBilingualViews(t *testing.T, items []tui.HostItem) {
	t.Helper()
	cat := mustLoadCatalog(t)
	m := tui.NewModel(tui.ModelOptions{
		InitialView: tui.ViewHosts, InitialWidth: 160, InitialHeight: 36, Catalog: cat, Locale: domi18n.LocaleEn,
	})
	m = sendMsgToModel(m, tui.InventoryLoadedMsg{Revision: "rev-2", DefaultIdentity: "id-ops", Hosts: items})
	if m.DefaultIdentity() != "id-ops" {
		t.Fatalf("DefaultIdentity=%q, want id-ops", m.DefaultIdentity())
	}
	enHosts := m.View().Content
	assertContainsAll(t, "EN unified hosts view", enHosts,
		"[default_identity=id-ops]", "profiles=prod-base", "sync=openssh:/home/ops/.ssh/config#web-1", "profile-prod",
	)

	// 打开编辑表单，验证英文 Profiles、只读 SyncSource 与可选身份继承提示。
	m = pressKey(m, tea.KeyPressMsg{Code: 'e', Text: "e"})
	enForm := m.View().Content
	assertContainsAll(t, "EN node form", enForm,
		"Profiles (comma)", "Sync Source (read-only)", "openssh:/home/ops/.ssh/config#web-1",
		"Leave SSH User blank to inherit from Profiles or Default Identity",
	)
	m = pressKey(m, tea.KeyPressMsg{Code: tea.KeyEscape})

	// 热切简体中文，校验主机列表与表单实时中文化。
	m = pressKey(m, tea.KeyPressMsg{Code: 'L', Text: "L"})
	zhHosts := m.View().Content
	assertContainsAll(t, "ZH unified hosts view", zhHosts,
		"[默认身份=id-ops]", "模板=prod-base", "同步=openssh:/home/ops/.ssh/config#web-1",
	)
	m = pressKey(m, tea.KeyPressMsg{Code: 'e', Text: "e"})
	zhForm := m.View().Content
	assertContainsAll(t, "ZH node form", zhForm,
		"复用模板（逗号分隔）", "同步来源（只读）", "SSH 用户名留空时将从复用模板或默认身份继承",
	)
	if strings.Contains(zhForm, "Leave SSH User blank") {
		t.Fatalf("中文表单不得残留英文提示:\n%s", zhForm)
	}
}

// TestTUI_InitialTargetBareHostFocusAndSyncProfileOptionalIdentityPreservation 验证：
//  1. `xops tui --node 10.0.0.1` / `::1` / `[::1]` 能按端点主机部分精准聚焦 `10.0.0.1:22` / `[::1]:22`，
//     且带不同端口的 `10.0.0.1:2222` 不误匹配 `10.0.0.1:22`；
//  2. 编辑带 SyncSource + Profiles + 省略 IdentityRef 的节点时，即使引擎未实现 InventorySnapshotClient，
//     NodeForm.BuildBundle 与控制器 UpsertManagedNodeBundle 均完整保留 SyncSource、Profiles 与 Identity=None。
func TestTUI_InitialTargetBareHostFocusAndSyncProfileOptionalIdentityPreservation(t *testing.T) {
	defer goleak.VerifyNone(t)

	hosts := []tui.HostItem{
		{NodeID: "alpha", HostID: "h-a", Endpoint: "10.0.0.9:22", TargetSpec: "alpha"},
		{NodeID: "beta", HostID: "h-b", Endpoint: "10.0.0.1:22", TargetSpec: "beta"},
		{NodeID: "gamma", HostID: "h-g", Endpoint: "[::1]:22", TargetSpec: "gamma"},
	}
	for _, tc := range []struct {
		target string
		want   string
	}{
		{"10.0.0.1", "beta"},
		{"::1", "gamma"},
		{"[::1]", "gamma"},
		{"10.0.0.1:2222", "alpha"}, // 端口不匹配时保持默认首项
	} {
		m := tui.NewModel(tui.ModelOptions{InitialTarget: tc.target})
		nextModel, _ := m.Update(tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: hosts})
		updated := nextModel.(tui.Model)
		if got := updated.SelectedTarget(); got != tc.want {
			t.Fatalf("InitialTarget=%q 聚焦目标=%q，期望=%q", tc.target, got, tc.want)
		}
	}

	assertSyncAndOptionalIdentityPreservedWithoutSnapshotClient(t)
}

func assertSyncAndOptionalIdentityPreservedWithoutSnapshotClient(t *testing.T) {
	t.Helper()
	hSync, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "openssh", SourceKey: "/home/ops/.ssh/config", ExternalID: "sync-host",
	})
	nSync, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "openssh", SourceKey: "/home/ops/.ssh/config", ExternalID: "sync-node",
	})
	hID, _ := inventory.ParseHostID("host-sync-node")
	ep, _ := netaddr.ParseEndpoint("10.30.0.1:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep, SyncSource: algebraic.Some(hSync)})
	pID, _ := inventory.ParseProfileID("corp-base")
	nID, _ := inventory.ParseNodeID("sync-node")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{pID}, Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(nSync),
	})

	items := tui.BuildHostItemsFromEntities([]inventory.Host{host}, nil, []inventory.Node{node})
	if len(items) != 1 || items[0].NodeSyncSource.IsNone() || !items[0].IdentityInherited {
		t.Fatalf("HostItem 未保留 SyncSource 或继承身份标志: %+v", items)
	}

	// 1. 纯表单层：OpenEdit + BuildBundle 完整保留 SyncSource、Profiles 与 Identity=None。
	var form tuiform.NodeForm
	form.OpenEdit(items[0])
	bundle, err := form.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(sync-node): %v", err)
	}
	if bundle.Identity.IsSome() || bundle.Node.IdentityRef().IsSome() ||
		!slices.Equal(bundle.Node.Profiles(), []inventory.ProfileID{pID}) ||
		!algebraic.EqualOption(bundle.Node.SyncSource(), algebraic.Some(nSync)) ||
		!algebraic.EqualOption(bundle.Host.SyncSource(), algebraic.Some(hSync)) {
		t.Fatalf("BuildBundle 丢失了 SyncSource/Profiles 或误建了 Identity: %+v", bundle)
	}

	// 2. 端到端控制器层（fullP4FakeEngine 未实现 InventorySnapshotClient）：按键 e 编辑并回车保存，
	//    校验提交给 UpsertManagedNodeBundle 的请求保持 Identity=None、Profiles 与 SyncSource。
	eng := newFullP4FakeEngine(t)
	defer eng.bus.Close()
	eng.hosts = []inventory.Host{host}
	eng.idents = nil
	eng.nodes = []inventory.Node{node}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := driveSyncedEditSave(ctx, t, eng, items); err != nil {
		t.Fatalf("端到端编辑驱动失败: %v", err)
	}

	eng.opMu.Lock()
	reqs := slices.Clone(eng.upsertReqs)
	eng.opMu.Unlock()
	if len(reqs) != 1 || reqs[0].Identity.IsSome() || reqs[0].Node.IdentityRef().IsSome() ||
		!slices.Equal(reqs[0].Node.Profiles(), []inventory.ProfileID{pID}) ||
		!algebraic.EqualOption(reqs[0].Node.SyncSource(), algebraic.Some(nSync)) ||
		!algebraic.EqualOption(reqs[0].Host.SyncSource(), algebraic.Some(hSync)) {
		t.Fatalf("缺失 InventorySnapshotClient 时编辑同步节点不得擦除 Profiles/SyncSource/可选 Identity: reqs=%+v", reqs)
	}
}

func driveSyncedEditSave(ctx context.Context, t *testing.T, eng *fullP4FakeEngine, items []tui.HostItem) error {
	t.Helper()
	extMsgs := make(chan tea.Msg, 16)
	runErrCh := make(chan error, 1)
	if err := conc.RunWait(ctx, func(runCtx context.Context, n *conc.Nursery) error {
		if gErr := n.Go(func(gCtx context.Context) error {
			var out bytes.Buffer
			runErrCh <- tui.Run(gCtx, tui.Config{
				Engine: eng, Output: &out, DisableInput: true, DisableRenderer: true,
				DisableAltScreen: true, DisableSignalHandler: true, ExternalMsgs: extMsgs,
			})
			return nil
		}); gErr != nil {
			return gErr
		}
		if err := waitChOrDone(runCtx, eng.listCalledCh); err != nil {
			return err
		}
		// 通过 ExternalMsgs 串行注入 InventoryLoadedMsg 再按键 e/Enter，消除异步 prog.Send 竞态。
		extMsgs <- tui.InventoryLoadedMsg{Revision: "rev-1", Hosts: items}
		extMsgs <- tea.KeyPressMsg{Code: 'e', Text: "e"}
		extMsgs <- tea.KeyPressMsg{Code: tea.KeyEnter}
		got, err := waitStrChOrDone(runCtx, eng.upsertDoneCh)
		if err != nil {
			return err
		}
		if got != "sync-node" {
			t.Errorf("UpsertManagedNodeBundle 目标期望 sync-node，实际=%q", got)
		}
		if err := waitChOrDone(runCtx, eng.listCalledCh); err != nil {
			return err
		}
		extMsgs <- tea.KeyPressMsg{Code: 'q', Text: "q"}
		close(extMsgs)
		return nil
	}); err != nil {
		return err
	}
	return <-runErrCh
}

func waitChOrDone(ctx context.Context, ch <-chan struct{}) error {
	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func waitStrChOrDone(ctx context.Context, ch <-chan string) (string, error) {
	select {
	case v := <-ch:
		return v, nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
