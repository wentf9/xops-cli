package tui_test

import (
	"bytes"
	"context"
	"slices"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/conc"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

// TestTUI_HostAliasTagIsolationOpenSSHMergeAndDerivedCanMutate 验证：
//  1. Host.Aliases 与 Host.Tags 独立存放在 HostItem 只读字段，参与 MatchesFilter，且 OpenEdit 绝不污染 Node.Aliases/Node.Tags；
//  2. OpenSSH 虚拟主机合并为严格只读条目（CanMutate==false），自动剔除被托管资产遮蔽的同名别名；
//  3. OriginOpenSSHDerived 节点与 OriginManaged 一致具备 CanMutate()==true。
func TestTUI_HostAliasTagIsolationOpenSSHMergeAndDerivedCanMutate(t *testing.T) {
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
	nID, _ := inventory.ParseNodeID("web-1")
	nAlias, _ := inventory.ParseAlias("web-alias")
	nTag, _ := inventory.ParseTag("node-app")
	nManaged, err := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hID, IdentityRef: iID, Aliases: []inventory.Alias{nAlias}, Tags: []inventory.Tag{nTag}, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(managed): %v", err)
	}
	nDerID, _ := inventory.ParseNodeID("ssh-derived")
	derOrigin, _ := inventory.NewOriginOpenSSHDerived("ssh-derived", "~/.ssh/config")
	nDerived, err := inventory.NewNode(inventory.NodeSpec{
		ID: nDerID, HostRef: hID, IdentityRef: iID, Origin: derOrigin,
	})
	if err != nil {
		t.Fatalf("NewNode(derived): %v", err)
	}

	items := tui.BuildHostItemsFromEntities([]inventory.Host{host}, []inventory.Identity{ident}, []inventory.Node{nManaged, nDerived})
	assertTUIHostAliasTagAndDerived(t, items)
	assertTUIOpenSSHVirtualMerge(t, items, hEP)
}

func assertTUIHostAliasTagAndDerived(t *testing.T, items []tui.HostItem) {
	t.Helper()
	var webItem, derItem tui.HostItem
	for _, it := range items {
		switch it.NodeID {
		case "web-1":
			webItem = it
		case "ssh-derived":
			derItem = it
		}
	}
	if !slices.Equal(webItem.HostAliases, []string{"h-web-vip"}) || !slices.Equal(webItem.HostTags, []string{"host-zone-a"}) {
		t.Fatalf("HostItem 只读 HostAliases/HostTags 失配: aliases=%v tags=%v", webItem.HostAliases, webItem.HostTags)
	}
	if !webItem.MatchesFilter("h-web-vip") || !webItem.MatchesFilter("host-zone-a") {
		t.Fatal("MatchesFilter 必须支持匹配 Host.Aliases 与 Host.Tags")
	}
	var form tuiform.NodeForm
	form.OpenEdit(webItem)
	if form.Value(tuiform.NodeFieldAliases) != "web-alias" || form.Value(tuiform.NodeFieldTags) != "node-app" {
		t.Fatalf("OpenEdit 严禁将 Host.Aliases/Host.Tags 污染进可编辑节点表单: aliases=%q tags=%q",
			form.Value(tuiform.NodeFieldAliases), form.Value(tuiform.NodeFieldTags))
	}
	if !derItem.CanMutate() {
		t.Fatal("OriginOpenSSHDerived 节点必须具备 CanMutate()==true")
	}
}

func assertTUIOpenSSHVirtualMerge(t *testing.T, items []tui.HostItem, ep netaddr.Endpoint) {
	t.Helper()
	vhShadow, _ := engine.NewOpenSSHVirtualHost(engine.OpenSSHVirtualHostSpec{
		Alias: "web-alias", SourceFile: "~/.ssh/config", Layer: option.UnsetOptionLayer(),
	})
	vhOnly, _ := engine.NewOpenSSHVirtualHost(engine.OpenSSHVirtualHostSpec{
		Alias: "openssh-only", SourceFile: "~/.ssh/config", Endpoint: algebraic.Some(ep), Layer: option.UnsetOptionLayer(),
	})
	merged := tui.MergeHostItems(items, tui.BuildOpenSSHVirtualHostItems([]engine.OpenSSHVirtualHost{vhShadow, vhOnly}, items))
	if len(merged) != 3 {
		t.Fatalf("合并后应含 2 个托管节点 + 1 个未遮蔽 OpenSSH 虚拟主机，实际=%d", len(merged))
	}
	last := merged[2]
	if last.NodeID != "openssh-only" || last.CanMutate() || !last.IsOpenSSHVirtual {
		t.Fatalf("OpenSSH 虚拟主机条目属性失配: %+v", last)
	}
}

// TestTUI_InitialTargetBareHostFocusAndDerivedOriginPreservation 验证：
//  1. `xops tui --node 10.0.0.1` / `::1` / `[::1]` 能按端点主机部分精准聚焦 `10.0.0.1:22` / `[::1]:22`，
//     且带不同端口的 `10.0.0.1:2222` 不误匹配 `10.0.0.1:22`；
//  2. 编辑 OriginOpenSSHDerived 节点时，即使引擎未实现 InventorySnapshotClient，
//     NodeForm.BuildBundle 与控制器 UpsertManagedNodeBundle 均完整保留 OriginOpenSSHDerived 而不覆写为 OriginManaged。
func TestTUI_InitialTargetBareHostFocusAndDerivedOriginPreservation(t *testing.T) {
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

	assertDerivedOriginPreservedWithoutSnapshotClient(t)
}

func assertDerivedOriginPreservedWithoutSnapshotClient(t *testing.T) {
	t.Helper()
	hID, _ := inventory.ParseHostID("host-ssh-derived")
	ep, _ := netaddr.ParseEndpoint("10.30.0.1:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	iID, _ := inventory.ParseIdentityID("id-ssh-derived")
	uOps, _ := option.ParseUsername("ops")
	authAg, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iID, User: uOps, Auth: authAg})
	nID, _ := inventory.ParseNodeID("ssh-derived")
	derOrigin, _ := inventory.NewOriginOpenSSHDerived("ssh-derived-alias", "~/.ssh/config")
	node, _ := inventory.NewNode(inventory.NodeSpec{ID: nID, HostRef: hID, IdentityRef: iID, Origin: derOrigin})

	items := tui.BuildHostItemsFromEntities([]inventory.Host{host}, []inventory.Identity{ident}, []inventory.Node{node})
	if len(items) != 1 || items[0].NodeOrigin == nil {
		t.Fatalf("HostItem 未保留原 NodeOrigin: %+v", items)
	}

	// 1. 纯表单层：OpenEdit + BuildBundle 完整保留 OriginOpenSSHDerived 及其 BaseAlias/SourceFile。
	var form tuiform.NodeForm
	form.OpenEdit(items[0])
	bundle, err := form.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(derived): %v", err)
	}
	gotOrigin, ok := bundle.Node.Origin().(*inventory.OriginOpenSSHDerived)
	if !ok || gotOrigin.BaseAlias() != "ssh-derived-alias" || gotOrigin.SourceFile() != "~/.ssh/config" {
		t.Fatalf("BuildBundle 覆写或丢失了 OriginOpenSSHDerived 元数据: %T %+v", bundle.Node.Origin(), bundle.Node.Origin())
	}

	// 2. 端到端控制器层（fullP4FakeEngine 未实现 InventorySnapshotClient）：按键 e 编辑并回车保存，
	//    校验提交给 UpsertManagedNodeBundle 的 Node 保持 OriginOpenSSHDerived。
	eng := newFullP4FakeEngine(t)
	defer eng.bus.Close()
	eng.hosts = []inventory.Host{host}
	eng.idents = []inventory.Identity{ident}
	eng.nodes = []inventory.Node{node}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := driveDerivedEditSave(ctx, t, eng, items); err != nil {
		t.Fatalf("端到端编辑驱动失败: %v", err)
	}

	eng.opMu.Lock()
	reqs := slices.Clone(eng.upsertReqs)
	eng.opMu.Unlock()
	if len(reqs) != 1 || reqs[0].Node.OriginKind() != option.OriginOpenSSHDerived {
		t.Fatalf("缺失 InventorySnapshotClient 时编辑 OriginOpenSSHDerived 节点不得退化为 OriginManaged: reqs=%+v", reqs)
	}
}

func driveDerivedEditSave(ctx context.Context, t *testing.T, eng *fullP4FakeEngine, items []tui.HostItem) error {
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
		if got != "ssh-derived" {
			t.Errorf("UpsertManagedNodeBundle 目标期望 ssh-derived，实际=%q", got)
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
