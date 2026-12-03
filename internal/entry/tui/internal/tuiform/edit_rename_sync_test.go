package tuiform_test

import (
	"testing"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

// TestNodeForm_EditUnlockIDLiveDerivedSyncAndProbeDirty 验证 TUI 编辑态：
//  1. 修改 Endpoint/User 时自动实时联动预览派生 NodeID（如 root-10.0.0.1-10039 -> root-10.0.0.1-100392 / 新端口）；
//  2. 编辑脏态下 ProbeTarget() 改为探测实时 user@endpoint 而非旧/未保存的 NodeID；
//  3. 手动编辑 NodeFieldID 后不再被自动联动覆盖，且 MergeEditedNodeBundle 同步更新独占派生 HostID/IdentityID 并保留 Proxy。
func TestNodeForm_EditUnlockIDLiveDerivedSyncAndProbeDirty(t *testing.T) {
	defer goleak.VerifyNone(t)

	hID, _ := inventory.ParseHostID("host-root-10.0.0.1-10039")
	ep, _ := netaddr.ParseEndpoint("10.0.0.1:10039")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-root-10.0.0.1-10039")
	user, _ := option.ParseUsername("root")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: user, Auth: auth})

	gwID, _ := inventory.ParseNodeID("bastion")
	gwNode, _ := inventory.NewNode(inventory.NodeSpec{ID: gwID, HostRef: hID, IdentityRef: algebraic.Some(idID), Origin: inventory.NewOriginManaged()})
	nID, _ := inventory.ParseNodeID("root-10.0.0.1-10039")
	pj, _ := option.ParseProxyJump("bastion")
	// 单独独占 Host 与 Identity 以便验证派生 ID 同步。
	hSoloID, _ := inventory.ParseHostID("10.0.0.1-10039")
	hSolo, _ := inventory.NewHost(inventory.HostSpec{ID: hSoloID, Endpoint: ep})
	idSoloID, _ := inventory.ParseIdentityID("id-solo")
	idSolo, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idSoloID, User: user, Auth: auth})
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nID, HostRef: hSoloID, IdentityRef: algebraic.Some(idSoloID), Proxy: pj, Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host, hSolo}, Identities: []inventory.Identity{ident, idSolo}, Nodes: []inventory.Node{gwNode, node},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	items := tuiform.BuildHostItemsFromEntities(g.Hosts(), g.Identities(), g.Nodes())
	var targetItem tuiform.HostItem
	for _, it := range items {
		if it.NodeID == "root-10.0.0.1-10039" {
			targetItem = it
		}
	}
	var nf tuiform.NodeForm
	nf.OpenEdit(targetItem)
	if nf.ProbeTarget() != "root-10.0.0.1-10039" {
		t.Fatalf("未改动前 ProbeTarget 应返回原 NodeID，实际=%q", nf.ProbeTarget())
	}

	// 在 Endpoint 末尾退格去掉 '9' 再输入 '8'：10.0.0.1:10039 -> 10.0.0.1:10038，界面 NodeID 应自动实时同步为 root-10.0.0.1-10038。
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	nf.HandleKey(tea.KeyPressMsg{Code: '8', Text: "8"})
	if nf.Value(tuiform.NodeFieldEndpoint) != "10.0.0.1:10038" {
		t.Fatalf("Endpoint = %q, want 10.0.0.1:10038", nf.Value(tuiform.NodeFieldEndpoint))
	}
	if nf.Value(tuiform.NodeFieldID) != "root-10.0.0.1-10038" {
		t.Fatalf("派生 NodeID 应自动实时预览同步为 root-10.0.0.1-10038，实际=%q", nf.Value(tuiform.NodeFieldID))
	}
	if nf.ProbeTarget() != "root@10.0.0.1:10038" {
		t.Fatalf("脏态 ProbeTarget 应探测实时 user@endpoint，实际=%q", nf.ProbeTarget())
	}

	edited, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle: %v", err)
	}
	merged, err := tuiform.MergeEditedNodeBundle(edited, g)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle: %v", err)
	}
	var zeroNodeID inventory.NodeID
	if merged.OrigNodeID.OrElse(zeroNodeID).String() != "root-10.0.0.1-10039" || merged.Node.ID().String() != "root-10.0.0.1-10038" {
		t.Fatalf("MergeEditedNodeBundle 改名信息失配: orig=%v next=%s", merged.OrigNodeID, merged.Node.ID())
	}
	if merged.Host.ID().String() != "10.0.0.1-10038" {
		t.Fatalf("独占派生 HostID 应同步为 10.0.0.1-10038，实际=%s", merged.Host.ID())
	}
	if !option.EqualProxyRoute(merged.Node.Proxy(), pj) {
		t.Fatalf("编辑态合并必须无损保留 Proxy: %v", merged.Node.Proxy())
	}

	assertManualEditLocksDerivedID(t, &nf)
}

func assertManualEditLocksDerivedID(t *testing.T, nf *tuiform.NodeForm) {
	t.Helper()
	// 切换焦点至 NodeFieldID 并手动修改，验证编辑态解锁且不再被后续 Endpoint 变动覆盖。
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyUp})
	nf.HandleKey(tea.KeyPressMsg{Code: 'x', Text: "x"})
	manualID := nf.Value(tuiform.NodeFieldID)
	if manualID != "root-10.0.0.1-10038x" {
		t.Fatalf("编辑态 NodeFieldID 必须已解锁可手改，实际=%q", manualID)
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyDown})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	nf.HandleKey(tea.KeyPressMsg{Code: '7', Text: "7"})
	if nf.Value(tuiform.NodeFieldID) != manualID {
		t.Fatalf("手改 NodeID 后不得再被自动联动覆盖: got=%q want=%q", nf.Value(tuiform.NodeFieldID), manualID)
	}

	// 验证 TUI P2/P3 回归：
	// 1. 仅改 NodeID 不改变 Endpoint/User 时，ProbeTarget() 仍保持原 NodeID（防多节点端点误报 AmbiguousTarget）；
	// 2. <user>-<host> 模板改 IP 再回退 IP 同时改端口时，NodeFieldID 必须回退原 ID 而非滞留过期中间值。
	var nf2 tuiform.NodeForm
	nf2.OpenEdit(tuiform.HostItem{
		NodeID: "root-10.0.0.1", HostID: "host-root-10.0.0.1", IdentityID: "id-root-10.0.0.1",
		Endpoint: "10.0.0.1:22", User: "root", AuthMode: tuiform.AuthModeAgent, IsManagedNode: true,
	})
	// 先改 IP -> root-10.0.0.2（10.0.0.1:22 -> 删除 :22 再改末位 IP）。
	for range 4 {
		nf2.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	}
	for _, r := range "2:22" {
		nf2.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	if nf2.Value(tuiform.NodeFieldID) != "root-10.0.0.2" {
		t.Fatalf("预期联动为 root-10.0.0.2，实际=%q", nf2.Value(tuiform.NodeFieldID))
	}
	// 再改回 10.0.0.1 同时将端口改为 2222：NodeID 必须回到 root-10.0.0.1 而非卡在 root-10.0.0.2。
	for range 4 {
		nf2.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	}
	for _, r := range "1:2222" {
		nf2.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	if nf2.Value(tuiform.NodeFieldID) != "root-10.0.0.1" {
		t.Fatalf("回退 IP 但改端口后 NodeID 必须回退至 root-10.0.0.1，实际=%q", nf2.Value(tuiform.NodeFieldID))
	}

	var nf3 tuiform.NodeForm
	nf3.OpenEdit(tuiform.HostItem{
		NodeID: "prod-vm39", HostID: "h1", IdentityID: "i1",
		Endpoint: "10.0.0.1:10039", User: "root", AuthMode: tuiform.AuthModeAgent, IsManagedNode: true,
	})
	nf3.HandleKey(tea.KeyPressMsg{Code: tea.KeyUp})
	nf3.HandleKey(tea.KeyPressMsg{Code: 'x', Text: "x"})
	if got := nf3.ProbeTarget(); got != "prod-vm39" {
		t.Fatalf("仅改 NodeID 时 ProbeTarget 应保持原 NodeID prod-vm39，实际=%q", got)
	}
}
