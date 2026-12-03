package tuiform_test

import (
	"testing"

	tea "charm.land/bubbletea/v2"
	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

// TestFindInitialHostIndex_CanonicalEndpointAndPortDistinction 验证 P2-9b：
//  1. 裸非规范 IPv6（2001:0db8::1、[2001:0db8:0:0:0:0:0:1]、fe80::0001%eth0）与大写 DNS 均按 RFC 5952/1123 规范等价命中；
//  2. 显式携带端口的端点目标（[2001:0db8::1]:2222 / WEB.EXAMPLE.COM:2222）严格区分端口，绝不误命中同主机异端口条目；
//  3. 非法方括号与前导零端口目标返回 -1。
func TestFindInitialHostIndex_CanonicalEndpointAndPortDistinction(t *testing.T) {
	defer goleak.VerifyNone(t)

	hosts := []tuiform.HostItem{
		{NodeID: "v6-default", Endpoint: "[2001:db8::1]:22", TargetSpec: "v6-default"},
		{NodeID: "v6-alt", Endpoint: "[2001:db8::1]:2222", TargetSpec: "v6-alt"},
		{NodeID: "v6-zone", Endpoint: "[fe80::1%eth0]:22", TargetSpec: "v6-zone"},
		{NodeID: "dns-default", Endpoint: "web.example.com:22", TargetSpec: "dns-default"},
		{NodeID: "dns-alt", Endpoint: "web.example.com:2222", TargetSpec: "dns-alt"},
	}

	cases := []struct {
		target string
		want   int
	}{
		{"2001:0db8::1", 0},
		{"[2001:0db8:0:0:0:0:0:1]", 0},
		{"2001:0DB8::0001", 0},
		{"[2001:0db8::1]:22", 0},
		{"[2001:0db8::1]:2222", 1},
		{"[2001:0db8:0:0:0:0:0:1]:2222", 1},
		{"[2001:0db8::1]:9999", -1},
		{"fe80::0001%eth0", 2},
		{"[fe80::0001%eth0]:22", 2},
		{"[fe80::0001%eth0]:2222", -1},
		{"WEB.EXAMPLE.COM", 3},
		{"WEB.EXAMPLE.COM:22", 3},
		{"WEB.EXAMPLE.COM:2222", 4},
		{"[192.0.2.1]", -1},
		{"[web.example.com]", -1},
		{"[::1", -1},
		{"10.0.0.1:022", -1},
	}
	for _, tc := range cases {
		if got := tuiform.FindInitialHostIndex(hosts, tc.target); got != tc.want {
			t.Fatalf("FindInitialHostIndex(%q) = %d, want %d", tc.target, got, tc.want)
		}
	}
}

// TestHostItemMatchesFilter_CanonicalIPv6AndPort 验证筛选栏粘贴非规范 IPv6 主机或带端口端点可精准检索规范条目。
func TestHostItemMatchesFilter_CanonicalIPv6AndPort(t *testing.T) {
	defer goleak.VerifyNone(t)

	v6Port22 := tuiform.HostItem{NodeID: "v6-22", Endpoint: "[2001:db8::1]:22"}
	v6Port2222 := tuiform.HostItem{NodeID: "v6-2222", Endpoint: "[2001:db8::1]:2222"}
	v6Zone := tuiform.HostItem{NodeID: "v6-zone", Endpoint: "[fe80::1%eth0]:22"}

	// 粘贴非规范裸 IPv6 或无端口方括号 IPv6：匹配同主机不同端口条目。
	for _, q := range []string{"2001:0db8::1", "[2001:0db8:0:0:0:0:0:1]", " 2001:0DB8::0001 "} {
		if !v6Port22.MatchesFilter(q) || !v6Port2222.MatchesFilter(q) {
			t.Fatalf("查询 %q 应同时命中 [2001:db8::1]:22 与 :2222", q)
		}
		if v6Zone.MatchesFilter(q) {
			t.Fatalf("查询 %q 不得误命中 [fe80::1%%eth0]:22", q)
		}
	}

	// 粘贴非规范带端口 IPv6：严格区分端口。
	if !v6Port22.MatchesFilter("[2001:0db8::1]:22") || v6Port2222.MatchesFilter("[2001:0db8::1]:22") {
		t.Fatal("[2001:0db8::1]:22 应仅命中端口 22 的条目")
	}
	if v6Port22.MatchesFilter("[2001:0db8::1]:2222") || !v6Port2222.MatchesFilter("[2001:0db8::1]:2222") {
		t.Fatal("[2001:0db8::1]:2222 应仅命中端口 2222 的条目")
	}
	if !v6Zone.MatchesFilter("fe80::0001%eth0") || !v6Zone.MatchesFilter("[fe80::0001%eth0]:22") {
		t.Fatalf("带区段非规范 IPv6 应命中 %s", v6Zone.Endpoint)
	}
	filtered := tuiform.FilterHosts([]tuiform.HostItem{v6Port22, v6Port2222, v6Zone}, "[2001:0db8::1]:22")
	if len(filtered) != 1 || filtered[0].NodeID != "v6-22" {
		t.Fatalf("FilterHosts([2001:0db8::1]:22) 失配: %+v", filtered)
	}
}

// TestNodeForm_RejectsMalformedBracketsAndAvoidsFalseDirtyState 验证表单端点严格校验与假脏态消除：
//  1. 拒绝 [192.0.2.1]、[example.com]、[::1、前导零端口等原 normalizeEndpointInput 绕过形态；
//  2. 编辑态将 "[2001:db8::1]:22" 改写为等价非规范形式 "2001:0db8::1" 或 "[2001:0db8:0:0:0:0:0:1]:22" 时，
//     ProbeTarget 保持原 NodeID（不误判脏态）且 BuildBundle().HostChanged == false；
//  3. 实际变更端口为 ":2222" 后正确进入脏态且 HostChanged == true。
func TestNodeForm_RejectsMalformedBracketsAndAvoidsFalseDirtyState(t *testing.T) {
	defer goleak.VerifyNone(t)

	for _, badEP := range []string{"[192.0.2.1]", "[example.com]", "[::1", "[::1]:022", "10.0.0.1:0", "10.0.0.1:022"} {
		var nf tuiform.NodeForm
		nf.OpenCreate()
		typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "bad-node")
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
		typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, badEP)
		if _, err := nf.BuildBundle(); err == nil {
			t.Fatalf("畸形端点 %q 必须被 BuildBundle 拒绝", badEP)
		}
	}

	// 验证非规范 IPv6 新建态正确规整并生成规范 ProbeTarget。
	var nfCreate tuiform.NodeForm
	nfCreate.OpenCreate()
	typeText(func(k tea.KeyPressMsg) { nfCreate.HandleKey(k) }, "v6-new")
	nfCreate.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nfCreate.HandleKey(k) }, "2001:0db8::1")
	nfCreate.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	typeText(func(k tea.KeyPressMsg) { nfCreate.HandleKey(k) }, "ops")
	if got := nfCreate.ProbeTarget(); got != "ops@[2001:db8::1]:22" {
		t.Fatalf("非规范 IPv6 新建态 ProbeTarget 期望 ops@[2001:db8::1]:22，实际=%q", got)
	}
	created, err := nfCreate.BuildBundle()
	if err != nil || created.Host.Endpoint().String() != "[2001:db8::1]:22" {
		t.Fatalf("非规范 IPv6 新建态 BuildBundle 失配: ep=%s err=%v", created.Host.Endpoint(), err)
	}

	// 编辑态等价改写（IPv6 非规范展开与大写 DNS）：零假脏态、HostChanged == false。
	assertEquivalentRewriteNotDirty(t, "v6-node", "[2001:db8::1]:22", "2001:0db8::1")
	assertEquivalentRewriteNotDirty(t, "v6-node", "[2001:db8::1]:22", "[2001:0db8:0:0:0:0:0:1]:22")
	assertEquivalentRewriteNotDirty(t, "dns-node", "web.example.com:22", "WEB.EXAMPLE.COM")

	// 编辑态真正修改端口：触发脏态与 HostChanged == true。
	var nfEdit tuiform.NodeForm
	nfEdit.OpenEdit(tuiform.HostItem{
		NodeID: "v6-node", HostID: "host-v6-node", IdentityID: "id-v6-node",
		Endpoint: "[2001:db8::1]:22", User: "ops", AuthMode: tuiform.AuthModeAgent, IsManagedNode: true,
	})
	replaceFocusedFormField(&nfEdit, "[2001:0db8::1]:2222")
	if got := nfEdit.ProbeTarget(); got != "ops@[2001:db8::1]:2222" {
		t.Fatalf("改端口后 ProbeTarget 期望 ops@[2001:db8::1]:2222，实际=%q", got)
	}
	edited, err := nfEdit.BuildBundle()
	if err != nil || !edited.HostChanged || edited.Host.Endpoint().String() != "[2001:db8::1]:2222" {
		t.Fatalf("改端口后应标记 HostChanged=true: changed=%v ep=%s err=%v", edited.HostChanged, edited.Host.Endpoint(), err)
	}
}

func assertEquivalentRewriteNotDirty(t *testing.T, nodeID, origEP, equivalentEP string) {
	t.Helper()
	var nf tuiform.NodeForm
	nf.OpenEdit(tuiform.HostItem{
		NodeID: nodeID, HostID: "host-" + nodeID, IdentityID: "id-" + nodeID,
		Endpoint: origEP, User: "ops", AuthMode: tuiform.AuthModeAgent, IsManagedNode: true,
	})
	replaceFocusedFormField(&nf, equivalentEP)
	if got := nf.ProbeTarget(); got != nodeID {
		t.Fatalf("等价改写 %q -> %q 不应触发脏态，ProbeTarget 期望 %q，实际=%q", origEP, equivalentEP, nodeID, got)
	}
	bundle, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("等价改写 %q -> %q BuildBundle 失败: %v", origEP, equivalentEP, err)
	}
	if bundle.HostChanged {
		t.Fatalf("等价改写 %q -> %q 不应置位 HostChanged", origEP, equivalentEP)
	}
}

func replaceFocusedFormField(nf *tuiform.NodeForm, next string) {
	for range len(nf.Value(nf.Focus())) {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	}
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, next)
}
