package tuiform_test

import (
	"errors"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
)

func TestSanitizeLogLineAndFilterLogs_FullANSI8BitBidiAndInvalidUTF8(t *testing.T) {
	raw := "ok\t" +
		"\x1b[31mER\x1b[0mROR " +
		"\x1b(B" +
		"\x1b]0;title\x07" +
		"\x1bPdcs\x1b\\" +
		"\u009b2J" +
		"\u009d0;osc8\u009c" +
		"\u0090dcs8\u009c" +
		"\u202erlo\u2066lri\ufeff" +
		"\u2028\u2029" +
		string([]byte{0xff, 0xfe}) +
		"end"
	got := tuiform.SanitizeLogLine(raw)
	if got != "ok    ERROR rlolriend" {
		t.Fatalf("SanitizeLogLine 结果异常: got=%q, want %q", got, "ok    ERROR rlolriend")
	}
	if strings.ContainsAny(got, "\x1b\u009b\u009d\u009c\u202e\u2066\ufeff\u2028\u2029\ufffd") {
		t.Fatalf("SanitizeLogLine 残留危险字符: %q", got)
	}
	if strings.Contains(got, "title") || strings.Contains(got, "osc8") || strings.Contains(got, "dcs8") {
		t.Fatalf("SanitizeLogLine 未剥离 OSC/DCS 载荷: %q", got)
	}

	logs := []engine.LogEntry{
		{NodeID: "app-1", Data: "\x1b[31mER\x1b[0mROR disk full"},
		{NodeID: "app-1", Data: "INFO ok"},
	}
	filtered := tuiform.FilterLogs(logs, "error")
	if len(filtered) != 1 || !strings.Contains(tuiform.SanitizeLogLine(filtered[0].Data), "ERROR") {
		t.Fatalf("FilterLogs 对 ANSI 切分词匹配失败: %+v", filtered)
	}
}

func TestNodeForm_CtrlSSubmitsAndEditMergePreservesAllFieldsAndForksSharedEntities(t *testing.T) {
	var nf tuiform.NodeForm
	nf.OpenCreate()
	if got := nf.HandleKey(tea.KeyPressMsg{Code: 's', Mod: tea.ModCtrl}); got != tuiform.ModalSubmitted {
		t.Fatalf("NodeForm 按 Ctrl+S 期望 ModalSubmitted，实际=%v", got)
	}

	graph, n1, n2 := buildRichSharedGraph(t)
	items := tuiform.BuildHostItemsFromGraph(graph)
	var item1 tuiform.HostItem
	for _, it := range items {
		if it.NodeID == n1.ID().String() {
			item1 = it
			break
		}
	}

	assertEditDescPreservesAllFields(t, &nf, item1, n1, graph)

	assertEditSharedForksEntities(t, &nf, item1, n2, graph)

	assertKeyboardInteractivePreservedOnEdit(t)
}

func assertEditDescPreservesAllFields(t *testing.T, nf *tuiform.NodeForm, item1 tuiform.HostItem, n1 inventory.Node, graph inventory.Graph) {
	t.Helper()
	nf.OpenEdit(item1)
	for nf.Focus() != tuiform.NodeFieldDescription {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
	nf.HandleKey(tea.KeyPressMsg{Code: '!', Text: "!"})
	editedDesc, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(edit desc): %v", err)
	}
	merged1, err := tuiform.MergeEditedNodeBundle(editedDesc, graph)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle(desc): %v", err)
	}
	assertMergedHostAndIdentityPreserved(t, merged1, n1)
	assertMergedNodeAdvancedFieldsPreserved(t, merged1.Node, n1)
}

func assertMergedHostAndIdentityPreserved(t *testing.T, merged tuiform.NodeBundle, n1 inventory.Node) {
	t.Helper()
	mIdent, hasIdent := merged.Identity.Get()
	n1IdentID, _ := n1.IdentityRef().Get()
	if !hasIdent || merged.Host.ID() != n1.HostRef() || !mIdent.ID().Equal(n1IdentID) {
		t.Fatalf("未修改 Host/Identity 时不应分叉 ID: host=%s hasIdent=%v ident=%s", merged.Host.ID(), hasIdent, mIdent.ID())
	}
	if len(merged.Host.Aliases()) != 1 || len(merged.Host.Tags()) != 1 || merged.Host.Description() != "shared-host-desc" || merged.Host.SyncSource().IsNone() {
		t.Fatalf("Host 未编辑字段或 SyncSource 丢失: aliases=%v tags=%v desc=%q sync=%v",
			merged.Host.Aliases(), merged.Host.Tags(), merged.Host.Description(), merged.Host.SyncSource())
	}
	if mIdent.SyncSource().IsNone() {
		t.Fatalf("Identity.SyncSource 丢失")
	}
	pk, ok := mIdent.Auth().(*inventory.AuthPrivateKey)
	if !ok || pk.Passphrase().IsNone() || len(pk.KeyPaths().Slice()) != 2 || len(pk.CertPaths()) != 1 {
		t.Fatalf("AuthPrivateKey INV-F1/多密钥/证书字段丢失: %#v", mIdent.Auth())
	}
}

func assertMergedNodeAdvancedFieldsPreserved(t *testing.T, got, want inventory.Node) {
	t.Helper()
	if !slices.Equal(got.Profiles(), want.Profiles()) || !algebraic.EqualOption(got.SyncSource(), want.SyncSource()) {
		t.Fatalf("Node Profiles/SyncSource 丢失: profs=%v sync=%v", got.Profiles(), got.SyncSource())
	}
	if p1, ok1 := got.Proxy().(*option.ProxyCommandSpec); !ok1 || p1.Command().String() != "nc %h %p" {
		t.Fatalf("Node Proxy 字段丢失: %#v", got.Proxy())
	}
	if !algebraic.EqualOption(got.Execution(), want.Execution()) ||
		!got.Options().Equal(want.Options()) ||
		!algebraic.EqualOption(got.PrivilegePasswordRef(), want.PrivilegePasswordRef()) {
		t.Fatalf("Node 高级字段（Execution/Options/PrivilegePasswordRef）丢失")
	}
	priv, ok := got.Privilege().Get()
	if !ok || priv.PromptPattern().IsNone() {
		t.Fatalf("Privilege.PromptPattern 丢失: %+v", got.Privilege())
	}
}

func assertEditSharedForksEntities(t *testing.T, nf *tuiform.NodeForm, item1 tuiform.HostItem, n2 inventory.Node, graph inventory.Graph) {
	t.Helper()
	nf.OpenEdit(item1)
	for range len(item1.Endpoint) {
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyBackspace})
	}
	for _, r := range "10.99.0.9:2222" {
		nf.HandleKey(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	nf.HandleKey(tea.KeyPressMsg{Code: '2', Text: "2"})
	editedShared, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(edit shared): %v", err)
	}
	merged2, err := tuiform.MergeEditedNodeBundle(editedShared, graph)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle(shared): %v", err)
	}
	mIdent, hasIdent := merged2.Identity.Get()
	n2IdentID, _ := n2.IdentityRef().Get()
	if !hasIdent || merged2.Host.ID() == n2.HostRef() || mIdent.ID().Equal(n2IdentID) {
		t.Fatalf("修改共享实体后必须分叉新 ID 以保护兄弟节点: host=%s hasIdent=%v ident=%s", merged2.Host.ID(), hasIdent, mIdent.ID())
	}
	if len(merged2.Host.Aliases()) != 0 || merged2.Host.SyncSource().IsSome() {
		t.Fatalf("分叉出的 Host 不得复制原 Host.Aliases 或 SyncSource: aliases=%v sync=%v", merged2.Host.Aliases(), merged2.Host.SyncSource())
	}
	if mIdent.SyncSource().IsSome() {
		t.Fatalf("分叉出的 Identity 不得复制原 SyncSource: %v", mIdent.SyncSource())
	}
	if _, ok := mIdent.Auth().(*inventory.AuthPrivateKey); !ok {
		t.Fatalf("仅改 User 未动认证时必须保留原 AuthPrivateKey（含 INV-F1）")
	}
}

func buildRichSharedGraph(t *testing.T) (inventory.Graph, inventory.Node, inventory.Node) {
	t.Helper()
	hSync, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "openssh", SourceKey: "/etc/ssh/corp.conf", ExternalID: "shared-host", OriginFile: "/etc/ssh/conf.d/core.conf",
	})
	if err != nil {
		t.Fatalf("NewSyncSource(host): %v", err)
	}
	idSync, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "openssh", SourceKey: "/etc/ssh/corp.conf", ExternalID: "shared-ident",
	})
	if err != nil {
		t.Fatalf("NewSyncSource(ident): %v", err)
	}
	nSync, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format: "openssh", SourceKey: "/etc/ssh/corp.conf", ExternalID: "node-1", OriginFile: "/etc/ssh/conf.d/core.conf",
	})
	if err != nil {
		t.Fatalf("NewSyncSource(node): %v", err)
	}
	hID, _ := inventory.ParseHostID("h-shared")
	hAlias, _ := inventory.ParseAlias("shared-alias")
	hTag, _ := inventory.ParseTag("tier-core")
	ep, _ := netaddr.ParseEndpoint("10.10.0.1:22")
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: hID, Endpoint: ep, Aliases: []inventory.Alias{hAlias}, Tags: []inventory.Tag{hTag},
		SyncSource: algebraic.Some(hSync), Description: "shared-host-desc",
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	idID, _ := inventory.ParseIdentityID("id-shared")
	user, _ := option.ParseUsername("ops")
	kp1, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	kp2, _ := inventory.ParseKeyPathSpec("~/.ssh/id_rsa")
	cert, _ := inventory.ParseCertPathSpec("~/.ssh/id_ed25519-cert.pub")
	passRef, _ := secret.NewRef("offline", "key-pass")
	var sum [32]byte
	sum[0] = 0x42
	fp := inventory.KeyFingerprintFromSHA256(sum)
	pb, _ := inventory.NewKeyPassphraseBinding(passRef, fp)
	authPK, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp1, kp2), algebraic.Some(pb), []inventory.CertPathSpec{cert})
	if err != nil {
		t.Fatalf("NewAuthPrivateKey: %v", err)
	}
	idTag, _ := inventory.ParseTag("id-tag")
	ident, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: idID, User: user, Auth: authPK, Tags: []inventory.Tag{idTag},
		SyncSource: algebraic.Some(idSync), Description: "shared-id-desc",
	})
	if err != nil {
		t.Fatalf("NewIdentity: %v", err)
	}
	pID, _ := inventory.ParseProfileID("corp-base")
	pTag, _ := inventory.ParseTag("profile-corp")
	prof, err := inventory.NewProfile(inventory.ProfileSpec{ID: pID, Tags: []inventory.Tag{pTag}})
	if err != nil {
		t.Fatalf("NewProfile: %v", err)
	}
	n1ID, _ := inventory.ParseNodeID("node-1")
	n2ID, _ := inventory.ParseNodeID("node-2")
	privPassRef, _ := secret.NewRef("offline", "doas-pass")
	privPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:        inventory.PrivilegePolicyDoas,
		PromptPattern: algebraic.Some(`doas.*password:`),
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy: %v", err)
	}
	launchProf, err := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: execution.InterpreterBash,
		Login:       execution.LoginModeLogin,
	})
	if err != nil {
		t.Fatalf("NewLaunchProfile: %v", err)
	}
	sanCmd, err := option.NewProxySanitizedCmd("nc %h %p")
	if err != nil {
		t.Fatalf("NewProxySanitizedCmd: %v", err)
	}
	proxyCmd, err := option.NewProxyCommandSpec(sanCmd)
	if err != nil {
		t.Fatalf("NewProxyCommandSpec: %v", err)
	}
	optLayer := option.UnsetOptionLayer().WithForwardAgent(true)
	n1, err := inventory.NewNode(inventory.NodeSpec{
		ID: n1ID, HostRef: hID, IdentityRef: algebraic.Some(idID),
		Profiles: []inventory.ProfileID{pID},
		Proxy:    proxyCmd, Execution: algebraic.Some(launchProf), Options: optLayer,
		Privilege: algebraic.Some(privPol), PrivilegePasswordRef: algebraic.Some(privPassRef),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(nSync), Description: "node-1-desc",
	})
	if err != nil {
		t.Fatalf("NewNode(n1): %v", err)
	}
	n2, err := inventory.NewNode(inventory.NodeSpec{
		ID: n2ID, HostRef: hID, IdentityRef: algebraic.Some(idID), Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode(n2): %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Profiles: []inventory.Profile{prof}, Nodes: []inventory.Node{n1, n2},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g, n1, n2
}

func assertKeyboardInteractivePreservedOnEdit(t *testing.T) {
	t.Helper()
	hID, _ := inventory.ParseHostID("h-mfa")
	ep, _ := netaddr.ParseEndpoint("10.20.0.2:22")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hID, Endpoint: ep})
	idID, _ := inventory.ParseIdentityID("id-mfa")
	user, _ := option.ParseUsername("admin")
	totpRef, _ := secret.NewRef("offline", "totp-seed")
	rule, _ := inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "otp", PromptPattern: "Verification code"}, totpRef)
	kbi, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](rule))
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idID, User: user, Auth: kbi})
	nID, _ := inventory.ParseNodeID("mfa-node")
	node, _ := inventory.NewNode(inventory.NodeSpec{ID: nID, HostRef: hID, IdentityRef: algebraic.Some(idID), Origin: inventory.NewOriginManaged()})
	g, err := inventory.NewGraph(inventory.GraphSpec{Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident}, Nodes: []inventory.Node{node}})
	if err != nil {
		t.Fatalf("NewGraph(mfa): %v", err)
	}
	items := tuiform.BuildHostItemsFromGraph(g)
	var nf tuiform.NodeForm
	nf.OpenEdit(items[0])
	edited, err := nf.BuildBundle()
	if err != nil {
		t.Fatalf("BuildBundle(mfa): %v", err)
	}
	merged, err := tuiform.MergeEditedNodeBundle(edited, g)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle(mfa): %v", err)
	}
	mIdent, ok := merged.Identity.Get()
	if !ok {
		t.Fatalf("编辑 MFA 节点未改动用户名时不得丢失 Identity")
	}
	if _, ok := mIdent.Auth().(*inventory.AuthKeyboardInteractive); !ok {
		t.Fatalf("编辑 MFA 节点未改动认证时不得降级 AuthKeyboardInteractive: %T", mIdent.Auth())
	}
}

func TestMergeBoundHostBundle_H4_RejectsExistingNodeIDAndAliasCollision(t *testing.T) {
	g, _, _ := buildRichSharedGraph(t)
	bareID, _ := inventory.ParseHostID("bare-01")
	bareEP, _ := netaddr.ParseEndpoint("10.10.0.99:22")
	bareHost, _ := inventory.NewHost(inventory.HostSpec{ID: bareID, Endpoint: bareEP})
	gWithBare, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: append(g.Hosts(), bareHost), Identities: g.Identities(), Profiles: g.Profiles(), Nodes: g.Nodes(),
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	user, _ := option.ParseUsername("ops")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idNew, _ := inventory.ParseIdentityID("id-node-1")
	identNew, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idNew, User: user, Auth: agentAuth})

	dupNID, _ := inventory.ParseNodeID("node-1")
	dupNode, _ := inventory.NewNode(inventory.NodeSpec{ID: dupNID, HostRef: bareID, IdentityRef: algebraic.Some(idNew), Origin: inventory.NewOriginManaged()})
	if _, err := tuiform.MergeBoundHostBundle(tuiform.NodeBundle{
		Host: bareHost, Identity: algebraic.Some(identNew), Node: dupNode, Mode: tuiform.BundleModeBindExistingHost,
	}, gWithBare); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("补绑碰撞既有 NodeID 期望 ErrAlreadyExists，实际=%v", err)
	}

	freshNID, _ := inventory.ParseNodeID("fresh-bound")
	dupAlias, _ := inventory.ParseAlias("node-2")
	aliasNode, _ := inventory.NewNode(inventory.NodeSpec{
		ID: freshNID, HostRef: bareID, IdentityRef: algebraic.Some(idNew),
		Aliases: []inventory.Alias{dupAlias}, Origin: inventory.NewOriginManaged(),
	})
	if _, err := tuiform.MergeBoundHostBundle(tuiform.NodeBundle{
		Host: bareHost, Identity: algebraic.Some(identNew), Node: aliasNode, Mode: tuiform.BundleModeBindExistingHost,
	}, gWithBare); !errors.Is(err, engine.ErrAlreadyExists) {
		t.Fatalf("补绑新别名碰撞既有节点期望 ErrAlreadyExists，实际=%v", err)
	}
}
