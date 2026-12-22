package tuiform

import (
	"errors"
	"slices"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/engine"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func typeKeys(send func(tea.KeyPressMsg), s string) {
	for _, r := range s {
		send(tea.KeyPressMsg{Code: r, Text: string(r)})
	}
}

func focusField(nf *NodeForm, target NodeFormField) {
	for range NodeFormFieldCount {
		if nf.Focus() == target {
			return
		}
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	}
}

func TestNodeForm_FiveAuthModesCycleAndReadOnlyCredential(t *testing.T) {
	var nf NodeForm
	nf.OpenCreate()
	focusField(&nf, NodeFieldAuthMode)

	wantOrder := []string{
		AuthModeAgent,
		AuthModePrivateKey,
		AuthModePassword,
		AuthModePasswordRef,
		AuthModePasswordPrompt,
	}
	var gotForward []string
	for range len(wantOrder) {
		gotForward = append(gotForward, nf.AuthMode())
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	}
	if !slices.Equal(gotForward, wantOrder) || nf.AuthMode() != AuthModeAgent {
		t.Fatalf("正向轮换 5 档认证方式失配: got=%v wrapped=%q", gotForward, nf.AuthMode())
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	if nf.AuthMode() != AuthModePasswordPrompt {
		t.Fatalf("反向轮换期望 password_prompt，实际=%q", nf.AuthMode())
	}

	assertReadOnlyCredentialIgnored(t, &nf, AuthModePasswordPrompt)
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	assertReadOnlyCredentialIgnored(t, &nf, AuthModeAgent)
}

func assertReadOnlyCredentialIgnored(t *testing.T, nf *NodeForm, mode string) {
	t.Helper()
	focusField(nf, NodeFieldCredential)
	if !nf.FieldReadOnly(NodeFieldCredential) || nf.FocusedIsText() {
		t.Fatalf("%s 模式下 Credential 必须为只读且 FocusedIsText=false", mode)
	}
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "ignored")
	if nf.HandlePaste("pasted") {
		t.Fatalf("%s 模式下 Credential 不得接收粘贴", mode)
	}
	if vis, col := nf.FieldViewport(NodeFieldCredential, 20); vis != "" || col != 0 || nf.Value(NodeFieldCredential) != "" {
		t.Fatalf("%s 只读 Credential 视图或值非空: vis=%q col=%d val=%q", mode, vis, col, nf.Value(NodeFieldCredential))
	}
}

func TestNodeForm_PasswordMaskedBufferPasteViewportAndFullZeroing(t *testing.T) {
	var nf NodeForm
	nf.OpenCreate()
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	if nf.AuthMode() != AuthModePassword || cap(nf.secretBuf.buf) != maxMaskedPassphraseBytes {
		t.Fatalf("进入 password 模式应预分配固定容量 %d，实际 mode=%q cap=%d",
			maxMaskedPassphraseBytes, nf.AuthMode(), cap(nf.secretBuf.buf))
	}
	backing := nf.secretBuf.buf[:cap(nf.secretBuf.buf)]

	focusField(&nf, NodeFieldCredential)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "a密🔑b")
	assertAllZero(t, backing[len(nf.secretBuf.buf):], "password-type-tail")
	if &nf.secretBuf.buf[0] != &backing[0] {
		t.Fatal("password 输入期间发生堆扩容")
	}
	if nf.Value(NodeFieldCredential) != "****" || nf.CursorCol() != 4 || nf.SecretRuneCount() != 4 {
		t.Fatalf("掩码显示或光标异常: val=%q col=%d runes=%d", nf.Value(NodeFieldCredential), nf.CursorCol(), nf.SecretRuneCount())
	}
	if strings.Contains(nf.Value(NodeFieldCredential), "密") {
		t.Fatal("Value 不得暴露密码明文")
	}

	nf.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	assertAllZero(t, backing, "password-ctrl+u")
	if !nf.HandlePaste("\x1b[31m12\r\n34\x1b[0m\t567890") {
		t.Fatal("password 模式粘贴应返回 true")
	}
	if vis, col := nf.FieldViewport(NodeFieldCredential, 6); vis != "*****" || col != 5 {
		t.Fatalf("Viewport(6) 期望 (*****, 5)，实际=(%q, %d)", vis, col)
	}
	if nf.SecretRuneCount() != 10 {
		t.Fatalf("粘贴清洗后期望 10 字符，实际=%d", nf.SecretRuneCount())
	}

	assertPasswordZeroingTransitions(t, &nf)
}

func assertPasswordZeroingTransitions(t *testing.T, nf *NodeForm) {
	t.Helper()
	backing := nf.secretBuf.buf[:cap(nf.secretBuf.buf)]
	focusField(nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	assertAllZero(t, backing, "mode-switch-away")
	if nf.SecretByteLen() != 0 {
		t.Fatalf("切离 password 模式后字节数必须为 0，实际=%d", nf.SecretByteLen())
	}

	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	backing = nf.secretBuf.buf[:cap(nf.secretBuf.buf)]
	focusField(nf, NodeFieldCredential)
	nf.HandlePaste("EscSecret")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyEscape})
	assertAllZero(t, backing, "esc-close")

	openCases := []struct {
		name string
		open func()
	}{
		{"OpenCreate", func() { nf.OpenCreate() }},
		{"OpenBindHost", func() { nf.OpenBindHost(HostItem{HostID: "h-bare", Endpoint: "10.0.0.1:22"}) }},
		{"OpenEdit", func() { nf.OpenEdit(HostItem{NodeID: "n1", HostID: "h1", Endpoint: "10.0.0.1:22"}) }},
	}
	for _, tc := range openCases {
		nf.OpenCreate()
		focusField(nf, NodeFieldAuthMode)
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
		nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
		backing = nf.secretBuf.buf[:cap(nf.secretBuf.buf)]
		focusField(nf, NodeFieldCredential)
		nf.HandlePaste("BeforeReopen")
		tc.open()
		assertAllZero(t, backing, tc.name)
	}

	nf.OpenCreate()
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "pw-node")
	focusField(nf, NodeFieldEndpoint)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "10.2.0.9:22")
	focusField(nf, NodeFieldUser)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "ops")
	focusField(nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	backing = nf.secretBuf.buf[:cap(nf.secretBuf.buf)]
	focusField(nf, NodeFieldCredential)
	nf.HandlePaste("SubmitSecret!99")

	if _, err := nf.BuildBundle(); err == nil {
		t.Fatal("password 模式直接调用 BuildBundle 必须拒绝")
	} else if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeyTUIErrNodePasswordNeedsSaga {
		t.Fatalf("BuildBundle 错误键失配: ok=%v id=%q err=%v", ok, id, err)
	}

	bundle, secretBytes, err := nf.BuildBundleWithSecret()
	defer clear(secretBytes)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret: %v", err)
	}
	assertAllZero(t, backing, "submit-take")
	if !bundle.EnrollPassword || string(secretBytes) != "SubmitSecret!99" || nf.SecretByteLen() != 0 {
		t.Fatalf("提交取走结果异常: enroll=%v len=%d formLen=%d", bundle.EnrollPassword, len(secretBytes), nf.SecretByteLen())
	}
	ident, _ := bundle.Identity.Get()
	pw, ok := ident.Auth().(*inventory.AuthPassword)
	if !ok || pw.PasswordRef().IsSome() {
		t.Fatalf("NodeBundle 占位认证不得包含密文引用或明文: %#v", ident.Auth())
	}
}

func TestNodeForm_PasswordValidationAndEditRefAntiErasure(t *testing.T) {
	var nf NodeForm
	nf.OpenCreate()
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "pw-val")
	focusField(&nf, NodeFieldEndpoint)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "10.3.0.1:22")
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("HasPass")

	if _, sb, err := nf.BuildBundleWithSecret(); err == nil || sb != nil {
		t.Fatal("password 模式空 SSH User 必须失败关闭且不返密文")
	} else if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeyTUIErrNodeFormField {
		t.Fatalf("空 User 错误键失配: ok=%v id=%q err=%v", ok, id, err)
	}

	focusField(&nf, NodeFieldUser)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "ops")
	focusField(&nf, NodeFieldCredential)
	nf.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	if _, sb, err := nf.BuildBundleWithSecret(); err == nil || sb != nil {
		t.Fatal("password 模式空密码必须失败关闭")
	} else if id, ok := domi18n.ErrorID(err); !ok || id != i18n.KeyTUIErrNodePasswordEmpty {
		t.Fatalf("空密码错误键失配: ok=%v id=%q err=%v", ok, id, err)
	}

	g, _, _ := buildPasswordGraphFixture(t)
	items := BuildHostItemsFromGraph(g)
	var pwItem HostItem
	for _, it := range items {
		if it.NodeID == "solo" {
			pwItem = it
		}
	}
	nf.OpenEdit(pwItem)
	if nf.AuthMode() != AuthModePasswordRef || nf.Value(NodeFieldCredential) != "off/solo-old" {
		t.Fatalf("编辑已有 password_ref 节点应回填原引用: mode=%q cred=%q", nf.AuthMode(), nf.Value(NodeFieldCredential))
	}
	focusField(&nf, NodeFieldDescription)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "keep-ref")
	edited, sb, err := nf.BuildBundleWithSecret()
	if err != nil || sb != nil || edited.EnrollPassword || edited.AuthTouched {
		t.Fatalf("仅改描述不得触发 EnrollPassword 或改动 Auth: err=%v enroll=%v touched=%v", err, edited.EnrollPassword, edited.AuthTouched)
	}
	merged, err := MergeEditedNodeBundle(edited, g)
	if err != nil {
		t.Fatalf("MergeEditedNodeBundle: %v", err)
	}
	mIdent, _ := merged.Identity.Get()
	pw, ok := mIdent.Auth().(*inventory.AuthPassword)
	ref, hasRef := pw.PasswordRef().Get()
	if !ok || !hasRef || ref.String() != "off/solo-old" {
		t.Fatalf("编辑描述必须保留原 password_ref: %#v", mIdent.Auth())
	}
}

func TestPlanPasswordNodeBundleGraph_AllCases(t *testing.T) {
	g, oldSoloRef, sharedRef := buildPasswordGraphFixture(t)
	newRef, _ := secret.ParseRef("off/new-secret")
	pwAuth, _ := inventory.NewAuthPassword(newRef)

	assertPlanCreateAndBind(t, g, pwAuth)
	assertPlanEditExclusiveAndSynced(t, g, pwAuth, oldSoloRef)
	assertPlanEditExclusiveSyncedIDAndHostPrune(t, pwAuth)
	assertPlanEditSharedProtectsSibling(t, g, pwAuth, sharedRef)
	assertPlanEditErrors(t, g, pwAuth)
}

func buildPasswordGraphFixture(t *testing.T) (g inventory.Graph, soloRef, sharedRef secret.Ref) {
	t.Helper()
	soloRef, _ = secret.ParseRef("off/solo-old")
	sharedRef, _ = secret.ParseRef("off/shared-old")
	soloAuth, _ := inventory.NewAuthPassword(soloRef)
	sharedAuth, _ := inventory.NewAuthPassword(sharedRef)
	uOps, _ := option.ParseUsername("ops")

	hSoloID, _ := inventory.ParseHostID("host-solo")
	hSoloEP, _ := netaddr.ParseEndpoint("10.50.0.1:22")
	hSolo, _ := inventory.NewHost(inventory.HostSpec{ID: hSoloID, Endpoint: hSoloEP})
	hSharedID, _ := inventory.ParseHostID("host-shared")
	hSharedEP, _ := netaddr.ParseEndpoint("10.50.0.2:22")
	hShared, _ := inventory.NewHost(inventory.HostSpec{ID: hSharedID, Endpoint: hSharedEP})
	hBareID, _ := inventory.ParseHostID("host-bare")
	hBareEP, _ := netaddr.ParseEndpoint("10.50.0.9:22")
	hBareTag, _ := inventory.ParseTag("bare-tag")
	hBare, _ := inventory.NewHost(inventory.HostSpec{ID: hBareID, Endpoint: hBareEP, Tags: []inventory.Tag{hBareTag}})

	idSoloID, _ := inventory.ParseIdentityID("id-solo")
	idSolo, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idSoloID, User: uOps, Auth: soloAuth})
	idSharedID, _ := inventory.ParseIdentityID("id-shared")
	idShared, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idSharedID, User: uOps, Auth: sharedAuth})

	nSoloID, _ := inventory.ParseNodeID("solo")
	nSoloAlias, _ := inventory.ParseAlias("solo-gw")
	nSolo, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nSoloID, HostRef: hSoloID, IdentityRef: algebraic.Some(idSoloID),
		Aliases: []inventory.Alias{nSoloAlias}, Origin: inventory.NewOriginManaged(),
	})
	nShareAID, _ := inventory.ParseNodeID("share-a")
	nShareA, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nShareAID, HostRef: hSharedID, IdentityRef: algebraic.Some(idSharedID), Origin: inventory.NewOriginManaged(),
	})
	nShareBID, _ := inventory.ParseNodeID("share-b")
	pj, _ := option.ParseProxyJump("solo-gw")
	nShareB, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nShareBID, HostRef: hSharedID, IdentityRef: algebraic.Some(idSharedID), Proxy: pj, Origin: inventory.NewOriginManaged(),
	})

	var err error
	g, err = inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hSolo, hShared, hBare}, Identities: []inventory.Identity{idSolo, idShared},
		Nodes: []inventory.Node{nSolo, nShareA, nShareB}, KnownStores: []string{"off"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g, soloRef, sharedRef
}

func assertPlanCreateAndBind(t *testing.T, g inventory.Graph, pwAuth inventory.AuthMethod) {
	t.Helper()
	var nf NodeForm
	nf.OpenCreate()
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "new-pw")
	focusField(&nf, NodeFieldEndpoint)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "10.60.0.1:22")
	focusField(&nf, NodeFieldUser)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "ops")
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("pw123")
	b, sb, err := nf.BuildBundleWithSecret()
	clear(sb)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret(create): %v", err)
	}
	ng, oldRefs, err := PlanPasswordNodeBundleGraph(g, b, pwAuth)
	if err != nil || len(oldRefs) != 0 || len(ng.Nodes()) != 4 {
		t.Fatalf("Create 规划异常: err=%v old=%v nodes=%d", err, oldRefs, len(ng.Nodes()))
	}

	nf.OpenBindHost(HostItem{HostID: "host-bare", Endpoint: "10.50.0.9:22", Tags: []string{"bare-tag"}})
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "bound-pw")
	focusField(&nf, NodeFieldUser)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "ops")
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("pw456")
	bb, bsb, err := nf.BuildBundleWithSecret()
	clear(bsb)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret(bind): %v", err)
	}
	bg, bOld, err := PlanPasswordNodeBundleGraph(g, bb, pwAuth)
	if err != nil || len(bOld) != 0 || len(bg.Nodes()) != 4 {
		t.Fatalf("Bind 规划异常: err=%v old=%v nodes=%d", err, bOld, len(bg.Nodes()))
	}
	bareHost, ok := bg.LookupHost("host-bare")
	if !ok || len(bareHost.Tags()) != 1 || bareHost.Tags()[0].String() != "bare-tag" {
		t.Fatalf("Bind 未保留原独立主机标签: ok=%v host=%+v", ok, bareHost)
	}
}

func assertPlanEditExclusiveAndSynced(t *testing.T, g inventory.Graph, pwAuth inventory.AuthMethod, oldSoloRef secret.Ref) {
	t.Helper()
	items := BuildHostItemsFromGraph(g)
	var soloItem HostItem
	for _, it := range items {
		if it.NodeID == "solo" {
			soloItem = it
		}
	}
	var nf NodeForm
	nf.OpenEdit(soloItem)
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("NewSoloPass")
	b, sb, err := nf.BuildBundleWithSecret()
	clear(sb)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret(edit solo): %v", err)
	}
	ng, oldRefs, err := PlanPasswordNodeBundleGraph(g, b, pwAuth)
	if err != nil || len(oldRefs) != 1 || !oldRefs[0].Equal(oldSoloRef) {
		t.Fatalf("独占身份换密应回收 oldSoloRef: err=%v old=%v", err, oldRefs)
	}
	if len(ng.Identities()) != 2 {
		t.Fatalf("独占身份原地替换不应新增冗余身份: got=%d", len(ng.Identities()))
	}
}

func assertPlanEditExclusiveSyncedIDAndHostPrune(t *testing.T, pwAuth inventory.AuthMethod) {
	t.Helper()
	oldRef, _ := secret.ParseRef("off/sync-old")
	oldAuth, _ := inventory.NewAuthPassword(oldRef)
	uRoot, _ := option.ParseUsername("root")
	hOldID, _ := inventory.ParseHostID("host-root-10.70.0.1")
	epOld, _ := netaddr.ParseEndpoint("10.70.0.1:22")
	hOld, _ := inventory.NewHost(inventory.HostSpec{ID: hOldID, Endpoint: epOld})
	idOldID, _ := inventory.ParseIdentityID("id-root-10.70.0.1")
	idOld, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idOldID, User: uRoot, Auth: oldAuth})
	nOldID, _ := inventory.ParseNodeID("root-10.70.0.1")
	nOld, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nOldID, HostRef: hOldID, IdentityRef: algebraic.Some(idOldID), Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{hOld}, Identities: []inventory.Identity{idOld},
		Nodes: []inventory.Node{nOld}, KnownStores: []string{"off"},
	})
	if err != nil {
		t.Fatalf("NewGraph(synced): %v", err)
	}
	var nf NodeForm
	nf.OpenEdit(BuildHostItemsFromGraph(g)[0])
	nf.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "10.70.0.2:22")
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("SyncedNewPass")
	b, sb, err := nf.BuildBundleWithSecret()
	clear(sb)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret(synced): %v", err)
	}
	ng, oldRefs, err := PlanPasswordNodeBundleGraph(g, b, pwAuth)
	if err != nil || len(oldRefs) != 1 || !oldRefs[0].Equal(oldRef) {
		t.Fatalf("派生 ID 同步换密应回收 oldRef: err=%v old=%v", err, oldRefs)
	}
	if len(ng.Hosts()) != 1 || len(ng.Identities()) != 1 || ng.Hosts()[0].ID().Equal(hOldID) || ng.Identities()[0].ID().Equal(idOldID) {
		t.Fatalf("派生 ID 同步换密未裁剪旧孤儿 Host/Identity: hosts=%v idents=%v", ng.Hosts(), ng.Identities())
	}
}

func assertPlanEditSharedProtectsSibling(t *testing.T, g inventory.Graph, pwAuth inventory.AuthMethod, sharedRef secret.Ref) {
	t.Helper()
	items := BuildHostItemsFromGraph(g)
	var shareAItem HostItem
	for _, it := range items {
		if it.NodeID == "share-a" {
			shareAItem = it
		}
	}
	var nf NodeForm
	nf.OpenEdit(shareAItem)
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("NewShareAPass")
	b, sb, err := nf.BuildBundleWithSecret()
	clear(sb)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret(edit share-a): %v", err)
	}
	ng, oldRefs, err := PlanPasswordNodeBundleGraph(g, b, pwAuth)
	if err != nil || len(oldRefs) != 0 {
		t.Fatalf("共享身份换密不得回收共享密文: err=%v old=%v", err, oldRefs)
	}
	if len(ng.Identities()) != 3 {
		t.Fatalf("共享身份换密必须派生独占新身份: idents=%d", len(ng.Identities()))
	}
	if refs := ng.FindSecretReferences(sharedRef); len(refs) == 0 {
		t.Fatal("共享密文引用在兄弟节点上丢失")
	}
}

func assertPlanEditErrors(t *testing.T, g inventory.Graph, pwAuth inventory.AuthMethod) {
	t.Helper()
	items := BuildHostItemsFromGraph(g)
	var soloItem HostItem
	for _, it := range items {
		if it.NodeID == "solo" {
			soloItem = it
		}
	}
	var nf NodeForm
	nf.OpenEdit(soloItem)
	focusField(&nf, NodeFieldAliases)
	nf.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("DropAliasPass")
	bRef, sb1, err := nf.BuildBundleWithSecret()
	clear(sb1)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret(drop alias): %v", err)
	}
	if _, _, err := PlanPasswordNodeBundleGraph(g, bRef, pwAuth); !errors.Is(err, engine.ErrStillReferenced) {
		t.Fatalf("移除被 ProxyJump 引用的别名期望 ErrStillReferenced，实际=%v", err)
	}

	nf.OpenEdit(HostItem{
		NodeID: "ghost", HostID: "h-ghost", DirectIdentityID: algebraic.Some("id-ghost"),
		Endpoint: "10.9.9.9:22", User: "ops", AuthMode: AuthModePassword, IsManagedNode: true,
	})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("GhostPass")
	bGhost, sb2, err := nf.BuildBundleWithSecret()
	clear(sb2)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret(ghost): %v", err)
	}
	if _, _, err := PlanPasswordNodeBundleGraph(g, bGhost, pwAuth); !errors.Is(err, engine.ErrNotFound) {
		t.Fatalf("编辑不存在节点期望 ErrNotFound，实际=%v", err)
	}

	// Renaming a node directly referenced by ProxyJump must fail unless old ID is kept as alias.
	hJumpID, _ := inventory.ParseHostID("host-j")
	epJump, _ := netaddr.ParseEndpoint("10.50.0.10:22")
	hJump, _ := inventory.NewHost(inventory.HostSpec{ID: hJumpID, Endpoint: epJump})
	pjDirect, _ := option.ParseProxyJump("solo")
	nJumpID, _ := inventory.ParseNodeID("behind-solo")
	nJump, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nJumpID, HostRef: hJumpID, IdentityRef: g.Nodes()[1].IdentityRef(), Proxy: pjDirect, Origin: inventory.NewOriginManaged(),
	})
	gDirect, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: append(g.Hosts(), hJump), Identities: g.Identities(),
		Nodes: append(g.Nodes(), nJump), KnownStores: []string{"off"},
	})
	if err != nil {
		t.Fatalf("NewGraph(direct jump): %v", err)
	}
	nf.OpenEdit(soloItem)
	focusField(&nf, NodeFieldID)
	nf.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "solo-renamed")
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("RenamePass")
	bRenBlock, sb3, err := nf.BuildBundleWithSecret()
	clear(sb3)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret(rename block): %v", err)
	}
	if _, _, err := PlanPasswordNodeBundleGraph(gDirect, bRenBlock, pwAuth); !errors.Is(err, engine.ErrStillReferenced) {
		t.Fatalf("重命名被直接引用的节点（未保留旧 ID 别名）期望 ErrStillReferenced，实际=%v", err)
	}
	nf.OpenEdit(soloItem)
	focusField(&nf, NodeFieldID)
	nf.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "solo-renamed")
	focusField(&nf, NodeFieldAliases)
	typeKeys(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, ",solo")
	focusField(&nf, NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyLeft})
	focusField(&nf, NodeFieldCredential)
	nf.HandlePaste("RenamePassKeep")
	bRenOK, sb4, err := nf.BuildBundleWithSecret()
	clear(sb4)
	if err != nil {
		t.Fatalf("BuildBundleWithSecret(rename keep alias): %v", err)
	}
	if _, _, err := PlanPasswordNodeBundleGraph(gDirect, bRenOK, pwAuth); err != nil {
		t.Fatalf("重命名保留旧 ID 为别名应允许保存: %v", err)
	}
}
