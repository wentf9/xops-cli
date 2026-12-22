package tuiform_test

import (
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
	"github.com/wentf9/xops-cli/internal/entry/tui/internal/tuiform"
	"github.com/wentf9/xops-cli/internal/i18n"
)

func buildRichOptionGraph(t *testing.T) inventory.Graph {
	t.Helper()
	h1ID, _ := inventory.ParseHostID("h-gw")
	ep1, _ := netaddr.ParseEndpoint("10.0.0.1:22")
	tagEdge, _ := inventory.ParseTag("edge")
	h1, err := inventory.NewHost(inventory.HostSpec{ID: h1ID, Endpoint: ep1, Tags: []inventory.Tag{tagEdge}})
	if err != nil {
		t.Fatalf("NewHost h1: %v", err)
	}
	h2ID, _ := inventory.ParseHostID("h-app")
	ep2, _ := netaddr.ParseEndpoint("10.0.0.2:22")
	h2, err := inventory.NewHost(inventory.HostSpec{ID: h2ID, Endpoint: ep2})
	if err != nil {
		t.Fatalf("NewHost h2: %v", err)
	}

	idAgentID, _ := inventory.ParseIdentityID("id-ops")
	uOps, _ := option.ParseUsername("ops")
	authAgent, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	idAgent, err := inventory.NewIdentity(inventory.IdentitySpec{ID: idAgentID, User: uOps, Auth: authAgent})
	if err != nil {
		t.Fatalf("NewIdentity agent: %v", err)
	}

	idKeyID, _ := inventory.ParseIdentityID("id-key")
	uDeploy, _ := option.ParseUsername("deploy")
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	authKey, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	idKey, err := inventory.NewIdentity(inventory.IdentitySpec{ID: idKeyID, User: uDeploy, Auth: authKey})
	if err != nil {
		t.Fatalf("NewIdentity key: %v", err)
	}

	idPwID, _ := inventory.ParseIdentityID("id-pw")
	uRoot, _ := option.ParseUsername("root")
	pwRef, _ := secret.ParseRef("off/root_pw")
	authPw, _ := inventory.NewAuthPassword(pwRef)
	idPw, err := inventory.NewIdentity(inventory.IdentitySpec{ID: idPwID, User: uRoot, Auth: authPw})
	if err != nil {
		t.Fatalf("NewIdentity pw: %v", err)
	}

	pCorpID, _ := inventory.ParseProfileID("corp-base")
	tagCorp, _ := inventory.ParseTag("corp")
	privSudo, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo, NonInteractive: true})
	pCorp, err := inventory.NewProfile(inventory.ProfileSpec{
		ID:          pCorpID,
		IdentityRef: algebraic.Some(idAgentID),
		Privilege:   algebraic.Some(privSudo),
		Tags:        []inventory.Tag{tagCorp},
		Description: "corporate baseline",
	})
	if err != nil {
		t.Fatalf("NewProfile corp: %v", err)
	}

	pJumpID, _ := inventory.ParseProfileID("prod-bastion")
	pj, _ := option.ParseProxyJump("gw-01")
	pJump, err := inventory.NewProfile(inventory.ProfileSpec{
		ID:          pJumpID,
		IdentityRef: algebraic.Some(idKeyID),
		Proxy:       pj,
		Description: "via bastion",
	})
	if err != nil {
		t.Fatalf("NewProfile jump: %v", err)
	}

	n1ID, _ := inventory.ParseNodeID("gw-01")
	tagGrpNet, _ := inventory.ParseTag("group-network")
	tagProd, _ := inventory.ParseTag("prod")
	n1, err := inventory.NewNode(inventory.NodeSpec{
		ID: n1ID, HostRef: h1ID, IdentityRef: algebraic.Some(idAgentID),
		Tags: []inventory.Tag{tagGrpNet, tagProd}, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode gw-01: %v", err)
	}

	n2ID, _ := inventory.ParseNodeID("app-01")
	tagGrpApp, _ := inventory.ParseTag("group-backend")
	tagLegacy, _ := inventory.ParseTag("legacy")
	n2, err := inventory.NewNode(inventory.NodeSpec{
		ID: n2ID, HostRef: h2ID, IdentityRef: algebraic.Some(idPwID),
		Profiles: []inventory.ProfileID{pCorpID},
		Tags:     []inventory.Tag{tagGrpApp, tagLegacy}, Origin: inventory.NewOriginManaged(),
	})
	if err != nil {
		t.Fatalf("NewNode app-01: %v", err)
	}

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{h1, h2}, Identities: []inventory.Identity{idAgent, idKey, idPw},
		Profiles: []inventory.Profile{pCorp, pJump}, Nodes: []inventory.Node{n1, n2},
		KnownStores: []string{"off"},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	return g
}

func TestInventoryOptions_BuildFromGraphAndMerge(t *testing.T) {
	g := buildRichOptionGraph(t)
	opts := tuiform.BuildInventoryOptionsFromGraph(g)

	if len(opts.Profiles) != 2 || opts.Profiles[0].ID != "corp-base" || opts.Profiles[1].ID != "prod-bastion" {
		t.Fatalf("Profiles 失配: %+v", opts.Profiles)
	}
	if opts.Profiles[0].User != "ops" || opts.Profiles[0].PrivilegeLabel != "sudo-nopass" || !slices.Equal(opts.Profiles[0].Tags, []string{"corp"}) {
		t.Fatalf("corp-base 摘要失配: %+v", opts.Profiles[0])
	}
	if opts.Profiles[1].User != "deploy" || opts.Profiles[1].ProxyLabel != "jump=gw-01" {
		t.Fatalf("prod-bastion 摘要失配: %+v", opts.Profiles[1])
	}
	if !slices.Equal(opts.Groups, []string{"backend", "network"}) {
		t.Fatalf("Groups 期望 [backend network]，实际=%v", opts.Groups)
	}
	if !slices.Equal(opts.NodeTags, []string{"corp", "edge", "legacy", "prod"}) {
		t.Fatalf("NodeTags 期望不含 group-* 前缀，实际=%v", opts.NodeTags)
	}
	if !slices.Equal(opts.Users, []string{"deploy", "ops", "root"}) {
		t.Fatalf("Users 失配: %v", opts.Users)
	}
	if !slices.Equal(opts.SecretRefs, []string{"off/root_pw"}) {
		t.Fatalf("SecretRefs 失配: %v", opts.SecretRefs)
	}
	if !slices.Equal(opts.KeyPaths, []string{"~/.ssh/id_ed25519"}) {
		t.Fatalf("KeyPaths 失配: %v", opts.KeyPaths)
	}

	// Fallback merge from HostItem alone (without Graph / Profiles list).
	merged := tuiform.MergeInventoryOptions(tuiform.InventoryOptions{}, nil, []tuiform.HostItem{
		{
			NodeID: "n1", User: "admin", KeyPath: "~/.ssh/alt", PasswordRef: "v/item",
			Profiles: []string{"fallback-prof"}, Tags: []string{"group-db", "canary"},
		},
	})
	if len(merged.Profiles) != 1 || merged.Profiles[0].ID != "fallback-prof" ||
		!slices.Equal(merged.Groups, []string{"db"}) ||
		!slices.Equal(merged.NodeTags, []string{"canary"}) ||
		!slices.Equal(merged.Users, []string{"admin"}) ||
		!slices.Equal(merged.KeyPaths, []string{"~/.ssh/alt"}) ||
		!slices.Equal(merged.SecretRefs, []string{"v/item"}) {
		t.Fatalf("HostItem 降级合并失配: %+v", merged)
	}
}

func TestBatchTagModal_SelectFilterCustomAndRemoveChoices(t *testing.T) {
	targets := []tuiform.HostItem{
		{NodeID: "n1", Tags: []string{"prod", "legacy"}},
		{NodeID: "n2", Tags: []string{"prod", "canary"}},
	}
	addOpts := tuiform.BuildBatchTagAddChoices([]string{"canary", "legacy", "prod", "staging"}, targets)
	remOpts := tuiform.BuildBatchTagRemoveChoices(targets)

	// "prod" is on 2/2 targets so it sorts AFTER partial/absent tags in Add choices.
	if len(addOpts) != 4 || addOpts[3].Value != "prod" || addOpts[3].MatchCount != 2 {
		t.Fatalf("AddChoices 排序或计数异常: %+v", addOpts)
	}
	// "prod" (2/2) sorts FIRST in Remove choices.
	if len(remOpts) != 3 || remOpts[0].Value != "prod" || remOpts[0].MatchCount != 2 {
		t.Fatalf("RemoveChoices 排序或计数异常: %+v", remOpts)
	}

	var bm tuiform.BatchTagModal
	bm.OpenWithOptions([]string{"n1", "n2"}, addOpts, remOpts)

	// Pure arrow + Space selection without typing.
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeyDown}) // legacy
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeyDown}) // staging
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if bm.AddText() != "staging" || !bm.IsOptionSelected("staging") {
		t.Fatalf("Space 应勾选 staging: add=%q", bm.AddText())
	}
	// Combine custom new tag + partial filter + Space replace.
	typeText(func(k tea.KeyPressMsg) { bm.HandleKey(k) }, ",new-tag,can")
	if vis := bm.VisibleOptions(); len(vis) != 1 || vis[0].Value != "canary" {
		t.Fatalf("输入 partial token 'can' 应过滤出 canary: %+v", vis)
	}
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if bm.AddText() != "staging,new-tag,canary" {
		t.Fatalf("Space 应将 'can' 替换为 'canary' 且保留自定义标签: got=%q", bm.AddText())
	}
	// Space with zero filter match must NOT inject illegal whitespace.
	typeText(func(k tea.KeyPressMsg) { bm.HandleKey(k) }, ",brandnew")
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if strings.Contains(bm.AddText(), " ") {
		t.Fatalf("无匹配时按 Space 不得插入空格: got=%q", bm.AddText())
	}

	// Tab to Remove tags and pick "prod" purely via Space.
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	if bm.Focus() != tuiform.BatchTagFocusRemove {
		t.Fatal("Tab 应切换到 Remove 字段")
	}
	bm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if bm.RemoveText() != "prod" {
		t.Fatalf("Remove 字段首项 Space 应选中 prod，实际=%q", bm.RemoveText())
	}

	add, rem, err := bm.ParseChanges()
	if err != nil || len(add) != 4 || len(rem) != 1 || rem[0].String() != "prod" {
		t.Fatalf("ParseChanges 异常: add=%v rem=%v err=%v", add, rem, err)
	}
}

func TestProfileBatchModal_SelectFilterDetachOrderAndMaxCap(t *testing.T) {
	profs := []tuiform.ProfileItem{
		{ID: "corp-base", User: "corpops", Description: "baseline"},
		{ID: "prod-bastion", User: "ops", ProxyLabel: "jump=gw-01"},
		{ID: "prof-extra", Tags: []string{"extra"}},
	}
	targets := []tuiform.HostItem{
		{NodeID: "k1", Profiles: []string{"prof-extra"}},
		{NodeID: "k2", Profiles: []string{"prof-extra"}},
	}
	attachOpts := tuiform.BuildBatchProfileChoices(profs, targets, false)
	detachOpts := tuiform.BuildBatchProfileChoices(profs, targets, true)

	if len(attachOpts) != 3 || attachOpts[2].Value != "prof-extra" {
		t.Fatalf("AttachChoices 应包含全部模板且已全覆盖的排在末尾: %+v", attachOpts)
	}
	if len(detachOpts) != 1 || detachOpts[0].Value != "prof-extra" || detachOpts[0].MatchCount != 2 {
		t.Fatalf("DetachChoices 应仅包含目标已挂载的模板: %+v", detachOpts)
	}

	var pm tuiform.ProfileBatchModal
	pm.OpenWithOptions([]string{"k1", "k2"}, attachOpts, detachOpts)

	// Filter by metadata ("jump"), toggle prod-bastion first, then corp-base second (order preserved).
	typeText(func(k tea.KeyPressMsg) { pm.HandleKey(k) }, "jump")
	if vis := pm.VisibleOptions(); len(vis) != 1 || vis[0].Value != "prod-bastion" {
		t.Fatalf("按代理元数据 'jump' 过滤应命中 prod-bastion: %+v", vis)
	}
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if pm.ProfilesText() != "prod-bastion" {
		t.Fatalf("Space 替换后期望 prod-bastion，实际=%q", pm.ProfilesText())
	}
	// After replacement all 3 options reappear; arrow up to corp-base and toggle.
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyUp})
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if pm.ProfilesText() != "prod-bastion,corp-base" {
		t.Fatalf("多选模板顺序必须保留勾选先后: got=%q", pm.ProfilesText())
	}
	// Toggle prod-bastion off.
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyDown})
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if pm.ProfilesText() != "corp-base" {
		t.Fatalf("取消勾选 prod-bastion 后期望 corp-base，实际=%q", pm.ProfilesText())
	}

	// Switch to Detach mode -> visible options switch to detachOpts only.
	pm.HandleKey(tea.KeyPressMsg{Code: 'u', Mod: tea.ModCtrl})
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if !pm.IsDetach() || len(pm.AllActiveOptions()) != 1 || pm.AllActiveOptions()[0].Value != "prof-extra" {
		t.Fatalf("切换 Detach 后候选应切为已挂载模板: detach=%v opts=%+v", pm.IsDetach(), pm.AllActiveOptions())
	}
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyTab})
	pm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if pm.ProfilesText() != "prof-extra" {
		t.Fatalf("Detach 模式 Space 应勾选 prof-extra，实际=%q", pm.ProfilesText())
	}

	// MaxNodeProfiles (8) cap enforcement.
	nineOpts := make([]tuiform.OptionChoice, 9)
	for i := range 9 {
		nineOpts[i] = tuiform.OptionChoice{Value: "p-" + string(rune('a'+i))}
	}
	pm.OpenWithOptions([]string{"k1"}, nineOpts, nil)
	for i := range 9 {
		if i > 0 {
			pm.HandleKey(tea.KeyPressMsg{Code: tea.KeyDown})
		}
		pm.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	}
	if got := tuiform.SplitCSV(pm.ProfilesText()); len(got) != inventory.MaxNodeProfiles {
		t.Fatalf("勾选超过 %d 个模板时必须截停，实际=%d (%v)", inventory.MaxNodeProfiles, len(got), got)
	}
	if id, ok := domi18n.ErrorID(pm.Err()); !ok || id != i18n.KeyTUIErrNodeFormField {
		t.Fatalf("超上限错误键失配: ok=%v id=%q err=%v", ok, id, pm.Err())
	}
}

func TestNodeForm_OptionPickerAllFieldsAndLiveSync(t *testing.T) {
	opts := tuiform.BuildInventoryOptionsFromGraph(buildRichOptionGraph(t))
	var nf tuiform.NodeForm
	nf.OpenCreateWithOptions(opts)

	// 1. Tags: pre-type custom tag, open picker with Space, pick existing tag -> preserves custom tag.
	focusNodeField(&nf, tuiform.NodeFieldTags)
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "custom-x")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if !nf.PickerActive() {
		t.Fatal("Tags 字段按 Space 应打开选择器")
	}
	typeText(func(k tea.KeyPressMsg) { nf.HandleKey(k) }, "prod")
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if nf.PickerActive() || nf.Value(tuiform.NodeFieldTags) != "custom-x,prod" {
		t.Fatalf("Tags 选择器确认异常: active=%v val=%q", nf.PickerActive(), nf.Value(tuiform.NodeFieldTags))
	}

	// 2. Group: single-select pick, Esc cancel, and Space toggle-clear.
	focusNodeField(&nf, tuiform.NodeFieldGroup)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyDown}) // network
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if nf.Value(tuiform.NodeFieldGroup) != "network" {
		t.Fatalf("Group 期望 network，实际=%q", nf.Value(tuiform.NodeFieldGroup))
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyEscape})
	if nf.PickerActive() || !nf.Active() || nf.Value(tuiform.NodeFieldGroup) != "network" {
		t.Fatalf("选择器内按 Esc 仅关闭选择器并保持原值: picker=%v form=%v val=%q", nf.PickerActive(), nf.Active(), nf.Value(tuiform.NodeFieldGroup))
	}
	// Re-open on currently selected "network" and press Space to clear.
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if nf.PickerActive() || nf.Value(tuiform.NodeFieldGroup) != "" {
		t.Fatalf("单选已选项按 Space 应清空分组，实际=%q", nf.Value(tuiform.NodeFieldGroup))
	}

	// 3. Profiles: fast single-pick via Down + Enter on empty untouched picker, then add second via Space.
	focusNodeField(&nf, tuiform.NodeFieldProfiles)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyDown}) // prod-bastion
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if nf.Value(tuiform.NodeFieldProfiles) != "prod-bastion" {
		t.Fatalf("空多选选择器直接 Enter 应快捷选中高亮项 prod-bastion，实际=%q", nf.Value(tuiform.NodeFieldProfiles))
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "}) // corp-base
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if nf.Value(tuiform.NodeFieldProfiles) != "prod-bastion,corp-base" {
		t.Fatalf("Profiles 再次追加应保持顺序: got=%q", nf.Value(tuiform.NodeFieldProfiles))
	}

	// 4. Private key: Space types space (for file paths), Ctrl+O opens picker!
	focusNodeField(&nf, tuiform.NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight}) // private_key
	focusNodeField(&nf, tuiform.NodeFieldCredential)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if nf.PickerActive() || nf.Value(tuiform.NodeFieldCredential) != " " {
		t.Fatalf("private_key 字段按 Space 应正常输入空格而非打开选择器: picker=%v val=%q", nf.PickerActive(), nf.Value(tuiform.NodeFieldCredential))
	}
	nf.HandleKey(tea.KeyPressMsg{Code: 'o', Mod: tea.ModCtrl})
	if !nf.PickerActive() {
		t.Fatal("private_key 字段按 Ctrl+O 应打开已有私钥路径选择器")
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if nf.Value(tuiform.NodeFieldCredential) != "~/.ssh/id_ed25519" {
		t.Fatalf("private_key 选择器期望选中 ~/.ssh/id_ed25519，实际=%q", nf.Value(tuiform.NodeFieldCredential))
	}

	// 5. Password mode: Ctrl+O must NOT open picker (never interfere with masked secret).
	focusNodeField(&nf, tuiform.NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight}) // password
	focusNodeField(&nf, tuiform.NodeFieldCredential)
	nf.HandleKey(tea.KeyPressMsg{Code: 'o', Mod: tea.ModCtrl})
	if nf.PickerActive() {
		t.Fatal("password 掩码模式不得打开选项选择器")
	}

	// 6. PasswordRef: Space opens SecretRefs picker.
	focusNodeField(&nf, tuiform.NodeFieldAuthMode)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyRight}) // password_ref
	focusNodeField(&nf, tuiform.NodeFieldCredential)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	if !nf.PickerActive() {
		t.Fatal("password_ref 字段按 Space 应打开凭据引用选择器")
	}
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if nf.Value(tuiform.NodeFieldCredential) != "off/root_pw" {
		t.Fatalf("password_ref 选择器期望 off/root_pw，实际=%q", nf.Value(tuiform.NodeFieldCredential))
	}

	// 7. Edit mode User picker triggers live derived NodeID sync!
	nf.OpenEditWithOptions(tuiform.HostItem{
		NodeID: "ops-10.0.0.1", HostID: "h-1", DirectIdentityID: algebraic.Some("id-1"),
		Endpoint: "10.0.0.1:22", User: "ops", AuthMode: tuiform.AuthModeAgent, IsManagedNode: true,
	}, opts)
	focusNodeField(&nf, tuiform.NodeFieldUser)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeySpace, Text: " "})
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyUp}) // deploy (from ops)
	nf.HandleKey(tea.KeyPressMsg{Code: tea.KeyEnter})
	if nf.Value(tuiform.NodeFieldUser) != "deploy" || nf.Value(tuiform.NodeFieldID) != "deploy-10.0.0.1" {
		t.Fatalf("通过选择器变更 SSH User 应同步派生 NodeID: user=%q id=%q", nf.Value(tuiform.NodeFieldUser), nf.Value(tuiform.NodeFieldID))
	}
}
