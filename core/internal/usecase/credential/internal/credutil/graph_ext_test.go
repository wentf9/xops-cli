package credutil_test

import (
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential/internal/credutil"
	"github.com/wentf9/xops-cli/core/ports"
)

type sixLocRefs struct {
	pass     secret.Ref
	keyPass  secret.Ref
	totp     secret.Ref
	rule     secret.Ref
	nodePriv secret.Ref
	profPriv secret.Ref
}

func mustRef(t *testing.T, store, item string) secret.Ref {
	t.Helper()
	ref, err := secret.NewRef(store, item)
	if err != nil {
		t.Fatalf("secret.NewRef(%s/%s): %v", store, item, err)
	}
	return ref
}

func mustSyncSource(t *testing.T, extID string) inventory.SyncSource {
	t.Helper()
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format:     "openssh",
		SourceKey:  "/home/ops/.ssh/config",
		ExternalID: extID,
		OriginFile: "/home/ops/.ssh/config.d/prod.conf",
	})
	if err != nil {
		t.Fatalf("NewSyncSource(%s): %v", extID, err)
	}
	return ss
}

func mustFP(t *testing.T) inventory.KeyFingerprint {
	t.Helper()
	fp, err := inventory.ParseKeyFingerprint("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU")
	if err != nil {
		t.Fatalf("ParseKeyFingerprint: %v", err)
	}
	return fp
}

func buildRichSixLocGraph(t *testing.T, refs sixLocRefs, knownStores []string) inventory.Graph {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("198.51.100.77:2222")
	hid, _ := inventory.ParseHostID("h-rich")
	hAlias, _ := inventory.ParseAlias("web-alias")
	hTag, _ := inventory.ParseTag("env-prod")
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: hid, Endpoint: ep, Aliases: []inventory.Alias{hAlias},
		Description: "rich host", Tags: []inventory.Tag{hTag},
		SyncSource: algebraic.Some(mustSyncSource(t, "host-rich")),
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	idPass, idComp := buildRichIdentities(t, refs)
	profPriv, profBase := buildRichProfiles(t, idPass.ID(), refs.profPriv)
	nodes := buildRichNodes(t, hid, idPass.ID(), idComp.ID(), profPriv.ID(), profBase.ID(), refs.nodePriv)
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{host},
		Identities:      []inventory.Identity{idPass, idComp},
		Profiles:        []inventory.Profile{profPriv, profBase},
		DefaultIdentity: algebraic.Some(idPass.ID()),
		Nodes:           nodes,
		KnownStores:     knownStores,
	})
	if err != nil {
		t.Fatalf("NewGraph(rich): %v", err)
	}
	return g
}

func buildRichIdentities(t *testing.T, refs sixLocRefs) (inventory.Identity, inventory.Identity) {
	t.Helper()
	user, _ := option.ParseUsername("deploy")
	tagAuth, _ := inventory.ParseTag("auth-managed")
	idPassID, _ := inventory.ParseIdentityID("id-pass")
	authPass, _ := inventory.NewAuthPassword(refs.pass)
	idPass, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: idPassID, User: user, Auth: authPass, Description: "pass ident",
		Tags: []inventory.Tag{tagAuth}, SyncSource: algebraic.Some(mustSyncSource(t, "ident-pass")),
	})
	if err != nil {
		t.Fatalf("NewIdentity(pass): %v", err)
	}

	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	cp, _ := inventory.ParseCertPathSpec("~/.ssh/id_ed25519-cert.pub")
	kb, _ := inventory.NewKeyPassphraseBinding(refs.keyPass, mustFP(t))
	authKey, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(kb), []inventory.CertPathSpec{cp})
	rTOTP, _ := inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "otp", PromptPattern: "OTP:"}, refs.totp)
	rSec, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, refs.rule)
	rulesNE, _ := algebraic.NonEmptyFromSlice([]inventory.ChallengeRule{rTOTP, rSec})
	authKI, _ := inventory.NewAuthKeyboardInteractive(rulesNE)
	compNE, _ := algebraic.NonEmptyFromSlice([]inventory.AuthMethod{authKey, authKI})
	authComp, _ := inventory.NewAuthComposite(compNE)
	idCompID, _ := inventory.ParseIdentityID("id-comp")
	idComp, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: idCompID, User: user, Auth: authComp, Description: "comp ident",
		Tags: []inventory.Tag{tagAuth}, SyncSource: algebraic.Some(mustSyncSource(t, "ident-comp")),
	})
	if err != nil {
		t.Fatalf("NewIdentity(comp): %v", err)
	}
	return idPass, idComp
}

func buildRichProfiles(t *testing.T, identID inventory.IdentityID, profPrivRef secret.Ref) (inventory.Profile, inventory.Profile) {
	t.Helper()
	pidPriv, _ := inventory.ParseProfileID("prof-priv")
	pidBase, _ := inventory.ParseProfileID("prof-base")
	tagPriv, _ := inventory.ParseTag("tier-priv")
	tagBase, _ := inventory.ParseTag("tier-base")
	proxyJump, _ := option.ParseProxyJump("node-bastion")
	optsPriv, _ := option.ParseOptionLayer("ConnectTimeout 15\nServerAliveInterval 20")
	optsBase, _ := option.ParseOptionLayer("ServerAliveCountMax 4")
	execPriv, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: execution.InterpreterBash,
		Login:       execution.LoginModeDisabled,
	})
	privPol, err := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{
		Method:        inventory.PrivilegePolicySu,
		PromptPattern: algebraic.Some("Password:"),
	})
	if err != nil {
		t.Fatalf("NewPrivilegePolicy(priv): %v", err)
	}
	profPriv, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pidPriv, IdentityRef: algebraic.Some(identID), Proxy: proxyJump, Options: optsPriv,
		Execution: algebraic.Some(execPriv), Privilege: algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(profPrivRef),
		Tags:                 []inventory.Tag{tagPriv}, Description: "privileged profile",
	})
	if err != nil {
		t.Fatalf("NewProfile(priv): %v", err)
	}
	profBase, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pidBase, Options: optsBase, Tags: []inventory.Tag{tagBase}, Description: "base profile",
	})
	if err != nil {
		t.Fatalf("NewProfile(base): %v", err)
	}
	return profPriv, profBase
}

func buildRichNodes(
	t *testing.T,
	hid inventory.HostID,
	idPassID, idCompID inventory.IdentityID,
	pidPriv, pidBase inventory.ProfileID,
	nodePrivRef secret.Ref,
) []inventory.Node {
	t.Helper()
	nidBastion, _ := inventory.ParseNodeID("node-bastion")
	nidPriv, _ := inventory.ParseNodeID("node-priv")
	nidDefault, _ := inventory.ParseNodeID("node-default")
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	nTag, _ := inventory.ParseTag("role-app")
	nAlias, _ := inventory.ParseAlias("app-priv")
	nOpts, _ := option.ParseOptionLayer("ConnectTimeout 10")

	nBastion, err := inventory.NewNode(inventory.NodeSpec{
		ID: nidBastion, HostRef: hid, IdentityRef: algebraic.Some(idCompID),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(mustSyncSource(t, "node-bastion")),
	})
	if err != nil {
		t.Fatalf("NewNode(bastion): %v", err)
	}
	nPriv, err := inventory.NewNode(inventory.NodeSpec{
		ID: nidPriv, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{pidPriv, pidBase}, Aliases: []inventory.Alias{nAlias},
		Tags: []inventory.Tag{nTag}, Options: nOpts, Privilege: algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(nodePrivRef), Origin: inventory.NewOriginManaged(),
		SyncSource: algebraic.Some(mustSyncSource(t, "node-priv")), Description: "node with priv and profiles",
	})
	if err != nil {
		t.Fatalf("NewNode(priv): %v", err)
	}
	nDefault, err := inventory.NewNode(inventory.NodeSpec{
		ID: nidDefault, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(mustSyncSource(t, "node-default")),
	})
	if err != nil {
		t.Fatalf("NewNode(default): %v", err)
	}
	return []inventory.Node{nBastion, nPriv, nDefault}
}

func assertGraphsEqualStrict(t *testing.T, got, want inventory.Graph) {
	t.Helper()
	if !got.IsValid() || !want.IsValid() {
		t.Fatalf("资产图无效: gotValid=%v wantValid=%v", got.IsValid(), want.IsValid())
	}
	if !slices.EqualFunc(got.Hosts(), want.Hosts(), inventory.Host.Equal) {
		t.Fatalf("Hosts 不等:\ngot =%+v\nwant=%+v", got.Hosts(), want.Hosts())
	}
	if !slices.EqualFunc(got.Identities(), want.Identities(), inventory.Identity.Equal) {
		t.Fatalf("Identities 不等:\ngot =%+v\nwant=%+v", got.Identities(), want.Identities())
	}
	if !slices.EqualFunc(got.Profiles(), want.Profiles(), inventory.Profile.Equal) {
		t.Fatalf("Profiles 不等:\ngot =%+v\nwant=%+v", got.Profiles(), want.Profiles())
	}
	if !algebraic.EqualOption(got.DefaultIdentity(), want.DefaultIdentity()) {
		t.Fatalf("DefaultIdentity 不等: got=%v want=%v", got.DefaultIdentity(), want.DefaultIdentity())
	}
	if !slices.EqualFunc(got.Nodes(), want.Nodes(), inventory.Node.Equal) {
		t.Fatalf("Nodes 不等:\ngot =%+v\nwant=%+v", got.Nodes(), want.Nodes())
	}
	if !slices.Equal(got.KnownStores(), want.KnownStores()) {
		t.Fatalf("KnownStores 不等: got=%v want=%v", got.KnownStores(), want.KnownStores())
	}
}

func TestReplaceSecretRefInGraph_SixLocationsSharedRefAndAntiErasure(t *testing.T) {
	stores := []string{"main_vault", "backup_vault"}
	refs := sixLocRefs{
		pass:     mustRef(t, "main_vault", "pass-1"),
		keyPass:  mustRef(t, "main_vault", "key-1"),
		totp:     mustRef(t, "main_vault", "totp-1"),
		rule:     mustRef(t, "main_vault", "rule-1"),
		nodePriv: mustRef(t, "main_vault", "node-priv-1"),
		profPriv: mustRef(t, "main_vault", "prof-priv-1"),
	}
	cur := buildRichSixLocGraph(t, refs, stores)

	rotations := []struct {
		name   string
		oldRef secret.Ref
		newRef secret.Ref
		loc    inventory.SecretRefLocation
		apply  func(*sixLocRefs, secret.Ref)
	}{
		{"auth_password", refs.pass, mustRef(t, "backup_vault", "pass-2"), inventory.SecretLocAuthPassword, func(r *sixLocRefs, n secret.Ref) { r.pass = n }},
		{"key_passphrase", refs.keyPass, mustRef(t, "backup_vault", "key-2"), inventory.SecretLocPrivateKeyPassphrase, func(r *sixLocRefs, n secret.Ref) { r.keyPass = n }},
		{"challenge_totp", refs.totp, mustRef(t, "backup_vault", "totp-2"), inventory.SecretLocChallengeTOTP, func(r *sixLocRefs, n secret.Ref) { r.totp = n }},
		{"challenge_secret", refs.rule, mustRef(t, "backup_vault", "rule-2"), inventory.SecretLocChallengeSecret, func(r *sixLocRefs, n secret.Ref) { r.rule = n }},
		{"node_privilege", refs.nodePriv, mustRef(t, "backup_vault", "node-priv-2"), inventory.SecretLocNodePrivilege, func(r *sixLocRefs, n secret.Ref) { r.nodePriv = n }},
		{"profile_privilege", refs.profPriv, mustRef(t, "backup_vault", "prof-priv-2"), inventory.SecretLocProfilePrivilege, func(r *sixLocRefs, n secret.Ref) { r.profPriv = n }},
	}

	wantRefs := refs
	for _, tc := range rotations {
		next, count, err := credutil.ReplaceSecretRefInGraph(cur, tc.oldRef, tc.newRef, credutil.ErrInvalidRequest)
		if err != nil || count != 1 {
			t.Fatalf("%s: ReplaceSecretRefInGraph 失败: count=%d err=%v", tc.name, count, err)
		}
		if gotOld := next.FindSecretReferences(tc.oldRef); len(gotOld) != 0 {
			t.Fatalf("%s: 旧凭据不应残留引用: %+v", tc.name, gotOld)
		}
		gotNew := next.FindSecretReferences(tc.newRef)
		if len(gotNew) != 1 || gotNew[0].Location != tc.loc {
			t.Fatalf("%s: 新凭据位置失配: got=%+v want=%s", tc.name, gotNew, tc.loc)
		}
		tc.apply(&wantRefs, tc.newRef)
		assertGraphsEqualStrict(t, next, buildRichSixLocGraph(t, wantRefs, stores))
		cur = next
	}

	sharedOld := mustRef(t, "main_vault", "shared-old")
	sharedNew := mustRef(t, "backup_vault", "shared-new")
	sharedRefs := sixLocRefs{
		pass: sharedOld, keyPass: refs.keyPass, totp: refs.totp, rule: refs.rule, nodePriv: sharedOld, profPriv: sharedOld,
	}
	gShared := buildRichSixLocGraph(t, sharedRefs, stores)
	gSharedNext, cnt, err := credutil.ReplaceSecretRefInGraph(gShared, sharedOld, sharedNew, credutil.ErrInvalidRequest)
	if err != nil || cnt != 3 {
		t.Fatalf("跨 3 处共享凭据替换期望 count=3，实际 count=%d err=%v", cnt, err)
	}
	wantShared := sharedRefs
	wantShared.pass, wantShared.nodePriv, wantShared.profPriv = sharedNew, sharedNew, sharedNew
	assertGraphsEqualStrict(t, gSharedNext, buildRichSixLocGraph(t, wantShared, stores))

	if _, _, err := credutil.ReplaceSecretRefInGraph(cur, wantRefs.profPriv, mustRef(t, "ghost_vault", "x"), credutil.ErrInvalidRequest); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("轮换至未登记存储期望 ErrUnknownSecretStore，实际=%v", err)
	}

	var zeroGraph inventory.Graph
	if _, _, err := credutil.ReplaceSecretRefInGraph(zeroGraph, wantRefs.profPriv, sharedNew, credutil.ErrInvalidRequest); !errors.Is(err, credutil.ErrInvalidRequest) {
		t.Fatalf("零值图替换期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, _, err := credutil.ReplaceSecretRefInGraph(cur, wantRefs.profPriv, wantRefs.profPriv, credutil.ErrInvalidRequest); !errors.Is(err, credutil.ErrInvalidRequest) {
		t.Fatalf("相同 oldRef/newRef 替换期望 ErrInvalidRequest，实际=%v", err)
	}
}

func TestReplaceSecretRefsInGraph_BulkSixLocationsSharedAndFailClosed(t *testing.T) {
	stores := []string{"offline", "os_keychain", "keep_store"}
	sharedOld := mustRef(t, "offline", "shared-1")
	sharedNew := mustRef(t, "os_keychain", "shared-2")
	refs := sixLocRefs{
		pass:     sharedOld,
		keyPass:  mustRef(t, "offline", "key-1"),
		totp:     mustRef(t, "offline", "totp-1"),
		rule:     mustRef(t, "keep_store", "keep-rule-1"),
		nodePriv: sharedOld,
		profPriv: sharedOld,
	}
	g0 := buildRichSixLocGraph(t, refs, stores)
	replacements := map[secret.Ref]secret.Ref{
		sharedOld:    sharedNew,
		refs.keyPass: mustRef(t, "os_keychain", "key-2"),
		refs.totp:    mustRef(t, "os_keychain", "totp-2"),
	}
	gNext, count, err := credutil.ReplaceSecretRefsInGraph(g0, replacements, credutil.ErrInvalidRequest)
	if err != nil || count != 5 {
		t.Fatalf("ReplaceSecretRefsInGraph 期望 count=5，实际 count=%d err=%v", count, err)
	}
	if left := gNext.FindStoreReferences("offline"); len(left) != 0 {
		t.Fatalf("批量替换后 offline 不应残留任何引用: %+v", left)
	}
	wantRefs := sixLocRefs{
		pass:     sharedNew,
		keyPass:  replacements[refs.keyPass],
		totp:     replacements[refs.totp],
		rule:     refs.rule,
		nodePriv: sharedNew,
		profPriv: sharedNew,
	}
	assertGraphsEqualStrict(t, gNext, buildRichSixLocGraph(t, wantRefs, stores))

	if _, _, err := credutil.ReplaceSecretRefsInGraph(g0, nil, credutil.ErrInvalidRequest); !errors.Is(err, credutil.ErrInvalidRequest) {
		t.Fatalf("空映射期望 ErrInvalidRequest，实际=%v", err)
	}
	var zeroGraph inventory.Graph
	if _, _, err := credutil.ReplaceSecretRefsInGraph(zeroGraph, replacements, credutil.ErrInvalidRequest); !errors.Is(err, credutil.ErrInvalidRequest) {
		t.Fatalf("零值图期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, _, err := credutil.ReplaceSecretRefsInGraph(g0, map[secret.Ref]secret.Ref{sharedOld: sharedOld}, credutil.ErrInvalidRequest); !errors.Is(err, credutil.ErrInvalidRequest) {
		t.Fatalf("同引用映射期望 ErrInvalidRequest，实际=%v", err)
	}
	if _, _, err := credutil.ReplaceSecretRefsInGraph(
		g0,
		map[secret.Ref]secret.Ref{sharedOld: mustRef(t, "ghost_store", "x")},
		credutil.ErrInvalidRequest,
	); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("未知目标存储期望 ErrUnknownSecretStore，实际=%v", err)
	}
}

func TestRebuildEnforceAndPrepareSnapshot_PreserveRichFieldsAndDeepProfileDAG(t *testing.T) {
	refs := sixLocRefs{
		pass: mustRef(t, "legacy_vault", "p"), keyPass: mustRef(t, "main_vault", "k"),
		totp: mustRef(t, "main_vault", "t"), rule: mustRef(t, "main_vault", "r"),
		nodePriv: mustRef(t, "main_vault", "np"), profPriv: mustRef(t, "main_vault", "pp"),
	}
	gLegacy := buildRichSixLocGraph(t, refs, []string{"legacy_vault", "main_vault"})

	rebuiltKnown, err := credutil.RebuildGraphWithKnownStores(gLegacy, []string{"legacy_vault", "main_vault", "extra_vault"})
	if err != nil {
		t.Fatalf("RebuildGraphWithKnownStores: %v", err)
	}
	assertGraphsEqualStrict(t, rebuiltKnown, buildRichSixLocGraph(t, refs, []string{"extra_vault", "legacy_vault", "main_vault"}))

	rebuiltIdents, err := credutil.RebuildGraphWithIdentities(gLegacy, gLegacy.Identities(), []string{"legacy_vault", "main_vault"})
	if err != nil {
		t.Fatalf("RebuildGraphWithIdentities: %v", err)
	}
	assertGraphsEqualStrict(t, rebuiltIdents, gLegacy)

	rev1, _ := ports.ParseRevision("rev-1")
	snapLegacy, _ := ports.NewInventorySnapshot(rev1, gLegacy)
	prepMerged := credutil.PrepareMutateSnapshot(snapLegacy, []string{"main_vault", "new_vault"})
	assertGraphsEqualStrict(t, prepMerged.Graph(), buildRichSixLocGraph(t, refs, []string{"legacy_vault", "main_vault", "new_vault"}))

	gOnlyProfUnknown := buildProfileOnlySecretGraph(t, mustRef(t, "ghost_vault", "prof-only"), nil)
	if _, err := credutil.EnforceGraphKnownStores(gOnlyProfUnknown, []string{"main_vault"}); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("Profile.PrivilegePasswordRef 未知存储期望 ErrUnknownSecretStore，实际=%v", err)
	}
	if _, err := credutil.EnforceGraphKnownStores(gOnlyProfUnknown, []string{}); !errors.Is(err, inventory.ErrUnknownSecretStore) {
		t.Fatalf("显式空 KnownStores 下 Profile.PrivilegePasswordRef 期望 ErrUnknownSecretStore，实际=%v", err)
	}

	gDeep := buildDeepProfileChainGraph(t, 18, mustRef(t, "main_vault", "deep-prof-old"))
	gDeepRot, cnt, err := credutil.ReplaceSecretRefInGraph(gDeep, mustRef(t, "main_vault", "deep-prof-old"), mustRef(t, "main_vault", "deep-prof-new"), credutil.ErrInvalidRequest)
	if err != nil || cnt != 1 || len(gDeepRot.Nodes()) != 19 || len(gDeepRot.Profiles()) != 1 {
		t.Fatalf("深跳板 Profile 图替换失败: cnt=%d nodes=%d profs=%d err=%v", cnt, len(gDeepRot.Nodes()), len(gDeepRot.Profiles()), err)
	}
}

func buildProfileOnlySecretGraph(t *testing.T, profRef secret.Ref, knownStores []string) inventory.Graph {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("198.51.100.90:22")
	hid, _ := inventory.ParseHostID("h-p")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	user, _ := option.ParseUsername("ops")
	iid, _ := inventory.ParseIdentityID("id-agent")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	pid, _ := inventory.ParseProfileID("prof-only")
	priv, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: pid, IdentityRef: algebraic.Some(iid), Privilege: algebraic.Some(priv),
		PrivilegePasswordRef: algebraic.Some(profRef),
	})
	nid, _ := inventory.ParseNodeID("n-p")
	node, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nid, HostRef: hid, Profiles: []inventory.ProfileID{pid}, Origin: inventory.NewOriginManaged(),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Profiles: []inventory.Profile{prof}, Nodes: []inventory.Node{node}, KnownStores: knownStores,
	})
	if err != nil {
		t.Fatalf("NewGraph(profileOnly): %v", err)
	}
	return g
}

func buildDeepProfileChainGraph(t *testing.T, depth int, profRef secret.Ref) inventory.Graph {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("198.51.100.91:22")
	hid, _ := inventory.ParseHostID("h-deep-p")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep})
	user, _ := option.ParseUsername("ops")
	iid, _ := inventory.ParseIdentityID("id-deep-p")
	auth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ident, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: iid, User: user, Auth: auth})
	nodes := make([]inventory.Node, 0, depth+1)
	for i := range depth + 1 {
		nid, _ := inventory.ParseNodeID(fmt.Sprintf("n-dp-%02d", i))
		var proxy option.ProxyRoute
		if i > 0 {
			proxy, _ = option.ParseProxyJump(fmt.Sprintf("n-dp-%02d", i-1))
		}
		n, err := inventory.NewNode(inventory.NodeSpec{
			ID: nid, HostRef: hid, IdentityRef: algebraic.Some(iid), Proxy: proxy, Origin: inventory.NewOriginManaged(),
		})
		if err != nil {
			t.Fatalf("NewNode(%d): %v", i, err)
		}
		nodes = append(nodes, n)
	}
	pid, _ := inventory.ParseProfileID("prof-deep")
	profProxy, _ := option.ParseProxyJump(fmt.Sprintf("n-dp-%02d", depth))
	priv, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	prof, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pid, Proxy: profProxy, Privilege: algebraic.Some(priv), PrivilegePasswordRef: algebraic.Some(profRef),
	})
	if err != nil {
		t.Fatalf("NewProfile(deep): %v", err)
	}
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident},
		Profiles: []inventory.Profile{prof}, DefaultIdentity: algebraic.Some(iid),
		Nodes: nodes, KnownStores: []string{"main_vault"}, MaxJumpDepth: depth + 3,
	})
	if err != nil {
		t.Fatalf("NewGraph(deepProf): %v", err)
	}
	return g
}
