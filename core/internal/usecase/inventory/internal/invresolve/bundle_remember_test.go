package invresolve_test

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	domi18n "github.com/wentf9/xops-cli/core/domain/i18n"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/inventory/internal/invresolve"
)

func mustRef(t *testing.T, key string) secret.Ref {
	t.Helper()
	ref, err := secret.NewRef("default", key)
	if err != nil {
		t.Fatalf("NewRef(%s): %v", key, err)
	}
	return ref
}

func mustKeyWithBinding(t *testing.T, keyPath string, ref secret.Ref, fpSeed string) *inventory.AuthPrivateKey {
	t.Helper()
	kp, err := inventory.ParseKeyPathSpec(keyPath)
	if err != nil {
		t.Fatalf("ParseKeyPathSpec(%s): %v", keyPath, err)
	}
	fp := inventory.KeyFingerprintFromSHA256(sha256.Sum256([]byte(fpSeed)))
	pb, err := inventory.NewKeyPassphraseBinding(ref, fp)
	if err != nil {
		t.Fatalf("NewKeyPassphraseBinding: %v", err)
	}
	auth, err := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(pb), nil)
	if err != nil {
		t.Fatalf("NewAuthPrivateKey: %v", err)
	}
	return auth
}

func TestIsSafeRememberAuth_AllowsVerifiedRefsAndForbidsPromptOrKI(t *testing.T) {
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	pwdRef := mustRef(t, "login-pw-1")
	pwdWithRef, _ := inventory.NewAuthPassword(pwdRef)
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_ed25519")
	keyPlain, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)
	keyWithBinding := mustKeyWithBinding(t, "~/.ssh/id_ed25519", mustRef(t, "key-pass-1"), "verified-key")
	compSafe, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](agentAuth, keyWithBinding, pwdWithRef))

	for _, safe := range []inventory.AuthMethod{agentAuth, keyPlain, keyWithBinding, pwdWithRef, compSafe} {
		if !invresolve.IsSafeRememberAuth(safe) {
			t.Fatalf("合法安全认证 %T 应被 IsSafeRememberAuth 放行", safe)
		}
	}

	kiRule, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, pwdRef)
	kiAuth, _ := inventory.NewAuthKeyboardInteractive(algebraic.NewNonEmpty[inventory.ChallengeRule](kiRule))
	compWithPrompt, _ := inventory.NewAuthComposite(algebraic.NewNonEmpty[inventory.AuthMethod](agentAuth, inventory.NewAuthPasswordPrompt()))
	var zeroPwd *inventory.AuthPassword
	for _, bad := range []inventory.AuthMethod{nil, zeroPwd, inventory.NewAuthPasswordPrompt(), kiAuth, compWithPrompt} {
		if invresolve.IsSafeRememberAuth(bad) {
			t.Fatalf("无引用密码/KI/无效认证 %T 必须被 IsSafeRememberAuth 拒绝", bad)
		}
	}
}

func TestApplyRememberTarget_WithVerifiedPasswordBindingAndPrivilege(t *testing.T) {
	adHoc, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	ep, _ := netaddr.ParseEndpoint("198.51.100.88:22")
	user, _ := option.ParseUsername("ops")
	nodeID, _ := inventory.ParseNodeID("auto-saved-01")
	pwdRef := mustRef(t, "node-login-pw")
	pwdAuth, _ := inventory.NewAuthPassword(pwdRef)
	privRef := mustRef(t, "node-sudo-pw")
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})

	req := invresolve.RememberTargetRequest{
		ExplicitCLI:          true,
		HostKeyVerified:      true,
		Origin:               adHoc,
		NodeID:               algebraic.Some(nodeID),
		Endpoint:             ep,
		User:                 user,
		Auth:                 pwdAuth,
		Privilege:            algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(privRef),
	}
	if err := invresolve.ValidateRememberTargetRequest(req); err != nil {
		t.Fatalf("ValidateRememberTargetRequest(valid): %v", err)
	}
	g, _ := inventory.NewGraph(inventory.GraphSpec{})
	_, _, _, built, err := invresolve.ApplyRememberTarget(g, req)
	if err != nil {
		t.Fatalf("ApplyRememberTarget: %v", err)
	}
	assertRememberBuiltNode(t, built, pwdAuth, privPol, privRef)

	keyAuth := mustKeyWithBinding(t, "~/.ssh/id_enc", pwdRef, "enc-key")
	nodeID2, _ := inventory.ParseNodeID("auto-saved-02")
	reqKey := req
	reqKey.NodeID = algebraic.Some(nodeID2)
	reqKey.Auth = keyAuth
	if err := invresolve.ValidateRememberTargetRequest(reqKey); err != nil {
		t.Fatalf("ValidateRememberTargetRequest(key+binding): %v", err)
	}
	_, _, _, builtKey, err := invresolve.ApplyRememberTarget(g, reqKey)
	if err != nil || !inventory.EqualAuthMethod(builtKey.Identity.Auth(), keyAuth) {
		t.Fatalf("ApplyRememberTarget(key+binding) 失配: err=%v auth=%v", err, builtKey.Identity.Auth())
	}
	assertInvalidRememberRequestsRejected(t, req)
}

func assertRememberBuiltNode(t *testing.T, built invresolve.RememberBuiltEntities, wantAuth inventory.AuthMethod, wantPriv inventory.PrivilegePolicy, wantPrivRef secret.Ref) {
	t.Helper()
	gotPriv, hasPriv := built.Node.Privilege().Get()
	if !hasPriv || !gotPriv.Equal(wantPriv) {
		t.Fatalf("记住的 Node 必须保留 PrivilegePolicy: got=%v has=%v", gotPriv, hasPriv)
	}
	gotPrivRef, hasPrivRef := built.Node.PrivilegePasswordRef().Get()
	if !hasPrivRef || !gotPrivRef.Equal(wantPrivRef) {
		t.Fatalf("记住的 Node 必须保留 PrivilegePasswordRef: got=%v has=%v", gotPrivRef, hasPrivRef)
	}
	if !inventory.EqualAuthMethod(built.Identity.Auth(), wantAuth) {
		t.Fatalf("记住的 Identity 必须保留带 Ref 的 AuthPassword: got=%v", built.Identity.Auth())
	}
}

func assertInvalidRememberRequestsRejected(t *testing.T, base invresolve.RememberTargetRequest) {
	t.Helper()
	var zeroPriv inventory.PrivilegePolicy
	badPriv := base
	badPriv.Privilege = algebraic.Some(zeroPriv)
	if err := invresolve.ValidateRememberTargetRequest(badPriv); !errors.Is(err, invresolve.ErrInvalidRequest) {
		t.Fatalf("零值 Privilege 期望 ErrInvalidRequest，实际=%v", err)
	}
	var zeroRef secret.Ref
	badRef := base
	badRef.PrivilegePasswordRef = algebraic.Some(zeroRef)
	if err := invresolve.ValidateRememberTargetRequest(badRef); !errors.Is(err, invresolve.ErrInvalidRequest) {
		t.Fatalf("零值 PrivilegePasswordRef 期望 ErrInvalidRequest，实际=%v", err)
	}
	promptReq := base
	promptReq.Auth = inventory.NewAuthPasswordPrompt()
	if err := invresolve.ValidateRememberTargetRequest(promptReq); !errors.Is(err, invresolve.ErrInvalidRequest) || !domi18n.HasErrorID(err, domi18n.KeyUCInvRememberAuthForbidden) {
		t.Fatalf("无 Ref 交互密码期望 ErrInvalidRequest+KeyUCInvRememberAuthForbidden，实际=%v", err)
	}
}

func TestApplyRememberTarget_M6_AutoAllocReuseAndCollisionAvoidance(t *testing.T) {
	adHoc, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	ep1, _ := netaddr.ParseEndpoint("10.77.0.1:22")
	ep2, _ := netaddr.ParseEndpoint("10.77.0.2:22")
	uOps, _ := option.ParseUsername("ops")
	uAdmin, _ := option.ParseUsername("admin")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_m6")
	pkAuth, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.None[inventory.KeyPassphraseBinding](), nil)

	hSameID, _ := inventory.ParseHostID("host-same")
	hSame, _ := inventory.NewHost(inventory.HostSpec{ID: hSameID, Endpoint: ep1})
	hDiffID, _ := inventory.ParseHostID("host-diff")
	hDiff, _ := inventory.NewHost(inventory.HostSpec{ID: hDiffID, Endpoint: ep2})
	hOtherID, _ := inventory.ParseHostID("other-host")
	alTaken, _ := inventory.ParseAlias("host-aliased")
	hOther, _ := inventory.NewHost(inventory.HostSpec{ID: hOtherID, Endpoint: ep1, Aliases: []inventory.Alias{alTaken}})
	hAl2ID, _ := inventory.ParseHostID("host-aliased-2")
	hAl2, _ := inventory.NewHost(inventory.HostSpec{ID: hAl2ID, Endpoint: ep2})

	idSameID, _ := inventory.ParseIdentityID("id-same")
	idSame, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idSameID, User: uOps, Auth: agentAuth})
	idDiffID, _ := inventory.ParseIdentityID("id-diff")
	idDiff, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idDiffID, User: uAdmin, Auth: agentAuth})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{hSame, hDiff, hOther, hAl2},
		Identities: []inventory.Identity{idSame, idDiff},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	nSame, _ := inventory.ParseNodeID("same")
	hosts1, idents1, _, built1, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nSame), Endpoint: ep1, User: uOps, Auth: agentAuth,
	})
	if err != nil || built1.Host.ID().String() != "host-same" || built1.Identity.ID().String() != "id-same" || len(hosts1) != len(g.Hosts()) || len(idents1) != len(g.Identities()) {
		t.Fatalf("精确匹配应复用既有 Host/Identity: err=%v host=%s ident=%s", err, built1.Host.ID(), built1.Identity.ID())
	}

	nDiff, _ := inventory.ParseNodeID("diff")
	_, _, _, built2, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nDiff), Endpoint: ep1, User: uOps, Auth: pkAuth,
	})
	if err != nil || built2.Host.ID().String() != "host-diff-2" || built2.Identity.ID().String() != "id-diff-2" {
		t.Fatalf("不匹配时应自动分配 -2 后缀: err=%v host=%s ident=%s", err, built2.Host.ID(), built2.Identity.ID())
	}

	nAliased, _ := inventory.ParseNodeID("aliased")
	_, _, _, built3, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nAliased), Endpoint: ep1, User: uOps, Auth: agentAuth,
	})
	if err != nil || built3.Host.ID().String() != "host-aliased-3" {
		t.Fatalf("别名+连号碰撞时应分配 host-aliased-3: err=%v host=%s", err, built3.Host.ID())
	}

	nExp, _ := inventory.ParseNodeID("explicit-fail")
	if _, _, _, _, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nExp), HostID: algebraic.Some(hDiffID), Endpoint: ep1, User: uOps, Auth: agentAuth,
	}); !errors.Is(err, invresolve.ErrAssetAlreadyExists) {
		t.Fatalf("显式冲突 HostID 期望 ErrAssetAlreadyExists，实际=%v", err)
	}
	if _, _, _, _, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nExp), IdentityID: algebraic.Some(idDiffID), Endpoint: ep1, User: uOps, Auth: agentAuth,
	}); !errors.Is(err, invresolve.ErrAssetAlreadyExists) {
		t.Fatalf("显式冲突 IdentityID 期望 ErrAssetAlreadyExists，实际=%v", err)
	}
}

func TestApplyRememberTarget_M13AndLow3_AutoReuseGuardsAndAliasCollision(t *testing.T) {
	adHoc, _ := inventory.NewOriginAdHoc(algebraic.None[inventory.NodeID]())
	ep, _ := netaddr.ParseEndpoint("10.78.0.1:22")
	uOps, _ := option.ParseUsername("ops")
	agentAuth, _ := inventory.NewAuthAgent(algebraic.None[inventory.AgentSpec]())
	ss, _ := inventory.NewSyncSource(inventory.SyncSourceSpec{Format: "openssh", SourceKey: "ssh-cfg", ExternalID: "ext-1"})
	hostAlias, _ := inventory.ParseAlias("corp-edge")
	tagProd, _ := inventory.ParseTag("prod")

	hSyncID, _ := inventory.ParseHostID("host-synced")
	hSync, _ := inventory.NewHost(inventory.HostSpec{ID: hSyncID, Endpoint: ep, SyncSource: algebraic.Some(ss)})
	idSyncID, _ := inventory.ParseIdentityID("id-synced")
	idSync, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idSyncID, User: uOps, Auth: agentAuth, SyncSource: algebraic.Some(ss)})

	hAliasedID, _ := inventory.ParseHostID("host-with-alias")
	hAliased, _ := inventory.NewHost(inventory.HostSpec{ID: hAliasedID, Endpoint: ep, Aliases: []inventory.Alias{hostAlias}})

	hPlainID, _ := inventory.ParseHostID("host-meta")
	hPlain, _ := inventory.NewHost(inventory.HostSpec{ID: hPlainID, Endpoint: ep})
	idPlainID, _ := inventory.ParseIdentityID("id-meta")
	idPlain, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: idPlainID, User: uOps, Auth: agentAuth})

	nExistID, _ := inventory.ParseNodeID("existing-node")
	nExistAlias, _ := inventory.ParseAlias("existing-alias")
	nExist, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nExistID, HostRef: hPlainID, IdentityRef: algebraic.Some(idPlainID),
		Aliases: []inventory.Alias{nExistAlias}, Origin: inventory.NewOriginManaged(),
	})

	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:      []inventory.Host{hSync, hAliased, hPlain},
		Identities: []inventory.Identity{idSync, idPlain},
		Nodes:      []inventory.Node{nExist},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}

	nSynced, _ := inventory.ParseNodeID("synced")
	_, _, _, builtSync, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nSynced), Endpoint: ep, User: uOps, Auth: agentAuth,
	})
	if err != nil || builtSync.Host.ID().String() != "host-synced-2" || builtSync.Identity.ID().String() != "id-synced-2" {
		t.Fatalf("M13 回归：携带 SyncSource 的实体不得自动复用: err=%v host=%s ident=%s", err, builtSync.Host.ID(), builtSync.Identity.ID())
	}

	nWithAlias, _ := inventory.ParseNodeID("with-alias")
	_, _, _, builtAlias, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nWithAlias), Endpoint: ep, User: uOps, Auth: agentAuth,
	})
	if err != nil || builtAlias.Host.ID().String() != "host-with-alias-2" {
		t.Fatalf("M13 回归：携带 Host.Aliases() 的 Host 不得自动复用: err=%v host=%s", err, builtAlias.Host.ID())
	}

	nMeta, _ := inventory.ParseNodeID("meta")
	_, _, _, builtMeta, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nMeta), Endpoint: ep, User: uOps, Auth: agentAuth,
		Tags: []inventory.Tag{tagProd}, Description: "caller-desc",
	})
	if err != nil || builtMeta.Host.ID().String() != "host-meta-2" || builtMeta.Identity.ID().String() != "id-meta-2" {
		t.Fatalf("M13 回归：不得因自动复用丢弃调用方 Tags/Description: err=%v host=%s ident=%s", err, builtMeta.Host.ID(), builtMeta.Identity.ID())
	}

	nBrandNew, _ := inventory.ParseNodeID("brand-new")
	alHitID, _ := inventory.ParseAlias("existing-node")
	if _, _, _, _, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		NodeID: algebraic.Some(nBrandNew), Aliases: []inventory.Alias{alHitID},
		Endpoint: ep, User: uOps, Auth: agentAuth,
	}); !errors.Is(err, invresolve.ErrAssetAlreadyExists) {
		t.Fatalf("LOW #3 回归：req.Aliases 命中既有节点 ID 期望 ErrAssetAlreadyExists，实际=%v", err)
	}
	if _, _, _, _, err := invresolve.ApplyRememberTarget(g, invresolve.RememberTargetRequest{
		ExplicitCLI: true, HostKeyVerified: true, Origin: adHoc,
		Aliases: []inventory.Alias{nExistAlias}, Endpoint: ep, User: uOps, Auth: agentAuth,
	}); !errors.Is(err, invresolve.ErrAssetAlreadyExists) {
		t.Fatalf("LOW #3 回归：opaque RememberTarget req.Aliases 命中既有节点别名期望 ErrAssetAlreadyExists，实际=%v", err)
	}
}
