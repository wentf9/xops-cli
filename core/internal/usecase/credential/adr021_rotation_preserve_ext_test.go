package credential_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/goleak"

	"github.com/wentf9/xops-cli/core/domain/algebraic"
	"github.com/wentf9/xops-cli/core/domain/execution"
	"github.com/wentf9/xops-cli/core/domain/fsm"
	"github.com/wentf9/xops-cli/core/domain/inventory"
	"github.com/wentf9/xops-cli/core/domain/netaddr"
	"github.com/wentf9/xops-cli/core/domain/option"
	"github.com/wentf9/xops-cli/core/domain/secret"
	"github.com/wentf9/xops-cli/core/internal/usecase/credential"
	"github.com/wentf9/xops-cli/core/ports"
)

type richSixLocSpec struct {
	pass     secret.Ref
	keyPass  secret.Ref
	totp     secret.Ref
	rule     secret.Ref
	nodePriv secret.Ref
	profPriv secret.Ref
	stores   []string
}

func mustADR021SyncSource(t *testing.T, extID string) inventory.SyncSource {
	t.Helper()
	ss, err := inventory.NewSyncSource(inventory.SyncSourceSpec{
		Format:     "openssh",
		SourceKey:  "/home/ops/.ssh/config",
		ExternalID: extID,
		OriginFile: "/home/ops/.ssh/config.d/adr021.conf",
	})
	if err != nil {
		t.Fatalf("NewSyncSource(%s): %v", extID, err)
	}
	return ss
}

func buildADR021SixLocationRichGraph(t *testing.T, spec richSixLocSpec) inventory.Graph {
	t.Helper()
	ep, _ := netaddr.ParseEndpoint("198.51.100.120:2222")
	hid, _ := inventory.ParseHostID("h-adr021")
	hAlias, _ := inventory.ParseAlias("adr021-web")
	host, err := inventory.NewHost(inventory.HostSpec{
		ID: hid, Endpoint: ep, Aliases: []inventory.Alias{hAlias},
		Description: "adr021 host", SyncSource: algebraic.Some(mustADR021SyncSource(t, "host-adr021")),
	})
	if err != nil {
		t.Fatalf("NewHost: %v", err)
	}
	idPass, idComp := buildADR021Identities(t, spec)
	profPriv, profBase := buildADR021Profiles(t, idPass.ID(), spec.profPriv)
	nodes := buildADR021Nodes(t, hid, idComp.ID(), profPriv.ID(), profBase.ID(), spec.nodePriv)
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts:           []inventory.Host{host},
		Identities:      []inventory.Identity{idPass, idComp},
		Profiles:        []inventory.Profile{profPriv, profBase},
		DefaultIdentity: algebraic.Some(idPass.ID()),
		Nodes:           nodes,
		KnownStores:     spec.stores,
	})
	if err != nil {
		t.Fatalf("NewGraph(adr021): %v", err)
	}
	return g
}

func buildADR021Identities(t *testing.T, spec richSixLocSpec) (inventory.Identity, inventory.Identity) {
	t.Helper()
	user, _ := option.ParseUsername("ops")
	idPassID, _ := inventory.ParseIdentityID("id-adr021-pass")
	authPass, _ := inventory.NewAuthPassword(spec.pass)
	idPass, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: idPassID, User: user, Auth: authPass, Description: "pass auth",
		SyncSource: algebraic.Some(mustADR021SyncSource(t, "ident-pass")),
	})
	if err != nil {
		t.Fatalf("NewIdentity(pass): %v", err)
	}
	kp, _ := inventory.ParseKeyPathSpec("~/.ssh/id_adr021")
	kb, _ := inventory.NewKeyPassphraseBinding(spec.keyPass, mustFP(t))
	authKey, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp), algebraic.Some(kb), nil)
	rTOTP, _ := inventory.NewRuleTOTP(inventory.ChallengeRuleMeta{Name: "otp", PromptPattern: "OTP:"}, spec.totp)
	rSec, _ := inventory.NewRuleSecretRef(inventory.ChallengeRuleMeta{Name: "pin", PromptPattern: "PIN:"}, spec.rule)
	rulesNE, _ := algebraic.NonEmptyFromSlice([]inventory.ChallengeRule{rTOTP, rSec})
	authKI, _ := inventory.NewAuthKeyboardInteractive(rulesNE)
	compNE, _ := algebraic.NonEmptyFromSlice([]inventory.AuthMethod{authKey, authKI})
	authComp, _ := inventory.NewAuthComposite(compNE)
	idCompID, _ := inventory.ParseIdentityID("id-adr021-comp")
	idComp, err := inventory.NewIdentity(inventory.IdentitySpec{
		ID: idCompID, User: user, Auth: authComp, Description: "composite auth",
		SyncSource: algebraic.Some(mustADR021SyncSource(t, "ident-comp")),
	})
	if err != nil {
		t.Fatalf("NewIdentity(comp): %v", err)
	}
	return idPass, idComp
}

func buildADR021Profiles(t *testing.T, identID inventory.IdentityID, profPrivRef secret.Ref) (inventory.Profile, inventory.Profile) {
	t.Helper()
	pidPriv, _ := inventory.ParseProfileID("prof-priv")
	pidBase, _ := inventory.ParseProfileID("prof-base")
	tagPriv, _ := inventory.ParseTag("env-prod")
	tagBase, _ := inventory.ParseTag("tier-base")
	proxyJump, _ := option.ParseProxyJump("node-bastion")
	optsPriv, _ := option.ParseOptionLayer("ConnectTimeout 15")
	execProf, _ := execution.NewLaunchProfile(execution.LaunchProfileSpec{
		Dialect:     algebraic.Some(execution.DialectPOSIX),
		Interpreter: execution.InterpreterBash,
		Login:       execution.LoginModeDisabled,
	})
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	profPriv, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pidPriv, IdentityRef: algebraic.Some(identID), Proxy: proxyJump, Options: optsPriv,
		Execution: algebraic.Some(execProf), Privilege: algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(profPrivRef),
		Tags:                 []inventory.Tag{tagPriv}, Description: "sudo profile",
	})
	if err != nil {
		t.Fatalf("NewProfile(priv): %v", err)
	}
	profBase, err := inventory.NewProfile(inventory.ProfileSpec{
		ID: pidBase, Tags: []inventory.Tag{tagBase}, Description: "base profile",
	})
	if err != nil {
		t.Fatalf("NewProfile(base): %v", err)
	}
	return profPriv, profBase
}

func buildADR021Nodes(
	t *testing.T,
	hid inventory.HostID,
	idCompID inventory.IdentityID,
	pidPriv, pidBase inventory.ProfileID,
	nodePrivRef secret.Ref,
) []inventory.Node {
	t.Helper()
	nidBastion, _ := inventory.ParseNodeID("node-bastion")
	nidPriv, _ := inventory.ParseNodeID("node-priv")
	nidDef, _ := inventory.ParseNodeID("node-default")
	privPol, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySu})
	nBastion, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidBastion, HostRef: hid, IdentityRef: algebraic.Some(idCompID),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(mustADR021SyncSource(t, "node-bastion")),
	})
	nPriv, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidPriv, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{pidPriv, pidBase}, Privilege: algebraic.Some(privPol),
		PrivilegePasswordRef: algebraic.Some(nodePrivRef), Origin: inventory.NewOriginManaged(),
		SyncSource: algebraic.Some(mustADR021SyncSource(t, "node-priv")),
	})
	nDef, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidDef, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(mustADR021SyncSource(t, "node-default")),
	})
	return []inventory.Node{nBastion, nPriv, nDef}
}

func assertRichGraphPreserved(t *testing.T, got, want inventory.Graph) {
	t.Helper()
	if !got.IsValid() || !want.IsValid() {
		t.Fatalf("图有效性失配: got=%v want=%v", got.IsValid(), want.IsValid())
	}
	if !slices.EqualFunc(got.Hosts(), want.Hosts(), inventory.Host.Equal) {
		t.Fatalf("Hosts(含 SyncSource) 被静默改写:\ngot =%+v\nwant=%+v", got.Hosts(), want.Hosts())
	}
	if !slices.EqualFunc(got.Identities(), want.Identities(), inventory.Identity.Equal) {
		t.Fatalf("Identities(含 SyncSource) 被静默改写:\ngot =%+v\nwant=%+v", got.Identities(), want.Identities())
	}
	if !slices.EqualFunc(got.Profiles(), want.Profiles(), inventory.Profile.Equal) {
		t.Fatalf("Profiles 被静默改写:\ngot =%+v\nwant=%+v", got.Profiles(), want.Profiles())
	}
	if !algebraic.EqualOption(got.DefaultIdentity(), want.DefaultIdentity()) {
		t.Fatalf("DefaultIdentity 被静默改写: got=%v want=%v", got.DefaultIdentity(), want.DefaultIdentity())
	}
	if !slices.EqualFunc(got.Nodes(), want.Nodes(), inventory.Node.Equal) {
		t.Fatalf("Nodes(含 Profiles/IdentityRef/SyncSource) 被静默改写:\ngot =%+v\nwant=%+v", got.Nodes(), want.Nodes())
	}
	if !slices.Equal(got.KnownStores(), want.KnownStores()) {
		t.Fatalf("KnownStores 不符: got=%v want=%v", got.KnownStores(), want.KnownStores())
	}
}

func TestReplaceSecretRefInGraph_AllSixLocationsPreserveRichGraph(t *testing.T) {
	defer goleak.VerifyNone(t)
	spec := richSixLocSpec{
		pass: mustRef(t, "sim-aes256gcm", "p-1"), keyPass: mustRef(t, "sim-aes256gcm", "k-1"),
		totp: mustRef(t, "sim-aes256gcm", "t-1"), rule: mustRef(t, "sim-aes256gcm", "r-1"),
		nodePriv: mustRef(t, "sim-aes256gcm", "np-1"), profPriv: mustRef(t, "sim-aes256gcm", "pp-1"),
		stores: []string{"sim-aes256gcm"},
	}
	cur := buildADR021SixLocationRichGraph(t, spec)
	want := spec

	cases := []struct {
		loc    inventory.SecretRefLocation
		oldRef secret.Ref
		newRef secret.Ref
		set    func(*richSixLocSpec, secret.Ref)
	}{
		{inventory.SecretLocAuthPassword, spec.pass, mustRef(t, "sim-aes256gcm", "p-2"), func(s *richSixLocSpec, r secret.Ref) { s.pass = r }},
		{inventory.SecretLocPrivateKeyPassphrase, spec.keyPass, mustRef(t, "sim-aes256gcm", "k-2"), func(s *richSixLocSpec, r secret.Ref) { s.keyPass = r }},
		{inventory.SecretLocChallengeTOTP, spec.totp, mustRef(t, "sim-aes256gcm", "t-2"), func(s *richSixLocSpec, r secret.Ref) { s.totp = r }},
		{inventory.SecretLocChallengeSecret, spec.rule, mustRef(t, "sim-aes256gcm", "r-2"), func(s *richSixLocSpec, r secret.Ref) { s.rule = r }},
		{inventory.SecretLocNodePrivilege, spec.nodePriv, mustRef(t, "sim-aes256gcm", "np-2"), func(s *richSixLocSpec, r secret.Ref) { s.nodePriv = r }},
		{inventory.SecretLocProfilePrivilege, spec.profPriv, mustRef(t, "sim-aes256gcm", "pp-2"), func(s *richSixLocSpec, r secret.Ref) { s.profPriv = r }},
	}
	for _, tc := range cases {
		next, cnt, err := credential.ReplaceSecretRefInGraph(cur, tc.oldRef, tc.newRef)
		if err != nil || cnt != 1 {
			t.Fatalf("ReplaceSecretRefInGraph(%s) 失败: cnt=%d err=%v", tc.loc, cnt, err)
		}
		found := next.FindSecretReferences(tc.newRef)
		if len(found) != 1 || found[0].Location != tc.loc {
			t.Fatalf("位置 %s 替换后引用失配: %+v", tc.loc, found)
		}
		tc.set(&want, tc.newRef)
		assertRichGraphPreserved(t, next, buildADR021SixLocationRichGraph(t, want))
		cur = next
	}
}

func TestService_ProfilePrivilegeSixLocRotateDeleteGCAndDoctor(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()
	spec := richSixLocSpec{
		pass: mustRef(t, "sim-aes256gcm", "s6-pass"), keyPass: mustRef(t, "sim-aes256gcm", "s6-key"),
		totp: mustRef(t, "sim-aes256gcm", "s6-totp"), rule: mustRef(t, "sim-aes256gcm", "s6-rule"),
		nodePriv: mustRef(t, "sim-aes256gcm", "s6-npriv"), profPriv: mustRef(t, "sim-aes256gcm", "s6-ppriv"),
		stores: []string{"sim-aes256gcm"},
	}
	g0 := buildADR021SixLocationRichGraph(t, spec)
	h := newCredHarness(t, g0, false)
	rFree := mustRef(t, "sim-aes256gcm", "s6-free")
	for _, r := range []secret.Ref{spec.pass, spec.keyPass, spec.totp, spec.rule, spec.nodePriv, spec.profPriv, rFree} {
		mustPutSecret(t, h.vault, r, "val-"+r.Item())
	}

	assertProfilePrivilegeRefsDeleteGC(t, ctx, h, spec, rFree)
	assertProfilePrivilegeDoctorChecks(t, ctx, h, spec)
	assertProfilePrivilegeRotateAndNormalizePreserveRich(t, ctx, h, spec)
}

func assertProfilePrivilegeRefsDeleteGC(t *testing.T, ctx context.Context, h *credHarness, spec richSixLocSpec, rFree secret.Ref) {
	t.Helper()
	refs, err := h.svc.FindReferences(ctx, credential.FindReferencesRequest{Ref: spec.profPriv})
	if err != nil || len(refs) != 1 || refs[0].Location != inventory.SecretLocProfilePrivilege || refs[0].OwnerID != "prof-priv" {
		t.Fatalf("FindReferences(ProfilePrivilege) 失配: refs=%+v err=%v", refs, err)
	}
	delErr := h.svc.DeleteSecret(ctx, credential.DeleteSecretRequest{Ref: spec.profPriv})
	refErr, ok := errors.AsType[*credential.SecretReferencedError](delErr)
	if !errors.Is(delErr, credential.ErrSecretStillReferenced) || !ok || len(refErr.References()) != 1 ||
		refErr.References()[0].Location != inventory.SecretLocProfilePrivilege {
		t.Fatalf("DeleteSecret(ProfilePrivilege) 必须阻断并返回 SecretLocProfilePrivilege，实际=%v", delErr)
	}
	assertCredSecretRefLocalizable(t, refErr, spec.profPriv, inventory.SecretLocProfilePrivilege)

	gcRes, err := h.svc.GCUnreferencedSecrets(ctx, credential.GCUnreferencedRequest{Candidates: []secret.Ref{spec.profPriv, rFree}})
	if err != nil || len(gcRes.Deleted) != 1 || !gcRes.Deleted[0].Equal(rFree) || len(gcRes.Retained) != 1 || !gcRes.Retained[0].Ref.Equal(spec.profPriv) {
		t.Fatalf("GCUnreferencedSecrets 必须保留 ProfilePrivilege 凭据: res=%+v err=%v", gcRes, err)
	}
}

func assertProfilePrivilegeDoctorChecks(t *testing.T, ctx context.Context, h *credHarness, spec richSixLocSpec) {
	t.Helper()
	// 全 6 处凭据均存在时 Doctor 必须健康且 ReferencedCount==6。
	docOK, err := h.svc.Doctor(ctx, credential.DoctorRequest{})
	if err != nil || !docOK.Healthy || docOK.ReferencedCount != 6 || docOK.DistinctRefCount != 6 {
		t.Fatalf("全 6 位置健康 Doctor 失配: rep=%+v err=%v", docOK, err)
	}

	// Profile.PrivilegePasswordRef 在已解锁 Vault 中缺失时，Doctor 必须探活并报告 secret_not_found。
	hMiss := newCredHarness(t, buildADR021SixLocationRichGraph(t, spec), false)
	for _, r := range []secret.Ref{spec.pass, spec.keyPass, spec.totp, spec.rule, spec.nodePriv} {
		mustPutSecret(t, hMiss.vault, r, "val-"+r.Item())
	}
	docMiss, err := hMiss.svc.Doctor(ctx, credential.DoctorRequest{})
	if err != nil || docMiss.Healthy || docMiss.ReferencedCount != 6 ||
		!hasCredFindingWithSubject(docMiss.Findings, credential.DoctorSeverityError, "secret_not_found", spec.profPriv.String(), "") {
		t.Fatalf("缺失 ProfilePrivilege 凭据必须触发 secret_not_found Error: rep=%+v err=%v", docMiss, err)
	}

	// Profile.PrivilegePasswordRef 指向未登记存储时，Doctor 必须报 unknown_secret_store 且带 profile_privilege。
	specGhost := spec
	specGhost.profPriv = mustRef(t, "ghost_store", "missing-prof-priv")
	specGhost.stores = nil
	hGhost := newCredHarness(t, buildADR021SixLocationRichGraph(t, specGhost), false)
	docGhost, err := hGhost.svc.Doctor(ctx, credential.DoctorRequest{SkipSecretProbe: true})
	if err != nil || docGhost.Healthy ||
		!hasCredFindingWithSubject(docGhost.Findings, credential.DoctorSeverityError, "unknown_secret_store", specGhost.profPriv.String(), "profile_privilege") {
		t.Fatalf("ProfilePrivilege 未知存储必须触发带 profile_privilege 的 unknown_secret_store Error: rep=%+v err=%v", docGhost, err)
	}
}

func hasCredFindingWithSubject(findings []credential.DoctorFinding, sev credential.DoctorSeverity, code, subject, msgSubstr string) bool {
	for _, f := range findings {
		if f.Severity == sev && f.Code == code && f.Subject == subject && (msgSubstr == "" || strings.Contains(f.Message, msgSubstr)) {
			return true
		}
	}
	return false
}

func assertProfilePrivilegeRotateAndNormalizePreserveRich(t *testing.T, ctx context.Context, h *credHarness, spec richSixLocSpec) {
	t.Helper()
	// 注入扩展权威 KnownStores，验证 PrepareMutateSnapshot 与 EnforceGraphKnownStores 归一化时 100% 保留富图字段。
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vault, VaultControl: h.vault, Store: h.store,
		Interaction: h.ui, Clock: h.clock, Entropy: h.rng.Fork(), PendingRefs: h.pending,
		KnownStores: []string{"sim-aes256gcm", "extra_store"},
	})
	if err != nil {
		t.Fatalf("NewService(extra_store): %v", err)
	}
	rProfV2 := mustRef(t, "extra_store", "s6-ppriv-v2")
	var rotRes credential.SagaResult
	err = secret.WithBytes([]byte("prof-sudo-v2"), func(box *secret.SecretBox) error {
		var rErr error
		rotRes, rErr = svc.RotateSecret(ctx, credential.RotateSecretRequest{OldRef: spec.profPriv, NewRef: rProfV2}, box)
		return rErr
	})
	if err != nil || rotRes.StateKind() != fsm.VaultSagaKindCompleted || !rotRes.OldDeleted() {
		t.Fatalf("RotateSecret(ProfilePrivilege) 失败: kind=%s oldDel=%v err=%v", rotRes.StateKind(), rotRes.OldDeleted(), err)
	}
	mustAssertSecretEquals(t, h.vault, rProfV2, "prof-sudo-v2")
	assertSecretAbsent(t, h.vault, spec.profPriv)

	wantSpec := spec
	wantSpec.profPriv = rProfV2
	wantSpec.stores = []string{"extra_store", "sim-aes256gcm"}
	snapAfter, err := h.store.Load(ctx)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	assertRichGraphPreserved(t, snapAfter.Graph(), buildADR021SixLocationRichGraph(t, wantSpec))

	// 交互轮换 ProfilePrivilege 且 Pending 钉住旧凭据 -> OldDeleted=false 且富图字段继续 100% 保留。
	h.pending.Set(inventory.PendingSecretRef{OwnerID: "pending:prof-lease", Ref: rProfV2})
	h.ui.SetReplies("", []byte("prof-sudo-v3"))
	rProfV3 := mustRef(t, "sim-aes256gcm", "s6-ppriv-v3")
	rotV3, err := svc.RotateSecretInteractive(ctx, credential.InteractiveRotateSecretRequest{
		Prompt: mustPrompt(t, "New profile sudo secret"),
		Rotate: credential.RotateSecretRequest{OldRef: rProfV2, NewRef: rProfV3},
	})
	if err != nil || rotV3.StateKind() != fsm.VaultSagaKindCompleted || rotV3.OldDeleted() {
		t.Fatalf("Pending 钉住态交互轮换 ProfilePrivilege 异常: kind=%s oldDel=%v err=%v", rotV3.StateKind(), rotV3.OldDeleted(), err)
	}
	mustAssertSecretEquals(t, h.vault, rProfV2, "prof-sudo-v2")
	wantSpec.profPriv = rProfV3
	// 轮换 ProfilePrivilege 至未登记存储必须 fail-closed 回滚并补偿删除新凭据，且存储图保持不变。
	rProfGhost := mustRef(t, "ghost_store", "s6-ppriv-ghost")
	var ghostRes credential.SagaResult
	err = secret.WithBytes([]byte("prof-sudo-ghost"), func(box *secret.SecretBox) error {
		var rErr error
		ghostRes, rErr = svc.RotateSecret(ctx, credential.RotateSecretRequest{OldRef: rProfV3, NewRef: rProfGhost}, box)
		return rErr
	})
	if !errors.Is(err, inventory.ErrUnknownSecretStore) || !ghostRes.Compensated() {
		t.Fatalf("ProfilePrivilege 轮换至未知存储期望 ErrUnknownSecretStore 且已补偿: comp=%v err=%v", ghostRes.Compensated(), err)
	}
	assertSecretAbsent(t, h.vault, rProfGhost)
	snapGhost, _ := h.store.Load(ctx)
	assertRichGraphPreserved(t, snapGhost.Graph(), buildADR021SixLocationRichGraph(t, wantSpec))
}

func TestDoctorFixAndSagaNormalize_PreserveProfilesDefaultIdentityAndSyncSource(t *testing.T) {
	defer goleak.VerifyNone(t)
	ctx := context.Background()

	passRef1 := mustRef(t, "alpha", "kp-drift")
	passRef2 := mustRef(t, "alpha", "kp-explicit")
	profPrivRef := mustRef(t, "alpha", "prof-sudo")
	kp1, _ := inventory.ParseKeyPathSpec("~/.ssh/id_adr021_drift")
	kp2, _ := inventory.ParseKeyPathSpec("~/.ssh/id_adr021_explicit")
	staleFP := inventory.KeyFingerprintFromSHA256([32]byte{9, 9, 9})
	realFP1 := inventory.KeyFingerprintFromSHA256([32]byte{10, 10, 10})
	realFP2 := inventory.KeyFingerprintFromSHA256([32]byte{11, 11, 11})

	g0 := buildDoctorFixGraph(t, kp1, kp2, algebraic.Some(mustKeyBind(t, passRef1, staleFP)), algebraic.None[inventory.KeyPassphraseBinding](), profPrivRef, []string{"alpha"})
	h := newMultiStoreHarness(t, g0, true, false)
	signer := &stubKeySigner{byKey: map[string]inventory.KeyFingerprint{kp1.String(): realFP1, kp2.String(): realFP2}}
	svc, err := credential.NewService(credential.ServiceConfig{
		Gate: h.gate, Vault: h.vAlpha, VaultControlRouter: h.router,
		Store: h.store, Clock: h.clk, Entropy: h.rng.Fork(),
		KnownStores: []string{"alpha", "beta", "extra_store"}, KeySigner: signer,
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	id2, _ := inventory.ParseIdentityID("id-explicit")
	fixRep, err := svc.DoctorFix(ctx, credential.DoctorFixRequest{
		Classes:                 []credential.DoctorFixClass{credential.DoctorFixClassKeyFingerprint},
		KeyFingerprintBackfills: []credential.KeyFingerprintBackfillTarget{{IdentityID: id2, PassphraseRef: passRef2}},
	})
	if err != nil || fixRep.FailedCount != 0 || len(fixRep.UpdatedIdentities) != 2 || !fixRep.NewRevision.IsSome() {
		t.Fatalf("DoctorFix(KeyFingerprint) 失败: rep=%+v err=%v", fixRep, err)
	}
	snapFixed, err := h.store.Load(ctx)
	if err != nil {
		t.Fatalf("store.Load(after DoctorFix): %v", err)
	}
	wantStores := []string{"alpha", "beta", "extra_store", "sim-aes256gcm"}
	bind1, bind2 := algebraic.Some(mustKeyBind(t, passRef1, realFP1)), algebraic.Some(mustKeyBind(t, passRef2, realFP2))
	assertRichGraphPreserved(t, snapFixed.Graph(), buildDoctorFixGraph(t, kp1, kp2, bind1, bind2, profPrivRef, wantStores))

	// 验证 ExecuteVaultSaga 在 MutateGraph 返回 KnownStores=nil 触发 EnforceGraphKnownStores 重建时同样绝不擦除富图字段。
	rSagaNew := mustRef(t, "extra_store", "saga-prof-priv-v2")
	sagaRes, err := svc.ExecuteVaultSagaFromBytes(ctx, credential.VaultSagaRequest{
		NewRef: rSagaNew,
		MutateGraph: func(_ context.Context, snap ports.InventorySnapshot, newRef secret.Ref) (z inventory.Graph, err error) {
			gRot, _, rErr := credential.ReplaceSecretRefInGraph(snap.Graph(), profPrivRef, newRef)
			if rErr != nil {
				return z, rErr
			}
			return inventory.NewGraph(inventory.GraphSpec{
				Hosts: gRot.Hosts(), Identities: gRot.Identities(), Profiles: gRot.Profiles(),
				DefaultIdentity: gRot.DefaultIdentity(), Nodes: gRot.Nodes(), KnownStores: nil,
			})
		},
	}, []byte("saga-sudo-v2"))
	if err != nil || sagaRes.StateKind() != fsm.VaultSagaKindCompleted {
		t.Fatalf("ExecuteVaultSaga(KnownStores=nil normalize) 失败: kind=%s err=%v", sagaRes.StateKind(), err)
	}
	snapSaga, _ := h.store.Load(ctx)
	assertRichGraphPreserved(t, snapSaga.Graph(), buildDoctorFixGraph(t, kp1, kp2, bind1, bind2, rSagaNew, wantStores))
}

func mustKeyBind(t *testing.T, ref secret.Ref, fp inventory.KeyFingerprint) inventory.KeyPassphraseBinding {
	t.Helper()
	b, err := inventory.NewKeyPassphraseBinding(ref, fp)
	if err != nil {
		t.Fatalf("NewKeyPassphraseBinding: %v", err)
	}
	return b
}

func buildDoctorFixGraph(
	t *testing.T, kp1, kp2 inventory.KeyPathSpec,
	pb1, pb2 algebraic.Option[inventory.KeyPassphraseBinding],
	profPrivRef secret.Ref, knownStores []string,
) inventory.Graph {
	t.Helper()
	auth1, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp1), pb1, nil)
	auth2, _ := inventory.NewAuthPrivateKey(algebraic.NewNonEmpty(kp2), pb2, nil)
	user, _ := option.ParseUsername("ops")
	id1, _ := inventory.ParseIdentityID("id-drift")
	id2, _ := inventory.ParseIdentityID("id-explicit")
	ident1, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id1, User: user, Auth: auth1, SyncSource: algebraic.Some(mustADR021SyncSource(t, "id-drift"))})
	ident2, _ := inventory.NewIdentity(inventory.IdentitySpec{ID: id2, User: user, Auth: auth2, SyncSource: algebraic.Some(mustADR021SyncSource(t, "id-explicit"))})
	ep, _ := netaddr.ParseEndpoint("198.51.100.125:22")
	hid, _ := inventory.ParseHostID("h-fix")
	host, _ := inventory.NewHost(inventory.HostSpec{ID: hid, Endpoint: ep, SyncSource: algebraic.Some(mustADR021SyncSource(t, "h-fix"))})
	pid, _ := inventory.ParseProfileID("prof-fix")
	priv, _ := inventory.NewPrivilegePolicy(inventory.PrivilegePolicySpec{Method: inventory.PrivilegePolicySudo})
	proxy, _ := option.ParseProxyJump("n-fix-bastion")
	prof, _ := inventory.NewProfile(inventory.ProfileSpec{
		ID: pid, IdentityRef: algebraic.Some(id2), Proxy: proxy, Privilege: algebraic.Some(priv),
		PrivilegePasswordRef: algebraic.Some(profPrivRef), Description: "doctor-fix profile",
	})
	nidBastion, _ := inventory.ParseNodeID("n-fix-bastion")
	nidViaProf, _ := inventory.ParseNodeID("n-fix-prof")
	nidViaDef, _ := inventory.ParseNodeID("n-fix-def")
	nBastion, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidBastion, HostRef: hid, IdentityRef: algebraic.Some(id1),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(mustADR021SyncSource(t, "n-fix-bastion")),
	})
	nViaProf, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidViaProf, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Profiles: []inventory.ProfileID{pid}, Origin: inventory.NewOriginManaged(),
		SyncSource: algebraic.Some(mustADR021SyncSource(t, "n-fix-prof")),
	})
	nViaDef, _ := inventory.NewNode(inventory.NodeSpec{
		ID: nidViaDef, HostRef: hid, IdentityRef: algebraic.None[inventory.IdentityID](),
		Origin: inventory.NewOriginManaged(), SyncSource: algebraic.Some(mustADR021SyncSource(t, "n-fix-def")),
	})
	g, err := inventory.NewGraph(inventory.GraphSpec{
		Hosts: []inventory.Host{host}, Identities: []inventory.Identity{ident1, ident2},
		Profiles: []inventory.Profile{prof}, DefaultIdentity: algebraic.Some(id1),
		Nodes: []inventory.Node{nBastion, nViaProf, nViaDef}, KnownStores: knownStores,
	})
	if err != nil {
		t.Fatalf("NewGraph(doctorFixRich): %v", err)
	}
	return g
}
